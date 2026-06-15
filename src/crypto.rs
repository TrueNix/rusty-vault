//! Password-based key derivation and streaming authenticated encryption.
//!
//! - Key derivation: Argon2id (memory-hard, resistant to GPU/ASIC cracking).
//! - Encryption: ChaCha20-Poly1305 in STREAM (BE32) mode, which encrypts the
//!   data in independently-authenticated chunks and binds chunk order so an
//!   attacker cannot reorder, drop, duplicate, or truncate the stream.

use anyhow::{anyhow, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::stream::{DecryptorBE32, EncryptorBE32},
    ChaCha20Poly1305, KeyInit,
};
use rand::RngCore;
use std::io::{Read, Write};
use zeroize::Zeroize;

/// Plaintext bytes per chunk. Each chunk costs a 16-byte auth tag.
pub const CHUNK_SIZE: usize = 64 * 1024;
const TAG_SIZE: usize = 16;
const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
/// STREAM BE32 reserves the last 5 nonce bytes for its counter, leaving 7.
pub const NONCE_PREFIX_LEN: usize = 7;

/// Argon2id cost parameters (OWASP-recommended baseline: 19 MiB, 2 passes).
#[derive(Clone, Copy)]
pub struct KdfParams {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: 19 * 1024,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

/// Derive a 32-byte key from a password and salt. The returned key zeroizes
/// itself on drop.
pub fn derive_key(password: &[u8], salt: &[u8], params: KdfParams) -> Result<Key> {
    let argon_params = Params::new(params.m_cost, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| anyhow!("invalid Argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(Key(key))
}

/// A derived symmetric key that wipes itself from memory when dropped.
pub struct Key([u8; KEY_LEN]);

impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut s = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut s);
    s
}

pub fn random_nonce_prefix() -> [u8; NONCE_PREFIX_LEN] {
    let mut n = [0u8; NONCE_PREFIX_LEN];
    rand::thread_rng().fill_bytes(&mut n);
    n
}

/// Encrypt everything read from `plaintext` and write framed ciphertext chunks
/// to `out`. Each chunk is `[u32 LE length][ciphertext+tag]`.
pub fn encrypt_stream<R: Read, W: Write>(
    key: &Key,
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut plaintext: R,
    out: &mut W,
) -> Result<()> {
    let cipher = ChaCha20Poly1305::new(key.0.as_ref().into());
    let mut stream = EncryptorBE32::from_aead(cipher, nonce_prefix.as_ref().into());

    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let n = read_fill(&mut plaintext, &mut buf)?;
        if n < CHUNK_SIZE {
            // Final chunk (handles empty input and exact-multiple sizes too).
            let ct = stream
                .encrypt_last(&buf[..n])
                .map_err(|_| anyhow!("encryption failed"))?;
            write_chunk(out, &ct)?;
            break;
        }
        let ct = stream
            .encrypt_next(&buf[..n])
            .map_err(|_| anyhow!("encryption failed"))?;
        write_chunk(out, &ct)?;
    }
    buf.zeroize();
    out.flush()?;
    Ok(())
}

/// Decrypt framed ciphertext chunks from `ciphertext` and write recovered
/// plaintext to `out`. A wrong password or any tampering aborts with an error
/// and produces no further output.
pub fn decrypt_stream<R: Read, W: Write>(
    key: &Key,
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut ciphertext: R,
    out: &mut W,
) -> Result<()> {
    let cipher = ChaCha20Poly1305::new(key.0.as_ref().into());
    let mut stream = DecryptorBE32::from_aead(cipher, nonce_prefix.as_ref().into());

    let full_chunk_ct = CHUNK_SIZE + TAG_SIZE;
    loop {
        let len = read_chunk_len(&mut ciphertext)? as usize;
        if len == 0 || len > full_chunk_ct {
            return Err(anyhow!("corrupt archive: invalid chunk length"));
        }
        let mut chunk = vec![0u8; len];
        ciphertext.read_exact(&mut chunk)?;

        // A short ciphertext chunk means it is the final one.
        if len < full_chunk_ct {
            let pt = stream
                .decrypt_last(chunk.as_slice())
                .map_err(|_| anyhow!("decryption failed: wrong password or corrupt archive"))?;
            out.write_all(&pt)?;
            break;
        }
        let pt = stream
            .decrypt_next(chunk.as_slice())
            .map_err(|_| anyhow!("decryption failed: wrong password or corrupt archive"))?;
        out.write_all(&pt)?;
    }
    out.flush()?;
    Ok(())
}

fn write_chunk<W: Write>(out: &mut W, ct: &[u8]) -> Result<()> {
    out.write_all(&(ct.len() as u32).to_le_bytes())?;
    out.write_all(ct)?;
    Ok(())
}

fn read_chunk_len<R: Read>(r: &mut R) -> Result<u32> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    Ok(u32::from_le_bytes(len))
}

/// Read repeatedly until `buf` is full or EOF; returns bytes read.
fn read_fill<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}
