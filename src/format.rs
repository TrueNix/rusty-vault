//! On-disk container format.
//!
//! Layout:
//! ```text
//! magic            "RVLT"        4 bytes
//! version          u8            1 byte
//! m_cost           u32 LE        4 bytes  (Argon2 memory cost, KiB)
//! t_cost           u32 LE        4 bytes  (Argon2 iterations)
//! p_cost           u32 LE        4 bytes  (Argon2 parallelism)
//! salt             [u8; 16]     16 bytes
//! nonce_prefix     [u8; 7]       7 bytes
//! <encrypted chunk stream...>
//! ```
//! The header is plaintext but every byte of payload is authenticated, so a
//! wrong password or any modification is detected before any data is restored.

use anyhow::{anyhow, Result};
use std::io::{Read, Write};

use crate::crypto::{KdfParams, NONCE_PREFIX_LEN, SALT_LEN};

const MAGIC: &[u8; 4] = b"RVLT";
const VERSION: u8 = 1;

pub struct Header {
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

impl Header {
    pub fn write<W: Write>(&self, out: &mut W) -> Result<()> {
        out.write_all(MAGIC)?;
        out.write_all(&[VERSION])?;
        out.write_all(&self.params.m_cost.to_le_bytes())?;
        out.write_all(&self.params.t_cost.to_le_bytes())?;
        out.write_all(&self.params.p_cost.to_le_bytes())?;
        out.write_all(&self.salt)?;
        out.write_all(&self.nonce_prefix)?;
        Ok(())
    }

    pub fn read<R: Read>(input: &mut R) -> Result<Self> {
        let mut magic = [0u8; 4];
        input.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(anyhow!("not a rusty-vault archive (bad magic)"));
        }
        let mut version = [0u8; 1];
        input.read_exact(&mut version)?;
        if version[0] != VERSION {
            return Err(anyhow!("unsupported archive version: {}", version[0]));
        }

        let m_cost = read_u32(input)?;
        let t_cost = read_u32(input)?;
        let p_cost = read_u32(input)?;

        let mut salt = [0u8; SALT_LEN];
        input.read_exact(&mut salt)?;
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        input.read_exact(&mut nonce_prefix)?;

        Ok(Self {
            params: KdfParams {
                m_cost,
                t_cost,
                p_cost,
            },
            salt,
            nonce_prefix,
        })
    }
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
