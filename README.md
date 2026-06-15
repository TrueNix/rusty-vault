# rusty-vault

Encrypt a set of files and directories into a single, password-protected archive — and restore them later with the password. Built in Rust with conservative, standard cryptography.

> ⚠️ **No password recovery.** If you lose the password, the data is unrecoverable by design. This tool has not had a third-party security audit — the primitives and construction are standard, but treat it as a solid personal tool rather than an audited product.

## Features

- **Argon2id** password-based key derivation — memory-hard (19 MiB, 2 passes), resistant to GPU/ASIC cracking. Unique random salt per archive.
- **ChaCha20-Poly1305** authenticated encryption in **STREAM (BE32)** mode — data is encrypted in 64 KiB chunks, each independently authenticated, with chunk order cryptographically bound so an attacker cannot reorder, drop, duplicate, or truncate the stream undetected.
- **Streaming pipeline** (`tar` → pipe → encrypt) so large files are never fully loaded into memory.
- **Tamper detection** — any modified byte fails authentication and aborts *before* any plaintext is written.
- **Memory hygiene** — derived keys and password strings are zeroized after use.
- **Path-traversal safe** on restore (rejects `..` and absolute paths in the archive).

## Install

```bash
cargo build --release
# binary at target/release/rusty-vault
```

## Usage

```bash
# Back up files/folders into one encrypted archive (prompts for password twice)
rusty-vault backup ~/Documents ~/photos -o backup.rv

# Restore them (prompts for password once)
rusty-vault restore backup.rv -o ./restored
```

For scripts/CI you can supply the password via an environment variable instead
of the interactive prompt:

```bash
RUSTY_VAULT_PASSWORD='…' rusty-vault backup ./docs -o vault.rv
```

## Archive format

```text
magic            "RVLT"        4 bytes
version          u8            1 byte
m_cost           u32 LE        4 bytes   (Argon2 memory cost, KiB)
t_cost           u32 LE        4 bytes   (Argon2 iterations)
p_cost           u32 LE        4 bytes   (Argon2 parallelism)
salt             [u8; 16]     16 bytes
nonce_prefix     [u8; 7]       7 bytes
<encrypted chunk stream...>             each: [u32 LE len][ciphertext+tag]
```

The header is plaintext, but the entire payload is authenticated, so a wrong
password or any modification is detected before any data is restored.

## Tests

```bash
cargo test --release
```

Covers full round-trip, wrong-password rejection, tamper detection, and a check
that plaintext never appears in the ciphertext.

## License

MIT
