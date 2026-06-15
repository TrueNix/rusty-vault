//! End-to-end tests: back up files, restore them, and verify integrity plus
//! the security properties (wrong password rejected, tampering detected).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> PathBuf {
    // The compiled test binary lives in target/<profile>/deps; the CLI binary
    // is two levels up.
    let mut p = std::env::current_exe().unwrap();
    p.pop(); // deps
    p.pop(); // profile dir
    p.push(env!("CARGO_PKG_NAME"));
    p
}

fn run(args: &[&str], password: &str) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .env("RUSTY_VAULT_PASSWORD", password)
        .output()
        .expect("failed to run rusty-vault")
}

/// Create an isolated working directory under /tmp for one test.
fn workspace(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rusty-vault-test-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

#[test]
fn backup_and_restore_roundtrip() {
    let ws = workspace("roundtrip");
    let src = ws.join("src");
    fs::create_dir_all(src.join("nested")).unwrap();
    fs::write(src.join("hello.txt"), b"hello world").unwrap();
    fs::write(src.join("nested/secret.bin"), vec![7u8; 100_000]).unwrap();

    let archive = ws.join("backup.rv");
    let out = run(
        &["backup", src.to_str().unwrap(), "-o", archive.to_str().unwrap()],
        "correct horse battery staple",
    );
    assert!(out.status.success(), "backup failed: {:?}", out);
    assert!(archive.exists());

    let restore_dir = ws.join("restored");
    let out = run(
        &[
            "restore",
            archive.to_str().unwrap(),
            "-o",
            restore_dir.to_str().unwrap(),
        ],
        "correct horse battery staple",
    );
    assert!(out.status.success(), "restore failed: {:?}", out);

    assert_eq!(
        read(&restore_dir.join("src/hello.txt")),
        b"hello world".to_vec()
    );
    assert_eq!(
        read(&restore_dir.join("src/nested/secret.bin")),
        vec![7u8; 100_000]
    );
}

#[test]
fn wrong_password_is_rejected() {
    let ws = workspace("wrongpw");
    fs::write(ws.join("data.txt"), b"top secret").unwrap();
    let archive = ws.join("backup.rv");

    let out = run(
        &[
            "backup",
            ws.join("data.txt").to_str().unwrap(),
            "-o",
            archive.to_str().unwrap(),
        ],
        "the-right-password",
    );
    assert!(out.status.success());

    let restore_dir = ws.join("restored");
    let out = run(
        &[
            "restore",
            archive.to_str().unwrap(),
            "-o",
            restore_dir.to_str().unwrap(),
        ],
        "the-WRONG-password",
    );
    assert!(!out.status.success(), "wrong password must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("wrong password") || stderr.contains("decryption failed"),
        "unexpected error: {stderr}"
    );
    // No plaintext should have leaked out.
    assert!(!restore_dir.join("data.txt").exists());
}

#[test]
fn tampering_is_detected() {
    let ws = workspace("tamper");
    fs::write(ws.join("data.txt"), vec![1u8; 80_000]).unwrap();
    let archive = ws.join("backup.rv");

    let out = run(
        &[
            "backup",
            ws.join("data.txt").to_str().unwrap(),
            "-o",
            archive.to_str().unwrap(),
        ],
        "pw12345",
    );
    assert!(out.status.success());

    // Flip a byte deep inside the ciphertext payload.
    let mut bytes = read(&archive);
    let idx = bytes.len() - 50;
    bytes[idx] ^= 0xff;
    fs::write(&archive, &bytes).unwrap();

    let out = run(
        &[
            "restore",
            archive.to_str().unwrap(),
            "-o",
            ws.join("restored").to_str().unwrap(),
        ],
        "pw12345",
    );
    assert!(!out.status.success(), "tampered archive must fail");
}

#[test]
fn ciphertext_does_not_contain_plaintext() {
    let ws = workspace("noleak");
    let marker = b"UNIQUE_PLAINTEXT_MARKER_9f3a";
    fs::write(ws.join("data.txt"), marker).unwrap();
    let archive = ws.join("backup.rv");

    let out = run(
        &[
            "backup",
            ws.join("data.txt").to_str().unwrap(),
            "-o",
            archive.to_str().unwrap(),
        ],
        "pw12345",
    );
    assert!(out.status.success());

    let cipher = read(&archive);
    let found = cipher
        .windows(marker.len())
        .any(|w| w == marker);
    assert!(!found, "plaintext marker leaked into archive");
}
