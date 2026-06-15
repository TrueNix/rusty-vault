//! rusty-vault — encrypt a set of files/directories into a single
//! password-protected archive, and restore them later with the password.

mod archive;
mod crypto;
mod format;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::thread;
use zeroize::Zeroize;

use crypto::{
    derive_key, decrypt_stream, encrypt_stream, random_nonce_prefix, random_salt, KdfParams,
};
use format::Header;

const PASSWORD_ENV: &str = "RUSTY_VAULT_PASSWORD";

#[derive(Parser)]
#[command(
    name = "rusty-vault",
    about = "Securely back up files into a password-protected, encrypted archive."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create an encrypted backup of one or more files/directories.
    Backup {
        /// Files or directories to back up.
        #[arg(required = true)]
        inputs: Vec<String>,
        /// Output archive path.
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Restore files from an encrypted backup.
    Restore {
        /// Encrypted archive to open.
        archive: PathBuf,
        /// Directory to restore into.
        #[arg(short, long, default_value = ".")]
        output: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Backup { inputs, output } => backup(&inputs, &output),
        Command::Restore { archive, output } => restore(&archive, &output),
    }
}

fn backup(inputs: &[String], output: &Path) -> Result<()> {
    if output.exists() {
        return Err(anyhow!(
            "refusing to overwrite existing file: {}",
            output.display()
        ));
    }
    let mut password = read_password(true)?;

    let salt = random_salt();
    let nonce_prefix = random_nonce_prefix();
    let params = KdfParams::default();

    eprintln!("Deriving key (Argon2id)...");
    let key = derive_key(password.as_bytes(), &salt, params);
    password.zeroize();
    let key = key?;

    let file =
        File::create(output).with_context(|| format!("cannot create {}", output.display()))?;
    let mut writer = BufWriter::new(file);

    Header {
        params,
        salt,
        nonce_prefix,
    }
    .write(&mut writer)?;

    // Producer thread tars the inputs into a pipe; we encrypt the pipe output.
    let (pipe_reader, pipe_writer) = std::io::pipe()?;
    let inputs_owned = inputs.to_vec();
    let packer = thread::spawn(move || archive::pack(&inputs_owned, pipe_writer));

    encrypt_stream(&key, &nonce_prefix, pipe_reader, &mut writer)?;
    join_worker(packer, "packing files")?;

    writer.flush()?;
    eprintln!("Backup written to {}", output.display());
    Ok(())
}

fn restore(archive: &Path, output: &Path) -> Result<()> {
    let file =
        File::open(archive).with_context(|| format!("cannot open {}", archive.display()))?;
    let mut reader = BufReader::new(file);

    let header = Header::read(&mut reader)?;
    let mut password = read_password(false)?;

    eprintln!("Deriving key (Argon2id)...");
    let key = derive_key(password.as_bytes(), &header.salt, header.params);
    password.zeroize();
    let key = key?;

    let nonce_prefix = header.nonce_prefix;
    let dest = output.to_path_buf();

    // Decrypt into a pipe that the unpacker consumes on another thread.
    let (pipe_reader, mut pipe_writer) = std::io::pipe()?;
    let unpacker = thread::spawn(move || archive::unpack(pipe_reader, &dest));

    let decrypt_result = decrypt_stream(&key, &nonce_prefix, &mut reader, &mut pipe_writer);
    drop(pipe_writer); // signal EOF to the unpacker
    let unpack_result = join_worker(unpacker, "unpacking files");

    // A decryption failure (wrong password / tampering) is the most useful
    // error to report, so surface it first.
    decrypt_result?;
    unpack_result?;

    eprintln!("Restored to {}", output.display());
    Ok(())
}

/// Join a worker thread and flatten its nested Result/panic into one error.
fn join_worker<T>(handle: thread::JoinHandle<Result<T>>, what: &str) -> Result<T> {
    match handle.join() {
        Ok(result) => result.with_context(|| format!("failed while {what}")),
        Err(_) => Err(anyhow!("worker thread panicked while {what}")),
    }
}

/// Read a password from `$RUSTY_VAULT_PASSWORD` if set (useful for scripts and
/// tests), otherwise prompt interactively. When `confirm` is set the password
/// is requested twice and must match.
fn read_password(confirm: bool) -> Result<String> {
    if let Ok(pw) = std::env::var(PASSWORD_ENV) {
        if pw.is_empty() {
            return Err(anyhow!("{PASSWORD_ENV} is set but empty"));
        }
        return Ok(pw);
    }

    let password = rpassword::prompt_password("Password: ")?;
    if password.is_empty() {
        return Err(anyhow!("password must not be empty"));
    }
    if confirm {
        let again = rpassword::prompt_password("Confirm password: ")?;
        if password != again {
            return Err(anyhow!("passwords do not match"));
        }
    }
    Ok(password)
}
