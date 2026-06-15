//! Bundle the requested files/directories into an in-memory-streamed tar so the
//! whole set can be encrypted as a single stream, and unpack on restore.

use anyhow::{anyhow, Result};
use std::io::{Read, Write};
use std::path::Path;

/// Write a tar containing every input path into `out`. Directories are added
/// recursively; each top-level input keeps its own file name as the archive
/// root so the original layout is restored.
pub fn pack<W: Write>(inputs: &[String], out: W) -> Result<()> {
    let mut builder = tar::Builder::new(out);
    builder.follow_symlinks(false);

    for input in inputs {
        let path = Path::new(input);
        if !path.exists() {
            return Err(anyhow!("input path does not exist: {input}"));
        }
        let name = path
            .file_name()
            .ok_or_else(|| anyhow!("cannot determine a name for: {input}"))?;

        if path.is_dir() {
            builder.append_dir_all(name, path)?;
        } else {
            builder.append_path_with_name(path, name)?;
        }
    }

    builder.finish()?;
    Ok(())
}

/// Unpack a tar stream from `input` into `dest`. The `tar` crate rejects
/// absolute paths and `..` traversal, so a malicious archive cannot escape
/// `dest`.
pub fn unpack<R: Read>(input: R, dest: &Path) -> Result<()> {
    std::fs::create_dir_all(dest)?;
    let mut archive = tar::Archive::new(input);
    archive.set_preserve_permissions(true);
    archive.unpack(dest)?;
    Ok(())
}
