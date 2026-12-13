//! Shared atomic private-file persistence helpers for switchboard state files.

use anyhow::{Context, Result};
use serde::Serialize;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Ensure `path`'s parent directory exists with `0o700` permissions on Unix.
pub(crate) fn ensure_private_parent_dir(path: &Path, label: &str) -> Result<()> {
    let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(());
    };
    let existed = parent.exists();
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .with_context(|| format!("creating {label} directory {}", parent.display()))?;
        if !existed {
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).with_context(
                || {
                    format!(
                        "setting permissions on {label} directory {}",
                        parent.display()
                    )
                },
            )?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = existed;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {label} directory {}", parent.display()))?;
    }
    Ok(())
}

/// Ensure `path`'s parent directory is private, tighten an existing file to
/// `0o600` on Unix, and read its contents if it exists.
pub(crate) fn read_private_file_if_exists(path: &Path, label: &str) -> Result<Option<String>> {
    ensure_private_parent_dir(path, label)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("setting permissions on {}", path.display()));
            }
        }
    }
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("reading {label} from {}", path.display())),
    }
}

/// Atomically serialize `data` as pretty JSON to `path` with `0o600` file
/// permissions, syncing the file and (on Unix) its parent directory.
pub(crate) fn write_atomic_json<T: Serialize>(
    path: &Path,
    data: &T,
    fallback_name: &str,
    label: &str,
) -> Result<()> {
    write_atomic_json_with_dir_sync(path, data, fallback_name, label, sync_parent_dir)
}

pub(crate) fn write_atomic_json_with_dir_sync<T: Serialize>(
    path: &Path,
    data: &T,
    fallback_name: &str,
    label: &str,
    sync_dir: fn(&Path) -> Result<()>,
) -> Result<()> {
    let encoded =
        serde_json::to_vec_pretty(data).with_context(|| format!("serializing {label}"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(fallback_name);
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));

    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp_path)
            .with_context(|| format!("creating temp {label} file {}", tmp_path.display()))?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return result;
    }

    // Rename has already committed on disk; never roll back in-memory state or
    // return an error if parent-directory fsync fails.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Err(err) = sync_dir(parent) {
        tracing::warn!(
            error = %err,
            path = %path.display(),
            "failed to fsync parent directory after atomic rename"
        );
    }
    Ok(())
}

fn sync_parent_dir(parent: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(parent)
            .with_context(|| format!("opening parent directory {} for fsync", parent.display()))?;
        dir.sync_all()
            .with_context(|| format!("fsyncing parent directory {}", parent.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}
