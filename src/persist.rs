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

/// Atomically serialize `data` as pretty JSON to `path` with `0o600` file
/// permissions, syncing the file and (on Unix) its parent directory.
pub(crate) fn write_atomic_json<T: Serialize>(
    path: &Path,
    data: &T,
    fallback_name: &str,
    label: &str,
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
        #[cfg(unix)]
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let dir = std::fs::File::open(parent).with_context(|| {
                format!(
                    "opening {label} parent directory {} for fsync",
                    parent.display()
                )
            })?;
            dir.sync_all().with_context(|| {
                format!("fsyncing {label} parent directory {}", parent.display())
            })?;
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}
