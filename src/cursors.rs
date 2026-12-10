//! Persistent per-(caller, room) read cursors for native MCP room tools.
//!
//! Cursors are keyed by `(principal, room)` and track the highest message id
//! inspected by that caller along with the room's `epoch`. Storing the epoch
//! lets the switchboard detect an in-memory room sequence restart and reset the
//! cursor cleanly to `0` for the new epoch without losing post-restart
//! messages, while preserving the exact `after` position whenever the epoch
//! matches.

use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoomCursor {
    pub after: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CursorFile {
    version: u32,
    cursors: BTreeMap<String, BTreeMap<String, RoomCursor>>,
}

impl Default for CursorFile {
    fn default() -> Self {
        Self {
            version: 1,
            cursors: BTreeMap::new(),
        }
    }
}

type StepLockMap = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

#[derive(Clone)]
pub struct CursorStore {
    inner: Arc<Mutex<CursorState>>,
    step_locks: Arc<Mutex<StepLockMap>>,
}

struct CursorState {
    path: Option<PathBuf>,
    data: CursorFile,
}

impl CursorStore {
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(CursorState {
                path: None,
                data: CursorFile::default(),
            })),
            step_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn open(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::in_memory());
        };
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            let existed = parent.exists();
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .with_context(|| format!("creating cursor directory {}", parent.display()))?;
                if !existed {
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .with_context(|| {
                            format!(
                                "setting permissions on cursor directory {}",
                                parent.display()
                            )
                        })?;
                }
            }
            #[cfg(not(unix))]
            {
                let _ = existed;
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("creating cursor directory {}", parent.display()))?;
            }
        }
        let data = if path.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("setting permissions on {}", path.display()))?;
            }
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading room cursors from {}", path.display()))?;
            if text.trim().is_empty() {
                CursorFile::default()
            } else {
                let parsed: CursorFile = serde_json::from_str(&text)
                    .with_context(|| format!("parsing room cursors in {}", path.display()))?;
                if parsed.version != 1 {
                    bail!(
                        "unsupported room cursors version {} in {}",
                        parsed.version,
                        path.display()
                    );
                }
                parsed
            }
        } else {
            CursorFile::default()
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(CursorState {
                path: Some(path.to_path_buf()),
                data,
            })),
            step_locks: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Serialize read-and-advance steps for the same `(principal, room)` so
    /// concurrent `room_fetch` / `room_poll` calls do not deliver the same batch.
    pub fn step_lock(&self, principal: &str, room: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.step_locks.lock();
        locks
            .entry((principal.to_owned(), room.to_owned()))
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub fn get(&self, principal: &str, room: &str) -> RoomCursor {
        let state = self.inner.lock();
        state
            .data
            .cursors
            .get(principal)
            .and_then(|rooms| rooms.get(room))
            .copied()
            .unwrap_or_default()
    }

    /// Persist a cursor update. Never moves `after` backwards within the same
    /// epoch. Skips disk writes when nothing changed.
    pub fn update(&self, principal: &str, room: &str, mut next: RoomCursor) -> Result<()> {
        let mut state = self.inner.lock();
        let current = state
            .data
            .cursors
            .get(principal)
            .and_then(|rooms| rooms.get(room))
            .copied();

        if let Some(prev) = current {
            if prev.epoch == next.epoch && next.after < prev.after {
                next.after = prev.after;
            }
            if prev == next {
                return Ok(());
            }
        }

        if let Some(path) = &state.path {
            let mut staged = state.data.clone();
            staged
                .cursors
                .entry(principal.to_owned())
                .or_default()
                .insert(room.to_owned(), next);
            write_atomic(path, &staged)?;
            state.data = staged;
        } else {
            state
                .data
                .cursors
                .entry(principal.to_owned())
                .or_default()
                .insert(room.to_owned(), next);
        }
        Ok(())
    }
}

fn write_atomic(path: &Path, data: &CursorFile) -> Result<()> {
    let encoded = serde_json::to_vec_pretty(data).context("serializing room cursors")?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("room-cursors.json");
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
            .with_context(|| format!("creating temp cursor file {}", tmp_path.display()))?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("renaming {} -> {}", tmp_path.display(), path.display()))?;
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "openab-sb-cursors-test-{}-{}-{seq}.json",
            name,
            std::process::id()
        ))
    }

    #[test]
    fn cursors_persist_across_reopen_and_stay_monotonic() {
        let path = temp_path("persist");
        let _ = std::fs::remove_file(&path);

        {
            let store = CursorStore::open(Some(&path)).unwrap();
            assert_eq!(store.get("alice", "ops"), RoomCursor::default());
            store
                .update(
                    "alice",
                    "ops",
                    RoomCursor {
                        after: 42,
                        epoch: Some(100),
                    },
                )
                .unwrap();
            // Same epoch, lower after -> stays at 42.
            store
                .update(
                    "alice",
                    "ops",
                    RoomCursor {
                        after: 10,
                        epoch: Some(100),
                    },
                )
                .unwrap();
            assert_eq!(
                store.get("alice", "ops"),
                RoomCursor {
                    after: 42,
                    epoch: Some(100),
                }
            );
            store
                .update(
                    "bob",
                    "ops",
                    RoomCursor {
                        after: 7,
                        epoch: Some(100),
                    },
                )
                .unwrap();
        }

        let reopened = CursorStore::open(Some(&path)).unwrap();
        assert_eq!(
            reopened.get("alice", "ops"),
            RoomCursor {
                after: 42,
                epoch: Some(100),
            }
        );
        assert_eq!(
            reopened.get("bob", "ops"),
            RoomCursor {
                after: 7,
                epoch: Some(100),
            }
        );

        // Epoch change allows resetting `after`.
        reopened
            .update(
                "alice",
                "ops",
                RoomCursor {
                    after: 1,
                    epoch: Some(200),
                },
            )
            .unwrap();
        assert_eq!(
            reopened.get("alice", "ops"),
            RoomCursor {
                after: 1,
                epoch: Some(200),
            }
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn update_failure_does_not_advance_in_memory_cursor_and_retries_cleanly() {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "openab-sb-cursors-fail-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("cursors.json");

        let store = CursorStore::open(Some(&path)).unwrap();
        let initial = RoomCursor {
            after: 10,
            epoch: Some(100),
        };
        store.update("alice", "ops", initial).unwrap();
        assert_eq!(store.get("alice", "ops"), initial);

        // Replace target file with a directory so atomic rename fails cleanly.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();

        let next = RoomCursor {
            after: 25,
            epoch: Some(100),
        };
        assert!(store.update("alice", "ops", next).is_err());
        assert_eq!(
            store.get("alice", "ops"),
            initial,
            "in-memory cursor must not advance when disk persist fails"
        );
        // Also ensure a brand-new key is not inserted into memory on failure.
        assert!(store.update("bob", "ops", next).is_err());
        assert_eq!(store.get("bob", "ops"), RoomCursor::default());

        // Once the failure clears, the update retries and persists cleanly.
        std::fs::remove_dir(&path).unwrap();
        store.update("alice", "ops", next).unwrap();
        assert_eq!(store.get("alice", "ops"), next);

        let reopened = CursorStore::open(Some(&path)).unwrap();
        assert_eq!(reopened.get("alice", "ops"), next);
        assert_eq!(reopened.get("bob", "ops"), RoomCursor::default());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_creates_private_parent_dir_and_tightens_existing_file_mode() {
        use std::os::unix::fs::PermissionsExt;

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "openab-sb-cursors-perm-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&base);
        let parent = base.join("nested");
        let path = parent.join("room-cursors.json");

        // Creating a missing parent directory sets 0o700.
        let store = CursorStore::open(Some(&path)).unwrap();
        let parent_mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o700);
        drop(store);

        // Pre-existing 0o644 cursor file is tightened to 0o600 on open and stays 0o600 after update.
        std::fs::write(&path, r#"{"version":1,"cursors":{}}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let reopened = CursorStore::open(Some(&path)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        reopened
            .update(
                "alice",
                "ops",
                RoomCursor {
                    after: 5,
                    epoch: Some(1),
                },
            )
            .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
