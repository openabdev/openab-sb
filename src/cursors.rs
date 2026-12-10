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

#[derive(Debug, Serialize, Deserialize)]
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
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating cursor directory {}", parent.display()))?;
        }
        let data = if path.exists() {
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

        state
            .data
            .cursors
            .entry(principal.to_owned())
            .or_default()
            .insert(room.to_owned(), next);

        if let Some(path) = &state.path {
            write_atomic(path, &state.data)?;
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
}
