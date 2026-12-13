//! Persistent store for dynamically provisioned session-scoped room clients (#50).
//!
//! Only `sha256:<hex>` token verifiers are stored on disk (never plaintext
//! tokens). When `room_cursors_path` is configured, session clients are persisted
//! to a sibling `session-clients.json` file with `0600` permissions using
//! atomic temp-file + rename writes.

use crate::auth::Verifier;
use crate::config::{Client, ComputerAccess, Principal};
use anyhow::{bail, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionClientRecord {
    pub client_name: String,
    pub room: String,
    pub token_sha256: String,
    pub created_at: u64,
}

impl SessionClientRecord {
    pub fn to_client(&self) -> Result<Client> {
        let token = Verifier::parse(&self.token_sha256).with_context(|| {
            format!("invalid verifier for session client `{}`", self.client_name)
        })?;
        Ok(Client {
            principal: Principal {
                name: self.client_name.clone(),
                computers: ComputerAccess::None,
                default_computer: None,
                rooms: BTreeSet::from([self.room.clone()]),
                manage_rooms: false,
                max_inflight: None,
            },
            token,
            session_room: Some(self.room.clone()),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionClientsFile {
    version: u32,
    clients: BTreeMap<String, SessionClientRecord>,
}

impl Default for SessionClientsFile {
    fn default() -> Self {
        Self {
            version: 1,
            clients: BTreeMap::new(),
        }
    }
}

#[derive(Debug)]
pub enum CreateSessionClientError {
    AlreadyExists,
    Io(anyhow::Error),
}

struct StoreState {
    path: Option<PathBuf>,
    data: SessionClientsFile,
}

#[derive(Clone)]
pub struct SessionClientStore {
    inner: Arc<Mutex<StoreState>>,
}

impl SessionClientStore {
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(StoreState {
                path: None,
                data: SessionClientsFile::default(),
            })),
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
                    .with_context(|| {
                        format!("creating session clients directory {}", parent.display())
                    })?;
                if !existed {
                    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                        .with_context(|| {
                            format!(
                                "setting permissions on session clients directory {}",
                                parent.display()
                            )
                        })?;
                }
            }
            #[cfg(not(unix))]
            {
                let _ = existed;
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("creating session clients directory {}", parent.display())
                })?;
            }
        }

        let data = match std::fs::read_to_string(path) {
            Ok(text) => {
                let parsed: SessionClientsFile = serde_json::from_str(&text)
                    .with_context(|| format!("parsing session clients file {}", path.display()))?;
                if parsed.version != 1 {
                    bail!(
                        "unsupported session clients file version {} in {}",
                        parsed.version,
                        path.display()
                    );
                }
                for (name, rec) in &parsed.clients {
                    if name != &rec.client_name {
                        bail!(
                            "mismatched session client key `{name}` vs `{}` in {}",
                            rec.client_name,
                            path.display()
                        );
                    }
                    Verifier::parse(&rec.token_sha256).with_context(|| {
                        format!(
                            "invalid token_sha256 for `{}` in {}",
                            rec.client_name,
                            path.display()
                        )
                    })?;
                }
                parsed
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => SessionClientsFile::default(),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading session clients file {}", path.display()));
            }
        };

        Ok(Self {
            inner: Arc::new(Mutex::new(StoreState {
                path: Some(path.to_path_buf()),
                data,
            })),
        })
    }

    /// Return all persisted session clients as `Client` entries.
    pub fn clients(&self) -> Vec<Client> {
        let guard = self.inner.lock();
        guard
            .data
            .clients
            .values()
            .filter_map(|rec| rec.to_client().ok())
            .collect()
    }

    pub fn create(
        &self,
        client_name: String,
        room: String,
        token_sha256: String,
    ) -> std::result::Result<SessionClientRecord, CreateSessionClientError> {
        let mut guard = self.inner.lock();
        if guard.data.clients.contains_key(&client_name) {
            return Err(CreateSessionClientError::AlreadyExists);
        }
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let record = SessionClientRecord {
            client_name: client_name.clone(),
            room,
            token_sha256,
            created_at,
        };
        guard
            .data
            .clients
            .insert(client_name.clone(), record.clone());
        if let Some(path) = guard.path.clone() {
            if let Err(err) = write_atomic(&path, &guard.data) {
                guard.data.clients.remove(&client_name);
                return Err(CreateSessionClientError::Io(err));
            }
        }
        Ok(record)
    }

    pub fn delete(&self, client_name: &str) -> Result<Option<SessionClientRecord>> {
        let mut guard = self.inner.lock();
        let Some(removed) = guard.data.clients.remove(client_name) else {
            return Ok(None);
        };
        if let Some(path) = guard.path.clone() {
            if let Err(err) = write_atomic(&path, &guard.data) {
                guard.data.clients.insert(client_name.to_owned(), removed);
                return Err(err);
            }
        }
        Ok(Some(removed))
    }
}

fn write_atomic(path: &Path, data: &SessionClientsFile) -> Result<()> {
    let serialized = serde_json::to_vec_pretty(data)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("session-clients"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .with_context(|| format!("creating temp file {}", tmp_path.display()))?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .with_context(|| format!("creating temp file {}", tmp_path.display()))?;

    let write_res = (|| -> Result<()> {
        file.write_all(&serialized)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| {
            format!(
                "renaming session clients temp file {} to {}",
                tmp_path.display(),
                path.display()
            )
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::generate_secret;

    #[test]
    fn create_persist_reload_and_delete_roundtrip() {
        let dir = std::env::temp_dir().join(format!("oab-sc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("session-clients.json");

        let store = SessionClientStore::open(Some(&path)).unwrap();
        let token = format!("oab_sc_{}", generate_secret().unwrap());
        let verifier = Verifier::of_secret(&token).render();
        let rec = store
            .create("sess-1".to_owned(), "ops".to_owned(), verifier.clone())
            .unwrap();
        assert_eq!(rec.client_name, "sess-1");
        assert_eq!(rec.room, "ops");
        assert_eq!(rec.token_sha256, verifier);

        // Plaintext token must never appear on disk.
        let disk = std::fs::read_to_string(&path).unwrap();
        assert!(!disk.contains(&token));
        assert!(disk.contains(&verifier));

        // Duplicate create fails with AlreadyExists.
        assert!(matches!(
            store.create("sess-1".to_owned(), "ops".to_owned(), verifier),
            Err(CreateSessionClientError::AlreadyExists)
        ));

        // Re-opening from disk restores the session client.
        let reopened = SessionClientStore::open(Some(&path)).unwrap();
        let clients = reopened.clients();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].principal.name, "sess-1");
        assert_eq!(clients[0].session_room.as_deref(), Some("ops"));
        assert!(!clients[0].principal.manage_rooms);
        assert!(clients[0].principal.computers.is_none());

        // Delete removes from disk and memory.
        let removed = reopened.delete("sess-1").unwrap();
        assert!(removed.is_some());
        assert!(reopened.delete("sess-1").unwrap().is_none());
        let reopened2 = SessionClientStore::open(Some(&path)).unwrap();
        assert!(reopened2.clients().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
