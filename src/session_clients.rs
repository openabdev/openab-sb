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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionClientRecord {
    pub client_name: String,
    pub room: String,
    #[serde(default)]
    pub room_kind: Option<crate::chat::RoomKind>,
    #[serde(default)]
    pub room_instance_id: Option<String>,
    pub token_sha256: String,
    pub created_at: u64,
}

impl SessionClientRecord {
    pub fn room_identity(&self) -> Option<crate::chat::RoomIdentity> {
        Some(crate::chat::RoomIdentity {
            kind: self.room_kind?,
            instance_id: self.room_instance_id.clone()?,
        })
    }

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
                provision_rooms: None,
                manage_rooms: false,
                provision_session_clients: false,
                max_inflight: None,
            },
            token,
            session_room: Some(self.room.clone()),
            session_room_identity: self.room_identity(),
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
        let data = match crate::persist::read_private_file_if_exists(path, "session clients")? {
            Some(text) if !text.trim().is_empty() => {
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
            _ => SessionClientsFile::default(),
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(StoreState {
                path: Some(path.to_path_buf()),
                data,
            })),
        })
    }

    /// Look up one session client record by name.
    pub fn get(&self, client_name: &str) -> Option<SessionClientRecord> {
        self.inner.lock().data.clients.get(client_name).cloned()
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
        room_identity: crate::chat::RoomIdentity,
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
            room_kind: Some(room_identity.kind),
            room_instance_id: Some(room_identity.instance_id),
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

    /// Cascade-delete all session clients bound to `room`.
    pub fn delete_for_room(&self, room: &str) -> Result<Vec<SessionClientRecord>> {
        self.prune_where(|rec| rec.room != room)
    }

    /// Remove any session clients for which `keep(rec)` returns `false`.
    pub fn prune_where(
        &self,
        keep: impl Fn(&SessionClientRecord) -> bool,
    ) -> Result<Vec<SessionClientRecord>> {
        let mut guard = self.inner.lock();
        let mut removed = Vec::new();
        let mut retained = BTreeMap::new();
        for (name, rec) in &guard.data.clients {
            if keep(rec) {
                retained.insert(name.clone(), rec.clone());
            } else {
                removed.push(rec.clone());
            }
        }
        if removed.is_empty() {
            return Ok(removed);
        }
        let prev = std::mem::replace(&mut guard.data.clients, retained);
        if let Some(path) = guard.path.clone() {
            if let Err(err) = write_atomic(&path, &guard.data) {
                guard.data.clients = prev;
                return Err(err);
            }
        }
        Ok(removed)
    }

    #[cfg(test)]
    fn delete_with_dir_sync(
        &self,
        client_name: &str,
        sync_dir: fn(&Path) -> Result<()>,
    ) -> Result<Option<SessionClientRecord>> {
        let mut guard = self.inner.lock();
        let Some(removed) = guard.data.clients.remove(client_name) else {
            return Ok(None);
        };
        if let Some(path) = guard.path.clone() {
            if let Err(err) = crate::persist::write_atomic_json_with_dir_sync(
                &path,
                &guard.data,
                "session-clients.json",
                "session clients",
                sync_dir,
            ) {
                guard.data.clients.insert(client_name.to_owned(), removed);
                return Err(err);
            }
        }
        Ok(Some(removed))
    }
}

fn write_atomic(path: &Path, data: &SessionClientsFile) -> Result<()> {
    crate::persist::write_atomic_json(path, data, "session-clients.json", "session clients")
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
            .create(
                "sess-1".to_owned(),
                "ops".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Static,
                    instance_id: "static".to_owned(),
                },
                verifier.clone(),
            )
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
            store.create(
                "sess-1".to_owned(),
                "ops".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Static,
                    instance_id: "static".to_owned()
                },
                verifier
            ),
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

    #[test]
    fn delete_does_not_rollback_when_parent_dir_fsync_fails() {
        let dir = std::env::temp_dir().join(format!("oab-sc-fsync-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("session-clients.json");

        let store = SessionClientStore::open(Some(&path)).unwrap();
        let verifier = Verifier::of_secret("tok").render();
        store
            .create(
                "sess-fail".to_owned(),
                "ops".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Static,
                    instance_id: "static".to_owned(),
                },
                verifier,
            )
            .unwrap();

        fn fail_sync(_parent: &Path) -> Result<()> {
            anyhow::bail!("injected parent dir fsync failure")
        }

        let removed = store.delete_with_dir_sync("sess-fail", fail_sync).unwrap();
        assert!(removed.is_some());
        // In-memory state must stay deleted (not rolled back) and agree with disk.
        assert!(store.get("sess-fail").is_none());
        let reopened = SessionClientStore::open(Some(&path)).unwrap();
        assert!(reopened.get("sess-fail").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn preexisting_0644_file_is_tightened_to_0600_on_open() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("oab-sc-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session-clients.json");

        std::fs::write(&path, r#"{"version":1,"clients":{}}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        let _store = SessionClientStore::open(Some(&path)).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_record_without_room_identity_deserializes_and_is_pruned() {
        let dir = std::env::temp_dir().join(format!("oab-sc-legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session-clients.json");

        let verifier = Verifier::of_secret("legacy-tok").render();
        let legacy_json = serde_json::json!({
            "version": 1,
            "clients": {
                "legacy-sess": {
                    "client_name": "legacy-sess",
                    "room": "ops",
                    "token_sha256": verifier,
                    "created_at": 1000
                }
            }
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&legacy_json).unwrap()).unwrap();

        let store = SessionClientStore::open(Some(&path)).unwrap();
        let rec = store.get("legacy-sess").unwrap();
        assert!(rec.room_identity().is_none());

        // Pruning records whose room_identity() is None removes legacy records cleanly.
        let pruned = store.prune_where(|r| r.room_identity().is_some()).unwrap();
        assert_eq!(pruned.len(), 1);
        assert!(store.get("legacy-sess").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
