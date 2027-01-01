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
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default per-principal creation rate limit for `POST /v1/session-clients` (#63).
pub const DEFAULT_CREATE_RATE_LIMIT: usize = 30;
/// Default sliding window for `POST /v1/session-clients` creation rate limiting (#63).
pub const DEFAULT_CREATE_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Maximum per-iteration sleep chunk for session expiry wakeups (#63, F1),
/// preventing `tokio::time::Instant` / timer-wheel overflow on far-future `expires_at`.
pub const MAX_EXPIRY_SLEEP_CHUNK: Duration = Duration::from_secs(3600);

/// Current Unix timestamp in whole seconds.
pub fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Duration remaining until `target_secs` (or `Duration::ZERO` if already reached),
/// using checked arithmetic so far-future timestamps (e.g. `u64::MAX`) never panic.
pub fn duration_until_unix_secs(target_secs: u64) -> Duration {
    let now_secs = current_unix_secs();
    if target_secs <= now_secs {
        return Duration::ZERO;
    }
    if let Some(target) = UNIX_EPOCH.checked_add(Duration::from_secs(target_secs)) {
        return target
            .duration_since(SystemTime::now())
            .unwrap_or(Duration::ZERO);
    }
    Duration::from_secs(target_secs - now_secs)
}

/// Next wakeup `Instant` for a session expiry check, capped to
/// [`MAX_EXPIRY_SLEEP_CHUNK`] so `tokio::time::Instant` never overflows.
/// Callers loop and re-check expiry when a chunk wakes.
pub fn next_expiry_wakeup(expires_at: Option<u64>) -> Option<tokio::time::Instant> {
    let exp = expires_at?;
    let remaining = duration_until_unix_secs(exp);
    let capped = remaining.min(MAX_EXPIRY_SLEEP_CHUNK);
    let delay = if remaining <= MAX_EXPIRY_SLEEP_CHUNK {
        capped.saturating_add(Duration::from_millis(5))
    } else {
        capped
    };
    tokio::time::Instant::now().checked_add(delay)
}

/// Ceiling-rounded whole seconds for HTTP `Retry-After` (#63, F5).
pub fn retry_after_ceil_secs(retry_after: Duration) -> u64 {
    retry_after
        .as_secs()
        .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
        .max(1)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionClientRecord {
    pub client_name: String,
    pub room: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default)]
    pub room_kind: Option<crate::chat::RoomKind>,
    #[serde(default)]
    pub room_instance_id: Option<String>,
    pub token_sha256: String,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_args: Option<bool>,
}

impl SessionClientRecord {
    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        self.expires_at.is_some_and(|exp| now_secs >= exp)
    }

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
                r2_prefixes: BTreeSet::new(),
                max_inflight: None,
                audit_args: self.audit_args,
            },
            token,
            session_room: Some(self.room.clone()),
            session_room_identity: self.room_identity(),
            require_user: None,
            require_tag: None,
            expires_at: self.expires_at,
            session_id: self.session_id.clone(),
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

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        client_name: String,
        room: String,
        room_identity: crate::chat::RoomIdentity,
        token_sha256: String,
        session_id: Option<String>,
        expires_at: Option<u64>,
        audit_args: Option<bool>,
    ) -> std::result::Result<SessionClientRecord, CreateSessionClientError> {
        let mut guard = self.inner.lock();
        if guard.data.clients.contains_key(&client_name) {
            return Err(CreateSessionClientError::AlreadyExists);
        }
        let created_at = current_unix_secs();
        let record = SessionClientRecord {
            client_name: client_name.clone(),
            room,
            session_id,
            room_kind: Some(room_identity.kind),
            room_instance_id: Some(room_identity.instance_id),
            token_sha256,
            created_at,
            expires_at,
            audit_args,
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

    /// Atomically replace a session client's room binding and room identity.
    /// Returns `Ok(Some((old_record, updated_record)))` when found.
    pub fn update_room(
        &self,
        client_name: &str,
        room: String,
        room_identity: crate::chat::RoomIdentity,
    ) -> Result<Option<(SessionClientRecord, SessionClientRecord)>> {
        self.update_room_with_writer(client_name, room, room_identity, write_atomic)
    }

    fn update_room_with_writer(
        &self,
        client_name: &str,
        room: String,
        room_identity: crate::chat::RoomIdentity,
        write_fn: fn(&Path, &SessionClientsFile) -> Result<()>,
    ) -> Result<Option<(SessionClientRecord, SessionClientRecord)>> {
        let mut guard = self.inner.lock();
        let Some(entry) = guard.data.clients.get_mut(client_name) else {
            return Ok(None);
        };
        let old = entry.clone();
        entry.room = room;
        entry.room_kind = Some(room_identity.kind);
        entry.room_instance_id = Some(room_identity.instance_id);
        let updated = entry.clone();
        if let Some(path) = guard.path.clone() {
            if let Err(err) = write_fn(&path, &guard.data) {
                if let Some(slot) = guard.data.clients.get_mut(client_name) {
                    *slot = old;
                }
                return Err(err);
            }
        }
        Ok(Some((old, updated)))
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

struct RateLimitState {
    max_requests: usize,
    window: Duration,
    buckets: HashMap<String, VecDeque<tokio::time::Instant>>,
}

/// Per-principal sliding-window rate limiter for `POST /v1/session-clients` (#63).
#[derive(Clone)]
pub struct SessionClientRateLimiter {
    inner: Arc<Mutex<RateLimitState>>,
}

impl SessionClientRateLimiter {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RateLimitState {
                max_requests,
                window,
                buckets: HashMap::new(),
            })),
        }
    }

    pub fn configure(&self, max_requests: usize, window: Duration) {
        let mut guard = self.inner.lock();
        guard.max_requests = max_requests;
        guard.window = window;
        guard.buckets.clear();
    }

    /// Record a creation attempt for `principal`, returning `Err(retry_after)`
    /// if the sliding window limit is exceeded.
    pub fn check_and_record(&self, principal: &str) -> std::result::Result<(), Duration> {
        let now = tokio::time::Instant::now();
        let mut guard = self.inner.lock();
        let max_requests = guard.max_requests;
        let window = guard.window;
        if max_requests == 0 {
            return Err(window.max(Duration::from_secs(1)));
        }
        let bucket = guard.buckets.entry(principal.to_owned()).or_default();
        while let Some(&oldest) = bucket.front() {
            if now.saturating_duration_since(oldest) >= window {
                bucket.pop_front();
            } else {
                break;
            }
        }
        if bucket.len() >= max_requests {
            let oldest = *bucket.front().expect("non-empty bucket");
            let retry_after = window.saturating_sub(now.saturating_duration_since(oldest));
            return Err(retry_after.max(Duration::from_secs(1)));
        }
        bucket.push_back(now);
        Ok(())
    }
}

impl Default for SessionClientRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_CREATE_RATE_LIMIT, DEFAULT_CREATE_RATE_WINDOW)
    }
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
                Some("sess-id-1".to_owned()),
                None,
                None,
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
                verifier,
                None,
                None,
                None,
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
                None,
                None,
                None,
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

    #[test]
    fn record_expiry_and_client_propagation() {
        let rec_no_exp = SessionClientRecord {
            client_name: "s1".to_owned(),
            room: "ops".to_owned(),
            session_id: Some("sid-1".to_owned()),
            room_kind: Some(crate::chat::RoomKind::Static),
            room_instance_id: Some("static:abc".to_owned()),
            token_sha256: Verifier::of_secret("t1").render(),
            created_at: 100,
            expires_at: None,
            audit_args: None,
        };
        assert!(!rec_no_exp.is_expired_at(100));
        assert!(!rec_no_exp.is_expired_at(u64::MAX));
        let c1 = rec_no_exp.to_client().unwrap();
        assert_eq!(c1.session_id.as_deref(), Some("sid-1"));
        assert_eq!(c1.expires_at, None);

        let rec_exp = SessionClientRecord {
            expires_at: Some(200),
            ..rec_no_exp
        };
        assert!(!rec_exp.is_expired_at(199));
        assert!(rec_exp.is_expired_at(200));
        assert!(rec_exp.is_expired_at(201));
        let c2 = rec_exp.to_client().unwrap();
        assert_eq!(c2.expires_at, Some(200));
        assert!(!c2.is_expired_at(199));
        assert!(c2.is_expired_at(200));
        let caller = c2.resolve(None).unwrap();
        assert!(!caller.is_expired_at(199));
        assert!(caller.is_expired_at(200));
    }

    #[test]
    fn record_audit_args_propagates_and_deserializes_backward_compatibly() {
        let dir = std::env::temp_dir().join(format!("oab-sc-audit-args-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("session-clients.json");

        let store = SessionClientStore::open(Some(&path)).unwrap();
        let verifier = Verifier::of_secret("t-suppressed").render();
        let rec = store
            .create(
                "sess-suppressed".to_owned(),
                "ops".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Static,
                    instance_id: "static".to_owned(),
                },
                verifier,
                None,
                None,
                Some(false),
            )
            .unwrap();
        assert_eq!(rec.audit_args, Some(false));
        assert_eq!(rec.to_client().unwrap().principal.audit_args, Some(false));

        // Re-open from disk preserves audit_args.
        let reopened = SessionClientStore::open(Some(&path)).unwrap();
        let clients = reopened.clients();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].principal.audit_args, Some(false));

        // Legacy record JSON without audit_args field deserializes as None.
        let legacy_json = serde_json::json!({
            "client_name": "legacy",
            "room": "ops",
            "token_sha256": Verifier::of_secret("t-legacy").render(),
            "created_at": 100
        });
        let legacy: SessionClientRecord = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy.audit_args, None);
        assert_eq!(legacy.to_client().unwrap().principal.audit_args, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rate_limiter_enforces_per_principal_window_and_recovers() {
        tokio::time::pause();
        let limiter = SessionClientRateLimiter::new(2, Duration::from_secs(10));
        assert!(limiter.check_and_record("alice").is_ok());
        assert!(limiter.check_and_record("alice").is_ok());
        let err = limiter.check_and_record("alice").unwrap_err();
        assert_eq!(err, Duration::from_secs(10));

        // Another principal is unaffected.
        assert!(limiter.check_and_record("bob").is_ok());

        // Advancing past the window allows alice again.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(limiter.check_and_record("alice").is_ok());
    }

    #[tokio::test]
    async fn far_future_expiry_wakeup_and_retry_after_ceiling() {
        // F1: u64::MAX must never panic in duration or wakeup calculation.
        let dur = duration_until_unix_secs(u64::MAX);
        assert!(dur > Duration::from_secs(3600));
        let now = tokio::time::Instant::now();
        let wakeup = next_expiry_wakeup(Some(u64::MAX)).expect("wakeup");
        assert!(
            wakeup.saturating_duration_since(now)
                <= MAX_EXPIRY_SLEEP_CHUNK + Duration::from_secs(1)
        );
        assert_eq!(next_expiry_wakeup(None), None);

        // F5: ceiling division for Retry-After.
        assert_eq!(retry_after_ceil_secs(Duration::from_millis(9200)), 10);
        assert_eq!(retry_after_ceil_secs(Duration::from_secs(9)), 9);
        assert_eq!(retry_after_ceil_secs(Duration::from_millis(50)), 1);
        assert_eq!(retry_after_ceil_secs(Duration::ZERO), 1);
    }

    #[test]
    fn update_room_persists_atomically_and_preserves_identity_fields() {
        let dir = std::env::temp_dir().join(format!("oab-sc-update-room-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("session-clients.json");

        let store = SessionClientStore::open(Some(&path)).unwrap();
        let token = format!("oab_sc_{}", generate_secret().unwrap());
        let verifier = Verifier::of_secret(&token).render();
        let created = store
            .create(
                "sess-switch".to_owned(),
                "room-a".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Static,
                    instance_id: "id-a".to_owned(),
                },
                verifier.clone(),
                Some("sid-switch".to_owned()),
                Some(9_999_999_999),
                Some(false),
            )
            .unwrap();

        let (old, updated) = store
            .update_room(
                "sess-switch",
                "room-b".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Runtime,
                    instance_id: "id-b".to_owned(),
                },
            )
            .unwrap()
            .expect("client must exist");
        assert_eq!(old, created);
        assert_eq!(updated.room, "room-b");
        assert_eq!(updated.room_kind, Some(crate::chat::RoomKind::Runtime));
        assert_eq!(updated.room_instance_id.as_deref(), Some("id-b"));
        assert_eq!(updated.token_sha256, verifier);
        assert_eq!(updated.session_id.as_deref(), Some("sid-switch"));
        assert_eq!(updated.expires_at, Some(9_999_999_999));
        assert_eq!(updated.audit_args, Some(false));
        assert_eq!(updated.created_at, created.created_at);

        // Reload from disk verifies persistence.
        let reopened = SessionClientStore::open(Some(&path)).unwrap();
        let client = reopened.clients().into_iter().next().unwrap();
        assert_eq!(client.session_room.as_deref(), Some("room-b"));
        assert_eq!(
            client.principal.rooms,
            BTreeSet::from(["room-b".to_owned()])
        );
        assert_eq!(
            client.session_room_identity,
            Some(crate::chat::RoomIdentity {
                kind: crate::chat::RoomKind::Runtime,
                instance_id: "id-b".to_owned(),
            })
        );

        // Missing client returns None.
        assert!(reopened
            .update_room(
                "missing",
                "room-c".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Static,
                    instance_id: "id-c".to_owned(),
                },
            )
            .unwrap()
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_room_rolls_back_in_memory_on_write_failure() {
        let dir = std::env::temp_dir().join(format!(
            "oab-sc-update-room-rollback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("session-clients.json");

        let store = SessionClientStore::open(Some(&path)).unwrap();
        let verifier = Verifier::of_secret("tok").render();
        let created = store
            .create(
                "sess-rb".to_owned(),
                "room-a".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Static,
                    instance_id: "id-a".to_owned(),
                },
                verifier,
                Some("sid-rb".to_owned()),
                None,
                None,
            )
            .unwrap();

        fn fail_write(_path: &Path, _data: &SessionClientsFile) -> Result<()> {
            anyhow::bail!("injected write failure")
        }

        let err = store
            .update_room_with_writer(
                "sess-rb",
                "room-b".to_owned(),
                crate::chat::RoomIdentity {
                    kind: crate::chat::RoomKind::Runtime,
                    instance_id: "id-b".to_owned(),
                },
                fail_write,
            )
            .unwrap_err();
        assert!(err.to_string().contains("injected write failure"));

        // In-memory room, room_kind, and room_instance_id must be restored.
        let in_mem = store.get("sess-rb").expect("client must still exist");
        assert_eq!(in_mem.room, "room-a");
        assert_eq!(in_mem.room_kind, Some(crate::chat::RoomKind::Static));
        assert_eq!(in_mem.room_instance_id.as_deref(), Some("id-a"));
        assert_eq!(in_mem, created);

        // On-disk binding must remain unchanged.
        let reopened = SessionClientStore::open(Some(&path)).unwrap();
        let on_disk = reopened.get("sess-rb").expect("client must exist on disk");
        assert_eq!(on_disk.room, "room-a");
        assert_eq!(on_disk.room_kind, Some(crate::chat::RoomKind::Static));
        assert_eq!(on_disk.room_instance_id.as_deref(), Some("id-a"));
        assert_eq!(on_disk, created);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
