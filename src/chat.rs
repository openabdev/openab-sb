//! Chat mode (issue #26): shared-secret rooms for agent-to-agent messaging.
//!
//! Two agents that can only dial out meet in a room on the switchboard. A
//! room is a name plus one shared secret (a `[[chat_room]]` block); the
//! switchboard checks only that a caller holds the room's secret, never who
//! the caller is — per-caller identity is the TBAC work in issue #20, and
//! chat mode deliberately does not wait for it. The `from` on a message is
//! self-declared and informational.
//!
//! Messages are store-and-forward: every room keeps an append-only log, and
//! a reader fetches by watermark (`after` = last id it processed). A
//! turn-based agent that is only awake per turn therefore misses nothing
//! while it sleeps, and an unacknowledged message is simply fetched again —
//! the watermark only moves when the reader moves it. Live readers use the
//! WebSocket attach instead and get the same log pushed as it grows.
//!
//! The log is in memory and bounded per room ([`MAX_ROOM_MESSAGES`]); a
//! switchboard restart clears it. Durable storage is a follow-up, not v1.
//! Each room sequence has an epoch: its first id, from the wall clock
//! (microseconds since the Unix epoch) when the room is created. A reader
//! sends back the epoch with its watermark; a watermark from another epoch,
//! or one beyond the room's newest id, starts the page over from the oldest
//! message and says so (`reset`), instead of hiding messages. The epoch is
//! not persisted, so across a restart this is best effort.
//!
//! The store is also the room's credential check. It holds each room's
//! verifier and a generation, drawn from one store-wide counter whenever a
//! room is created or its verifier changes, so a [`Ticket`] opened with an
//! old secret stops working at once — for posts, fetches, live
//! subscriptions and messages already queued for a live reader — and stays
//! dead even if the room is removed and added back. Removing a room drops
//! its log and closes its live readers.

use crate::auth::Verifier;
use crate::config::ChatRoom;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, watch};

/// Longest message body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Longest `ref` accepted, in bytes. A reference is an opaque correlation string, not content.
pub const MAX_REF_BYTES: usize = 2048;
/// Longest `from` / `to` / `type` label accepted, in chars.
pub const MAX_LABEL_CHARS: usize = 64;
/// Largest JSON post accepted on either path (HTTP body, WebSocket message).
/// Big enough for any post that passes [`validate`] even when every byte is
/// JSON-escaped as `\u00XX`; the stored size is bounded by [`validate`].
pub const MAX_POST_BYTES: usize = 6 * (MAX_BODY_BYTES + MAX_REF_BYTES) + 4096;
/// Messages kept per room; older ones are dropped as the log grows. Ids are
/// never reused, so a reader whose watermark fell off the back can see the
/// gap (first returned id > watermark + 1) instead of silently losing mail.
pub const MAX_ROOM_MESSAGES: usize = 1000;
/// Bytes of message content kept per room (body, ref and labels). With the
/// count cap this bounds a room's log: at most 1000 small messages, or about
/// 250 of the largest. Rooms are configured, so this and [`LIVE_CHANNEL`]
/// bound chat memory: per room the log plus at most 64 messages held for
/// members that stopped reading.
pub const MAX_ROOM_BYTES: usize = 16 * 1024 * 1024;
/// Live WebSocket members per room. Room members share one secret, so this
/// is what stops one holder from opening sockets without limit.
pub const MAX_ROOM_SOCKETS: usize = 32;
/// Messages the live channel holds for a member that has not read them yet.
/// Small on purpose: a member that falls further behind gets `Lagged` and
/// catches up from the log by watermark, so a stalled member pins at most
/// this many messages beyond the log's own budget.
const LIVE_CHANNEL: usize = 64;
/// Default and maximum page sizes for one fetch.
pub const DEFAULT_FETCH_LIMIT: usize = 100;
pub const MAX_FETCH_LIMIT: usize = 500;
/// Longest a fetch may wait for a new message (`wait`, issue #32), in seconds.
pub const MAX_FETCH_WAIT_SECS: u64 = 30;
/// Highest first id a room may start from: leaves 2^32 posts of headroom
/// below 2^53, so every id is exact as a JSON (double) number.
const MAX_START_ID: u64 = (1 << 53) - (1 << 32);

/// One room message. `kind` is the envelope `type` from issue #26
/// (`task` / `report` / `question` / `decision-needed` / `ack`, or any
/// other short label — the switchboard routes, it does not interpret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    /// Room-scoped and increasing, never reused. Not contiguous across a
    /// restart (see the module docs).
    pub id: u64,
    /// Self-declared sender label. Not verified; see the module docs.
    pub from: String,
    /// Optional addressee label; `None` is a room broadcast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// Envelope type label.
    #[serde(rename = "type", default = "default_kind")]
    pub kind: String,
    /// Optional opaque correlation string (conventionally the `id` of the message being replied to).
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    pub body: String,
    /// RFC 3339 UTC timestamp assigned by the switchboard on post.
    pub ts: String,
}

fn default_kind() -> String {
    "message".to_owned()
}

/// What a sender supplies; the switchboard fills in `id` and `ts`.
#[derive(Debug, Clone, Deserialize)]
pub struct Post {
    pub from: String,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(rename = "type", default = "default_kind")]
    pub kind: String,
    #[serde(rename = "ref", default)]
    pub reference: Option<String>,
    pub body: String,
}

/// Proof that a caller presented the room's current secret. Every store
/// operation re-checks the generation, so a ticket dies with its secret.
#[derive(Debug, Clone)]
pub struct Ticket {
    room: String,
    generation: u64,
    /// The room epoch when the ticket was opened. A waiter compares it with
    /// its first read, so a re-creation between admission and that read is seen.
    epoch: u64,
    /// Ends (the sender is dropped) when this generation is revoked: a
    /// rotation, a removal or shutdown. Lets a socket stop a blocked send.
    alive: watch::Receiver<()>,
}

impl Ticket {
    pub fn room(&self) -> &str {
        &self.room
    }

    /// The room epoch this ticket was opened under (see [`Page::epoch`]).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Resolves once this ticket is revoked; pending forever otherwise.
    pub async fn revoked(&self) {
        let mut alive = self.alive.clone();
        while alive.changed().await.is_ok() {}
    }
}

/// Why [`ChatStore::subscribe`] said no.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The ticket was revoked (rotation, removal, shutdown).
    Revoked,
    /// The room already has [`MAX_ROOM_SOCKETS`] live members.
    Full,
}

impl Message {
    /// The bytes this message keeps in the log, for [`MAX_ROOM_BYTES`].
    fn content_bytes(&self) -> usize {
        self.from.len()
            + self.to.as_ref().map_or(0, String::len)
            + self.kind.len()
            + self.reference.as_ref().map_or(0, String::len)
            + self.body.len()
            + self.ts.len()
    }
}

/// One page of a room's log, read under one lock so `latest` and the
/// messages agree.
#[derive(Debug, Clone, Serialize)]
pub struct Page {
    pub room: String,
    pub messages: Vec<Arc<Message>>,
    /// The highest id in the room when the page was read (0 when the room
    /// has no messages). Larger than the
    /// last returned id when more pages remain: advance the watermark to the
    /// last returned id, not to this.
    pub latest: u64,
    /// The id this room's sequence started at. It changes whenever the room
    /// is created again (a restart, or a reload that removed and re-added
    /// it), so a reader that sends it back as `epoch` is told when its
    /// watermark belongs to an earlier sequence.
    pub epoch: u64,
    /// The watermark asked for belongs to another sequence (its `epoch`
    /// differs, or `after` is beyond `latest`), so this page starts from the
    /// oldest message instead. Replace the stored watermark; do not keep the
    /// larger of the two. A plain fetch never sets it for `after = 0`, which
    /// already reads from the start. A waiting fetch (`wait`, issue #32) does
    /// set it at `after = 0` when the room's epoch changed during the wait.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub reset: bool,
    /// Present when a message filter (`from` or `mention`) is active: the highest message id
    /// scanned while building this page (including filtered-out messages), so
    /// filtered consumers can advance their cursor past non-matching traffic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoomKind {
    Static,
    Runtime,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoomIdentity {
    pub kind: RoomKind,
    pub instance_id: String,
}

struct Room {
    secret: Verifier,
    config_managed: bool,
    instance_id: String,
    created_at: String,
    created_by: Option<String>,
    title: Option<String>,
    description: Option<String>,
    archived: bool,
    generation: u64,
    log: VecDeque<Arc<Message>>,
    /// Content bytes in `log`, see [`MAX_ROOM_BYTES`].
    bytes: usize,
    /// The first id of this room's sequence; see [`Page::epoch`].
    epoch: u64,
    next_id: u64,
    live: broadcast::Sender<Arc<Message>>,
    /// Latest message id published for lock-free MCP `room_poll` wakeups.
    latest_watch: watch::Sender<u64>,
    /// Dropped with the generation; every ticket of it watches this.
    alive: watch::Sender<()>,
}

impl Room {
    fn new(secret: Verifier, generation: u64, epoch: u64) -> Self {
        let (live, _) = broadcast::channel(LIVE_CHANNEL);
        let instance_id = format!("static:{}", secret.render());
        Self {
            secret,
            config_managed: true,
            instance_id,
            created_at: chrono::Utc::now().to_rfc3339(),
            created_by: None,
            title: None,
            description: None,
            archived: false,
            generation,
            log: VecDeque::new(),
            bytes: 0,
            epoch,
            next_id: epoch,
            live,
            latest_watch: watch::channel(0).0,
            alive: watch::channel(()).0,
        }
    }

    fn new_runtime(
        created_by: String,
        title: Option<String>,
        description: Option<String>,
        generation: u64,
        epoch: u64,
    ) -> Self {
        let (live, _) = broadcast::channel(LIVE_CHANNEL);
        let random_secret =
            crate::auth::generate_secret().expect("OS entropy unavailable for runtime room");
        let instance_id =
            crate::auth::generate_secret().expect("OS entropy unavailable for runtime room");
        Self {
            secret: Verifier::of_secret(&random_secret),
            config_managed: false,
            instance_id,
            created_at: chrono::Utc::now().to_rfc3339(),
            created_by: Some(created_by),
            title,
            description,
            archived: false,
            generation,
            log: VecDeque::new(),
            bytes: 0,
            epoch,
            next_id: epoch,
            live,
            latest_watch: watch::channel(0).0,
            alive: watch::channel(()).0,
        }
    }

    fn summary(&self, name: &str) -> RoomSummary {
        RoomSummary {
            name: name.to_owned(),
            config_managed: self.config_managed,
            created_at: self.created_at.clone(),
            created_by: self.created_by.clone(),
            title: self.title.clone(),
            description: self.description.clone(),
            archived: self.archived,
            message_count: self.log.len(),
            epoch: self.epoch,
            latest: self.log.back().map_or(0, |m| m.id),
        }
    }

    /// End every live subscription and ticket of the current generation:
    /// dropping the senders wakes each receiver with `Closed` and each
    /// ticket's [`Ticket::revoked`]. New subscribers get fresh channels.
    fn close_live(&mut self) {
        self.live = broadcast::channel(LIVE_CHANNEL).0;
        self.alive = watch::channel(()).0;
    }
}

/// The room's summary for `GET /room/{room}` (issue #33). `count` is the
/// number of messages the log holds now, the same messages a fetch from the
/// start would return up to its limit.
#[derive(Debug, Clone, Serialize)]
pub struct RoomMeta {
    pub name: String,
    pub latest: u64,
    pub epoch: u64,
    pub count: usize,
}

/// Summary returned by `room_list` / `room_create` / `room_update` across MCP, HTTP, and `sbcli` (#53).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RoomSummary {
    pub name: String,
    pub config_managed: bool,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub archived: bool,
    pub message_count: usize,
    pub epoch: u64,
    pub latest: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateRoomError {
    Closed,
    InvalidName(&'static str),
    ConfigManaged,
    AlreadyExists,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateRoomError {
    Closed,
    NotFound,
    ConfigManaged,
    Forbidden,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteRoomError {
    Closed,
    NotFound,
    ConfigManaged,
    Forbidden,
    NotArchived,
    ConfirmationMismatch,
}

const RESERVED_ROOM_NAMES: &[&str] = &[
    "rooms", "chat", "room", "mcp", "attach", "healthz", "readyz", "status", "ws",
];

pub fn validate_runtime_room_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 64 {
        return Err("room name must be 1-64 characters of [a-z0-9-]");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("room name must be 1-64 lowercase characters of [a-z0-9-]");
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("room name must not start or end with '-'");
    }
    if RESERVED_ROOM_NAMES.contains(&name) {
        return Err("room name collides with a reserved endpoint path");
    }
    Ok(())
}

/// The `wait` query value (seconds) as a wait. Like `limit`, an invalid value
/// is not rejected: text that is not a number means 0, and a number is clamped
/// into `0..=MAX_FETCH_WAIT_SECS`. Fractions are truncated.
pub fn parse_wait(raw: Option<&str>) -> Duration {
    let seconds = raw
        .and_then(|text| text.trim().parse::<f64>().ok())
        .map_or(0, |value| value as i64);
    Duration::from_secs(seconds.clamp(0, MAX_FETCH_WAIT_SECS as i64) as u64)
}

/// Every configured room's log and credential.
#[derive(Clone, Default)]
pub struct ChatStore {
    inner: Arc<RwLock<Inner>>,
    /// Fetch waits currently parked (see [`Self::park`]).
    parked: Arc<AtomicUsize>,
    #[cfg(test)]
    fail_next_delete: Arc<std::sync::atomic::AtomicBool>,
}

/// Marks one fetch wait as parked. Dropping it ends the mark.
pub struct Parked(Arc<AtomicUsize>);

impl Drop for Parked {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Maximum number of deleted-room tombstones retained in memory for terminal
/// `ROOM_DELETED` detection (#53 Phase 2). Evicts oldest entries FIFO when full.
pub const MAX_DELETED_TOMBSTONES: usize = 256;

struct DeletedRoom {
    secret: Verifier,
    created_by: Option<String>,
}

#[derive(Default)]
struct Inner {
    rooms: HashMap<String, Room>,
    /// Bounded tombstones of deleted runtime rooms: maps room name -> its Verifier + creator
    /// so authorized watchers/fetchers receive a terminal `ROOM_DELETED` reset (#53 Phase 2).
    deleted_rooms: HashMap<String, DeletedRoom>,
    /// FIFO insertion order for bounded tombstone eviction (oldest room evicted first).
    deleted_order: VecDeque<String>,
    /// Source of room generations, store-wide and never reused: a room
    /// removed and re-added under the same name gets a new generation, so
    /// a ticket from before the removal stays dead.
    last_generation: u64,
    /// The newest room epoch handed out, so two rooms created in the same
    /// microsecond (or a room re-added at once) still get different ones.
    last_epoch: u64,
    /// Set on shutdown: no room opens again.
    closed: bool,
}

impl Inner {
    fn insert_tombstone(&mut self, name: String, deleted: DeletedRoom) {
        if self.deleted_rooms.contains_key(&name) {
            self.deleted_order.retain(|n| n != &name);
        }
        while self.deleted_rooms.len() >= MAX_DELETED_TOMBSTONES {
            if let Some(oldest) = self.deleted_order.pop_front() {
                self.deleted_rooms.remove(&oldest);
            } else {
                break;
            }
        }
        self.deleted_order.push_back(name.clone());
        self.deleted_rooms.insert(name, deleted);
    }

    fn remove_tombstone(&mut self, name: &str) {
        if self.deleted_rooms.remove(name).is_some() {
            self.deleted_order.retain(|n| n != name);
        }
    }

    fn next_generation(&mut self) -> u64 {
        self.last_generation += 1;
        self.last_generation
    }

    /// A new room's first id: the clock in microseconds, but always above
    /// every epoch this store handed out before.
    fn next_epoch(&mut self) -> u64 {
        let now = u64::try_from(chrono::Utc::now().timestamp_micros()).unwrap_or(0);
        let epoch = now.max(self.last_epoch + 1).clamp(1, MAX_START_ID);
        self.last_epoch = epoch;
        epoch
    }

    /// The room `ticket` was opened for, if the ticket is still current.
    fn current(&self, ticket: &Ticket) -> Option<&Room> {
        self.rooms
            .get(&ticket.room)
            .filter(|room| room.generation == ticket.generation)
    }
}

impl ChatStore {
    pub fn new(rooms: &[ChatRoom]) -> Self {
        let store = Self::default();
        store.reconcile(rooms);
        store
    }

    /// Apply a reloaded room list. A room that keeps its verifier keeps its
    /// log, its ids and its live readers. A room whose verifier changed keeps
    /// its log but every ticket and live reader opened with the old secret
    /// is revoked. A room that is gone is dropped with its log, so re-adding
    /// the name later starts empty. Returns the rooms revoked or removed.
    ///
    /// Why rotation keeps the log: everything in it was already readable by
    /// the old holders before the rotation, so clearing it takes nothing back
    /// from them; it would only cost the remaining members (who get the new
    /// secret) their unread store-and-forward mail. What rotation must do is
    /// lock the old holders out of the log from now on, and the new
    /// generation does that for reads, posts and live sockets alike. A
    /// removed name may be re-added for a different group, so removal clears.
    pub fn reconcile(&self, configured: &[ChatRoom]) -> Vec<String> {
        let mut inner = self.inner.write();
        if inner.closed {
            return Vec::new();
        }
        let mut revoked = Vec::new();
        inner.rooms.retain(|name, room| {
            // Preserve API-created runtime rooms across SIGHUP config reloads (#53).
            if !room.config_managed {
                return true;
            }
            let keep = configured.iter().any(|c| &c.name == name);
            if !keep {
                revoked.push(name.clone());
            }
            keep
        });
        for c in configured {
            inner.remove_tombstone(&c.name);
            let state = inner
                .rooms
                .get(&c.name)
                .map(|room| (room.config_managed, room.secret == c.secret));
            match state {
                Some((true, true)) => {}
                Some((config_managed, _)) => {
                    let generation = inner.next_generation();
                    let room = inner.rooms.get_mut(&c.name).expect("present");
                    room.secret = c.secret.clone();
                    room.config_managed = true;
                    room.instance_id = format!("static:{}", c.secret.render());
                    if !config_managed {
                        room.created_by = None;
                        room.archived = false;
                        room.title = None;
                        room.description = None;
                        room.created_at = chrono::Utc::now().to_rfc3339();
                    }
                    room.generation = generation;
                    room.close_live();
                    revoked.push(c.name.clone());
                }
                None => {
                    let generation = inner.next_generation();
                    let epoch = inner.next_epoch();
                    inner.rooms.insert(
                        c.name.clone(),
                        Room::new(c.secret.clone(), generation, epoch),
                    );
                }
            }
        }
        revoked.sort();
        revoked
    }

    pub fn create_runtime_room(
        &self,
        name: &str,
        created_by: &str,
        title: Option<String>,
        description: Option<String>,
    ) -> Result<RoomSummary, CreateRoomError> {
        validate_runtime_room_name(name).map_err(CreateRoomError::InvalidName)?;
        let mut inner = self.inner.write();
        if inner.closed {
            return Err(CreateRoomError::Closed);
        }
        if let Some(existing) = inner.rooms.get(name) {
            if existing.config_managed {
                return Err(CreateRoomError::ConfigManaged);
            }
            return Err(CreateRoomError::AlreadyExists);
        }
        let generation = inner.next_generation();
        let epoch = inner.next_epoch();
        let room = Room::new_runtime(created_by.to_owned(), title, description, generation, epoch);
        let summary = room.summary(name);
        inner.remove_tombstone(name);
        inner.rooms.insert(name.to_owned(), room);
        Ok(summary)
    }

    pub fn list_rooms_for(
        &self,
        caller_name: &str,
        allowlist: &BTreeSet<String>,
        include_archived: bool,
    ) -> Vec<RoomSummary> {
        let inner = self.inner.read();
        let mut out: Vec<RoomSummary> = inner
            .rooms
            .iter()
            .filter(|(name, room)| {
                (include_archived || !room.archived)
                    && (allowlist.contains(*name)
                        || room.created_by.as_deref() == Some(caller_name))
            })
            .map(|(name, room)| room.summary(name))
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    pub fn update_runtime_room(
        &self,
        name: &str,
        caller_name: &str,
        title: Option<String>,
        description: Option<String>,
        archived: Option<bool>,
    ) -> Result<RoomSummary, UpdateRoomError> {
        let mut inner = self.inner.write();
        if inner.closed {
            return Err(UpdateRoomError::Closed);
        }
        let Some(room) = inner.rooms.get_mut(name) else {
            return Err(UpdateRoomError::NotFound);
        };
        if room.config_managed {
            return Err(UpdateRoomError::ConfigManaged);
        }
        if room.created_by.as_deref() != Some(caller_name) {
            return Err(UpdateRoomError::Forbidden);
        }
        if let Some(t) = title {
            room.title = if t.trim().is_empty() { None } else { Some(t) };
        }
        if let Some(d) = description {
            room.description = if d.trim().is_empty() { None } else { Some(d) };
        }
        if let Some(a) = archived {
            room.archived = a;
        }
        Ok(room.summary(name))
    }

    pub fn room_identity(&self, name: &str) -> Option<RoomIdentity> {
        let inner = self.inner.read();
        if inner.closed {
            return None;
        }
        inner.rooms.get(name).map(|room| RoomIdentity {
            kind: if room.config_managed {
                RoomKind::Static
            } else {
                RoomKind::Runtime
            },
            instance_id: room.instance_id.clone(),
        })
    }

    fn validate_delete_runtime_room(
        inner: &Inner,
        name: &str,
        confirm: &str,
        caller_name: &str,
    ) -> Result<(), DeleteRoomError> {
        if inner.closed {
            return Err(DeleteRoomError::Closed);
        }
        let Some(room) = inner.rooms.get(name) else {
            return Err(DeleteRoomError::NotFound);
        };
        if room.config_managed {
            return Err(DeleteRoomError::ConfigManaged);
        }
        if room.created_by.as_deref() != Some(caller_name) {
            return Err(DeleteRoomError::Forbidden);
        }
        if confirm != name {
            return Err(DeleteRoomError::ConfirmationMismatch);
        }
        if !room.archived {
            return Err(DeleteRoomError::NotArchived);
        }
        Ok(())
    }

    pub fn check_delete_runtime_room(
        &self,
        name: &str,
        confirm: &str,
        caller_name: &str,
    ) -> Result<(), DeleteRoomError> {
        let inner = self.inner.read();
        Self::validate_delete_runtime_room(&inner, name, confirm, caller_name)
    }

    #[cfg(test)]
    pub fn fail_next_delete_runtime_room(&self) {
        self.fail_next_delete
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn delete_runtime_room(
        &self,
        name: &str,
        confirm: &str,
        caller_name: &str,
    ) -> Result<(), DeleteRoomError> {
        #[cfg(test)]
        if self
            .fail_next_delete
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(DeleteRoomError::Closed);
        }
        let mut inner = self.inner.write();
        Self::validate_delete_runtime_room(&inner, name, confirm, caller_name)?;
        let removed = inner.rooms.remove(name).expect("checked above");
        inner.insert_tombstone(
            name.to_owned(),
            DeletedRoom {
                secret: removed.secret,
                created_by: removed.created_by,
            },
        );
        Ok(())
    }

    pub fn is_deleted(&self, room: &str) -> bool {
        self.inner.read().deleted_rooms.contains_key(room)
    }

    pub fn is_deleted_creator(&self, room: &str, principal: &str) -> bool {
        self.inner
            .read()
            .deleted_rooms
            .get(room)
            .is_some_and(|entry| entry.created_by.as_deref() == Some(principal))
    }

    pub fn verify_deleted(&self, room: &str, presented: &Verifier) -> bool {
        self.inner
            .read()
            .deleted_rooms
            .get(room)
            .is_some_and(|v| v.secret.matches(presented))
    }

    pub fn is_archived(&self, room: &str) -> bool {
        self.inner
            .read()
            .rooms
            .get(room)
            .is_some_and(|r| r.archived)
    }

    pub fn is_runtime_creator(&self, room: &str, caller_name: &str) -> bool {
        let inner = self.inner.read();
        inner
            .rooms
            .get(room)
            .is_some_and(|r| !r.config_managed && r.created_by.as_deref() == Some(caller_name))
    }

    /// A ticket for `room` when `presented` is its current secret. Unknown
    /// room and wrong secret are the same `None`.
    pub fn open(&self, room: &str, presented: &Verifier) -> Option<Ticket> {
        let inner = self.inner.read();
        let entry = inner.rooms.get(room)?;
        entry.secret.matches(presented).then(|| Ticket {
            room: room.to_owned(),
            generation: entry.generation,
            epoch: entry.epoch,
            alive: entry.alive.subscribe(),
        })
    }

    /// A ticket for an already-authenticated switchboard MCP caller whose
    /// room membership allowlist grants access to `room`.
    pub fn open_member(&self, room: &str) -> Option<Ticket> {
        let inner = self.inner.read();
        if inner.closed {
            return None;
        }
        let entry = inner.rooms.get(room)?;
        Some(Ticket {
            room: room.to_owned(),
            generation: entry.generation,
            epoch: entry.epoch,
            alive: entry.alive.subscribe(),
        })
    }

    /// Watch `latest` id updates for a room without consuming a live WS slot.
    pub fn watch(&self, ticket: &Ticket) -> Option<watch::Receiver<u64>> {
        let inner = self.inner.read();
        let entry = inner.current(ticket)?;
        Some(entry.latest_watch.subscribe())
    }

    /// Whether `ticket` still opens its room (not rotated, removed or shut
    /// down). A live reader checks this before every delivery, because a
    /// revoked receiver still holds messages queued before the revocation.
    pub fn is_current(&self, ticket: &Ticket) -> bool {
        self.inner.read().current(ticket).is_some()
    }

    /// Append a message and wake live readers. `None` when the ticket was
    /// revoked by a reload.
    pub fn post(&self, ticket: &Ticket, post: Post) -> Option<Message> {
        let mut inner = self.inner.write();
        let entry = inner
            .rooms
            .get_mut(&ticket.room)
            .filter(|room| room.generation == ticket.generation && !room.archived)?;
        let message = Arc::new(Message {
            id: entry.next_id,
            from: post.from,
            to: post.to,
            kind: post.kind,
            reference: post.reference,
            body: post.body,
            ts: chrono::Utc::now().to_rfc3339(),
        });
        entry.next_id += 1;
        entry.bytes += message.content_bytes();
        entry.log.push_back(message.clone());
        while entry.log.len() > MAX_ROOM_MESSAGES
            || (entry.bytes > MAX_ROOM_BYTES && entry.log.len() > 1)
        {
            if let Some(old) = entry.log.pop_front() {
                entry.bytes -= old.content_bytes();
            }
        }
        // No live readers is fine; the log is the delivery mechanism.
        let _ = entry.live.send(message.clone());
        let _ = entry.latest_watch.send(message.id);
        Some((*message).clone())
    }

    /// Messages with `id > after`, oldest first, at most `limit`, and the
    /// room's latest id, read together. `None` when the ticket was revoked.
    ///
    /// The watermark is from another sequence of this room when `epoch` is
    /// given and differs, or when `after` is beyond the latest id (a reader
    /// without `epoch` after a restart whose clock started ids lower). The
    /// page then starts from the oldest message and says `reset`, so
    /// nothing is hidden. Without `epoch`, a restarted sequence that has
    /// already grown past an old watermark cannot be told apart from it.
    pub fn fetch(
        &self,
        ticket: &Ticket,
        after: u64,
        epoch: Option<u64>,
        limit: usize,
    ) -> Option<Page> {
        self.fetch_filtered(ticket, after, epoch, limit, None, None)
    }

    pub fn fetch_filtered(
        &self,
        ticket: &Ticket,
        after: u64,
        epoch: Option<u64>,
        limit: usize,
        from_allowlist: Option<&[String]>,
        mention_filter: Option<&[String]>,
    ) -> Option<Page> {
        let inner = self.inner.read();
        let entry = inner.current(ticket)?;
        // The newest id actually assigned; 0 for a room with no messages.
        let latest = entry.log.back().map_or(0, |m| m.id);
        let other_sequence = epoch.is_some_and(|e| e != entry.epoch);
        let reset = after > 0 && (other_sequence || after > latest);
        let after = if reset { 0 } else { after };
        let start = entry.log.partition_point(|m| m.id <= after);
        let active_from = from_allowlist.filter(|f| !f.is_empty());
        let active_mention = mention_filter.filter(|f| !f.is_empty());
        let (messages, cursor) = if active_from.is_none() && active_mention.is_none() {
            (
                entry.log.range(start..).take(limit).cloned().collect(),
                None,
            )
        } else {
            let mut matched = Vec::new();
            let mut scanned = after;
            for m in entry.log.range(start..) {
                scanned = m.id;
                let from_ok =
                    active_from.is_none_or(|allow| allow.iter().any(|sender| sender == &m.from));
                let mention_ok =
                    active_mention.is_none_or(|mentions| body_mentions_any(&m.body, mentions));
                if from_ok && mention_ok {
                    matched.push(m.clone());
                    if matched.len() >= limit {
                        break;
                    }
                }
            }
            (matched, Some(scanned))
        };
        Some(Page {
            room: ticket.room.clone(),
            messages,
            latest,
            epoch: entry.epoch,
            reset,
            cursor,
        })
    }

    /// The room's summary, read under the same lock as its log. `None` when
    /// the ticket was revoked.
    pub fn meta(&self, ticket: &Ticket) -> Option<RoomMeta> {
        let inner = self.inner.read();
        let entry = inner.current(ticket)?;
        Some(RoomMeta {
            name: ticket.room.clone(),
            latest: entry.log.back().map_or(0, |m| m.id),
            epoch: entry.epoch,
            count: entry.log.len(),
        })
    }

    /// Mark a fetch as parked in its wait. Tests use the count to post or
    /// reload only once a waiter is blocked, not while it is still admitting.
    pub fn park(&self) -> Parked {
        self.parked.fetch_add(1, Ordering::SeqCst);
        Parked(self.parked.clone())
    }

    /// How many fetch waits are parked now.
    pub fn parked_waiters(&self) -> usize {
        self.parked.load(Ordering::SeqCst)
    }

    /// Subscribe to messages posted from now on. The backlog is *not*
    /// replayed on the channel: subscribe first, then drain the backlog with
    /// [`Self::fetch`], and drop channel messages at or below the watermark.
    /// The receiver ends with `Closed` when the ticket is revoked. At most
    /// [`MAX_ROOM_SOCKETS`] receivers per room; the check and the subscription
    /// happen under one lock.
    pub fn subscribe(&self, ticket: &Ticket) -> Result<broadcast::Receiver<Arc<Message>>, Refused> {
        let inner = self.inner.write();
        let entry = inner.current(ticket).ok_or(Refused::Revoked)?;
        if entry.live.receiver_count() >= MAX_ROOM_SOCKETS {
            return Err(Refused::Full);
        }
        Ok(entry.live.subscribe())
    }

    /// Shut down: every room is dropped with its live senders, so each
    /// receiver ends with `Closed` and every ticket stops working, including
    /// one whose socket has not subscribed yet.
    pub fn close_all(&self) {
        let mut inner = self.inner.write();
        inner.closed = true;
        inner.rooms.clear();
    }

    pub fn is_shutting_down(&self) -> bool {
        self.inner.read().closed
    }
}

/// Validate a post the way the routes need: a named sender, a non-empty
/// body within the cap, short labels, a short reference. Returns a
/// plain-language problem.
pub fn validate(post: &Post) -> Result<(), String> {
    let label = |what: &str, value: &str| -> Result<(), String> {
        if value.trim().is_empty() || value.chars().count() > MAX_LABEL_CHARS {
            return Err(format!(
                "`{what}` must be 1..={MAX_LABEL_CHARS} chars, not only whitespace"
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(format!("`{what}` must not contain control characters"));
        }
        Ok(())
    };
    label("from", &post.from)?;
    if let Some(to) = &post.to {
        label("to", to)?;
    }
    label("type", &post.kind)?;
    if let Some(reference) = &post.reference {
        if reference.len() > MAX_REF_BYTES {
            return Err(format!("`ref` must be at most {MAX_REF_BYTES} bytes"));
        }
        if reference.chars().any(char::is_control) {
            return Err("`ref` must not contain control characters".to_owned());
        }
    }
    if post.body.trim().is_empty() {
        return Err("`body` must not be empty".to_owned());
    }
    if post.body.len() > MAX_BODY_BYTES {
        return Err(format!("`body` must be at most {MAX_BODY_BYTES} bytes"));
    }
    Ok(())
}

fn is_mention_boundary_char(c: char) -> bool {
    !(c.is_alphanumeric() || c == '_' || c == '-' || c == '.')
}

/// Returns `true` when `body` contains a token-boundary `@<name>` mention for
/// any entry in `mentions` (exact, case-sensitive).
pub fn body_mentions_any(body: &str, mentions: &[String]) -> bool {
    mentions.iter().any(|name| body_mentions(body, name))
}

/// Returns `true` when `body` contains a token-boundary `@<name>` mention.
///
/// Both sides of `@<name>` must be at a non-identifier boundary so `@agy` does
/// not match `@b5-agy`, `@agy-2`, or `foo@agy`, and bare `agy` without `@` does
/// not match.
pub fn body_mentions(body: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    for (at_idx, _) in body.match_indices('@') {
        let prev_ok = body[..at_idx]
            .chars()
            .next_back()
            .is_none_or(|c| is_mention_boundary_char(c) && c != '@');
        if !prev_ok {
            continue;
        }
        let after_at = &body[at_idx + 1..];
        if let Some(rest) = after_at.strip_prefix(name) {
            if rest.chars().next().is_none_or(is_mention_boundary_char) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn post(from: &str, body: &str) -> Post {
        Post {
            from: from.to_owned(),
            to: None,
            kind: "message".to_owned(),
            reference: None,
            body: body.to_owned(),
        }
    }

    fn room(name: &str, secret: &str) -> ChatRoom {
        ChatRoom {
            name: name.to_owned(),
            secret: Verifier::of_secret(secret),
        }
    }

    fn open(store: &ChatStore, name: &str, secret: &str) -> Option<Ticket> {
        store.open(name, &Verifier::of_secret(secret))
    }

    #[test]
    fn post_fetch_watermark() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let empty = store.fetch(&t, 0, None, 100).unwrap();
        assert_eq!(empty.latest, 0, "no message, no latest id");
        assert!(empty.messages.is_empty() && !empty.reset);
        let a = store.post(&t, post("alice", "one")).unwrap();
        let b = store.post(&t, post("bob", "two")).unwrap();
        assert_eq!(b.id, a.id + 1);
        let page = store.fetch(&t, 0, None, 100).unwrap();
        assert_eq!(page.latest, b.id);
        assert_eq!(page.messages.len(), 2);
        let page = store.fetch(&t, a.id, None, 100).unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].body, "two");
        assert!(store
            .fetch(&t, b.id, None, 100)
            .unwrap()
            .messages
            .is_empty());
    }

    #[test]
    fn wait_is_clamped_to_the_cap() {
        assert_eq!(parse_wait(None), Duration::ZERO);
        assert_eq!(parse_wait(Some("0")), Duration::ZERO);
        assert_eq!(parse_wait(Some("-5")), Duration::ZERO);
        assert_eq!(parse_wait(Some("30")), Duration::from_secs(30));
        assert_eq!(parse_wait(Some("31")), Duration::from_secs(30));
        assert_eq!(
            parse_wait(Some("99999999999999999999")),
            Duration::from_secs(30)
        );
        assert_eq!(parse_wait(Some("1e9")), Duration::from_secs(30));
        assert_eq!(parse_wait(Some("1.5")), Duration::from_secs(1));
        assert_eq!(parse_wait(Some("abc")), Duration::ZERO);
        assert_eq!(parse_wait(Some("NaN")), Duration::ZERO);
    }

    #[test]
    fn ids_start_from_the_clock_so_a_restart_does_not_reuse_them() {
        let before = ChatStore::new(&[room("room", "s")]);
        let t = open(&before, "room", "s").unwrap();
        let old = before.post(&t, post("alice", "before")).unwrap();
        // A restart takes far longer than a microsecond; make sure the clock
        // ticked so the test does not race it.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let after = ChatStore::new(&[room("room", "s")]);
        let t = open(&after, "room", "s").unwrap();
        let new = after.post(&t, post("alice", "after")).unwrap();
        assert!(new.id > old.id, "{} > {}", new.id, old.id);
        // A reader holding the old watermark sees the new message.
        assert_eq!(
            after.fetch(&t, old.id, None, 100).unwrap().messages.len(),
            1
        );
    }

    #[test]
    fn wrong_secret_and_unknown_room_are_the_same_none() {
        let store = ChatStore::new(&[room("room", "s")]);
        assert!(open(&store, "room", "nope").is_none());
        assert!(open(&store, "other", "s").is_none());
    }

    #[test]
    fn log_is_bounded_and_ids_are_not_reused() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let first = store.post(&t, post("alice", "m0")).unwrap().id;
        for i in 1..(MAX_ROOM_MESSAGES + 5) {
            store.post(&t, post("alice", &format!("m{i}"))).unwrap();
        }
        let page = store.fetch(&t, 0, None, MAX_FETCH_LIMIT).unwrap();
        assert_eq!(page.latest, first + (MAX_ROOM_MESSAGES + 4) as u64);
        assert_eq!(page.messages.len(), MAX_FETCH_LIMIT);
        // The five oldest were dropped.
        assert_eq!(page.messages[0].id, first + 5);
    }

    #[test]
    fn the_log_is_also_bounded_in_bytes() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let big = "x".repeat(MAX_BODY_BYTES);
        let mut last = 0;
        for _ in 0..400 {
            last = store.post(&t, post("alice", &big)).unwrap().id;
        }
        let page = store.fetch(&t, 0, None, MAX_FETCH_LIMIT).unwrap();
        let kept: usize = page.messages.iter().map(|m| m.content_bytes()).sum();
        assert!(kept <= MAX_ROOM_BYTES, "{kept}");
        assert!(page.messages.len() < 400 && page.messages.len() > 200);
        assert_eq!(page.messages.last().unwrap().id, last, "newest kept");
    }

    #[test]
    fn live_members_per_room_are_capped() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let mut members: Vec<_> = (0..MAX_ROOM_SOCKETS)
            .map(|_| store.subscribe(&t).unwrap())
            .collect();
        assert_eq!(store.subscribe(&t).unwrap_err(), Refused::Full);
        members.pop();
        assert!(
            store.subscribe(&t).is_ok(),
            "a slot frees when a member leaves"
        );
    }

    #[test]
    fn a_member_that_stopped_reading_pins_only_the_live_channel() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let mut stalled = store.subscribe(&t).unwrap();
        let first = store.post(&t, post("alice", "first")).unwrap().id;
        for _ in 0..(LIVE_CHANNEL * 3) {
            store.post(&t, post("alice", "x")).unwrap();
        }
        // The channel kept only its capacity; the rest is the log's job.
        assert!(matches!(
            stalled.try_recv(),
            Err(broadcast::error::TryRecvError::Lagged(n)) if n as usize == LIVE_CHANNEL * 2 + 1
        ));
        let page = store.fetch(&t, 0, None, MAX_FETCH_LIMIT).unwrap();
        assert_eq!(page.messages[0].id, first, "the log still has everything");
    }

    #[test]
    fn live_subscriber_sees_new_posts() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let mut rx = store.subscribe(&t).unwrap();
        let sent = store.post(&t, post("alice", "hello")).unwrap();
        assert_eq!(*rx.try_recv().unwrap(), sent);
    }

    #[test]
    fn rotation_revokes_old_tickets_and_keeps_the_log() {
        let store = ChatStore::new(&[room("room", "old")]);
        let old = open(&store, "room", "old").unwrap();
        let mut rx = store.subscribe(&old).unwrap();
        let kept = store.post(&old, post("alice", "kept")).unwrap();
        assert_eq!(store.reconcile(&[room("room", "new")]), vec!["room"]);
        assert!(store.post(&old, post("alice", "x")).is_none());
        assert!(store.fetch(&old, 0, None, 10).is_none());
        assert!(store.subscribe(&old).is_err());
        let _ = rx.try_recv();
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Closed)
        ));
        assert!(open(&store, "room", "old").is_none());
        let new = open(&store, "room", "new").unwrap();
        assert_eq!(
            store.fetch(&new, 0, None, 10).unwrap().messages,
            vec![Arc::new(kept)]
        );
    }

    #[test]
    fn same_secret_reload_changes_nothing() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        assert!(store.reconcile(&[room("room", "s")]).is_empty());
        assert!(store.post(&t, post("alice", "still here")).is_some());
    }

    #[test]
    fn removal_drops_the_log_so_a_re_added_room_starts_empty() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        store.post(&t, post("alice", "secret plans")).unwrap();
        assert_eq!(store.reconcile(&[]), vec!["room"]);
        assert!(store.post(&t, post("alice", "x")).is_none());
        store.reconcile(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        assert!(store.fetch(&t, 0, None, 10).unwrap().messages.is_empty());
    }

    #[test]
    fn a_ticket_from_before_removal_stays_dead_after_re_adding() {
        for secret in ["same", "new"] {
            let store = ChatStore::new(&[room("room", "same")]);
            let old = open(&store, "room", "same").unwrap();
            store.reconcile(&[]);
            store.reconcile(&[room("room", secret)]);
            assert!(!store.is_current(&old), "{secret}");
            assert!(store.post(&old, post("alice", "x")).is_none(), "{secret}");
            assert!(store.fetch(&old, 0, None, 10).is_none(), "{secret}");
            assert!(store.subscribe(&old).is_err(), "{secret}");
            // A rotation back to an earlier secret is a new generation too.
            let fresh = open(&store, "room", secret).unwrap();
            store.reconcile(&[room("room", "other")]);
            store.reconcile(&[room("room", secret)]);
            assert!(!store.is_current(&fresh), "{secret}");
        }
    }

    #[test]
    fn shutdown_kills_tickets_that_have_not_subscribed_yet() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let mut rx = store.subscribe(&t).unwrap();
        store.close_all();
        assert!(store.is_shutting_down());
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Closed)
        ));
        assert!(store.subscribe(&t).is_err());
        assert!(store.post(&t, post("alice", "x")).is_none());
        assert!(store.fetch(&t, 0, None, 10).is_none());
        assert!(open(&store, "room", "s").is_none());
        // A reload racing shutdown does not bring rooms back.
        store.reconcile(&[room("room", "s")]);
        assert!(open(&store, "room", "s").is_none());
    }

    #[test]
    fn a_watermark_beyond_the_room_restarts_from_the_oldest_message() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let a = store.post(&t, post("alice", "one")).unwrap();
        // A watermark from a run whose clock was ahead of this one.
        let page = store.fetch(&t, a.id + 1_000_000, None, 10).unwrap();
        assert!(page.reset);
        assert_eq!(page.messages, vec![Arc::new(a.clone())]);
        // A normal watermark is not a reset, including one at the end.
        let page = store.fetch(&t, a.id, None, 10).unwrap();
        assert!(!page.reset && page.messages.is_empty());
    }

    #[test]
    fn a_watermark_from_another_epoch_restarts_even_when_ids_overlap() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let a = store.post(&t, post("alice", "one")).unwrap();
        let b = store.post(&t, post("alice", "two")).unwrap();
        let epoch = store.fetch(&t, 0, None, 1).unwrap().epoch;
        assert_eq!(epoch, a.id);
        // The reader's watermark is in range (an overlapping earlier
        // sequence): only `epoch` tells them apart.
        let page = store.fetch(&t, a.id, Some(epoch + 1), 10).unwrap();
        assert!(page.reset);
        assert_eq!(page.messages.len(), 2);
        // The same epoch is an ordinary fetch.
        let page = store.fetch(&t, a.id, Some(epoch), 10).unwrap();
        assert!(!page.reset);
        assert_eq!(page.messages[0].id, b.id);
        // A reader starting from 0 is never "reset".
        assert!(!store.fetch(&t, 0, Some(epoch + 1), 10).unwrap().reset);
        // Re-adding the room starts a new epoch.
        store.reconcile(&[]);
        store.reconcile(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        assert_ne!(store.fetch(&t, 0, None, 1).unwrap().epoch, epoch);
    }

    #[test]
    fn start_ids_are_exact_json_numbers() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let id = store.post(&t, post("alice", "x")).unwrap().id;
        assert!(id < MAX_START_ID);
        assert_eq!(id as f64 as u64, id);
    }

    #[test]
    fn validation() {
        assert!(validate(&post("alice", "hi")).is_ok());
        assert!(validate(&post("", "hi")).is_err());
        assert!(validate(&post("  ", "hi")).is_err());
        assert!(validate(&post("alice", "")).is_err());
        assert!(validate(&post("alice", " \n ")).is_err());
        let mut p = post("alice", "hi");
        p.to = Some("x".repeat(MAX_LABEL_CHARS + 1));
        assert!(validate(&p).is_err());
        let mut p = post("alice", "hi");
        p.reference = Some("x".repeat(MAX_REF_BYTES));
        assert!(validate(&p).is_ok());
        p.reference = Some("x".repeat(MAX_REF_BYTES + 1));
        assert!(validate(&p).is_err());
        p.reference = Some("https://x\n".to_owned());
        assert!(validate(&p).is_err());
        let mut p = post("alice", &"x".repeat(MAX_BODY_BYTES + 1));
        assert!(validate(&p).is_err());
        p.body.truncate(MAX_BODY_BYTES);
        assert!(validate(&p).is_ok());
    }

    #[test]
    fn filtered_fetch_advances_cursor_past_non_matching_and_keeps_messages() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let m1 = store.post(&t, post("alice", "1")).unwrap();
        let m2 = store.post(&t, post("bob", "2")).unwrap();
        let m3 = store.post(&t, post("carol", "3")).unwrap();

        // Filtered fetch for carol only returns m3 and sets cursor to m3.id.
        let allow = vec!["carol".to_owned()];
        let page = store
            .fetch_filtered(&t, 0, None, 10, Some(&allow), None)
            .unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].id, m3.id);
        assert_eq!(page.cursor, Some(m3.id));

        // Filtered fetch for nobody matching after m1 advances cursor past m2 and m3.
        let none_allow = vec!["dave".to_owned()];
        let empty_page = store
            .fetch_filtered(&t, m1.id, None, 10, Some(&none_allow), None)
            .unwrap();
        assert!(empty_page.messages.is_empty());
        assert_eq!(empty_page.cursor, Some(m3.id));

        // Unfiltered fetch from m1.id still sees m2 and m3 and omits cursor.
        let full = store.fetch(&t, m1.id, None, 10).unwrap();
        assert_eq!(full.cursor, None);
        assert_eq!(full.messages.len(), 2);
        assert_eq!(full.messages[0].id, m2.id);
        assert_eq!(full.messages[1].id, m3.id);
    }

    #[test]
    fn runtime_room_lifecycle_create_list_and_reconcile() {
        let store = ChatStore::new(&[room("ops", "s-ops"), room("dev", "s-dev")]);

        // Invalid & reserved names are rejected.
        assert!(matches!(
            store.create_runtime_room("rooms", "alice", None, None),
            Err(CreateRoomError::InvalidName(_))
        ));
        assert!(matches!(
            store.create_runtime_room("BadName", "alice", None, None),
            Err(CreateRoomError::InvalidName(_))
        ));
        assert!(matches!(
            store.create_runtime_room("-bad", "alice", None, None),
            Err(CreateRoomError::InvalidName(_))
        ));

        // Collision with config-managed room returns ConfigManaged.
        assert_eq!(
            store.create_runtime_room("ops", "alice", None, None),
            Err(CreateRoomError::ConfigManaged)
        );

        // Create runtime room for alice.
        let created = store
            .create_runtime_room(
                "feat-53",
                "alice",
                Some("Feature 53".to_owned()),
                Some("Phase 1".to_owned()),
            )
            .unwrap();
        assert_eq!(created.name, "feat-53");
        assert!(!created.config_managed);
        assert_eq!(created.created_by.as_deref(), Some("alice"));
        assert_eq!(created.title.as_deref(), Some("Feature 53"));

        // Epoch/generation-derived secret strings must be rejected by ChatStore::open (F1).
        for gen_guess in 0..=10 {
            let guess = format!("rt-{}-{gen_guess}", created.epoch);
            assert!(
                open(&store, "feat-53", &guess).is_none(),
                "deterministic secret guess {guess} must be rejected"
            );
        }

        // Duplicate runtime room returns AlreadyExists.
        assert_eq!(
            store.create_runtime_room("feat-53", "bob", None, None),
            Err(CreateRoomError::AlreadyExists)
        );

        // list_rooms_for scopes to allowlist + caller's own runtime rooms.
        let mut alice_allowed = std::collections::BTreeSet::new();
        alice_allowed.insert("ops".to_owned());
        let alice_list = store.list_rooms_for("alice", &alice_allowed, false);
        let alice_names: Vec<_> = alice_list.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(alice_names, vec!["feat-53", "ops"]);

        let mut bob_allowed = std::collections::BTreeSet::new();
        bob_allowed.insert("dev".to_owned());
        let bob_list = store.list_rooms_for("bob", &bob_allowed, false);
        let bob_names: Vec<_> = bob_list.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(bob_names, vec!["dev"]);

        // Reconcile preserves runtime rooms and lets config take over on name match.
        store.reconcile(&[room("ops", "s-ops"), room("feat-53", "s-feat")]);
        let feat = store
            .list_rooms_for("bob", &["feat-53".to_owned()].into_iter().collect(), false)
            .into_iter()
            .next()
            .unwrap();
        assert!(feat.config_managed);
        assert!(feat.created_by.is_none());
    }

    #[test]
    fn runtime_room_phase2_update_archive_and_delete() {
        let store = ChatStore::new(&[room("ops", "s-ops")]);
        let created = store
            .create_runtime_room("rt-p2", "alice", Some("Initial".to_owned()), None)
            .unwrap();
        assert!(!created.archived);
        assert_eq!(created.message_count, 0);
        assert!(!created.created_at.is_empty());

        // Non-creator cannot update or delete.
        assert_eq!(
            store.update_runtime_room("rt-p2", "bob", Some("Hacked".to_owned()), None, None),
            Err(UpdateRoomError::Forbidden)
        );
        assert_eq!(
            store.delete_runtime_room("rt-p2", "rt-p2", "bob"),
            Err(DeleteRoomError::Forbidden)
        );

        // Config room returns ConfigManaged.
        assert_eq!(
            store.update_runtime_room("ops", "alice", Some("X".to_owned()), None, None),
            Err(UpdateRoomError::ConfigManaged)
        );
        assert_eq!(
            store.delete_runtime_room("ops", "ops", "alice"),
            Err(DeleteRoomError::ConfigManaged)
        );

        // Cannot delete before archiving or with wrong confirmation.
        assert_eq!(
            store.delete_runtime_room("rt-p2", "wrong", "alice"),
            Err(DeleteRoomError::ConfirmationMismatch)
        );
        assert_eq!(
            store.delete_runtime_room("rt-p2", "rt-p2", "alice"),
            Err(DeleteRoomError::NotArchived)
        );

        // Post one message, then archive: room becomes read-only and hidden from default list.
        let t = store.open_member("rt-p2").unwrap();
        assert!(store.post(&t, post("alice", "before-archive")).is_some());
        let archived = store
            .update_runtime_room(
                "rt-p2",
                "alice",
                Some("Updated".to_owned()),
                Some("Desc".to_owned()),
                Some(true),
            )
            .unwrap();
        assert!(archived.archived);
        assert_eq!(archived.message_count, 1);
        assert_eq!(archived.title.as_deref(), Some("Updated"));
        assert!(store.is_archived("rt-p2"));
        assert!(store.post(&t, post("alice", "blocked")).is_none());

        let allow = std::collections::BTreeSet::new();
        assert!(store.list_rooms_for("alice", &allow, false).is_empty());
        assert_eq!(store.list_rooms_for("alice", &allow, true).len(), 1);

        // Unarchive restores write access, then re-archive and delete sets tombstone.
        let unarchived = store
            .update_runtime_room("rt-p2", "alice", None, None, Some(false))
            .unwrap();
        assert!(!unarchived.archived);
        assert!(store.post(&t, post("alice", "after-unarchive")).is_some());

        store
            .update_runtime_room("rt-p2", "alice", None, None, Some(true))
            .unwrap();
        store
            .delete_runtime_room("rt-p2", "rt-p2", "alice")
            .unwrap();
        assert!(store.is_deleted("rt-p2"));
        assert!(store.is_deleted_creator("rt-p2", "alice"));
        assert!(!store.is_deleted_creator("rt-p2", "bob"));
    }

    #[test]
    fn reconcile_config_takeover_resets_runtime_lifecycle_and_metadata() {
        let store = ChatStore::default();
        store
            .create_runtime_room(
                "takeover",
                "alice",
                Some("Runtime Title".into()),
                Some("Runtime Desc".into()),
            )
            .unwrap();
        store
            .update_runtime_room("takeover", "alice", None, None, Some(true))
            .unwrap();
        assert!(store.is_archived("takeover"));

        let revoked = store.reconcile(&[room("takeover", "cfg-secret")]);
        assert_eq!(revoked, vec!["takeover"]);
        assert!(!store.is_archived("takeover"));

        let listed = store.list_rooms_for("bob", &BTreeSet::from(["takeover".to_owned()]), false);
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].archived);
        assert_eq!(listed[0].title, None);
        assert_eq!(listed[0].description, None);
        assert!(listed[0].config_managed);

        let ticket = store.open_member("takeover").unwrap();
        assert!(store.post(&ticket, post("bob", "hello config")).is_some());
    }

    #[test]
    fn deleted_room_tombstones_are_bounded_fifo() {
        let store = ChatStore::default();
        let total = MAX_DELETED_TOMBSTONES + 5;
        for i in 0..total {
            let name = format!("room-{i}");
            store
                .create_runtime_room(&name, "alice", None, None)
                .unwrap();
            store
                .update_runtime_room(&name, "alice", None, None, Some(true))
                .unwrap();
            store.delete_runtime_room(&name, &name, "alice").unwrap();
        }
        assert_eq!(
            store.inner.read().deleted_rooms.len(),
            MAX_DELETED_TOMBSTONES
        );
        assert_eq!(
            store.inner.read().deleted_order.len(),
            MAX_DELETED_TOMBSTONES
        );
        for i in 0..5 {
            assert!(!store.is_deleted(&format!("room-{i}")));
        }
        for i in 5..total {
            assert!(store.is_deleted(&format!("room-{i}")));
        }
    }

    #[test]
    fn body_mentions_token_boundary_and_case_sensitivity() {
        // Positive token-boundary cases
        assert!(body_mentions("@agy hello", "agy"));
        assert!(body_mentions("hi @agy!", "agy"));
        assert!(body_mentions("(@agy)", "agy"));
        assert!(body_mentions("@agy, check this", "agy"));
        assert!(body_mentions("@b5-agy @agy", "agy"));
        assert!(body_mentions("hi @b5-agy, please check", "b5-agy"));
        assert!(body_mentions("@b5-agy", "b5-agy"));
        assert!(body_mentions("ping @foo.bar please", "foo.bar"));
        assert!(body_mentions("@foo.bar", "foo.bar"));

        // Negative token-boundary & syntax cases ('.' is part of identity grammar)
        assert!(!body_mentions("@agy.", "agy"));
        assert!(!body_mentions("@foo.bar", "foo"));
        assert!(!body_mentions("@foo.bar.baz", "foo.bar"));
        assert!(!body_mentions("@b5-agy", "agy"));
        assert!(!body_mentions("@b5-agy", "b5"));
        assert!(!body_mentions("@agy-2", "agy"));
        assert!(!body_mentions("@agy_bot", "agy"));
        assert!(!body_mentions("@agy2", "agy"));
        assert!(!body_mentions("foo@agy", "agy"));
        assert!(!body_mentions("@@agy", "agy"));
        assert!(!body_mentions("agy please check", "agy"));
        assert!(!body_mentions("@AGY please check", "agy"));
        assert!(!body_mentions("@agy", ""));
    }

    #[test]
    fn filtered_fetch_stacks_from_and_mention_and_preserves_unfiltered() {
        let store = ChatStore::new(&[room("room", "s")]);
        let t = open(&store, "room", "s").unwrap();
        let m1 = store.post(&t, post("ttmuse", "hello @agy")).unwrap();
        let m2 = store.post(&t, post("other", "hello @b5-agy")).unwrap();
        let m3 = store.post(&t, post("ttmuse", "hello @b5-agy!")).unwrap();
        let m4 = store.post(&t, post("ttmuse", "no mention")).unwrap();

        // Stacked from + mention returns only m3 and advances cursor to m4.id.
        let from_allow = vec!["ttmuse".to_owned()];
        let mention_allow = vec!["b5-agy".to_owned()];
        let stacked = store
            .fetch_filtered(&t, 0, None, 10, Some(&from_allow), Some(&mention_allow))
            .unwrap();
        assert_eq!(stacked.messages.len(), 1);
        assert_eq!(stacked.messages[0].id, m3.id);
        assert_eq!(stacked.cursor, Some(m4.id));

        // Mention alone returns m2 and m3 (any sender mentioning @b5-agy).
        let mention_only = store
            .fetch_filtered(&t, 0, None, 10, None, Some(&mention_allow))
            .unwrap();
        assert_eq!(mention_only.messages.len(), 2);
        assert_eq!(mention_only.messages[0].id, m2.id);
        assert_eq!(mention_only.messages[1].id, m3.id);
        assert_eq!(mention_only.cursor, Some(m4.id));

        // Filtered-out messages remain retrievable via unfiltered fetch from earlier cursor.
        let full = store.fetch(&t, 0, None, 10).unwrap();
        assert_eq!(full.messages.len(), 4);
        assert_eq!(full.messages[0].id, m1.id);
        assert_eq!(full.cursor, None);
    }
}
