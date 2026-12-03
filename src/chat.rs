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
//! Ids start from the wall clock (microseconds since the Unix epoch) when a
//! room is created, so they keep growing across a restart: a reader holding
//! a watermark from before the restart sees every new message, and the jump
//! in ids shows it the gap.
//!
//! The store is also the room's credential check. It holds each room's
//! verifier and a generation that a reload bumps when the verifier changes,
//! so a [`Ticket`] opened with the old secret stops working at once — for
//! posts, fetches and live subscriptions alike — and removing a room drops
//! its log and closes its live readers.

use crate::auth::Verifier;
use crate::config::ChatRoom;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

/// Longest message body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Longest `ref` accepted, in bytes. A reference is a URL, not content.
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
/// Default and maximum page sizes for one fetch.
pub const DEFAULT_FETCH_LIMIT: usize = 100;
pub const MAX_FETCH_LIMIT: usize = 500;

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
    /// Optional reference (an issue or PR URL) the message is about.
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
}

impl Ticket {
    pub fn room(&self) -> &str {
        &self.room
    }
}

/// One page of a room's log, read under one lock so `latest` and the
/// messages agree.
#[derive(Debug, Clone, Serialize)]
pub struct Page {
    pub room: String,
    pub messages: Vec<Message>,
    /// The highest id in the room when the page was read. Larger than the
    /// last returned id when more pages remain: advance the watermark to the
    /// last returned id, not to this.
    pub latest: u64,
}

struct Room {
    secret: Verifier,
    generation: u64,
    log: VecDeque<Arc<Message>>,
    next_id: u64,
    live: broadcast::Sender<Arc<Message>>,
}

impl Room {
    fn new(secret: Verifier) -> Self {
        let (live, _) = broadcast::channel(MAX_ROOM_MESSAGES);
        let now = chrono::Utc::now().timestamp_micros();
        Self {
            secret,
            generation: 0,
            log: VecDeque::new(),
            next_id: u64::try_from(now).unwrap_or(0).max(1),
            live,
        }
    }

    /// End every live subscription: dropping the sender wakes each receiver
    /// with `Closed`. New subscribers get the fresh channel.
    fn close_live(&mut self) {
        self.live = broadcast::channel(MAX_ROOM_MESSAGES).0;
    }
}

/// Every configured room's log and credential.
#[derive(Clone, Default)]
pub struct ChatStore {
    rooms: Arc<RwLock<HashMap<String, Room>>>,
    shutting_down: Arc<AtomicBool>,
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
    pub fn reconcile(&self, configured: &[ChatRoom]) -> Vec<String> {
        let mut rooms = self.rooms.write();
        let mut revoked = Vec::new();
        rooms.retain(|name, _| {
            let keep = configured.iter().any(|c| &c.name == name);
            if !keep {
                revoked.push(name.clone());
            }
            keep
        });
        for c in configured {
            match rooms.get_mut(&c.name) {
                Some(room) if room.secret == c.secret => {}
                Some(room) => {
                    room.secret = c.secret.clone();
                    room.generation += 1;
                    room.close_live();
                    revoked.push(c.name.clone());
                }
                None => {
                    rooms.insert(c.name.clone(), Room::new(c.secret.clone()));
                }
            }
        }
        revoked.sort();
        revoked
    }

    /// A ticket for `room` when `presented` is its current secret. Unknown
    /// room and wrong secret are the same `None`.
    pub fn open(&self, room: &str, presented: &Verifier) -> Option<Ticket> {
        let rooms = self.rooms.read();
        let entry = rooms.get(room)?;
        entry.secret.matches(presented).then(|| Ticket {
            room: room.to_owned(),
            generation: entry.generation,
        })
    }

    fn with_room<T>(&self, ticket: &Ticket, f: impl FnOnce(&Room) -> T) -> Option<T> {
        let rooms = self.rooms.read();
        let entry = rooms.get(&ticket.room)?;
        (entry.generation == ticket.generation).then(|| f(entry))
    }

    /// Append a message and wake live readers. `None` when the ticket was
    /// revoked by a reload.
    pub fn post(&self, ticket: &Ticket, post: Post) -> Option<Message> {
        let mut rooms = self.rooms.write();
        let entry = rooms.get_mut(&ticket.room)?;
        if entry.generation != ticket.generation {
            return None;
        }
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
        entry.log.push_back(message.clone());
        while entry.log.len() > MAX_ROOM_MESSAGES {
            entry.log.pop_front();
        }
        // No live readers is fine; the log is the delivery mechanism.
        let _ = entry.live.send(message.clone());
        Some((*message).clone())
    }

    /// Messages with `id > after`, oldest first, at most `limit`, and the
    /// room's latest id, read together. `None` when the ticket was revoked.
    pub fn fetch(&self, ticket: &Ticket, after: u64, limit: usize) -> Option<Page> {
        self.with_room(ticket, |entry| {
            let start = entry.log.partition_point(|m| m.id <= after);
            Page {
                room: ticket.room.clone(),
                messages: entry
                    .log
                    .range(start..)
                    .take(limit)
                    .map(|m| (**m).clone())
                    .collect(),
                latest: entry.next_id - 1,
            }
        })
    }

    /// Subscribe to messages posted from now on. The backlog is *not*
    /// replayed on the channel: subscribe first, then drain the backlog with
    /// [`Self::fetch`], and drop channel messages at or below the watermark.
    /// The receiver ends with `Closed` when the ticket is revoked.
    pub fn subscribe(&self, ticket: &Ticket) -> Option<broadcast::Receiver<Arc<Message>>> {
        self.with_room(ticket, |entry| entry.live.subscribe())
    }

    /// Close every live reader for shutdown.
    pub fn close_all(&self) {
        self.shutting_down.store(true, Ordering::Release);
        for room in self.rooms.write().values_mut() {
            room.close_live();
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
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
        let a = store.post(&t, post("alice", "one")).unwrap();
        let b = store.post(&t, post("bob", "two")).unwrap();
        assert_eq!(b.id, a.id + 1);
        let page = store.fetch(&t, 0, 100).unwrap();
        assert_eq!(page.latest, b.id);
        assert_eq!(page.messages.len(), 2);
        let page = store.fetch(&t, a.id, 100).unwrap();
        assert_eq!(page.messages.len(), 1);
        assert_eq!(page.messages[0].body, "two");
        assert!(store.fetch(&t, b.id, 100).unwrap().messages.is_empty());
    }

    #[test]
    fn ids_start_from_the_clock_so_a_restart_does_not_reuse_them() {
        let before = ChatStore::new(&[room("room", "s")]);
        let t = open(&before, "room", "s").unwrap();
        let old = before.post(&t, post("alice", "before")).unwrap();
        let after = ChatStore::new(&[room("room", "s")]);
        let t = open(&after, "room", "s").unwrap();
        let new = after.post(&t, post("alice", "after")).unwrap();
        assert!(new.id > old.id, "{} > {}", new.id, old.id);
        // A reader holding the old watermark sees the new message.
        assert_eq!(after.fetch(&t, old.id, 100).unwrap().messages.len(), 1);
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
        let page = store.fetch(&t, 0, MAX_FETCH_LIMIT).unwrap();
        assert_eq!(page.latest, first + (MAX_ROOM_MESSAGES + 4) as u64);
        assert_eq!(page.messages.len(), MAX_FETCH_LIMIT);
        // The five oldest were dropped.
        assert_eq!(page.messages[0].id, first + 5);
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
        assert!(store.fetch(&old, 0, 10).is_none());
        assert!(store.subscribe(&old).is_none());
        let _ = rx.try_recv();
        assert!(matches!(
            rx.try_recv(),
            Err(broadcast::error::TryRecvError::Closed)
        ));
        assert!(open(&store, "room", "old").is_none());
        let new = open(&store, "room", "new").unwrap();
        assert_eq!(store.fetch(&new, 0, 10).unwrap().messages, vec![kept]);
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
        assert!(store.fetch(&t, 0, 10).unwrap().messages.is_empty());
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
}
