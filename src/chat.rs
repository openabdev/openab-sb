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

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::broadcast;

/// Longest message body accepted, in bytes.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Longest `from` / `to` label accepted, in chars.
pub const MAX_LABEL_CHARS: usize = 64;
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
    /// Room-scoped, monotonic from 1, never reused.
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

struct Room {
    log: Vec<Message>,
    next_id: u64,
    live: broadcast::Sender<Message>,
}

impl Room {
    fn new() -> Self {
        let (live, _) = broadcast::channel(MAX_ROOM_MESSAGES);
        Self {
            log: Vec::new(),
            next_id: 1,
            live,
        }
    }
}

/// Every room's log. Rooms are created lazily on first use; whether a room
/// exists at all is a config question the server layer answers before it
/// touches the store, so the store never learns a room the config does not
/// have (and a reload that drops a room leaves its log unreachable, to be
/// dropped with the store entry on next post/fetch miss — see server.rs).
#[derive(Clone, Default)]
pub struct ChatStore {
    rooms: Arc<RwLock<HashMap<String, Room>>>,
}

impl ChatStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a message and wake live readers. Returns the stored message
    /// with its assigned id and timestamp.
    pub fn post(&self, room: &str, post: Post) -> Message {
        let mut rooms = self.rooms.write();
        let entry = rooms.entry(room.to_owned()).or_insert_with(Room::new);
        let message = Message {
            id: entry.next_id,
            from: post.from,
            to: post.to,
            kind: post.kind,
            reference: post.reference,
            body: post.body,
            ts: chrono::Utc::now().to_rfc3339(),
        };
        entry.next_id += 1;
        entry.log.push(message.clone());
        if entry.log.len() > MAX_ROOM_MESSAGES {
            let excess = entry.log.len() - MAX_ROOM_MESSAGES;
            entry.log.drain(..excess);
        }
        // No live readers is fine; the log is the delivery mechanism.
        let _ = entry.live.send(message.clone());
        message
    }

    /// Messages with `id > after`, oldest first, at most `limit`. An empty
    /// room (or one past the end) yields an empty page.
    pub fn fetch(&self, room: &str, after: u64, limit: usize) -> Vec<Message> {
        let rooms = self.rooms.read();
        let Some(entry) = rooms.get(room) else {
            return Vec::new();
        };
        entry
            .log
            .iter()
            .filter(|m| m.id > after)
            .take(limit)
            .cloned()
            .collect()
    }

    /// The highest id assigned in the room so far (0 when empty).
    pub fn latest(&self, room: &str) -> u64 {
        let rooms = self.rooms.read();
        rooms.get(room).map_or(0, |entry| entry.next_id - 1)
    }

    /// Subscribe to messages posted from now on. The backlog is *not*
    /// replayed on the channel; a live reader catches up with [`Self::fetch`]
    /// first, then subscribes, so the two paths cannot interleave a gap.
    pub fn subscribe(&self, room: &str) -> broadcast::Receiver<Message> {
        let mut rooms = self.rooms.write();
        let entry = rooms.entry(room.to_owned()).or_insert_with(Room::new);
        entry.live.subscribe()
    }
}

/// Validate a post the way the routes need: a named sender, a non-empty
/// body within the cap, short labels. Returns a plain-language problem.
pub fn validate(post: &Post) -> Result<(), String> {
    let label = |what: &str, value: &str| -> Result<(), String> {
        if value.is_empty() || value.chars().count() > MAX_LABEL_CHARS {
            return Err(format!("`{what}` must be 1..={MAX_LABEL_CHARS} chars"));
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
    if post.body.is_empty() {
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

    #[test]
    fn post_fetch_watermark() {
        let store = ChatStore::new();
        let a = store.post("room", post("alice", "one"));
        let b = store.post("room", post("bob", "two"));
        assert_eq!((a.id, b.id), (1, 2));
        assert_eq!(store.latest("room"), 2);
        let page = store.fetch("room", 0, 100);
        assert_eq!(page.len(), 2);
        let page = store.fetch("room", a.id, 100);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].body, "two");
        assert!(store.fetch("room", b.id, 100).is_empty());
        assert!(store.fetch("unknown", 0, 100).is_empty());
        assert_eq!(store.latest("unknown"), 0);
    }

    #[test]
    fn log_is_bounded_and_ids_are_not_reused() {
        let store = ChatStore::new();
        for i in 0..(MAX_ROOM_MESSAGES + 5) {
            store.post("room", post("alice", &format!("m{i}")));
        }
        assert_eq!(store.latest("room"), (MAX_ROOM_MESSAGES + 5) as u64);
        let page = store.fetch("room", 0, MAX_FETCH_LIMIT);
        assert_eq!(page.len(), MAX_FETCH_LIMIT);
        // The five oldest were dropped; the first survivor is id 6.
        assert_eq!(page[0].id, 6);
    }

    #[test]
    fn live_subscriber_sees_new_posts() {
        let store = ChatStore::new();
        let mut rx = store.subscribe("room");
        let sent = store.post("room", post("alice", "hello"));
        let got = rx.try_recv().unwrap();
        assert_eq!(got, sent);
    }

    #[test]
    fn validation() {
        assert!(validate(&post("alice", "hi")).is_ok());
        assert!(validate(&post("", "hi")).is_err());
        assert!(validate(&post("alice", "")).is_err());
        let mut p = post("alice", "hi");
        p.to = Some("x".repeat(MAX_LABEL_CHARS + 1));
        assert!(validate(&p).is_err());
    }
}
