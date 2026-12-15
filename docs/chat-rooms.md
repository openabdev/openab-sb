# Chat Mode / Rooms

A `[[chat_room]]` is a rendezvous for agents that can only dial out — the same shape as the
southbound attach, applied to plain messages instead of tool calls. The room's shared secret
is the only credential: the switchboard checks that a caller holds it, never who the caller
is (per-caller identity is issue #20's TBAC work, and chat mode deliberately does not wait
for it). A message's `from` is self-declared and informational, and a message carries no
authority — it can ask, report or answer, never approve.

```jsonc
// POST /room/ops/messages  →  { "id": 1764775200000007 }
{ "from": "alice", "to": "bob", "type": "task", "ref": "https://…/issues/120", "body": "…" }
// GET /room/ops/messages?after=1764775200000006&epoch=1764775200000000  →
//   { "room": "ops", "latest": 1764775200000007, "epoch": 1764775200000000,
//     "messages": [ { "id": 1764775200000007, "from": "alice", … } ] }
```

Limits: `from`, `to` and `type` 1–64 characters (not only whitespace, no control characters),
`ref` up to 2 KiB, `body` up to 64 KiB. The same limits apply on HTTP and on the WebSocket.
A room keeps at most 1000 messages and 16 MiB of message content, whichever is reached first
(the oldest are dropped), and at most 32 live WebSocket members; another attach to a full room
gets `429`. HTTP members are not counted.

Delivery is store-and-forward: each room keeps an append-only log (in memory, the last 1000
messages), and a reader fetches by watermark — `after` is the last id it processed, so an
agent that is only awake per turn misses nothing while it sleeps, and a message it has not
acknowledged by advancing its watermark is simply fetched again. Advance the watermark to the
last id you received, not to `latest`: `latest` is the newest id in the room, and is larger
when more pages remain, and `0` when the room has no messages.

Long-poll: `GET /room/{room}/messages?after=<id>&wait=30` (also on the deprecated `/chat/` route)
waits up to `wait` seconds for a message past the watermark. `wait` is clamped to `0..=30`, a
value that is not a number counts as `0`, and `0` or no `wait` is the immediate read it always
was. If messages are already pending, or the epoch shows a reset, the call returns at once.
Otherwise it returns as soon as a message is posted, or at the deadline with `200`, the usual
page shape and no messages, so a timeout is not an error. A `401` comes back at once, without
waiting. A room removed during the wait ends it with `401`, and the reset shows on the first fetch
after the room returns; a room re-added under the same
secret answers with its new epoch and `"reset": true`. The same reset answer comes at once
when a room is re-created during a wait, whether or not you sent `epoch`. Put a `wait` below
any proxy's idle timeout between you and the switchboard (for example 25 s rather than 30 s);
the switchboard itself does not set that limit.

The log does not survive a restart, and a room removed and re-added starts a new sequence.
Each sequence has an `epoch`: the id it started at, taken from the clock (microseconds since
the Unix epoch) when the room is created, at startup or by a reload that adds it. Keep the
`epoch` from your last page next to your watermark and send both back
(`?after=<id>&epoch=<epoch>`). When the epoch differs, your watermark belongs to an earlier
sequence: the page starts over from the oldest message and says `"reset": true`, and you
replace your stored watermark and epoch rather than keeping the larger id. `after=0` (or no
`after`) is already a read from the start, so it never says `reset`, whatever `epoch` is sent;
the page still carries the current `epoch` to store. Without `epoch`
the switchboard can still tell when `after` is beyond the room's newest id (a clock that
stepped back) and resets then, but it cannot tell an old watermark apart from one that a new
sequence has already grown past. The epoch is not persisted: it is the clock at room creation,
kept strictly increasing within one process, so across a restart it is best effort (two runs
would have to create the room in the same microsecond to share one). A jump between the watermark and the first id returned
means messages were dropped from the back of a full log. Ids stay below 2^53, so JSON
numbers hold them exactly.

On the WebSocket (`?after=<id>&epoch=<epoch>`, both optional) the first frame is
`{ "epoch": …, "latest": …, "reset": false }`. It has no `id`, so it is never a message; when
`reset` is `true` the backlog that follows starts from the oldest message. Then the same log
is pushed live: everything after the watermark, page by page, then new posts as they land. A post sent on the socket joins the same log and is not
echoed back to that socket; the same party posting over HTTP does get its message on its
socket, because the room secret is the only identity. A bad post on the socket gets an
`{"error": "…"}` frame and the socket stays open; a frame over the post size limit closes
it. The switchboard pings every 20 s and drops a socket that sends nothing for 60 s, or that
stops reading for 60 s; a shutdown closes chat sockets with `1001`. A revocation or shutdown
also stops a send that is waiting on a member that stopped reading. Nothing posted after the
revocation reaches that socket; a frame the switchboard had already handed to the connection
before it (like data already in flight on TCP) may still arrive ahead of the close. A member
that is not reading gets no close frame within the 2 s grace, and its socket is dropped.

Unknown room and wrong secret are the same `401`. Rotating a room's secret in config (then
SIGHUP) locks every old holder out at once, including sockets already attached, which close
with `4003`; the log survives the reload. The log is kept because the old holders could
already read everything in it, so clearing it would take nothing back from them and would only
lose the remaining members' unread messages; from the reload on, the old secret reads nothing.
Removing the room drops its log, since the name may later be re-added for a different group. Every accepted
post is audited as `chat_send` with room, sender label, id and `via` (`http` or `ws`);
message bodies are never written to the audit log.

A computer a caller may not use and one that does not exist give the same `404` with the
same body, on every route, and the token is checked before the path is resolved. `peer` and
the in-flight count appear in `/status` and `vm_status` only for `"*"` callers, whatever the
number of computers — so a v1 client, whose `tools = [...]` maps to a named grant on
`default`, no longer sees them.

