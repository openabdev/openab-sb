# Operations

## Behaviour

| | |
|---|---|
| computers | one live socket each, selected by the presented secret. A newer attach with the *same* secret replaces the older one (`4002`), and the older socket's cleanup never touches the newer one or another computer. A computer that fails the MCP handshake is closed with `4005` |
| isolation | one lock over the whole table, but a pending table, `max_inflight`, ping liveness, close handling and `generation` per computer. A slow or dead computer cannot starve another |
| ids | rewritten per call, so callers sharing one socket cannot collide |
| methods | `initialize` and `ping` are answered locally (`initialize` names the computer in its instructions), `tools/list` is filtered, `tools/call` is policed. Everything else gets `-32601` and is not forwarded |
| policy | resolved once per request, from the path, before any frame is sent: the token, then the computer, then the tool. `vm_status` is always available and carries a `computer` field |
| limits | per computer `max_inflight` (default 8), plus a per-caller share of it — `[[client]].max_inflight` / `[[pty_attach]].max_inflight`, default half the live socket's limit rounded up — so one caller cannot occupy a shared computer. Per-tool timeouts (`screenshot` 10 s, default 60 s); 16 MiB frames from a computer |
| failures | `-32001` computer offline (returned as a tool error so clients keep the server), `-32002` over a cap, `-32003` timed out, `-32004` disconnected mid-call. Nothing is retried |
| state | memory only. A restart fails every in-flight call and clears every chat room's log |
| audit | JSON lines, file mode `0600`: attach, detach, takeover, rename, auth failures (capped at 20 a minute, the rest summarised), and every `tools/call` with caller, computer, tool, outcome, latency, size, and (optionally) arguments with secret-bearing ones redacted (see [Audit redaction](#audit-redaction)). Results and error messages are never logged, only their size and JSON-RPC code |
| PTY attach | redials with backoff on drops, on `4006` (pod replaced) and on proxy errors such as `502`; a `401`/`403`/`429` refusal waits a minute for a fresh grant; stops on every other `4xxx`, per openab-pty §9.2. At most 64 requests from one pod are handled at once, and the attach's own `max_inflight` applies on top |

### Reload (`SIGHUP`)

| Change | Effect |
|---|---|
| Client added, removed, token rotated, allowlist or `default_computer` changed | from the next request |
| Computer added | its slot exists at once and accepts an attach |
| Computer removed, or its verifier rotated | that socket closes with `4003`. Its in-flight calls fail with `-32004` and **may have run**. Other computers are untouched |
| Same verifier, new name (including a verifier moved between two names) | the live socket is relabelled, an audit line `computer_renamed` records it, and nothing closes |
| `[[chat_room]]` added | the room exists at once, empty |
| `[[chat_room]]` secret rotated | the log is kept; every request and live socket using the old secret is refused, and live sockets close with `4003`. Audit line `chat_room_revoked` |
| `[[chat_room]]` removed | its live sockets close with `4003` and its log is dropped, so re-adding the name later starts an empty room. Audit line `chat_room_revoked` |
| `max_inflight`, global or per computer | reloaded, and applied to that computer's next attach. A live socket keeps the value it attached with |
| Per-caller `max_inflight` | from that caller's next call |
| A `[[pty_attach]]`'s `computer`, `tools` or `max_inflight` | swapped on the running attach, from its next request, so a renamed computer keeps serving that pod |
| `[[pty_attach]].allow_insecure_transport` | takes effect only at startup. A reload reads it only to validate the `url` (a non-loopback `ws://` without it is refused), so an invalid pair rejects the whole reload |
| `[[pty_attach]]` added or removed, or its `url` or `secret_file` changed | need a restart; each is logged at `warn` on reload (a removed block keeps dialling under its old policy) |
| `listen`, `[timeouts]` | need a restart; the reload log line names them, and nothing else warns |
| `allow_insecure_bind` | takes effect only at startup (a reload reads it only to validate `listen`). A reload whose `listen` and `allow_insecure_bind` would not pass `check` (a non-loopback `listen` without it) is rejected whole, like any invalid file |
| `audit_path`, `audit_args`, `audit_redact_keys` | need a restart; a reload that sees a change logs a `warn` |

A reload re-reads and validates the whole file. If it does not validate, the error is logged
(`reload failed; keeping the old credentials`) and the running configuration stays as it was, so
a bad edit changes nothing. A successful reload writes a `config_reloaded` audit line. Once shutdown
has begun, a `SIGHUP` is ignored (logged at `warn`).

In a pod, editing the mounted config does not by itself reload anything: the switchboard
re-reads the file only on `SIGHUP`. The switchboard is the image's entrypoint, so signal that
process, or restart the pod for any change in the restart rows above.

The computer table is swapped before client auth, so a daemon presenting a newly added
secret is never refused with `4003` — which would tell it to stop.

### Audit redaction

With `audit_args = true` (the default) each `call` line carries the call's arguments, at most
512 characters. Before they are written, every argument whose name is secret-bearing is
replaced, at any depth and inside arrays: a string becomes `"<redacted:N chars>"`, anything
else (a number, an object, a list) becomes `"<redacted>"`. Only the audit copy changes; the
computer receives the real arguments.

Names are compared case-insensitively and ignoring `-`, `_`, `.` and spaces, so `privateKey`,
`private_key`, `Private-Key` and `private key` are the same name. Redacted by default:

- exactly `value`, `values`, `text`, `password`, `passphrase`, `secret`, `token`, `pin`,
  `otp`, `pwd`, `pass`, `auth`, `key`, `cvv`, `cvc`, `session`, `session_id`. This covers
  `ui_action` `set_value` (which may fill a password field), `key` `type`, and browser typing
  and form-filling tools. `key` is matched exactly, so `keys` (what `key` `press` sends) and
  `keyboard` are kept;
- any name containing `password`, `passwd`, `passphrase`, `secret`, `token`, `api_key`,
  `apikey`, `credential`, `cookie`, `authorization`, `private_key`, `access_key`,
  `auth_key`, `passcode`, `bearer`, `jwt` or `privkey`;
- every value inside an `env`, `environment` or `headers` object, such as `exec`'s `env`.
  The variable and header names are kept, because a name like `GH_PAT` or `DATABASE_URL`
  says nothing about whether its value is secret. If one of these is not an object (a list
  of header pairs, say), it is replaced whole.

`audit_redact_keys = ["otp_code", "card_number"]` adds exact names. It cannot remove a
default; to record no arguments at all, set `audit_args = false`. A change to any of these
settings needs a restart; a `SIGHUP` that sees one logs a warning. Free-form arguments are
not inspected: a password inside a `bash` `command` or an `osascript` `script` (AppleScript
`keystroke`), a token in a `url` query string or `user:pass@` part, keys sent with `key`
`press`, a secret in a name/content pair (`{"name": "password", "content": …}`) or in a
string that holds JSON, is still recorded. Turn `audit_args` off when callers may do that.

Upgrading does not rewrite an existing audit file. If a switchboard before this change ran
with `audit_args = true` and callers may have sent secrets (`ui_action` `set_value`, `key`
`type`), rotate those secrets and rotate or delete the old `audit.jsonl`.


## Routes

| Route | Auth | |
|---|---|---|
| `POST /mcp/{computer}` | client token | MCP for one computer; tool names unchanged; optional `?from=a,b` and `?mention=a,b` set default sender/mention filters for `room_fetch`/`room_poll` (delivery selection for wake economy, not a security boundary) |
| `POST /mcp` | client token | exactly `/mcp/{default_computer}`; optional `?from=a,b` and `?mention=a,b` set default sender/mention filters for `room_fetch`/`room_poll` (delivery selection for wake economy, not a security boundary) |
| `GET /computers` | client token | `[{ "name", "default", "attached", "ready" }]` for this caller's computers |
| `GET /vm/attach` | computer secret | southbound WebSocket |
| `GET /healthz` | none | liveness; never depends on a computer |
| `GET /readyz` | none | 200 when any computer is ready, else 503 `vm offline`. No names, no counts, so an unauthenticated probe learns nothing about the fleet |
| `GET /readyz/{computer}` | client token | 200 ready, 503 `vm offline` |
| `GET /status` | client token | switchboard and per-computer state for this caller's computers |
| `GET /rooms` | client token | `{ "rooms": [...] }` listing rooms visible to this caller (excludes archived unless `?include_archived=true`) |
| `POST /rooms` | client token | create a runtime room `{ "name", "title"?, "description"? }` (`201`); requires `manage_rooms = true` on the client; returns `409 ROOM_CONFIG_MANAGED` if name matches a `[[chat_room]]` |
| `PATCH /rooms/{name}` | client token | update a runtime room `{ "title"?, "description"?, "archived"? }`; creator + `manage_rooms = true` only; `409 ROOM_CONFIG_MANAGED` on config rooms |
| `DELETE /rooms/{name}` | client token | delete an archived runtime room (`?confirm=<name>` or JSON `{"confirm": "<name>"}`); MCP `room_poll`/`room_fetch` watchers get `ROOM_DELETED` terminal reset (HTTP `410 ROOM_DELETED` applies only to callers authenticating with a deleted room's secret; random-secret runtime rooms do not expose secrets to external HTTP watchers) |
| `POST /v1/session-clients` | client token (`provision_session_clients = true`) | provision a session-scoped client `{ "room", "client_name", "session_id"?, "ttl"?, "expires_at"? }` (`201`, returning `"session_id"` and `"expires_at"` alongside `"token"` and `"created_at"`); authorizes `room` against `provision_rooms` when set, else `rooms` (or runtime rooms created by the caller); mints a random token returned once, stores only `token_sha256` (persisted alongside `room_cursors_path` as `session-clients.json`), scoped strictly to that single `room` (`manage_rooms = false`, no computer access). Optional `ttl` (positive seconds) or `expires_at` (future Unix epoch seconds) enforces expiry on auth and in-flight long-polls/WebSockets/MCP `room_poll` (`400 INVALID_TTL` / `INVALID_EXPIRES_AT` / `INVALID_SESSION_ID`; `422` from JSON extractor on type errors such as negative integers). Per-principal creation rate limit (`30` requests per `60s` sliding window) is always on with no config off-switch and counts all post-auth/capability attempts (including failed validations), returning `429 RATE_LIMITED` + `Retry-After`. **Downgrade note**: older binaries ignore `expires_at` in `session-clients.json`; delete TTL-bearing records before rolling back or accept they become non-expiring |
| `DELETE /v1/session-clients/{client_name}` | client token (`provision_session_clients = true`) | revoke a provisioned session client (`200` on first revoke, `404` once absent, `403` for static clients); authorizes target client's room against `provision_rooms` when set, else `rooms` (or runtime creator); immediately rejects new requests (`401`), ends in-flight HTTP long-polls (`401`), and closes `/chat/{room}/attach` WebSockets (`4003`); `session_client_created` and `session_client_revoked` audit events include `session_id` |
| `GET /room/{room}` | room secret | room metadata: `name`, `latest`, `epoch`, `count` (messages held). Also a connectivity and auth check |
| `POST /room/{room}/messages` | room secret | post one message (JSON envelope, below) |
| `GET /room/{room}/messages` | room secret | messages after `?after=<id>` (`&limit=` up to 500, default 100, `&from=a,b` sender allowlist, `&mention=a,b` `@<name>` mention filter), plus the room's `latest` id; `&wait=<s>` long-polls (below) |
| `GET /room/{room}/attach` | room secret | live WebSocket: backlog after `?after=<id>`, then new posts as they land; posts sent on the socket join the same log; `429` when the room has 32 live members |
| `POST /chat/{room}/send` | room secret | **deprecated alias** of `POST /room/{room}/messages`, same handler and responses |
| `GET /chat/{room}/fetch` | room secret | **deprecated alias** of `GET /room/{room}/messages`, same handler and responses |
| `GET /chat/{room}/attach` | room secret | **deprecated alias** of `GET /room/{room}/attach`, same handler and responses |

The room URI, `https://<server>/room/<room>`, is the canonical way to refer to a room. The
`/chat/{room}/…` routes keep working for at least one release, but are deprecated: new clients
should use `/room/{room}/…`. The secret is never part of the URI. It is sent only as
`Authorization: Bearer`, and a secret in the query string is not accepted on any route. An unknown
room and a wrong secret get the same `401` on every route.

