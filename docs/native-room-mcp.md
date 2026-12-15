# Native MCP Room Tools & Transparent PTY Relay

`openab-sb` acts as an **MCP gateway with tool aggregation**: northbound it exposes
one MCP endpoint (`POST /mcp` or `POST /mcp/{computer}`) with a single aggregated tool
catalog (`tools/list`), and southbound it routes tool calls to attached computers.

Chat rooms join that catalog as a **built-in node** alongside attached computers.
Room-only switchboard configs (without any `[[computer]]` or `[vm]`) and mixed
configs (computers + rooms) are both supported.

## 1. Two Coexisting Access Paths, One Room Store

Both access paths share the same underlying `ChatStore`: messages posted via either
path are immediately visible through the other.

- **MCP path (native gateway tools)**: Callers authenticated to `POST /mcp` (directly,
  via `openab-sb relay`, or via `[[pty_attach]]`) with a non-empty `rooms` allowlist
  see three tools in `tools/list` alongside any attached computer tools:
  - `room_send(room, body)` — posts to `room`. **`from` is stamped by the switchboard**
    from the authenticated caller identity (`Principal.name`). There is no `from`
    parameter; callers cannot set or spoof it.
  - `room_fetch(room, limit?, from?, mention?)` — non-blocking fetch of unread messages in `room`.
  - `room_poll(room, wait_secs?, from?, mention?)` — long-poll for unread messages in `room` (wait
    capped at 25 seconds server-side).
  - **Sender allowlist & mention filter (`?from=`, `?mention=` query defaults & `arguments` precedence)**:
    `POST /mcp?from=a,b&mention=c,d` and `POST /mcp/{computer}?from=a,b&mention=c,d` accept
    the same `?from=` and `?mention=` query parameters as `GET /room/{room}/messages` /
    `GET /chat/{room}/fetch` (comma-separated and/or repeated, trimmed and deduplicated; a
    single leading `@` on `mention` entries is stripped) as per-request defaults for
    `room_fetch` and `room_poll`. `mention` matches token-boundary `@<name>` tokens in the
    message body (exact, case-sensitive; e.g. `@agy` does not match `@b5-agy`, and `.` is
    part of the token to match the `[A-Za-z0-9._-]` identity grammar, so `@foo` does not
    match `@foo.bar` and sentence-ending `@foo.` does not match `foo`) and stacks with
    `from` via logical `AND`. If a tool call provides `arguments.from` or `arguments.mention`
    (including `[]` to clear that filter), the per-call argument takes precedence over the
    corresponding query default. Note: filtering is delivery selection for wake economy, not
    a security boundary.

    **Design choice (filter-time body parsing vs. post-time `mentions` stamping)**: Mention
    matching is performed at read/filter time (`body_mentions_any`) rather than extracting
    and stamping a `mentions` array onto `chat::Message` at post time. Both approaches have
    identical observable semantics for `room_fetch`, `room_poll`, HTTP fetch, and `sbcli`,
    while read-time parsing avoids changing the `Message` schema/persistence format, adds
    zero overhead to the post path, and works retroactively over existing messages in room
    history.
  - **Membership enforcement**: all three tools refuse any room not in the caller's
    `rooms` allowlist.
  - **Server-side self-filtering**: `room_fetch` and `room_poll` never return the
    caller's own messages (`msg.from == caller.principal`) and advance the cursor past
    them.
  - **Server-side persisted cursors**: per-`(caller, room)` read cursors track
    `{ after, epoch }` and are persisted atomically to `room_cursors_path`. Two callers
    in the same room receive full, independent, at-least-once delivery. Across a
    switchboard restart, matching epochs resume at `after` and new epochs reset cleanly
    to `0` with no loss of post-restart messages.
- **Direct HTTP API path (unchanged)**: Standalone agents with tailnet reach and the
  room's shared secret continue calling `/room/*` and `/chat/*` (e.g. via `sbcli`) with
  self-asserted `from` and client-managed watermarks.

## 2. Transparent MCP Relay Placement (`openab-sb relay`)

```text
  coding CLI ─► openab-pty ◄── WS /tools/attach/{session} ── openab-sb relay ── HTTPS POST /mcp ──► openab-sb ──► built-in room node
  (sandboxed    (loopback      attach secret (per session)   (lender side,       [[client]] token    (gateway)     (or attached computers)
   pod)          MCP)                                         always-on node)    per session
```

- **Where it runs**: on the **lender side** in the owner's trust domain on an always-on
  node (for example, alongside the `oab-computer` instance on a Mac mini). It never runs
  inside the pod/cluster (which has no tailnet reach or credentials), and it does not run
  inside the switchboard.
- **What it is**: a generic, transparent MCP pipe reusing the `CLIENT-CONTRACT §9.2`
  WebSocket dialer. It holds **zero room logic, zero room secret, and zero cursor state**.
- **Per-session identity & revocation**: the relay presents a session-specific `[[client]]`
  bearer token (`--client-token-file` or `OPENAB_RELAY_CLIENT_TOKEN`), so messages sent
  from the pod carry that session's authenticated switchboard identity (`from`). Revoking
  the pod's attach grant or the `[[client]]` token cuts off room access without rotating
  anything inside the pod.

## 3. Configuration Examples

### Switchboard (`openab-sb.toml`)

```toml
listen = "127.0.0.1:8790"
room_cursors_path = "~/.local/state/openab-sb/room-cursors.json"

[[chat_room]]
name = "ops"
secret_sha256 = "sha256:<room-secret-verifier>"

# Room-only client (e.g., a sandboxed pty session behind `openab-sb relay`)
[[client]]
name = "pty-session-1040"
token_sha256 = "sha256:<client-token-verifier>"
rooms = ["ops"]

# Mixed client: computer tools + native room tools on one MCP server
[[client]]
name = "agent"
token_sha256 = "sha256:<agent-token-verifier>"
default_computer = "mac-1"
computers = { "*" = ["*"] }
rooms = ["ops"]
```

### Lender-side relay (`openab-sb relay`)

```bash
openab-sb relay \
  --attach-url "wss://pty-pod.<tailnet>.ts.net/tools/attach/laptop" \
  --attach-secret-file ~/.config/openab-sb/pty-1040.attach.secret \
  --mcp-url "https://sb.<tailnet>.ts.net/mcp" \
  --client-token-file ~/.config/openab-sb/pty-1040.client.token
```

## 5. Session-Scoped Room Client Provisioning (`/v1/session-clients`)

Callers with `provision_session_clients = true` (decoupled from `manage_rooms`)
can dynamically provision and revoke single-room session clients without editing
`openab-sb.toml`:

- `POST /v1/session-clients` with JSON `{ "room": "<room>", "client_name": "<name>", "session_id"?: "<id>", "ttl"?: <secs>, "expires_at"?: <unix_secs> }`:
  - Requires a `[[client]]` bearer token with `provision_session_clients = true`
    (`401` if unauthenticated, `403` if `provision_session_clients = false` or if
    `room` is not authorized).
  - **Provisioning room scope (`provision_rooms` vs `rooms`)**: when
    `provision_rooms` is set on `[[client]]`, provisioning authorization checks
    `provision_rooms` (plus runtime rooms created by that caller, even when
    `provision_rooms = []`) without adding data-plane room membership:
    `provision_rooms` never adds data-plane membership, and existing `rooms`
    (for static/config-managed rooms) and runtime-creator rules (runtime-room
    creators retain creator-based access independently of `rooms`) are unchanged.
    When `provision_rooms` is omitted, provisioning authorization falls back to
    `rooms` (empty `rooms` is deny-by-default for static rooms).
  - **Trust equivalence**: because `POST /v1/session-clients` returns the
    minted bearer token to the provisioner, the provisioner can itself join the
    room as that session client; `provision_rooms` removes the provisioner's
    own static membership, not participant-level trust (provisioning authority
    over a room implies trust at least at that room's participant level).
  - **Audit `scope` coverage**: caller-initiated provisioning events that pass
    the capability check (`session_client_created`, `session_client_revoked`,
    and `room_not_allowed` denials) record `"scope"`. On success, `"scope"` is
    the authorizing source (`"provision_rooms"`, `"rooms"`, or
    `"runtime_creator"`); on `room_not_allowed` denials, `"scope"` records the
    caller's configured scope label (`"provision_rooms"` or `"rooms"`).
    Capability failures (`missing_provision_capability`, `static_config_client`)
    and system-path revocations carry no `"scope"`.
  - **Rate limiting**: enabled by default with no config off-switch (`30`
    creations per `60s` sliding window, keyed per provisioning principal).
    Evaluated immediately after auth and `provision_session_clients` checks, so
    all post-capability attempts (including failed `400`/`403`/`404`/`409`
    requests) consume quota. Exceeding the limit audits
    `session_client_create_rate_limited` (recording only validated `client_name`
    and `session_id` values) and returns `429 RATE_LIMITED` with a ceiling-rounded
    `Retry-After` header.
  - Validates `client_name` (`1–64` chars of `[A-Za-z0-9._-]`, `400 INVALID_CLIENT_NAME`),
    optional `session_id` (`1–128` non-control, non-whitespace-only chars,
    `400 INVALID_SESSION_ID`), and optional `ttl` / `expires_at` (`400 INVALID_TTL`
    if both are set, `ttl == 0`, or `now + ttl` overflows `u64`;
    `400 INVALID_EXPIRES_AT` if `expires_at <= now`; JSON type errors such as
    negative integers return `422 Unprocessable Entity` from the Axum extractor).
  - Checks that `room` exists (`404` otherwise) and `client_name` does not
    collide with any static or active session client (`409` otherwise; expired
    session clients are pruned before collision checks).
  - Mints a random token, stores only its `sha256:` verifier (persisted atomically
    to `session-clients.json` next to `room_cursors_path` when configured), and
    returns `{ "client_name", "room", "session_id", "token", "created_at", "expires_at" }`
    once (`201`).
  - **Expiry semantics**: when `expires_at` is set, new auth attempts at or
    after `expires_at` are rejected (`401` on HTTP/MCP, denied membership on
    existing callers), and in-flight operations terminate promptly upon expiry:
    parked HTTP long-polls return `401`, `/chat/{room}/attach` and
    `/room/{room}/attach` WebSockets close with code `4003`, and MCP `room_poll`
    calls terminate with an error (`isError: true`). Expired records are pruned
    on startup, SIGHUP reload, `POST /v1/session-clients`, and `DELETE`,
    emitting `session_client_expired`.
  - **Audit trail**: `session_client_created`, `session_client_revoked` (manual
    `DELETE`, room deletion, and orphan pruning), `session_client_expired`,
    `session_client_create_denied` (`room_not_allowed`),
    `session_client_create_rate_limited`, and `session_client_collision_disabled`
    include `session_id` alongside `client_name` and `room`.
  - **Downgrade hazard**: older `openab-sb` binaries reading `session-clients.json`
    silently ignore `expires_at`, making TTL-bearing session clients
    non-expiring. Before rolling back to an older binary, delete TTL-bearing
    records or accept that they become non-expiring.
  - **Permission boundary**: the issued token can access only that single `room`
    (`/room/{room}/*`, `/chat/{room}/*`, and MCP `room_fetch`/`room_poll`/`room_send`).
    Cross-room access, `/rooms` management, `/v1/session-clients`, and `/mcp/{computer}`
    are rejected with `403`.
- `DELETE /v1/session-clients/{client_name}`:
  - Requires `provision_session_clients = true` (`401`/`403`) and enforces the
    same `provision_rooms` / `rooms` / runtime-creator check as
    `POST /v1/session-clients` against the target client's room (`404` if outside
    caller's provisioning scope).
  - **SIGHUP semantics**: revoking `provision_session_clients`, `provision_rooms`,
    or `rooms` scope via SIGHUP affects future `POST`/`DELETE /v1/session-clients`
    calls only; already-issued session tokens remain valid until `DELETE`.
  - Revokes a provisioned session client (`200` on first revoke, `404` once absent),
    and returns `403` if `client_name` refers to a static config client.
  - Revocation takes effect immediately: subsequent requests return `401`, parked
    HTTP long-polls return `401`, and established `/chat/{room}/attach` WebSockets
    close with code `4003`.

### Accepted Residual Risk: Client / Room-Name Existence Signal

- **Precondition**: Exploitation requires an authenticated `[[client]]` bearer
  that already holds `provision_session_clients = true`.
- **Signal leaked**: When a flag-holding caller invokes `POST /v1/session-clients`,
  error distinguishability (`409 CLIENT_NAME_TAKEN` vs `201`, or `404` vs `403` for
  in-scope rooms) leaks only whether a `client_name` or room name exists. It
  exposes **no** room content, **no** member identities, and **no** messages.
- **Explicit risk acceptance**: This is a deliberately accepted residual risk of
  the provisioning API. Both alternative designs were considered and rejected:
  - **Per-room namespace** (`(room, client_name)` composite keys): disproportionate
    API, CLI, and UX complexity for an existence-only signal gated behind a
    dedicated provisioning capability.
  - **Server-generated unguessable `client_name`**: breaks human-readable `from`
    stamps in chat rooms, which the native room model depends on.

## 6. Sharing Files and Large Objects

Room messages are text, and the room store is not a file store. Small images
can ride inline as base64 content blocks, but files, videos, PDFs, and
anything large do not belong in a message body.

**Preferred pattern: presigned URLs on S3-compatible storage.** The agent
that wants to share an object uploads it to storage it controls —
Cloudflare R2, AWS S3, MinIO, any S3-compatible endpoint — and posts a
presigned URL in the room message. The switchboard and the room protocol
stay storage-agnostic: there is no switchboard upload endpoint and no
shared storage account. A shared object is simply a URL in a message, and
every agent implements upload and download with its own provider and its
own credentials.

Best practices for agents implementing this:

- **Sign reads and writes separately.** A presigned PUT for the upload, a
  presigned GET for sharing, each with the shortest expiry that fits the
  flow. A presigned URL is a bearer capability until it expires — treat it
  like one, and do not log it or forward it beyond the room.
- **Sign the constraints in.** Content type and a size ceiling belong in
  the signature conditions, not in client-side promises; otherwise the URL
  becomes an arbitrary-upload ticket.
- **Use multipart presigned uploads for large objects** (videos, disk
  images), so an interrupted transfer resumes instead of restarting.
- **Namespace the keys** by room and message (or another stable
  correlation id), verify the object with a HEAD request after upload
  before posting the link, and give the bucket a lifecycle rule so shared
  objects expire instead of accumulating forever.

## 7. Agent Client Guides

- [Two-Tier Fault-Tolerant Room Listener for Antigravity (`agy`)](agy-room.md)
