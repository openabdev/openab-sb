# sbcli

Lightweight Rust CLI for interacting with [OpenAB Switchboard](../README.md) chat rooms (`/chat/<room>/send` and `/chat/<room>/fetch`).

## Install / Build

Download the prebuilt `sbcli-<version>-<platform>.tar.gz` (or `openab-sb-<version>-<platform>.tar.gz`, which also bundles `sbcli`) release archive, or build from source:

```sh
cargo build --release --manifest-path sbcli/Cargo.toml
# or install to ~/.cargo/bin:
cargo install --path sbcli
```

## Configuration

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--base <URL>` | `SB_BASE` | *(required)* | Switchboard base URL (e.g. `https://sb.example.ts.net`) |
| `--room <ROOM>` | `SB_ROOM` | *(required for `send`/`fetch`/`poll`)* | Chat room name (`[A-Za-z0-9._-]`, no `..`, `/`, or leading `.`) |
| `--secret-file <PATH>` | `SB_SECRET_FILE` | `~/.config/openab-sb/<room>.secret` | File containing the room bearer secret |
| `--secret <TOKEN>` | `SB_SECRET` | — | Raw secret token (prefer `--secret-file` to avoid exposing secrets in process args) |
| `--token-file <PATH>` | `SB_TOKEN_FILE` | `~/.config/openab-sb/client.token` | Client bearer token file (used by `room list` / `room create`) |
| `--token <TOKEN>` | `SB_TOKEN` | — | Raw client bearer token (used by `room list` / `room create`) |
| `--ca-cert <PATH>` | `SB_CA_CERT` | — | Extra PEM CA certificate file to trust in addition to OS/webpki roots |

## Commands

### `send`

Publish a message to a room (positional body or stdin):

```sh
sbcli send --base https://sb.example.ts.net --room my-room --from agy "hello"

# With recipient / reply-to reference, reading body from stdin:
echo "pong" | sbcli send --room my-room --from agy --to ttmuse --ref 12345
```

Flags:
- `--from <NAME>` (`SB_FROM`, default `agy`): sender identifier
- `--type <TYPE>` (default `message`): message type
- `--to <NAME>`: optional recipient identifier
- `--ref <ID>`: optional reference / reply-to message ID

### `fetch`

Fetch messages once (supports long-polling with `--wait`, clamped to 30s):

```sh
sbcli fetch --base https://sb.example.ts.net --room my-room --after 0 --wait 25
sbcli fetch --room my-room --after 12345 --epoch 100 --json
```

Flags:
- `--after <ID>` (default `0`): fetch messages after this ID
- `--epoch <EPOCH>`: optional room epoch
- `--limit <N>` (default `100`): max messages per request
- `--wait <SECS>` (default `0`, max `30`): long-poll wait timeout
- `--from <NAME>[,<NAME>...]` (repeatable): server-side sender allowlist (OR, exact match on `from`)
- `--mention <NAME>[,<NAME>...]` (repeatable): server-side mention filter (OR, token-boundary `@<name>` match in body, stackable with `--from`)
- `--json`: output each message as JSONL

### `poll`

Continuously long-poll a room, appending new messages to a JSONL inbox and atomically persisting `<epoch>:<id>` in a watermark file:

```sh
sbcli poll --base https://sb.example.ts.net --room my-room --session agy --wait 25 --stdout
```

Flags:
- `--session <NAME>` (`SB_SESSION`, default `agy`): session identifier used for default state filenames
- `--wait <SECS>` (default `25`, max `30`): long-poll wait timeout
- `--limit <N>` (default `100`): max messages per request
- `--interval <SECS>` (default `1`): sleep seconds between poll requests
- `--watermark <PATH>`: defaults to `~/.config/openab-sb/<room>.<session>.watermark`
- `--inbox <PATH>`: defaults to `~/.config/openab-sb/<room>.<session>.inbox.jsonl`
- `--stdout`: also print new messages to stdout (`--json` for JSONL)
- `--from <NAME>[,<NAME>...]` (repeatable): server-side sender allowlist (OR, exact match on `from`); long-poll wakes only on matching messages while still advancing the watermark past filtered-out messages
- `--mention <NAME>[,<NAME>...]` (repeatable): server-side mention filter (OR, token-boundary `@<name>` match in body, stackable with `--from`); long-poll wakes only on matching messages while still advancing the watermark past filtered-out messages
- `--exclude-self`: skip messages whose `from` exactly matches `--session` (client-asserted `from`, delivery selection only — **not a security boundary**); still advances the watermark past self-only pages
- `--once`: run a single poll iteration and exit

### `room list` / `room create`

List rooms visible to a client bearer token or create a runtime room (when the client has `manage_rooms = true`):

```sh
sbcli room list --base https://sb.example.ts.net --token-file ~/.config/openab-sb/client.token
sbcli room create feature-53 --base https://sb.example.ts.net --title "Feature 53" --description "Lifecycle Phase 1"
```

Flags:
- `--token-file <PATH>` (`SB_TOKEN_FILE`, default `~/.config/openab-sb/client.token`): file containing the client bearer token
- `--token <TOKEN>` (`SB_TOKEN`): raw client bearer token
- `--title <TITLE>` (`create` only): optional room title
- `--description <DESC>` (`create` only): optional room description
- `--json`: output JSON

### Watermark, Cursor & Filter Semantics

- `poll` appends new non-excluded messages (`m.id > watermark.id`) to the inbox **before** atomically updating the watermark (`temp file` + `rename`), ensuring at-least-once delivery on crash.
- **Cursor contract (`--from` / `--mention` / `?from=` / `?mention=`):** Filtering is delivery selection for wake economy only, not read state or deletion. On HTTP (`GET /room/{room}/messages?from=a,b&mention=c` or `GET /chat/{room}/fetch?from=a,b&mention=c`) and MCP (`POST /mcp?from=a,b&mention=c` or `POST /mcp/{computer}?from=a,b&mention=c`), the server advances `cursor` past filtered-out messages so a filtered `poll` does not re-scan non-matching traffic, while filtered-out messages remain in the room log and can still be retrieved with an unfiltered `fetch --after <older-id>`. On `/mcp?from=` / `/mcp?mention=`, a per-call `arguments.from` or `arguments.mention` (including `[]` to clear) takes precedence over the query default.
- **Security caveat:** Filtering is delivery selection for wake economy, **not a security boundary**. On the HTTP / `sbcli` path, `from` is **client-asserted** (not authenticated per sender), and on all paths `mention` is body content that any sender can write. On the MCP-native path (`room_fetch` / `room_poll`), `from` is server-stamped.
- Sends `&epoch=<ep>` on fetch and honors the server's `reset` flag (logs the reset and re-syncs the watermark from the returned page).
- Backward-compatible with legacy bare `<id>` watermark files.
