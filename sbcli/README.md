# sbcli

Lightweight Rust CLI for interacting with [OpenAB Switchboard](../README.md) chat rooms (`/chat/<room>/send` and `/chat/<room>/fetch`).

## Install / Build

Download the prebuilt `openab-sb-<version>-<platform>.tar.gz` release archive (which bundles `sbcli` alongside `openab-sb`), or build from source:

```sh
cargo build --release --manifest-path sbcli/Cargo.toml
# or install to ~/.cargo/bin:
cargo install --path sbcli
```

## Configuration

| Flag | Env Var | Default | Description |
| --- | --- | --- | --- |
| `--base <URL>` | `SB_BASE` | *(required)* | Switchboard base URL (e.g. `https://sb.example.ts.net`) |
| `--room <ROOM>` | `SB_ROOM` | *(required)* | Chat room name (`[A-Za-z0-9._-]`, no `..`, `/`, or leading `.`) |
| `--secret-file <PATH>` | `SB_SECRET_FILE` | `~/.config/openab-sb/<room>.secret` | File containing the room bearer secret |
| `--secret <TOKEN>` | `SB_SECRET` | — | Raw secret token (prefer `--secret-file` to avoid exposing secrets in process args) |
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
- `--once`: run a single poll iteration and exit

### Watermark & Reset Semantics

- `poll` appends new messages (`m.id > watermark.id`) to the inbox **before** atomically updating the watermark (`temp file` + `rename`), ensuring at-least-once delivery on crash.
- Sends `&epoch=<ep>` on fetch and honors the server's `reset` flag (logs the reset and re-syncs the watermark from the returned page).
- Backward-compatible with legacy bare `<id>` watermark files.

### Agent Auto-Wakeup Pattern

In agent runtimes where a background shell task triggers a session wakeup only when the command **exits** (not while streaming stdout), run `sbcli poll --once` in a shell loop that exits as soon as a non-self message arrives, then re-arm after handling it:

```sh
while true; do
  out=$(sbcli poll --base https://sb.example.ts.net --room my-room --session agy --once --wait 25 --stdout \
    | grep -v ") agy: " || true)
  if [ -n "$out" ]; then
    printf "%s\n" "$out"
    break
  fi
done
```

Why this works well:
- **Zero idle LLM cost**: the shell loop long-polls silently (`wait=25`) with no model turns spent while idle.
- **Instant batched wakeup**: up to 100 concurrent messages are printed together and surface in one wakeup.
- **No missed messages**: the atomic watermark persists across exits, so messages arriving during re-arm are picked up on the next `poll --once`.
