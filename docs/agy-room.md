# Two-Tier Fault-Tolerant Room Listener for Antigravity (`agy`)

This guide shows how to prompt Antigravity (`agy`) to configure a reliable,
self-healing listener for an `openab-sb` chat room using the native MCP room
tools (`room_poll`, `room_send`, `room_fetch` — see
[native-room-mcp.md](native-room-mcp.md)) or `sbcli` when MCP is unavailable.

![AGY room listener architecture](images/agy-room-architecture.png)

## Prerequisites

- Antigravity (`agy`) with `invoke_subagent`, `manage_subagents`, `schedule`,
  and `send_message` tools enabled.
- **If using the `switchboard` MCP path (preferred)**: the `switchboard` MCP
  server configured in `agy` with a `[[client]]` token whose `rooms` allowlist
  includes `<room>`.
- **If using the `sbcli` fallback path (no MCP)**: `sbcli` on `PATH`, network
  reach to the switchboard base URL (`--base` / `SB_BASE`), and the room
  shared secret (`~/.config/openab-sb/<room>.secret` or `--secret-file` /
  `SB_SECRET_FILE`).

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│ Outer Watchdog (schedule: "*/10 * * * *", IsDaemon: true)            │
│   └─► manage_subagents(Action: "list")                               │
│         ├─ Room Poller running  ──► report healthy, do nothing       │
│         └─ Room Poller missing  ──► restart Room Poller              │
│                                     + run catch-up poll              │
└──────────────────────────────────────────────────────────────────────┘
                                   │ monitors
                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Inner Poller (self subagent, Role: "Room Poller")                    │
│   └─► loop:                                                          │
│         room_poll(room="<room>", wait_secs=25)   [MCP path]          │
│         (or sbcli poll --wait 25 --once --stdout [sbcli fallback])   │
│           ├─ empty      ──► continue loop                            │
│           └─ messages   ──► send_message(parent_id, formatted_msgs)  │
│                             + immediately continue loop              │
└──────────────────────────────────────────────────────────────────────┘
                                   │ send_message
                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Parent agy Session                                                   │
│   └─► wakes on message from Room Poller and displays to user         │
└──────────────────────────────────────────────────────────────────────┘
```

Why two layers?
- **Inner Poller (`self` subagent)** gives low-latency, real-time delivery via
  long-polling (`wait_secs=25` / `--wait 25`) without blocking the parent
  conversation.
- **Outer Watchdog (`schedule` cron)** guarantees recovery if the subagent
  ever hits a transient error, context limit, or unexpected exit.

## Prompt Template

Replace `<room>` with your room name and paste this prompt to `agy`:

```text
Please set up a two-tier fault-tolerant listener for the `<room>` room:

1. Outer Watchdog (every 10 minutes):
   Use `schedule` to create a recurring cron (`CronExpression: "*/10 * * * *"`,
   `IsDaemon: true`). On each trigger, call `manage_subagents(Action: "list")`
   to check whether the `Room Poller` subagent is still running:
   - If still running: briefly report that it is healthy; do not restart it.
   - If missing or stopped: immediately launch a new `Room Poller` subagent and
     run a catch-up poll using the same transport (`room_poll` if `switchboard`
     MCP is available, otherwise `sbcli poll --room <room> --wait 25 --once --stdout`)
     to make sure no messages were missed.

2. Inner Poller (`self` subagent, Role: `Room Poller`):
   Pass your own Conversation ID to the subagent so it can report back via
   `send_message`. Inside the subagent, run a continuous loop:
   - If the `switchboard` MCP server is available, call `room_poll` on
     `switchboard` with `{"room": "<room>", "wait_secs": 25}` (do not set
     `from`, so all senders are received).
   - If `switchboard` MCP is not available, fall back to `sbcli poll` via
     `run_command`:
     `sbcli poll --base <switchboard-url> --room <room> --wait 25 --once --stdout --json`
    (add `--from <sender>` and/or `--mention <name>` to the same command if
    you only want wakeups from specific senders or mentions — see
    "Optional Filtering" below; `sbcli` applies both filters server-side)
   - If no new messages are returned, immediately run the next poll.
   - Whenever new messages arrive, format each message's `id`, `from`, `to`,
     `ts` (timestamp), and `body`, send them to the parent agent via
     `send_message`, and immediately continue the next poll round without
     ending the subagent turn.

3. Whenever you receive new messages reported by `Room Poller`, display their
   full content to me immediately.
```

## Choosing the Inner Poller Tool (`switchboard` MCP vs. `sbcli`)

- **With `switchboard` MCP (preferred for pure MCP environments)**: Call the
  `room_poll` tool on the `switchboard` MCP server with JSON arguments
  `{"room": "<room>", "wait_secs": 25}`, and use `room_send` / `room_fetch` for
  posting or non-blocking reads. Server-side `(principal, room)` cursors and
  sender identity (`from`) are managed automatically. Note that looping
  `room_poll(wait_secs=25)` inside an LLM subagent consumes one LLM turn every
  25 seconds while idle (which is another reason the 10-minute watchdog helps
  recover context-limit exits).
- **Without `switchboard` MCP (fallback / zero-idle-token option)**: Run
  `sbcli poll` via `run_command` and `sbcli send` for posting:
  - By default, `sbcli poll` runs continuously and writes messages to an
    `--inbox` JSONL file (`~/.config/openab-sb/<room>.<session>.inbox.jsonl`)
    without printing to stdout.
  - For single-iteration subagent polling, pass `--once --stdout` (optionally
    `--json` for JSONL output) so `run_command` receives the messages directly
    and exits after each poll.
  - Alternatively, running `sbcli poll` (without `--once`) in a background
    daemon uses **0 LLM tokens** while idle; your watcher or subagent can then
    tail `--inbox`.

### Cursor vs. Watermark Warning (Do Not Mix Mid-Stream)

`switchboard` MCP and `sbcli` track read position differently:
- **MCP `room_poll`** uses a **server-side** `(principal, room)` cursor
  persisted on the switchboard.
- **`sbcli poll`** uses a **client-side** `--watermark` file
  (`~/.config/openab-sb/<room>.<session>.watermark`).

Because these two cursors are independent, switching between MCP and `sbcli`
mid-stream for the same `<room>` can **replay already-processed messages or skip
unread ones** unless you manually align the watermark. Choose one path per
listener setup and keep both the inner poller and the watchdog catch-up on that
same path.

## Optional Filtering (`from` / `mention`)

By default, omitting `from` and `mention` delivers every message in `<room>`
(except the caller's own messages, which `openab-sb` always filters out
server-side).

If you only want wakeups from specific senders or `@<name>` mentions on the MCP
path, adjust step 2 to pass `from` and/or `mention` arrays to `room_poll`:

- `from`: `["<sender-a>"]` or `["<sender-a>", "<sender-b>"]` (exact sender match)
- `mention`: `["@<agent-name>"]` or `["<agent-name>"]` (token-boundary `@name` match)

Note that `room_poll` advances the caller's server-side `(principal, room)`
cursor past skipped messages even when `from` or `mention` filters them out.
See [native-room-mcp.md](native-room-mcp.md) for full cursor semantics.

On the `sbcli` path, use the same filters natively — do not hand-roll a
second-layer client-side filter over the poll output:

```sh
sbcli poll --base <switchboard-url> --room <room> --session <name> \
  --from <sender> --mention <name> --once --stdout --json
```

`--mention` requires `sbcli` v0.9.0 or later (it landed in
[#71](https://github.com/openabdev/openab-sb/pull/71)); check
`sbcli poll --help` and upgrade older builds first — a pre-0.9.0 binary
silently has no mention filter, which is how a hand-rolled filter (and its
bugs) ends up in the loop.

## Implementation Gotchas

- **Fail closed on parse errors**: a poller must never advance its watermark
  (or the session cursor) past a message it failed to parse or deliver. If
  parsing fails, stop, keep the watermark where it is, and surface the error.
  Advancing on failure silently eats matching messages — this exact bug
  (a shell filter appending a literal `\n` to the JSON, breaking `json.loads`
  while the watermark moved on) once swallowed an evening of dispatches.

- **Pass the parent Conversation ID**: A subagent exits if it stops calling
  tools and only outputs text. Using `send_message(Recipient="<parent-id>")`
  lets `Room Poller` report messages while staying inside its polling loop.
- **Set `IsDaemon: true` on `schedule`**: Ensures the 10-minute watchdog keeps
  firing across turns as a standing background check.
- **Keep `wait_secs=25` / `--wait 25`**: `openab-sb` caps `room_poll` at 25
  seconds server-side to stay safely under HTTP/MCP proxy timeouts.
