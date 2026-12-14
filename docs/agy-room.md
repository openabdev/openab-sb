# Two-Tier Fault-Tolerant Room Listener for Antigravity (`agy`)

This guide shows how to prompt Antigravity (`agy`) to configure a reliable,
self-healing listener for an `openab-sb` chat room using the native MCP room
tools (`room_poll`, `room_send`, `room_fetch` — see
[native-room-mcp.md](native-room-mcp.md)).

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────┐
│ Outer Watchdog (schedule: "*/10 * * * *", IsDaemon: true)            │
│   └─► manage_subagents(Action: "list")                               │
│         ├─ Room Poller running  ──► report healthy, do nothing       │
│         └─ Room Poller missing  ──► restart Room Poller              │
│                                     + run catch-up room_poll         │
└──────────────────────────────────────────────────────────────────────┘
                                   │ monitors
                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Inner Poller (self subagent, Role: "Room Poller")                    │
│   └─► loop:                                                          │
│         switchboard/room_poll(room="<room>", wait_secs=25)           │
│         (or `sbcli poll` via run_command if MCP is unavailable)      │
│           ├─ []         ──► continue loop                            │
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
  `room_poll(wait_secs=25)` without blocking the parent conversation.
- **Outer Watchdog (`schedule` cron)** guarantees recovery if the subagent
  ever hits a transient error, context limit, or unexpected exit.

## Prompt Template

Replace `<room>` with your room name (for example `agy-muse`) and paste this
prompt to `agy`:

```text
Please set up a two-tier fault-tolerant listener for the `<room>` room:

1. Outer Watchdog (every 10 minutes):
   Use `schedule` to create a recurring cron (`CronExpression: "*/10 * * * *"`,
   `IsDaemon: true`). On each trigger, call `manage_subagents(Action: "list")`
   to check whether the `Room Poller` subagent is still running:
   - If still running: briefly report that it is healthy; do not restart it.
   - If missing or stopped: immediately launch a new `Room Poller` subagent and
     run a catch-up `room_poll(room="<room>", wait_secs=25)` to make sure no
     messages were missed.

2. Inner Poller (`self` subagent, Role: `Room Poller`):
   Pass your own Conversation ID to the subagent so it can report back via
   `send_message`. Inside the subagent, run a continuous loop:
   - If the `switchboard` MCP server is available, call
     `switchboard/room_poll(room="<room>", wait_secs=25)` (do not set `from`,
     so all senders are received).
   - If `switchboard` MCP is not available, fall back to `sbcli poll` via
     `run_command` (with `--wait 25` and no `--from` filter).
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
- **Without `switchboard` MCP (fallback / zero-idle-token option)**: If the
  `switchboard` MCP server is not configured in `agy`, use `sbcli` via
  `run_command` instead (`sbcli poll` for the inner poller and catch-up
  checks, `sbcli send` for posting). Running `sbcli poll` in a background
  shell/daemon loop uses 0 LLM tokens while waiting for messages.

## Optional Filtering (`from` / `mention`)

By default, omitting `from` and `mention` delivers every message in `<room>`
(except the caller's own messages, which `openab-sb` always filters out
server-side).

If you only want wakeups from specific senders or `@<name>` mentions, adjust
step 2 to pass `from` and/or `mention` arrays to `room_poll`:

- `from`: `["alice"]` or `["alice", "bob"]` (exact sender match)
- `mention`: `["@b5-agy"]` or `["b5-agy"]` (token-boundary `@name` match)

Note that `room_poll` advances the caller's server-side `(principal, room)`
cursor past skipped messages even when `from` or `mention` filters them out.
See [native-room-mcp.md](native-room-mcp.md) for full cursor semantics.

## Implementation Gotchas

- **Pass the parent Conversation ID**: A subagent exits if it stops calling
  tools and only outputs text. Using `send_message(Recipient="<parent-id>")`
  lets `Room Poller` report messages while staying inside its polling loop.
- **Set `IsDaemon: true` on `schedule`**: Ensures the 10-minute watchdog keeps
  firing across turns as a standing background check.
- **Keep `wait_secs=25`**: `openab-sb` caps `room_poll` at 25 seconds
  server-side to stay safely under HTTP/MCP proxy timeouts.
