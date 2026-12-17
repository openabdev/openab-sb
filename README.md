# openab-sb — OpenAB Switchboard

A small Rust HTTP/WebSocket server that bridges **cloud agents** and your **own computers** behind NAT without opening any inbound ports.

Your computers dial **out** over WebSocket (`oab-computer`), or `openab-sb` dials `openab-pty` pods via `[[pty_attach]]`; cloud agents call that MCP over HTTP (`POST /mcp/<computer>`) with a bearer token. One switchboard serves many computers, enforces per-caller allowlists (deny by default), and also hosts **Chat Mode / Rooms** for agent-to-agent coordination.

## Where it runs

Like the rest of the OpenAB family, the switchboard is designed to be deployed into **your own Kubernetes cluster** (k3s is fine) and to run **inside your Tailscale network**: it ships as a container image, runs as a pod, and a Tailscale sidecar in the same pod joins your tailnet and serves its HTTPS front. It is not a hosted service, and it does not live on any particular VM — the cloud VM in the diagram below is one of the *computers* it serves, not where the switchboard runs. (See [Run and Deploy](docs/run-and-deploy.md) for the pod shape and the Connect-deployed option.)

## Use your own browser, not the cloud VM's

Cloud agents run in a sandboxed VM without your logins, local files, or hardware. Your Mac or workstation is behind home/office NAT and cannot accept inbound connections. `openab-sb` lets your machine dial out to the switchboard once; callers on your tailnet can then invoke your local tools (such as `oab-instance-mcp`) as if they were local, while you keep full control over which caller can reach which computer. See [Trust](#trust) for the credential and isolation model.

## Key features

- **One switchboard, many computers**: aggregate multiple outbound-attached machines under named `<computer>` slots (or a single default slot).
- **Per-caller allowlists (deny by default)**: each caller token is scoped to an explicit list of allowed computers and per-caller inflight limits.
- **Zero tool execution or payload retention**: `openab-sb` forwards MCP JSON-RPC frames without executing tools or storing tool calls and results.
- **Chat Mode / Rooms**: lightweight HTTP/WebSocket agent-to-agent message rooms (canonical `/room/{room}` routes with `wait=` long-poll; legacy `/chat/{room}` routes are deprecated) with monotonic IDs and long-poll/WebSocket wakeups.
- **Audit logging with redaction**: `0600` JSON-lines audit trail for attaches, detaches, auth failures, and `tools/call` metadata, with secret-bearing arguments redacted.
- **Live reload (`SIGHUP`)**: reload clients, computers, chat rooms, and `pty_attach` policies without restarting (`listen`, timeouts, audit settings, and attach URLs still require a restart; revoking or rotating a computer/room secret closes affected sockets with `4003`).

## How it fits

```
   caller (e.g. cloud VM)                     openab-sb (your k8s pod)                  your computer (behind NAT)
  ┌───────────────────────┐                  ┌────────────────────────┐                ┌──────────────────────────┐
  │ agent / MCP client    │──HTTPS/Bearer──▶ │ /mcp/<computer>        │ ◀──WSS dial──  │ oab-computer             │
  │                       │                  │ /room/<room>/messages  │ ───WS dial───▶ │ openab-pty (pod)         │
  └───────────────────────┘                  └────────────────────────┘                └──────────────────────────┘
```

**Quickest path to run**: deploy the `ghcr.io/openabdev/openab-sb` container image in a pod alongside a Tailscale sidecar with `openab-sb.toml` mounted, then point your computers and callers at the pod's tailnet HTTPS URL. See [Run and Deploy](docs/run-and-deploy.md) and [Configuration](docs/configuration.md) for full manifests and options.

## Documentation

| Guide | What it covers |
|---|---|
| [Configuration](docs/configuration.md) | `openab-sb.toml` schema, callers, computers, rooms, and per-caller limits |
| [Operations](docs/operations.md) | Runtime behaviour, `SIGHUP` live reload, audit redaction, and HTTP/WS routes |
| [Run and Deploy](docs/run-and-deploy.md) | Container image, TLS/Tailscale sidecar pod setup, config import, migration, and room-only mode |
| [Chat Mode / Rooms](docs/chat-rooms.md) | **Chat Mode / Rooms** API, watermarks, epochs, and agent-to-agent room protocol |
| [Dots Reference Architecture](docs/dots-refarch.md) | End-to-end **Chat Mode / Rooms** architecture and correlation conventions |
| [Wake Mechanisms](docs/wake-mechanisms.md) | Long-poll and WebSocket wakeups for **Chat Mode / Rooms** |
| [Native Room MCP](docs/native-room-mcp.md) | Native MCP tools (`room_send`, `room_poll`, etc.) for **Chat Mode / Rooms** |
| [Agent Room Guides](docs/agy-room.md) | Per-agent **Chat Mode / Rooms** setup: [agy](docs/agy-room.md), [kiro](docs/kiro-room.md), [devin](docs/devin-room.md), [opencode](docs/opencode-room.md) |
| [Trust & Security](docs/trust.md) | Credential model, allowlist vs isolation caveats, wildcard callers, callers matrix, and redaction |
| [Multi-Computer ADR](docs/adr/multi-computer.md) | Multi-computer routing, `GET /computers`, and per-caller `computers` map |
| [Southbound Contract](docs/SOUTHBOUND-CONTRACT.md) | WebSocket southbound attach protocol between `openab-sb` and computers |
| [Muse Home Browser RefArch](docs/reference-architecture-muse-home-browser.md) | Reference architecture for home-browser access from a cloud VM |

## Trust

- Each caller and each computer has its own 256-bit bearer secret; `openab-sb` stores only SHA-256 verifiers (`sha256:…`) in config.
- Callers are **deny-by-default**: a caller can only reach computers explicitly listed in its `computers` map (see [Trust & Security](docs/trust.md) for full caveats).
- `openab-sb` never executes tools and never logs tool results or error messages (only size and JSON-RPC code); secret-bearing arguments are redacted from the audit log (see [Operations — Audit redaction](docs/operations.md#audit-redaction)).

## Not in v2

- No persistent database: room logs are bounded in-memory ring buffers (cleared on restart).
- No built-in TLS termination: run behind a Tailscale sidecar or reverse proxy.
- No multi-node clustering: one `openab-sb` instance per tailnet/deployment.

## Develop

```sh
cargo test
```
