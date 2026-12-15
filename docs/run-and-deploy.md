# Run and Deploy

There are three ways to run it: a release binary on a host, a build from source, or the
[container image](#container-image) in a pod ([sidecar setup](#run-in-a-pod-behind-a-tailscale-sidecar)).
Releases ship static Linux binaries (amd64, arm64) and macOS arm64 binaries for both `openab-sb` and `sbcli`:

```bash
V=0.8.0; A=linux-amd64   # or linux-arm64, darwin-arm64
curl -fsSLO https://github.com/openabdev/openab-sb/releases/download/v$V/openab-sb-$V-$A.tar.gz
curl -fsSLO https://github.com/openabdev/openab-sb/releases/download/v$V/sbcli-$V-$A.tar.gz
curl -fsSLO https://github.com/openabdev/openab-sb/releases/download/v$V/SHA256SUMS
grep "$A" SHA256SUMS | shasum -a 256 -c -
tar xzf openab-sb-$V-$A.tar.gz
tar xzf sbcli-$V-$A.tar.gz
```

Or build from source:

```bash
cargo build --release
./target/release/openab-sb gen-secret            # once per computer, once per client
cp openab-sb.toml.example openab-sb.toml        # paste the verifiers
./target/release/openab-sb check -c openab-sb.toml
./target/release/openab-sb serve -c openab-sb.toml
```

Adding a computer later is an operator action — generate a pair, add the verifier, `SIGHUP`.
There is no self-registration.

### Container image

Each `v*` tag publishes a multi-arch (amd64, arm64) image to GHCR, from the same static binaries as
the release tarballs (`.github/workflows/release.yml`, job `image`). The image job runs only after
the GitHub Release for the tag has been created. A stable tag (no prerelease suffix) also moves
`:latest`. A prerelease tag does not.

```bash
docker pull ghcr.io/openabdev/openab-sb:0.5.0     # also :0.5 and :latest
```

The tags are the full version (`0.5.0`) and `major.minor` (`0.5`). v0.3.0 is the first release that
publishes the image automatically on a `v*` tag; earlier releases have no image. The GHCR package is
public, so `docker pull` and an unauthenticated image pull in a cluster work without credentials.
(A new GHCR package starts private, and the release notes ask the maintainer to set it to Public once.)

The image is `debian:bookworm-slim` with the release's static `openab-sb` binary, `curl` and
`ca-certificates`. It runs as the non-root user `openab-sb` (UID and GID 10001), and its entrypoint is
`openab-sb serve -c /etc/openab-sb/openab-sb.toml`. The config is not baked in: mount it at that
path. For a pod, keep `listen = "127.0.0.1:8790"` (the default, `src/config.rs`) so only the
sidecar reaches it, and put `audit_path` (optional) under `/var/lib/openab-sb`, the directory the
image creates and chowns to the runtime user (`Dockerfile`), so the non-root process can write it.

### TLS in front

The switchboard binds loopback and refuses anything else unless you set
`allow_insecure_bind = true`. Put TLS in front of it:

- **The computers can reach your tailnet:** `tailscale serve --bg https / http://127.0.0.1:8790`.
  Connect and every computer use `https://<host>.<tailnet>.ts.net`.
- **A computer can only reach the public internet:** expose it through a tunnel such as
  `cloudflared`. The bearer tokens are then the only gate, so keep them long (the generated
  ones are 256-bit) and rotate them with `SIGHUP`.

**A computer attach needs `wss://`.** OpenAB Computer (the Mac agent in
[openabdev/instance-mcp](https://github.com/openabdev/instance-mcp)) dials `/vm/attach` in
switchboard mode and, in its `Switchboard.swift`, refuses a `ws://` URL to any host that is not
loopback ("ws:// is only allowed to loopback; use wss://"). A plain `http://<ip>:8790` front is
therefore not enough for a Mac: the switchboard needs an HTTPS front. (The refusal is in that
project, not in this repository;
the contract page says the same in general terms: never send the secret over plain `ws://` across a
network you do not control, see [`docs/SOUTHBOUND-CONTRACT.md`](docs/SOUTHBOUND-CONTRACT.md).) The
switchboard's own `[[pty_attach]]` dialer has a comparable rule: `ws://` to a non-loopback host is
refused unless `allow_insecure_transport = true` is set on that block.

### Run in a pod behind a Tailscale sidecar

The image is meant for a pod with two containers. The switchboard listens on pod loopback only. A
Tailscale sidecar joins the tailnet and serves the HTTPS front itself. Callers outside the pod
reach the switchboard only through the sidecar. Containers in a pod share one network namespace, so
any other container in the same pod can also reach `127.0.0.1:8790`.

```mermaid
flowchart LR
    clients["Callers and computers<br/>on the tailnet"] -- "HTTPS 443" --> ts
    subgraph pod["Pod"]
        ts["tailscale sidecar<br/>userspace mode<br/>serves the HTTPS front"]
        sb["openab-sb container<br/>listen 127.0.0.1:8790"]
        ts -- "proxy to loopback" --> sb
    end
    clients -. "plain HTTP 8790, userspace forward" .-> ts
    cfg[("config mounted at<br/>/etc/openab-sb")] -.-> sb
```

- **Loopback bind.** `listen = "127.0.0.1:8790"` keeps the switchboard off the pod IP. Containers in
  one pod share a network namespace, so the sidecar reaches it at `127.0.0.1:8790` and nothing
  outside the pod can, except through the sidecar.
- **Userspace sidecar.** Run the Tailscale container in userspace networking mode
  (`TS_USERSPACE=true`), which needs no `/dev/net/tun` and no added capabilities, so the pod can
  run non-root with all capabilities dropped. The image's UID `10001` is numeric so that
  `runAsNonRoot` can be verified by the kubelet. A userspace sidecar also forwards inbound tailnet
  TCP on any port to the same port on pod loopback, so tailnet peers can reach
  `http://<pod tailnet IP>:8790` directly (plain HTTP inside WireGuard), beside the HTTPS front.
  Callers could use that. A Mac computer cannot, because it needs `wss://`. Use the HTTPS front for
  everything. (This forwarding is behavior of Tailscale's userspace mode, not of this repository.)
- **HTTPS from the sidecar.** Give the sidecar a serve config (`TS_SERVE_CONFIG`, a file in
  Tailscale's serve-config JSON format) that terminates HTTPS on 443 and proxies `/` to
  `http://127.0.0.1:8790`. Tailscale substitutes `${TS_CERT_DOMAIN}` with the node's full MagicDNS name
  (`<name>.<tailnet>.ts.net`). To keep the front tailnet-only, do not enable Funnel for it (a
  serve config can state `"AllowFunnel": { "${TS_CERT_DOMAIN}:443": false }`):

  ```json
  {
    "TCP": { "443": { "HTTPS": true } },
    "AllowFunnel": { "${TS_CERT_DOMAIN}:443": false },
    "Web": {
      "${TS_CERT_DOMAIN}:443": {
        "Handlers": { "/": { "Proxy": "http://127.0.0.1:8790" } }
      }
    }
  }
  ```

  The tailnet needs HTTPS certificates enabled. The front is then
  `https://<name>.<tailnet>.ts.net`, and computers attach to
  `wss://<name>.<tailnet>.ts.net/vm/attach`. Use the Tailscale documentation for the sidecar's
  environment variables; this repository only ships the switchboard image.
- **Probes.** Kubernetes httpGet probes target the pod IP, which the loopback listener does not
  serve. The image includes `curl`, so use an exec probe that runs inside the container against
  the loopback listener, for both liveness and readiness:

  ```yaml
  livenessProbe:
    exec:
      command: ["curl", "-fsS", "--max-time", "2", "http://127.0.0.1:8790/healthz"]
  readinessProbe:
    exec:
      command: ["curl", "-fsS", "--max-time", "2", "http://127.0.0.1:8790/healthz"]
  ```

  `/healthz` is 200 whenever the process runs and never depends on a computer. Do **not** use
  `/readyz` as the pod's probe: it answers `503` with the body `vm offline` until a computer has
  attached and finished the MCP handshake, so a pod probed on it would stay not ready for as long
  as no computer is attached. `/readyz` and `/readyz/<computer>` are for monitoring.
- **Deployed by OpenAB Connect.** OpenAB Connect (the Mac app) can deploy this image to a k3s or
  Kubernetes cluster in this shape, with a Tailscale sidecar. The HTTPS front is an option of the
  Connect deploy (it is not implied by deploying the pod), and Connect can import an existing config
  (below). Connect is not part of this repository; see its own documentation for what it renders.

#### Request and attach path

```mermaid
sequenceDiagram
    participant C as Client
    participant F as HTTPS front
    participant S as openab-sb
    participant M as Mac computer
    Note over C,M: No computer attached yet
    C->>F: GET /readyz/mac-1 with a client token
    F->>S: forwarded to 127.0.0.1:8790
    S-->>F: 503 vm offline
    F-->>C: 503 vm offline
    C->>F: POST /mcp/mac-1 tools/call
    F->>S: forwarded
    S-->>F: tool result with isError, the VM is not connected
    F-->>C: tool result with isError
    M->>F: dial wss /vm/attach over WSS with its secret
    F->>S: WebSocket upgrade
    S->>M: initialize
    M-->>S: initialize result
    S->>M: notifications/initialized
    Note over S,M: The computer is now ready
    C->>F: GET /readyz/mac-1
    F->>S: forwarded
    S-->>F: 200 ok
    F-->>C: 200 ok
    C->>F: POST /mcp/mac-1 tools/call
    F->>S: forwarded
    S->>M: tools/call over the same socket
    M-->>S: result
    S-->>F: result
    F-->>C: result
```

The unauthenticated `GET /readyz` behaves the same way but names nothing: 200 `ok` once any
computer is ready, otherwise `503` `vm offline`.

### Import an existing config

The config holds only `sha256:` verifiers, never secrets, so an existing `openab-sb.toml` from a
hand-installed switchboard can be mounted in the pod as it is, and every computer and client keeps
its secret and token. Change only what the container shape needs, then validate it:

1. Set `listen = "127.0.0.1:8790"`. Remove `allow_insecure_bind` if the old install set it (it is
   only needed for a non-loopback `listen`).
2. If the config sets `audit_path`, point it at a file under `/var/lib/openab-sb`, which the image
   owns, so the non-root user can write it.
3. A `[[pty_attach]]` block keeps working only if its `secret_file` exists inside the pod. Mount
   that file, or leave such blocks out.
4. Run `openab-sb check -c /etc/openab-sb/openab-sb.toml` in the pod (or the same binary anywhere
   against the same file). It applies every rule in [Config](configuration.md).

OpenAB Connect's "Use an existing config…" option imports a config file you pick. It rewrites only
`listen` and `audit_path`, and refuses a file that contains `allow_insecure_*` settings or
`[[pty_attach]]` blocks rather than removing them (behavior of Connect, not of this repository).

### Migrating from a hand-installed switchboard

Run the new pod beside the old install, move the computers and then the clients, and keep the old
install as the rollback until the new one has been stable. The old and new switchboards can start
from the same config because it holds only verifiers. Do that only for a config without
`[[pty_attach]]` blocks: two switchboards dialling the same pod session would contend, so disable
those blocks on the standby copy until cutover. A computer is attached to whichever switchboard its
URL names, so moving a computer is a change of its configured URL.

```mermaid
flowchart TD
    old["Old install<br/>host service and its HTTPS front"]
    new["Connect-deployed switchboard pod<br/>https://#lt;name#gt;.#lt;tailnet#gt;.ts.net"]
    s1["Step 1: Deploy the pod beside the old install<br/>with the imported config"]
    s2["Step 2: Check the new front<br/>healthz is 200, readyz is 503 vm offline"]
    s3["Step 3: Repoint each computer to the new wss URL<br/>and restart its agent"]
    s4["Step 4: Repoint each client to the new https URL"]
    s5["Step 5: Verify readyz 200 and one real call per client"]
    s6["Step 6: Keep the old install stopped but installed<br/>until the new one is stable"]
    s7["Step 7: Remove the old install and its serve entry"]
    old --> s1 --> s2 --> s3 --> s4 --> s5 --> s6 --> s7
    s1 -.-> new
    s5 -. "problem: point URLs back" .-> old
```

Practical notes, each following from the design above:

- The computer needs a configuration change of its attach URL, which must be `wss://`
  (see [TLS in front](#tls-in-front)). Clients only change the base URL of their `/mcp/<computer>`.
- While the new pod is up and no computer has moved, its `/readyz/<computer>` is `503`, and a client
  that already points at it sees "the VM is not connected" rather than "unreachable".
- A computer dials the one URL it is configured with. After it moves, the old switchboard's
  `/readyz/<computer>` becomes `503` `vm offline`. That is expected.
- Rolling back is changing the same URLs back, restarting the computer's agent, and starting the
  old install again if you stopped it. Nothing on the new pod needs to change.


## Room-only mode

If you only need agent-to-agent messaging, `openab-sb` can run in **room-only mode**: no `[[computer]]` and no relay are needed. A minimal runnable config (also provided as [openab-sb.rooms.toml.example](openab-sb.rooms.toml.example)) needs one `[[chat_room]]` and at least one caller — normally one room-only `[[client]]` (`[[pty_attach]]` also satisfies validation); `listen` may be omitted and defaults to `127.0.0.1:8790`:

```toml
listen = "127.0.0.1:8790"

[[chat_room]]
name = "ops"
secret_sha256 = "sha256:…"

[[client]]
name = "agent"
token_sha256 = "sha256:…"
rooms = ["ops"]
```

Generate verifiers with `openab-sb gen-secret`, then validate and start with `openab-sb check -c openab-sb.rooms.toml` and `openab-sb serve -c openab-sb.rooms.toml` (startup logs `mode: room-only (0 computers, 1 room)`). Rooms can be accessed through three paths:

- **HTTP**: `GET` and `POST /room/<room>/messages` (and deprecated aliases `GET /chat/<room>/fetch` and `POST /chat/<room>/send`) with `Authorization: Bearer <room-secret>`
- **`sbcli`**: the bundled CLI (`sbcli send`, `sbcli fetch`, `sbcli poll`)
- **`/mcp`**: native MCP room tools (`room_send`, `room_fetch`, `room_poll`) on `POST /mcp` with `Authorization: Bearer <client-token>`

In a room-only deployment, on HTTP/`sbcli` the room secret is the service boundary (whoever holds it can read and post) and `from` is self-asserted; on `/mcp` the `[[client]]` token and its `rooms` allowlist are the boundary, and `room_send` stamps `from` from the authenticated client name; on all paths, sender filters are delivery selection rather than authorization.

To grant a `[[client]]` permission to mint and revoke session clients for static rooms without granting static data-plane room membership (`rooms`), set `provision_session_clients = true` together with `provision_rooms = ["ops"]` (and leave `rooms = []`). `provision_rooms` never adds data-plane membership; existing `rooms` (for static rooms) and runtime-creator rules (runtime-room creators retain creator-based access and provisioning authority independently of `rooms` / `provision_rooms`, including when `provision_rooms = []`) are unchanged, and when `provision_rooms` is omitted, provisioning authorization falls back to `rooms`. Note that because `POST /v1/session-clients` returns the minted bearer token to the provisioner, the provisioner can itself join the room as that session client: provisioning authority over a room implies trust at least at that room's participant level.

