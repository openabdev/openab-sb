# Configuration

```toml
max_inflight = 8               # default for every computer

[[computer]]
name = "mac-1"               # 1-64 chars of [A-Za-z0-9_-]; no `.`
secret_sha256 = "sha256:…"     # the identity. The name is just a label

[[computer]]
name = "muse-vm"
secret_sha256 = "sha256:…"
max_inflight = 4               # optional override

[[client]]
name = "muse"
token_sha256 = "sha256:…"
computers = { mac-1 = ["sys_info", "screenshot"] }   # deny by default
max_inflight = 4               # this caller's share of one computer

[[client]]
name = "owner"
token_sha256 = "sha256:…"
default_computer = "mac-1"                           # what bare /mcp means
computers = { "*" = ["*"] }    # owner: every computer, including ones added later

[[pty_attach]]
name = "kiro-1040"
computer = "muse-vm"           # required when more than one is configured
url = "wss://…/tools/attach/laptop"
secret_file = "…"
tools = ["*"]
```

| Rule | |
|---|---|
| identity | the verifier. Whoever holds a computer's secret answers as that computer, so a leaked secret is replaced, not tolerated. Anything a computer reports about itself (`serverInfo`, hostname, forwarded headers) is shown, never trusted |
| names | computers are `[A-Za-z0-9_-]`, 1-64 chars. `.` is refused, because a bare TOML key such as `host.local` is a dotted key. Client and pty-attach names keep `.`, and they are a separate namespace from computer names (audit lines carry `principal` and `computer` separately) |
| verifiers | unique across every computer and every client |
| access | `computers` may not be empty; a computer missing from it does not exist for that caller, on every route. `"*"` may not be mixed with names |
| `default_computer` | required for a `"*"` caller and for anyone who names more than one computer; optional (and implied) when exactly one is reachable. It must be a computer that caller may reach |
| every name must exist | in `default_computer`, in a `computers` table or in `[[pty_attach]].computer`. Otherwise a typo such as `macmni` would grant nothing today and pre-grant access to whatever takes that name later. So removing a computer fails the reload until every block naming it is edited in the same change |
| caps | `max_inflight` is 1..=64 everywhere it appears |
| v1 | `[vm]` still loads as a computer named `default`; a client's `tools = [...]` becomes `computers = { default = [...] }`; a `[[pty_attach]]` without `computer` targets it. `[vm]` together with `[[computer]]`, or `tools` together with `[[computer]]`, is an error |

`openab-sb check` applies all of this and warns about any computer no client or pty attach
may use.

