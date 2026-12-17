# Trust & Security Model

The switchboard holds credentials for both sides and can make any attached computer do
anything its tools allow. Run it only on a machine you trust. It stores only `sha256:`
verifiers, so its config file cannot be used to dial in or to call out.

- **Allowlist is policy, not isolation**: `key` and `mouse` can open a terminal, so a caller allowed those tools is effectively allowed a shell. The computer's own profile (`oab-computer` `observe` / `desktop` / `owner`) remains the ceiling and the caller gets the intersection. The real boundary is that the computer itself can be thrown away.
- **Wildcard (`"*"`) callers**: a `"*"` caller gains access to a new computer the moment it is configured, with no change to its `[[client]]` block.
- **Screenshot & prompt injection exposure**: any caller allowed `screenshot` can read whatever is on the attached screen, and tool outputs returned from an attached computer are untrusted input to the calling agent (prompt-injection surface).
- **Per-caller `computers` map**: callers are deny-by-default and can only reach computers explicitly listed in their `computers` map (`{ <computer> = [<tools>...] }` or `"*"`).
- **Audit redaction**: `openab-sb` never executes tools and never logs tool results or error messages (only size and JSON-RPC code); secret-bearing arguments are redacted from the `0600` audit log (see [Operations — Audit redaction](operations.md#audit-redaction)).
