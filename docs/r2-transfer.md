# R2 Presigned PUT (`r2_presign_put`)

`openab-sb` exposes a single built-in MCP tool, **`r2_presign_put`**, that issues short-lived AWS SigV4 presigned **PUT** URLs for uploading objects to a Cloudflare R2 staging bucket (`muse-transfer` or equivalent). There is **no** new HTTP route and **no** GET/download tool or `r2_get_prefixes` schema field.

The signing, validation, credential custody, and rate-limiting core lives in the transport-agnostic module `src/r2.rs` so it can be migrated to Sentinel Gate later without changing its security invariants.

> **Low-Trust Staging Zone Warning**
>
> `muse-transfer` is strictly for **public or disposable files**. **DO NOT** upload sensitive files, PII, or credentials. Keeping blast radius small depends on this rule always holding: presigned URLs are bearer capabilities (usable and replayable until expiry), the bucket token is scoped to `Object Read & Write` on this single bucket, and audit logs prove only *who obtained issuance*, not *who actually used the URL*.

## Usage Summary

- **Method:** `PUT` only.
- **TTL:** Default `300` seconds, hard ceiling `900` seconds. Values `< 1` or `> max_ttl_secs` (or `> 900`) are **rejected**, never silently clamped.
- **`content_length`:** **Required** integer (`1..=max_content_length_bytes`, default `104857600` = 100 MiB). Signed exactly into `SignedHeaders`.
- **`content_type`:** Optional validated MIME header; consecutive ASCII spaces are collapsed to a single space (matching SigV4 canonicalization), and the exact signed value is returned in both `content_type` and `headers["content-type"]`.
- **Rate / byte issuance caps:** `max_requests_per_minute` and `max_bytes_per_hour` are enforced in memory per `(principal, prefix)` (reset on restart; separate buckets apply per allowed prefix). `max_bytes_per_hour` is a cumulative **signed-issuance cap**, **not** a storage quota guarantee — issued URLs may go unused or be replayed/overwritten until expiry.
- **Server-generated unique object keys:** Callers provide `prefix` (must match their allowlist) and optional `filename` (sanitized basename without path separators or `..`). The server always generates:
  - With filename: `<prefix><YYYYMMDDTHHMMSSZ>-<16-hex-random>-<sanitized_filename>`
  - Without filename: `<prefix><YYYYMMDDTHHMMSSZ>-<16-hex-random>`
- **Arbitrary full object keys are never accepted.**
- **Retention (required):** The transfer bucket **must** configure an object lifecycle rule to delete **all objects after 1 day** (required hygiene for a low-trust transfer zone, not optional). Objects are strictly short-lived transfers and must not linger; uncollected files are automatically purged after 1 day.

### Tool Parameters

| Parameter | Required | Notes |
| --- | --- | --- |
| `prefix` | Yes | Ends with `/`, safe ASCII `[A-Za-z0-9._/-]`, no leading `/`, no `..` or `//`, must match caller's `r2_prefixes` |
| `content_length` | Yes | Exact upload byte count (`1..=max_content_length_bytes`), signed |
| `filename` | No | Sanitized basename appended after timestamp + random id |
| `content_type` | No | Validated MIME type, signed when present |
| `ttl_secs` | No | `1..=max_ttl_secs` (hard max `900`), default `300` |

## Configuration

```toml
[r2_transfer]
account_id = "<cloudflare-account-id>"
bucket = "muse-transfer"
credentials_file = "/var/run/secrets/r2-transfer/credentials.json"
default_ttl_secs = 300
max_ttl_secs = 900
max_content_length_bytes = 104857600
max_requests_per_minute = 30
max_bytes_per_hour = 1073741824

[[client]]
name = "uploader"
token_sha256 = "sha256:..."
r2_prefixes = ["inbox/uploader/"]
```

The credentials file is JSON with `access_key_id` and `secret_access_key`:

```json
{
  "access_key_id": "<r2-access-key-id>",
  "secret_access_key": "<r2-secret-access-key>"
}
```

## Authorization Policy

1. **Deny by default:** `[[client]]` entries without non-empty `r2_prefixes` neither see `r2_presign_put` in `tools/list` nor can invoke it via `tools/call`.
2. **Session clients always denied:** Dynamically provisioned session-scoped callers (`is_session_client() == true`) never see `r2_presign_put` and are always refused.
3. **SIGHUP hot-reload:** Removing a caller or removing entries from `r2_prefixes` revokes access on the next request once reload succeeds. If `Config::load` fails on SIGHUP, `openab-sb` emits `config_reload_failed` and **continues serving the previous authorization and credentials** — revocation is only effective once `r2_credentials_reloaded` (and `config_reloaded`) appears in the audit log. Atomic snapshot swapping holds **inside `R2Service` only**: on SIGHUP, `reload_auth` swaps authorization before `reload_r2` swaps the R2 snapshot, so a presign in that brief window observes the new `r2_prefixes` allowlist paired with the previous bucket/credentials (each snapshot remains internally consistent, and the ordering is fail-safe for revocation). If `reload_r2` fails **after** `reload_auth` has already swapped, `openab-sb` enters a **partial-reload state**: minting continues under the new authorization with the previous (stale) R2 credentials/config, and only `r2_credentials_reload_failed` is emitted (not `config_reload_failed`).
4. **Reload & shutdown lifecycle:** Adding or removing `[r2_transfer]` after startup requires a process restart (though clearing callers' `r2_prefixes` revokes issuance on reload). Already-issued presigned URLs are bearer capabilities and remain valid until `expires_at` even after revocation or server shutdown.
5. **`require_user`:** `Tailscale-User-Login` enforcement applies identically to other built-in MCP tools when configured on the caller.
6. **Prefix validation:** `r2_prefixes` are validated at config load time (non-empty, trailing `/`, safe ASCII `[A-Za-z0-9._/-]`, no leading `/`, no `.`/`..` segments, no `//`).
7. **R2-only callers:** A `[[client]]` with `r2_prefixes` and no `computers`/`rooms` is permitted and resolves via bare `POST /mcp`.

## Key Custody & Kubernetes Secret Mount

- Mount the R2 credentials Secret as a **read-only `tmpfs` volume** (`defaultMode: 0400`, **no `subPath`**).
  - Without `subPath`, kubelet atomically updates the mounted directory when the Secret changes, and `SIGHUP` re-reads the updated file in place.
  - `src/r2.rs` never calls `set_permissions` on `credentials_file`, avoiding `EROFS` on read-only mounts.
- **No Kubernetes API access for `openab-sb`:** The `openab-sb` container requires zero Kubernetes API permissions. Where a pod keeps `automountServiceAccountToken: true`, document it as a sidecar exception solely for the Tailscale sidecar's `TS_KUBE_SECRET` state storage.
- **Separate receiver custody:** The downstream receiver holds its own R2 read credential separately. This design removes long-lived R2 credentials from developer laptops and agent workstations; it does **not** claim single global custody across sender and receiver.

## Audit & Secret Isolation

- **Events:**
  - `r2_presign`: emitted on issuance with `principal`, `peer`, `request_id`, `bucket`, `prefix`, `key`, `content_length`, `content_type`, `ttl_secs`, `expires_at`, and `key_fingerprint` (last 4 characters of `access_key_id`).
  - `r2_presign_denied`: emitted on policy, validation, or rate-limit rejection.
  - `r2_credentials_reloaded` / `r2_credentials_reload_failed` / `config_reload_failed`: emitted on `SIGHUP` reload. Credential reload events log only the 4-character fingerprint (and `previous_fingerprint` / `changed` flag), never raw keys. A `config_reload_failed` event means pre-swap config parsing or reload-policy validation failed and the previous authorization and credentials remain active. If `reload_r2` fails after `reload_auth` has already swapped, only `r2_credentials_reload_failed` is emitted (partial-reload state: new authorization active with stale R2 credentials/config).
- **Redaction:** `DEFAULT_REDACT_FRAGMENTS` in `src/audit.rs` includes `signature`, `xamzsignature`, `presignedurl`, and `uploadurl`.
- **Debug safety:** `R2Credentials` does not derive `Debug`, `Serialize`, or `Display`; its custom `Debug` prints only the 4-character fingerprint. `PresignPutResponse`'s custom `Debug` redacts `url`.
- **Audit caveat:** Audit logs prove **who obtained a presigned URL**, NOT **who actually used it** to upload data.

## Accepted Risks

1. **Bucket-scoped token (`Object Read & Write`):** Because R2 tokens scoped to `muse-transfer` grant `Object Read & Write` on the bucket, compromise of the issuer token means the entire bucket can be read or deleted until revoked.
2. **Replay / overwrite within TTL:** A presigned PUT URL is a bearer capability that can be replayed or used to overwrite its target object until `expires_at`. Mitigations are short TTLs (default `300`s, hard max `900`s), server-generated unique object keys, a mandatory 1-day bucket lifecycle rule deleting all objects, and issuance auditing.

## Migration Sequence (With Rollback Points)

1. **Create new R2 token** scoped strictly to `Object Read & Write` on the staging bucket. *(Rollback: delete the new token; existing flow is untouched.)*
2. **Create/update the Kubernetes Secret** with the new JSON credentials (`defaultMode: 0400`, no `subPath` mount). *(Rollback: revert the Secret data or omit `[r2_transfer]`.)*
3. **Wait for kubelet Secret volume sync** in the pod. *(Rollback: previous Secret version remains mounted if not yet rotated.)*
4. **Reload (`SIGHUP`) or restart `openab-sb`.** *(Rollback: on reload failure, `openab-sb` keeps the previously loaded credentials and emits `r2_credentials_reload_failed`.)*
5. **Verify key fingerprint & roundtrip PUT:** Confirm `r2_credentials_reloaded` reports the expected 4-character fingerprint, call `r2_presign_put`, upload a disposable test object, and verify receipt. *(Rollback: keep old token active until roundtrip passes.)*
6. **Revoke the old R2 token** in Cloudflare and confirm requests signed with the old key are rejected.
7. **Delete the long-lived laptop/agent credential file** once revocation is confirmed.

## Compromise Response Runbook

If credential or presigned URL leakage is suspected (note: impact is isolated to this single low-trust staging bucket and does not affect other systems):

1. **Revoke the compromised R2 token** immediately in the Cloudflare dashboard (and delete any sensitive object mistakenly uploaded).
2. **Issue a replacement token** scoped to `Object Read & Write` on the staging bucket only.
3. **Update the Kubernetes Secret** with the new `access_key_id` and `secret_access_key`.
4. **Trigger reload (`SIGHUP`) or restart `openab-sb`** after kubelet syncs the volume; verify `r2_credentials_reloaded` reports the new 4-character fingerprint.
5. **Run a roundtrip PUT check** with a disposable test object to confirm issuance and upload work cleanly.
