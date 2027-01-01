//! Transport-agnostic Cloudflare R2 presigned PUT issuance (SigV4).
//!
//! This module contains credential custody, prefix/TTL/size validation,
//! per-(principal, prefix) rate limiting, and pure-Rust AWS SigV4 presigning
//! for PUT-only object uploads. It intentionally has no dependency on HTTP or
//! MCP types so the same policy and signing core can be migrated to Sentinel
//! Gate later without changing its security invariants.
//!
//! Security notes:
//! - Credentials are loaded from a read-only file (e.g., a Kubernetes Secret
//!   tmpfs volume mount without `subPath`). This module never calls
//!   `set_permissions` on the credentials file, avoiding `EROFS` on read-only
//!   mounts.
//! - [`R2Credentials`] uses a custom redacted [`std::fmt::Debug`] that never
//!   exposes the raw access key ID or secret access key. Audit events record
//!   only the key fingerprint (the last 4 characters of `access_key_id`).
//! - Presigned URLs are **PUT-only** bearer capabilities. No GET signing is
//!   supported.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

/// Default presigned URL TTL in seconds (5 minutes).
pub const DEFAULT_TTL_SECS: u64 = 300;
/// Hard ceiling on presigned URL TTL in seconds (15 minutes).
/// Enforced at config load time AND at runtime — never silently clamped.
pub const MAX_TTL_SECS: u64 = 900;
/// Default maximum object upload size in bytes (100 MiB).
pub const DEFAULT_MAX_CONTENT_LENGTH_BYTES: u64 = 104_857_600;
/// Default per-(principal, prefix) issuance cap per minute.
pub const DEFAULT_MAX_REQUESTS_PER_MINUTE: usize = 30;
/// Default per-(principal, prefix) cumulative signed-issuance cap per hour (1 GiB).
///
/// This caps total bytes authorized across issued presigned URLs, not actual
/// bucket storage usage (issued URLs may go unused or be replayed until expiry).
pub const DEFAULT_MAX_BYTES_PER_HOUR: u64 = 1_073_741_824;
/// Maximum accepted length of a sanitized filename basename.
pub const MAX_FILENAME_CHARS: usize = 128;
/// Maximum accepted length of a `content_type` header value.
pub const MAX_CONTENT_TYPE_CHARS: usize = 128;
/// R2 SigV4 region and service names.
pub const R2_REGION: &str = "auto";
pub const R2_SERVICE: &str = "s3";

const MINUTE_WINDOW: Duration = Duration::from_secs(60);
const HOUR_WINDOW: Duration = Duration::from_secs(3600);

/// Validated `[r2_transfer]` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct R2Config {
    pub account_id: String,
    pub bucket: String,
    pub credentials_file: PathBuf,
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub max_content_length_bytes: u64,
    pub max_requests_per_minute: usize,
    pub max_bytes_per_hour: u64,
}

impl R2Config {
    /// Validate an `R2Config` at config load time.
    pub fn validate(&self) -> Result<()> {
        validate_account_id(&self.account_id)?;
        validate_bucket_name(&self.bucket)?;
        if self.credentials_file.as_os_str().is_empty() {
            bail!("[r2_transfer]: `credentials_file` must not be empty");
        }
        if self.max_ttl_secs == 0 || self.max_ttl_secs > MAX_TTL_SECS {
            bail!(
                "[r2_transfer]: `max_ttl_secs` must be 1..={MAX_TTL_SECS} (got {})",
                self.max_ttl_secs
            );
        }
        if self.default_ttl_secs == 0 || self.default_ttl_secs > self.max_ttl_secs {
            bail!(
                "[r2_transfer]: `default_ttl_secs` must be 1..={} (got {})",
                self.max_ttl_secs,
                self.default_ttl_secs
            );
        }
        if self.max_content_length_bytes == 0 {
            bail!("[r2_transfer]: `max_content_length_bytes` must be >= 1");
        }
        if self.max_requests_per_minute == 0 {
            bail!("[r2_transfer]: `max_requests_per_minute` must be >= 1");
        }
        if self.max_bytes_per_hour == 0 {
            bail!("[r2_transfer]: `max_bytes_per_hour` must be >= 1");
        }
        Ok(())
    }

    /// Hostname for the S3-compatible R2 endpoint.
    pub fn host(&self) -> String {
        format!("{}.r2.cloudflarestorage.com", self.account_id)
    }
}

/// R2 API credentials loaded from `credentials_file`.
///
/// Intentionally does **not** derive `Debug`, `Serialize`, or `Display`.
#[derive(Clone)]
pub struct R2Credentials {
    access_key_id: String,
    secret_access_key: String,
    fingerprint: String,
}

impl R2Credentials {
    pub fn new(access_key_id: String, secret_access_key: String) -> Result<Self> {
        let access_key_id = access_key_id.trim().to_owned();
        let secret_access_key = secret_access_key.trim().to_owned();
        if access_key_id.is_empty() {
            bail!("R2 credentials: `access_key_id` must not be empty");
        }
        if secret_access_key.is_empty() {
            bail!("R2 credentials: `secret_access_key` must not be empty");
        }
        if access_key_id.chars().any(char::is_control)
            || secret_access_key.chars().any(char::is_control)
        {
            bail!("R2 credentials contain control characters");
        }
        let fingerprint = key_fingerprint(&access_key_id);
        Ok(Self {
            access_key_id,
            secret_access_key,
            fingerprint,
        })
    }

    /// Load credentials JSON (`{"access_key_id": "...", "secret_access_key": "..."}`)
    /// from a read-only file without calling `set_permissions`.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading R2 credentials from {}", path.display()))?;
        Self::parse_json(&raw)
    }

    pub fn parse_json(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct RawCredentials {
            access_key_id: String,
            secret_access_key: String,
        }
        let parsed: RawCredentials = serde_json::from_str(text)
            .map_err(|_| anyhow::anyhow!("R2 credentials file is not valid JSON"))?;
        Self::new(parsed.access_key_id, parsed.secret_access_key)
    }

    /// Last 4 characters of `access_key_id`, safe for audit logs.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }
}

impl fmt::Debug for R2Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("R2Credentials")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// Compute a non-sensitive key fingerprint: the last 4 characters of `access_key_id`.
pub fn key_fingerprint(access_key_id: &str) -> String {
    let chars: Vec<char> = access_key_id.chars().collect();
    if chars.len() <= 4 {
        "****".to_owned()
    } else {
        chars[chars.len() - 4..].iter().collect()
    }
}

/// Validated input for a single presigned PUT request.
#[derive(Debug, Clone)]
pub struct PresignPutRequest<'a> {
    pub prefix: &'a str,
    pub filename: Option<&'a str>,
    pub content_length: u64,
    pub content_type: Option<&'a str>,
    pub ttl_secs: Option<u64>,
}

/// Issued presigned PUT result returned to the caller.
///
/// Custom `Debug` omits the signed URL so debug logs cannot leak signatures.
#[derive(Clone, Serialize)]
pub struct PresignPutResponse {
    pub method: &'static str,
    pub url: String,
    pub bucket: String,
    pub key: String,
    pub content_length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub ttl_secs: u64,
    pub expires_at: String,
}

impl fmt::Debug for PresignPutResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresignPutResponse")
            .field("method", &self.method)
            .field("bucket", &self.bucket)
            .field("key", &self.key)
            .field("content_length", &self.content_length)
            .field("content_type", &self.content_type)
            .field("ttl_secs", &self.ttl_secs)
            .field("expires_at", &self.expires_at)
            .field("url", &"<redacted>")
            .finish()
    }
}

/// Outcome of a credential reload attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    pub previous_fingerprint: Option<String>,
    pub fingerprint: String,
    pub changed: bool,
}

/// Thread-safe R2 presigning service holding config, live credentials, and
/// per-(principal, prefix) rate/byte limiters.
#[derive(Clone)]
pub struct R2Service {
    inner: Arc<R2Inner>,
}

struct R2Snapshot {
    config: R2Config,
    credentials: R2Credentials,
}

struct R2Inner {
    state: RwLock<R2Snapshot>,
    limiter: Mutex<RateLimiter>,
}

impl R2Service {
    /// Create a service from config and load credentials immediately.
    /// Returns an error if config validation or the initial credential load fails.
    pub fn open(config: R2Config) -> Result<Self> {
        config.validate()?;
        let creds = R2Credentials::load(&config.credentials_file)?;
        Ok(Self {
            inner: Arc::new(R2Inner {
                state: RwLock::new(R2Snapshot {
                    config,
                    credentials: creds,
                }),
                limiter: Mutex::new(RateLimiter::default()),
            }),
        })
    }

    /// Create a service with explicit in-memory credentials (for unit/integration tests).
    pub fn with_credentials(config: R2Config, creds: R2Credentials) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            inner: Arc::new(R2Inner {
                state: RwLock::new(R2Snapshot {
                    config,
                    credentials: creds,
                }),
                limiter: Mutex::new(RateLimiter::default()),
            }),
        })
    }

    /// Atomically re-read credentials and swap config + credentials on SIGHUP.
    /// On validation or credential load failure, the previous snapshot remains active.
    pub fn reload(&self, new_config: R2Config) -> Result<ReloadReport> {
        new_config.validate()?;
        let fresh = R2Credentials::load(&new_config.credentials_file)?;
        let new_fp = fresh.fingerprint().to_owned();
        let previous_fingerprint = {
            let mut state = self.inner.state.write();
            let prev = state.credentials.fingerprint().to_owned();
            *state = R2Snapshot {
                config: new_config,
                credentials: fresh,
            };
            Some(prev)
        };
        let changed = previous_fingerprint.as_deref() != Some(new_fp.as_str());
        Ok(ReloadReport {
            previous_fingerprint,
            fingerprint: new_fp,
            changed,
        })
    }

    pub fn config(&self) -> R2Config {
        self.inner.state.read().config.clone()
    }

    pub fn fingerprint(&self) -> Option<String> {
        Some(self.inner.state.read().credentials.fingerprint().to_owned())
    }

    /// Validate policy, enforce rate/byte caps, generate a unique object key,
    /// and return a SigV4 presigned PUT response plus the key fingerprint used.
    pub fn presign_put(
        &self,
        principal: &str,
        allowed_prefixes: &BTreeSet<String>,
        req: PresignPutRequest<'_>,
    ) -> Result<(PresignPutResponse, String), PresignError> {
        let now = Utc::now();
        let instant = Instant::now();
        let mut random_bytes = [0u8; 16];
        getrandom::fill(&mut random_bytes)
            .map_err(|e| PresignError::internal(format!("OS entropy unavailable: {e}")))?;
        let random_hex = hex::encode(random_bytes);
        self.presign_put_at(principal, allowed_prefixes, req, now, instant, &random_hex)
    }

    /// Deterministic variant of [`Self::presign_put`] for unit tests.
    pub fn presign_put_at(
        &self,
        principal: &str,
        allowed_prefixes: &BTreeSet<String>,
        req: PresignPutRequest<'_>,
        now: DateTime<Utc>,
        instant: Instant,
        random_hex: &str,
    ) -> Result<(PresignPutResponse, String), PresignError> {
        if allowed_prefixes.is_empty() {
            return Err(PresignError::denied("no_r2_prefixes"));
        }
        let prefix =
            validate_prefix(req.prefix).map_err(|_| PresignError::invalid("invalid_prefix"))?;
        if !prefix_allowed(&prefix, allowed_prefixes) {
            return Err(PresignError::denied("prefix_not_allowed"));
        }

        let (config, creds) = {
            let state = self.inner.state.read();
            (state.config.clone(), state.credentials.clone())
        };
        if config.max_ttl_secs == 0 || config.max_ttl_secs > MAX_TTL_SECS {
            return Err(PresignError::internal("invalid_max_ttl_config"));
        }

        let ttl_secs = req.ttl_secs.unwrap_or(config.default_ttl_secs);
        if ttl_secs == 0 || ttl_secs > config.max_ttl_secs || ttl_secs > MAX_TTL_SECS {
            return Err(PresignError::invalid("invalid_ttl_secs"));
        }

        if req.content_length == 0 || req.content_length > config.max_content_length_bytes {
            return Err(PresignError::invalid("invalid_content_length"));
        }

        let content_type = match req.content_type {
            Some(ct) => Some(
                validate_content_type(ct)
                    .map_err(|_| PresignError::invalid("invalid_content_type"))?,
            ),
            None => None,
        };

        let key = generate_object_key(&prefix, now, random_hex, req.filename)
            .map_err(|_| PresignError::invalid("invalid_filename"))?;

        // Atomic check-and-record against per-(principal, prefix) caps.
        {
            let mut limiter = self.inner.limiter.lock();
            limiter.check_and_record(
                principal,
                &prefix,
                req.content_length,
                config.max_requests_per_minute,
                config.max_bytes_per_hour,
                instant,
            )?;
        }

        let url = sign_put_url(
            &config.host(),
            &config.bucket,
            &key,
            &creds,
            now,
            ttl_secs,
            req.content_length,
            content_type.as_deref(),
        );

        let expires_at = (now + ChronoDuration::seconds(ttl_secs as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let mut headers = BTreeMap::new();
        headers.insert("content-length".to_owned(), req.content_length.to_string());
        if let Some(ref ct) = content_type {
            headers.insert("content-type".to_owned(), ct.clone());
        }

        let response = PresignPutResponse {
            method: "PUT",
            url,
            bucket: config.bucket,
            key,
            content_length: req.content_length,
            content_type,
            headers,
            ttl_secs,
            expires_at,
        };
        Ok((response, creds.fingerprint().to_owned()))
    }
}

/// Structured error returned by [`R2Service::presign_put`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignError {
    pub kind: PresignErrorKind,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresignErrorKind {
    Denied,
    Invalid,
    RateLimited,
    Internal,
}

impl PresignError {
    fn denied(reason: impl Into<String>) -> Self {
        Self {
            kind: PresignErrorKind::Denied,
            reason: reason.into(),
        }
    }

    fn invalid(reason: impl Into<String>) -> Self {
        Self {
            kind: PresignErrorKind::Invalid,
            reason: reason.into(),
        }
    }

    fn rate_limited(reason: impl Into<String>) -> Self {
        Self {
            kind: PresignErrorKind::RateLimited,
            reason: reason.into(),
        }
    }

    fn internal(reason: impl Into<String>) -> Self {
        Self {
            kind: PresignErrorKind::Internal,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for PresignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)
    }
}

#[derive(Default)]
struct RateLimiter {
    buckets: BTreeMap<(String, String), RateBucket>,
}

#[derive(Default)]
struct RateBucket {
    requests: VecDeque<Instant>,
    bytes: VecDeque<(Instant, u64)>,
    total_bytes: u64,
}

impl RateLimiter {
    fn check_and_record(
        &mut self,
        principal: &str,
        prefix: &str,
        content_length: u64,
        max_requests_per_minute: usize,
        max_bytes_per_hour: u64,
        now: Instant,
    ) -> Result<(), PresignError> {
        let key = (principal.to_owned(), prefix.to_owned());
        let bucket = self.buckets.entry(key).or_default();

        while let Some(&ts) = bucket.requests.front() {
            if now.duration_since(ts) >= MINUTE_WINDOW {
                bucket.requests.pop_front();
            } else {
                break;
            }
        }
        while let Some(&(ts, sz)) = bucket.bytes.front() {
            if now.duration_since(ts) >= HOUR_WINDOW {
                bucket.bytes.pop_front();
                bucket.total_bytes = bucket.total_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }

        if bucket.requests.len() >= max_requests_per_minute {
            return Err(PresignError::rate_limited("rate_limit_requests_per_minute"));
        }
        if bucket.total_bytes.saturating_add(content_length) > max_bytes_per_hour {
            return Err(PresignError::rate_limited("rate_limit_bytes_per_hour"));
        }

        bucket.requests.push_back(now);
        bucket.bytes.push_back((now, content_length));
        bucket.total_bytes = bucket.total_bytes.saturating_add(content_length);
        Ok(())
    }
}

fn validate_account_id(account_id: &str) -> Result<()> {
    let trimmed = account_id.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("[r2_transfer]: `account_id` must be non-empty ASCII [A-Za-z0-9_-]");
    }
    Ok(())
}

fn validate_bucket_name(bucket: &str) -> Result<()> {
    let valid_len = (3..=63).contains(&bucket.len());
    let valid_chars = bucket
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    let valid_edges = bucket
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bucket
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !valid_len || !valid_chars || !valid_edges || bucket.contains("..") {
        bail!("[r2_transfer]: invalid `bucket` name {bucket:?}");
    }
    Ok(())
}

/// Validate and normalize an R2 object key prefix:
/// - non-empty
/// - ends with `/`
/// - does not start with `/`
/// - safe ASCII `[A-Za-z0-9._/-]`
/// - no `//` and no `..` path segments
pub fn validate_prefix(prefix: &str) -> Result<String> {
    if prefix.is_empty() {
        bail!("r2 prefix must not be empty");
    }
    if prefix.starts_with('/') {
        bail!("r2 prefix must not start with `/`");
    }
    if !prefix.ends_with('/') {
        bail!("r2 prefix must end with `/`");
    }
    if prefix.contains("//") {
        bail!("r2 prefix must not contain `//`");
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        bail!("r2 prefix contains invalid characters; allowed ASCII [A-Za-z0-9._/-]");
    }
    for segment in prefix.split('/') {
        if segment == ".." || segment == "." {
            bail!("r2 prefix must not contain `.` or `..` segments");
        }
    }
    Ok(prefix.to_owned())
}

/// Whether `prefix` is authorized by `allowlist` (every entry ends with `/`).
pub fn prefix_allowed(prefix: &str, allowlist: &BTreeSet<String>) -> bool {
    allowlist.iter().any(|allowed| prefix.starts_with(allowed))
}

/// Validate a MIME `content_type` value (e.g. `application/octet-stream`).
pub fn validate_content_type(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CONTENT_TYPE_CHARS {
        bail!("content_type must be 1..={MAX_CONTENT_TYPE_CHARS} bytes");
    }
    if trimmed.chars().any(char::is_control) {
        bail!("content_type must not contain control characters");
    }
    let (essence, rest) = match trimmed.split_once(';') {
        Some((e, r)) => (e.trim(), Some(r.trim())),
        None => (trimmed, None),
    };
    let Some((ty, subtype)) = essence.split_once('/') else {
        bail!("content_type must be `type/subtype`");
    };
    let is_token = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    if !is_token(ty) || !is_token(subtype) {
        bail!("content_type contains invalid characters");
    }
    if let Some(params) = rest {
        if params.is_empty()
            || !params.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'=' | b'-' | b'_' | b'.' | b';' | b' ')
            })
        {
            bail!("content_type parameters contain invalid characters");
        }
    }
    Ok(collapse_spaces(trimmed))
}

/// Collapse runs of ASCII spaces to a single space, matching AWS SigV4
/// canonical header value normalization (`Trimall`).
fn collapse_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

/// Sanitize a caller-supplied filename into a safe basename.
/// Rejects path separators, traversal segments, and empty/non-ASCII results.
pub fn sanitize_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("filename must not be empty");
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        bail!("filename must be a basename without path separators or `..`");
    }
    let cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(MAX_FILENAME_CHARS)
        .collect();
    let cleaned = cleaned.trim_start_matches('.').to_owned();
    if cleaned.is_empty() {
        bail!("filename is empty after sanitization");
    }
    Ok(cleaned)
}

/// Generate a unique server-owned object key under `prefix`.
/// Format:
/// - with filename: `<prefix><random_segment>/<sanitized_filename>`
/// - without filename: `<prefix><random_segment>/<YYYYMMDDTHHMMSSZ>`
pub fn generate_object_key(
    prefix: &str,
    now: DateTime<Utc>,
    random_hex: &str,
    filename: Option<&str>,
) -> Result<String> {
    let prefix = validate_prefix(prefix)?;
    if random_hex.is_empty()
        || !random_hex
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("random directory segment must be non-empty URL-safe ASCII [A-Za-z0-9_-]");
    }
    let ts = now.format("%Y%m%dT%H%M%SZ");
    match filename {
        Some(raw) => {
            let safe = sanitize_filename(raw)?;
            Ok(format!("{prefix}{random_hex}/{safe}"))
        }
        None => Ok(format!("{prefix}{random_hex}/{ts}")),
    }
}

/// Compute a pure-Rust AWS SigV4 presigned PUT URL for Cloudflare R2.
#[allow(clippy::too_many_arguments)]
pub fn sign_put_url(
    host: &str,
    bucket: &str,
    key: &str,
    creds: &R2Credentials,
    now: DateTime<Utc>,
    ttl_secs: u64,
    content_length: u64,
    content_type: Option<&str>,
) -> String {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_stamp}/{R2_REGION}/{R2_SERVICE}/aws4_request");
    let credential = format!("{}/{credential_scope}", creds.access_key_id());

    // Canonical headers MUST be sorted lexicographically by lowercase name.
    let mut header_entries: Vec<(&str, String)> = vec![
        ("content-length", content_length.to_string()),
        ("host", host.to_owned()),
    ];
    if let Some(ct) = content_type {
        header_entries.push(("content-type", ct.to_owned()));
    }
    header_entries.sort_by(|a, b| a.0.cmp(b.0));

    let signed_headers = header_entries
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");
    let canonical_headers = header_entries
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();

    let mut query_params: Vec<(&str, String)> = vec![
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", ttl_secs.to_string()),
        ("X-Amz-SignedHeaders", signed_headers),
    ];
    query_params.sort_by(|a, b| a.0.cmp(b.0));

    let canonical_query = query_params
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k, true), pct_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_uri = format!("/{}/{}", pct_encode(bucket, true), pct_encode(key, false));
    let canonical_request = format!(
        "PUT\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{}\nUNSIGNED-PAYLOAD",
        header_entries
            .iter()
            .map(|(k, _)| *k)
            .collect::<Vec<_>>()
            .join(";")
    );

    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let signing_key = derive_signing_key(
        creds.secret_access_key(),
        &date_stamp,
        R2_REGION,
        R2_SERVICE,
    );
    let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

    format!("https://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}")
}

fn derive_signing_key(secret: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// RFC 3986 percent-encoding matching AWS SigV4 rules.
/// When `encode_slash` is `false`, `/` is preserved for object key paths.
fn pct_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_config(credentials_file: PathBuf) -> R2Config {
        R2Config {
            account_id: "0123456789abcdef0123456789abcdef".to_owned(),
            bucket: "muse-transfer".to_owned(),
            credentials_file,
            default_ttl_secs: DEFAULT_TTL_SECS,
            max_ttl_secs: MAX_TTL_SECS,
            max_content_length_bytes: DEFAULT_MAX_CONTENT_LENGTH_BYTES,
            max_requests_per_minute: DEFAULT_MAX_REQUESTS_PER_MINUTE,
            max_bytes_per_hour: DEFAULT_MAX_BYTES_PER_HOUR,
        }
    }

    fn sample_creds() -> R2Credentials {
        R2Credentials::new(
            "EXAMPLEACCESS1234".to_owned(),
            "examplesecretkey5678".to_owned(),
        )
        .unwrap()
    }

    #[test]
    fn sigv4_put_canonicalization_and_signature_vector() {
        let creds = sample_creds();
        let now = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let host = "0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com";
        let bucket = "muse-transfer";
        let key = "inbox/alice/20260102T030405Z-deadbeef01020304-report.pdf";
        let url = sign_put_url(
            host,
            bucket,
            key,
            &creds,
            now,
            300,
            1024,
            Some("application/pdf"),
        );

        // Compute expected signature independently from the canonical request spec.
        let expected_canonical_request = concat!(
            "PUT\n",
            "/muse-transfer/inbox/alice/20260102T030405Z-deadbeef01020304-report.pdf\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=EXAMPLEACCESS1234%2F20260102%2Fauto%2Fs3%2Faws4_request",
            "&X-Amz-Date=20260102T030405Z",
            "&X-Amz-Expires=300",
            "&X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost\n",
            "content-length:1024\n",
            "content-type:application/pdf\n",
            "host:0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com\n",
            "\n",
            "content-length;content-type;host\n",
            "UNSIGNED-PAYLOAD"
        );
        let req_hash = hex::encode(Sha256::digest(expected_canonical_request.as_bytes()));
        let sts = format!(
            "AWS4-HMAC-SHA256\n20260102T030405Z\n20260102/auto/s3/aws4_request\n{req_hash}"
        );
        let sk = derive_signing_key("examplesecretkey5678", "20260102", "auto", "s3");
        let expected_sig = hex::encode(hmac_sha256(&sk, sts.as_bytes()));

        assert!(url.starts_with(&format!("https://{host}/{bucket}/{key}?")));
        assert!(url.contains("X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost"));
        assert!(url.ends_with(&format!("&X-Amz-Signature={expected_sig}")));
        assert!(!url.contains("examplesecretkey5678"));
    }

    #[test]
    fn key_generation_and_filename_sanitization() {
        let now = Utc.with_ymd_and_hms(2026, 6, 15, 12, 30, 0).unwrap();
        assert_eq!(
            generate_object_key("uploads/bot/", now, "0123abcd", Some("my file (1).txt")).unwrap(),
            "uploads/bot/0123abcd/my_file__1_.txt"
        );
        assert_eq!(
            generate_object_key("uploads/bot/", now, "0123abcd", None).unwrap(),
            "uploads/bot/0123abcd/20260615T123000Z"
        );
        for bad in ["", "a/b", "../x", "bad space"] {
            assert!(
                generate_object_key("uploads/bot/", now, bad, Some("note.txt")).is_err(),
                "expected reject for random segment {bad:?}"
            );
        }
        for bad in [
            "",
            "   ",
            "../evil",
            "a/b.txt",
            r"a\b.txt",
            "...",
            ".hidden..",
        ] {
            assert!(
                sanitize_filename(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn presign_put_uses_128bit_random_dir_and_matches_url_path() {
        let svc = R2Service::with_credentials(
            sample_config(PathBuf::from("/nonexistent")),
            sample_creds(),
        )
        .unwrap();
        let allow = BTreeSet::from(["inbox/alice/".to_owned()]);
        let req = PresignPutRequest {
            prefix: "inbox/alice/",
            filename: Some("report.pdf"),
            content_length: 128,
            content_type: Some("application/pdf"),
            ttl_secs: Some(120),
        };

        let (resp1, _) = svc.presign_put("alice", &allow, req.clone()).unwrap();
        let (resp2, _) = svc.presign_put("alice", &allow, req).unwrap();

        assert_ne!(resp1.key, resp2.key);
        for resp in [&resp1, &resp2] {
            let rest = resp
                .key
                .strip_prefix("inbox/alice/")
                .expect("key must stay under allowed prefix");
            let parts: Vec<&str> = rest.split('/').collect();
            assert_eq!(parts.len(), 2, "expected <random-dir>/<filename>");
            let dir = parts[0];
            assert_eq!(dir.len(), 32, "expected 128-bit (32 hex char) segment");
            assert!(
                dir.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "random segment must be URL-safe lowercase hex"
            );
            assert_eq!(parts[1], "report.pdf");
            assert!(
                resp.url.contains(&format!("/muse-transfer/{}?", resp.key)),
                "presigned URL path must match returned key"
            );
        }

        // Caller cannot inject directory/path segments via filename.
        for bad_name in ["sub/report.pdf", "../report.pdf", r"sub\report.pdf"] {
            let err = svc
                .presign_put(
                    "alice",
                    &allow,
                    PresignPutRequest {
                        prefix: "inbox/alice/",
                        filename: Some(bad_name),
                        content_length: 128,
                        content_type: None,
                        ttl_secs: Some(120),
                    },
                )
                .unwrap_err();
            assert_eq!(err.kind, PresignErrorKind::Invalid);
            assert_eq!(err.reason, "invalid_filename");
        }
    }

    #[test]
    fn prefix_validation_and_allowlist_matching() {
        assert!(validate_prefix("inbox/alice/").is_ok());
        assert!(validate_prefix("a/b_c-1.2/").is_ok());
        for bad in [
            "",
            "/",
            "/leading/",
            "no-trailing",
            "a//b/",
            "../x/",
            "a/../b/",
            "a/./b/",
            "bad space/",
        ] {
            assert!(validate_prefix(bad).is_err(), "expected reject for {bad:?}");
        }
        let allow = BTreeSet::from(["inbox/alice/".to_owned()]);
        assert!(prefix_allowed("inbox/alice/", &allow));
        assert!(prefix_allowed("inbox/alice/sub/", &allow));
        assert!(!prefix_allowed("inbox/alice-evil/", &allow));
        assert!(!prefix_allowed("inbox/bob/", &allow));
    }

    #[test]
    fn ttl_and_content_length_are_strictly_rejected() {
        let svc = R2Service::with_credentials(
            sample_config(PathBuf::from("/nonexistent")),
            sample_creds(),
        )
        .unwrap();
        let allow = BTreeSet::from(["inbox/alice/".to_owned()]);
        let now = Utc.with_ymd_and_hms(2026, 6, 15, 12, 30, 0).unwrap();
        let t0 = Instant::now();

        // TTL > 900 is rejected, never clamped.
        let err = svc
            .presign_put_at(
                "alice",
                &allow,
                PresignPutRequest {
                    prefix: "inbox/alice/",
                    filename: None,
                    content_length: 100,
                    content_type: None,
                    ttl_secs: Some(901),
                },
                now,
                t0,
                "aabbccdd",
            )
            .unwrap_err();
        assert_eq!(err.kind, PresignErrorKind::Invalid);

        // TTL 0 is rejected.
        let err = svc
            .presign_put_at(
                "alice",
                &allow,
                PresignPutRequest {
                    prefix: "inbox/alice/",
                    filename: None,
                    content_length: 100,
                    content_type: None,
                    ttl_secs: Some(0),
                },
                now,
                t0,
                "aabbccdd",
            )
            .unwrap_err();
        assert_eq!(err.kind, PresignErrorKind::Invalid);

        // content_length 0 and > max are rejected.
        for bad_len in [0, DEFAULT_MAX_CONTENT_LENGTH_BYTES + 1] {
            let err = svc
                .presign_put_at(
                    "alice",
                    &allow,
                    PresignPutRequest {
                        prefix: "inbox/alice/",
                        filename: None,
                        content_length: bad_len,
                        content_type: None,
                        ttl_secs: Some(300),
                    },
                    now,
                    t0,
                    "aabbccdd",
                )
                .unwrap_err();
            assert_eq!(err.kind, PresignErrorKind::Invalid);
        }

        // Config rejects max_ttl_secs > 900.
        let mut bad_cfg = sample_config(PathBuf::from("/nonexistent"));
        bad_cfg.max_ttl_secs = 901;
        assert!(bad_cfg.validate().is_err());
    }

    #[test]
    fn rate_limit_and_byte_cap_enforced_per_principal_and_prefix() {
        let mut cfg = sample_config(PathBuf::from("/nonexistent"));
        cfg.max_requests_per_minute = 2;
        cfg.max_bytes_per_hour = 1500;
        let svc = R2Service::with_credentials(cfg, sample_creds()).unwrap();
        let allow = BTreeSet::from(["inbox/a/".to_owned(), "inbox/b/".to_owned()]);
        let now = Utc.with_ymd_and_hms(2026, 6, 15, 12, 30, 0).unwrap();
        let t0 = Instant::now();

        let make_req = |prefix, content_length| PresignPutRequest {
            prefix,
            filename: None,
            content_length,
            content_type: None,
            ttl_secs: Some(300),
        };

        assert!(svc
            .presign_put_at("alice", &allow, make_req("inbox/a/", 600), now, t0, "1")
            .is_ok());
        assert!(svc
            .presign_put_at("alice", &allow, make_req("inbox/a/", 600), now, t0, "2")
            .is_ok());
        // Third request within a minute rejected by request cap.
        let err = svc
            .presign_put_at("alice", &allow, make_req("inbox/a/", 100), now, t0, "3")
            .unwrap_err();
        assert_eq!(err.kind, PresignErrorKind::RateLimited);
        assert_eq!(err.reason, "rate_limit_requests_per_minute");

        // Different prefix has its own bucket.
        assert!(svc
            .presign_put_at("alice", &allow, make_req("inbox/b/", 600), now, t0, "4")
            .is_ok());

        // After 61s, request cap resets but hourly byte cap (1200 + 400 > 1500) still blocks.
        let t1 = t0 + Duration::from_secs(61);
        let err = svc
            .presign_put_at("alice", &allow, make_req("inbox/a/", 400), now, t1, "5")
            .unwrap_err();
        assert_eq!(err.kind, PresignErrorKind::RateLimited);
        assert_eq!(err.reason, "rate_limit_bytes_per_hour");
    }

    #[test]
    fn credentials_debug_is_redacted_and_ro_file_loads_without_chmod() {
        let creds = sample_creds();
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("EXAMPLEACCESS1234"));
        assert!(!dbg.contains("examplesecretkey5678"));
        assert!(dbg.contains("1234"));

        let resp = PresignPutResponse {
            method: "PUT",
            url: "https://example.invalid/obj?X-Amz-Signature=deadbeefsecret".to_owned(),
            bucket: "muse-transfer".to_owned(),
            key: "inbox/a/k".to_owned(),
            content_length: 10,
            content_type: None,
            headers: BTreeMap::new(),
            ttl_secs: 300,
            expires_at: "2026-01-01T00:05:00Z".to_owned(),
        };
        let resp_dbg = format!("{resp:?}");
        assert!(!resp_dbg.contains("deadbeefsecret"));
        assert!(resp_dbg.contains("<redacted>"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path =
                std::env::temp_dir().join(format!("openab-sb-r2-ro-{}.json", std::process::id()));
            let _ = std::fs::remove_file(&path);
            std::fs::write(
                &path,
                r#"{"access_key_id":"TESTKEYID9876","secret_access_key":"TESTSECRETVALUE0000"}"#,
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
            let loaded = R2Credentials::load(&path).unwrap();
            assert_eq!(loaded.fingerprint(), "9876");
            // Permissions remain untouched (0400).
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::remove_file(&path);
            assert_eq!(mode, 0o400);
        }
    }

    #[test]
    fn content_type_normalizes_repeated_whitespace_and_matches_signature() {
        assert_eq!(
            validate_content_type("text/plain;   charset=utf-8").unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            validate_content_type("  text/plain;charset=utf-8  ").unwrap(),
            "text/plain;charset=utf-8"
        );
        assert!(validate_content_type("text/plain;\tcharset=utf-8").is_err());

        let svc = R2Service::with_credentials(
            sample_config(PathBuf::from("/nonexistent")),
            sample_creds(),
        )
        .unwrap();
        let allow = BTreeSet::from(["inbox/alice/".to_owned()]);
        let now = Utc.with_ymd_and_hms(2026, 6, 15, 12, 30, 0).unwrap();
        let t0 = Instant::now();

        let (resp, _) = svc
            .presign_put_at(
                "alice",
                &allow,
                PresignPutRequest {
                    prefix: "inbox/alice/",
                    filename: Some("note.txt"),
                    content_length: 42,
                    content_type: Some("text/plain;   charset=utf-8"),
                    ttl_secs: Some(120),
                },
                now,
                t0,
                "aabbccdd",
            )
            .unwrap();

        assert_eq!(
            resp.content_type.as_deref(),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            resp.headers.get("content-type").map(String::as_str),
            Some("text/plain; charset=utf-8")
        );

        let expected_url = sign_put_url(
            "0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com",
            "muse-transfer",
            &resp.key,
            &sample_creds(),
            now,
            120,
            42,
            Some("text/plain; charset=utf-8"),
        );
        assert_eq!(resp.url, expected_url);
    }

    #[test]
    fn reload_is_atomic_across_concurrent_presigns() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let pid = std::process::id();
        let creds_a_path = std::env::temp_dir().join(format!("openab-sb-r2-gen-a-{pid}.json"));
        let creds_b_path = std::env::temp_dir().join(format!("openab-sb-r2-gen-b-{pid}.json"));
        std::fs::write(
            &creds_a_path,
            r#"{"access_key_id":"GENAKEYID1111","secret_access_key":"GENASECRET1111"}"#,
        )
        .unwrap();
        std::fs::write(
            &creds_b_path,
            r#"{"access_key_id":"GENBKEYID2222","secret_access_key":"GENBSECRET2222"}"#,
        )
        .unwrap();

        let mut cfg_a = sample_config(creds_a_path.clone());
        cfg_a.bucket = "bucket-gen-a".to_owned();
        cfg_a.max_requests_per_minute = 1_000_000;
        cfg_a.max_bytes_per_hour = u64::MAX / 2;

        let mut cfg_b = sample_config(creds_b_path.clone());
        cfg_b.bucket = "bucket-gen-b".to_owned();
        cfg_b.max_requests_per_minute = 1_000_000;
        cfg_b.max_bytes_per_hour = u64::MAX / 2;

        let svc = R2Service::open(cfg_a.clone()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_reloader = stop.clone();
        let svc_reloader = svc.clone();

        let reloader = std::thread::spawn(move || {
            let mut flip = false;
            while !stop_reloader.load(Ordering::Relaxed) {
                let target = if flip { cfg_a.clone() } else { cfg_b.clone() };
                svc_reloader.reload(target).unwrap();
                flip = !flip;
            }
        });

        let allow = BTreeSet::from(["inbox/alice/".to_owned()]);
        let now = Utc.with_ymd_and_hms(2026, 6, 15, 12, 30, 0).unwrap();
        let mut readers = Vec::new();
        for tid in 0..4 {
            let svc_reader = svc.clone();
            let allow_reader = allow.clone();
            readers.push(std::thread::spawn(move || {
                for i in 0..500 {
                    let (resp, fp) = svc_reader
                        .presign_put_at(
                            "alice",
                            &allow_reader,
                            PresignPutRequest {
                                prefix: "inbox/alice/",
                                filename: None,
                                content_length: 10,
                                content_type: Some("text/plain"),
                                ttl_secs: Some(60),
                            },
                            now,
                            Instant::now(),
                            &format!("{tid:x}{i:04x}"),
                        )
                        .unwrap();
                    match fp.as_str() {
                        "1111" => {
                            assert_eq!(resp.bucket, "bucket-gen-a");
                            assert!(resp.url.contains("/bucket-gen-a/"));
                            assert!(resp.url.contains("GENAKEYID1111"));
                        }
                        "2222" => {
                            assert_eq!(resp.bucket, "bucket-gen-b");
                            assert!(resp.url.contains("/bucket-gen-b/"));
                            assert!(resp.url.contains("GENBKEYID2222"));
                        }
                        other => panic!("unexpected fingerprint: {other}"),
                    }
                }
            }));
        }

        for r in readers {
            r.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        reloader.join().unwrap();

        let _ = std::fs::remove_file(&creds_a_path);
        let _ = std::fs::remove_file(&creds_b_path);
    }
}
