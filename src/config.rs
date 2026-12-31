//! `openab-sb.toml`: parsed, then validated into [`Config`]. Anything that would
//! widen exposure (a non-loopback bind, plaintext toward a pod, a computer a
//! caller never asked for) must be asked for by name; the defaults are the
//! narrow choice.
//!
//! v2 shape: computers are configured as `[[computer]]` blocks and callers are
//! granted access per computer. A v1 file still loads — `[vm]` becomes a
//! computer named [`DEFAULT_COMPUTER`] and a client's `tools` becomes
//! `computers = { default = [...] }`.

use crate::auth::Verifier;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8790";
pub const DEFAULT_MAX_INFLIGHT: usize = 8;
pub const MAX_MAX_INFLIGHT: usize = 64;
pub const DEFAULT_TOOL_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_SCREENSHOT_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_TIMEOUT_SECS: u64 = 600;
/// The name a v1 `[vm]` block takes in v2.
pub const DEFAULT_COMPUTER: &str = "default";
/// `computers` key meaning "every computer, including ones configured later".
pub const ANY_COMPUTER: &str = "*";
/// Longest name accepted in `audit_redact_keys`.
pub const MAX_REDACT_KEY_CHARS: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: Option<String>,
    #[serde(default)]
    allow_insecure_bind: bool,
    max_inflight: Option<usize>,
    #[serde(default = "default_true")]
    audit_args: bool,
    audit_path: Option<String>,
    /// Extra argument names to redact, on top of the built-in set.
    #[serde(default)]
    audit_redact_keys: Vec<String>,
    /// File persisting server-side per-(caller, room) MCP read cursors across
    /// restarts. Omit to keep cursors in memory only.
    room_cursors_path: Option<String>,
    /// v1: one computer, named [`DEFAULT_COMPUTER`].
    vm: Option<RawVm>,
    #[serde(default, rename = "computer")]
    computers: Vec<RawComputer>,
    #[serde(default)]
    timeouts: RawTimeouts,
    #[serde(default, rename = "client")]
    clients: Vec<RawClient>,
    #[serde(default, rename = "pty_attach")]
    pty_attach: Vec<RawPtyAttach>,
    #[serde(default, rename = "chat_room")]
    chat_rooms: Vec<RawChatRoom>,
    r2_transfer: Option<RawR2Transfer>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawR2Transfer {
    account_id: String,
    bucket: String,
    credentials_file: String,
    default_ttl_secs: Option<u64>,
    max_ttl_secs: Option<u64>,
    max_content_length_bytes: Option<u64>,
    max_requests_per_minute: Option<usize>,
    max_bytes_per_hour: Option<u64>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVm {
    secret_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawComputer {
    name: String,
    secret_sha256: String,
    max_inflight: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimeouts {
    default_secs: Option<u64>,
    control_secs: Option<u64>,
    #[serde(default)]
    tools: BTreeMap<String, u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    name: String,
    token_sha256: String,
    /// v1 form: one computer's tools.
    tools: Option<Vec<String>>,
    /// v2 form: computer name (or `"*"`) → tool allowlist.
    computers: Option<BTreeMap<String, Vec<String>>>,
    default_computer: Option<String>,
    #[serde(default)]
    rooms: Vec<String>,
    provision_rooms: Option<Vec<String>>,
    #[serde(default)]
    manage_rooms: bool,
    #[serde(default)]
    provision_session_clients: bool,
    /// Allowed R2 object key prefixes for `r2_presign_put` (PUT-only).
    /// Deny-by-default: empty or absent hides the tool and refuses calls.
    #[serde(default)]
    r2_prefixes: Vec<String>,
    max_inflight: Option<usize>,
    /// Optional per-client override for global `audit_args`.
    audit_args: Option<bool>,
    require_user: Option<String>,
    require_tag: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawChatRoom {
    name: String,
    secret_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPtyAttach {
    name: String,
    url: String,
    secret_file: String,
    tools: Option<Vec<String>>,
    computer: Option<String>,
    #[serde(default)]
    rooms: Vec<String>,
    max_inflight: Option<usize>,
    #[serde(default)]
    allow_insecure_transport: bool,
}

/// Which of a computer's tools a caller may see and call. `vm_status` is always
/// allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolAllow {
    All,
    Only(BTreeSet<String>),
}

impl ToolAllow {
    fn parse(tools: &[String], owner: &str) -> Result<Self> {
        if tools.is_empty() {
            bail!("{owner}: `tools` is empty; list tool names or use [\"*\"]");
        }
        if tools.iter().any(|t| t == "*") {
            if tools.len() > 1 {
                bail!("{owner}: `tools` mixes \"*\" with names");
            }
            return Ok(Self::All);
        }
        Ok(Self::Only(
            tools.iter().map(|t| t.trim().to_owned()).collect(),
        ))
    }

    pub fn allows(&self, tool: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(set) => set.contains(tool),
        }
    }
}

/// Which computers a caller may reach, and with which tools on each. Deny by
/// default: a computer that is not named here does not exist for that caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComputerAccess {
    /// No computers reachable (for room-only callers).
    None,
    /// `computers = { "*" = [...] }`: every computer, including ones configured
    /// later. For the owner.
    Any(ToolAllow),
    /// Only these computers, by name.
    Named(BTreeMap<String, ToolAllow>),
}

impl ComputerAccess {
    fn parse(raw: &BTreeMap<String, Vec<String>>, owner: &str) -> Result<Self> {
        if raw.is_empty() {
            bail!(
                "{owner}: `computers` is empty; name a computer, or use \
                 {{ \"*\" = [\"*\"] }} for every computer"
            );
        }
        if let Some(tools) = raw.get(ANY_COMPUTER) {
            if raw.len() > 1 {
                bail!("{owner}: `computers` mixes \"*\" with computer names");
            }
            return Ok(Self::Any(ToolAllow::parse(
                tools,
                &format!("{owner} `computers.\"*\"`"),
            )?));
        }
        let mut named = BTreeMap::new();
        for (name, tools) in raw {
            let inner = format!("{owner} `computers.{name}`");
            check_computer_name(name, &inner)?;
            named.insert(name.clone(), ToolAllow::parse(tools, &inner)?);
        }
        Ok(Self::Named(named))
    }

    /// One computer, one tool list (the v1 shape, and a pty attach).
    fn one(computer: &str, tools: ToolAllow) -> Self {
        Self::Named(BTreeMap::from([(computer.to_owned(), tools)]))
    }

    /// The tools this caller may use on `computer`, or `None` when it may not
    /// reach it at all.
    pub fn tools_on(&self, computer: &str) -> Option<&ToolAllow> {
        match self {
            Self::None => None,
            Self::Any(tools) => Some(tools),
            Self::Named(named) => named.get(computer),
        }
    }

    /// Is this the `"*"` form? Such a caller is the owner: it reaches computers
    /// added later, and sees `/status` internals.
    pub fn is_any(&self) -> bool {
        matches!(self, Self::Any(_))
    }

    /// Whether this caller reaches no computers at all.
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// The names written in the config, or `None` for `"*"`.
    pub fn names(&self) -> Option<Vec<&str>> {
        match self {
            Self::None => Some(Vec::new()),
            Self::Any(_) => None,
            Self::Named(named) => Some(named.keys().map(String::as_str).collect()),
        }
    }
}

/// A northbound caller: who it is, which computers it may reach, what
/// `POST /mcp` without a path means for it, and which chat rooms it belongs to.
#[derive(Debug, Clone)]
pub struct Principal {
    pub name: String,
    pub computers: ComputerAccess,
    /// What bare `POST /mcp` resolves to. `None` only when this principal has no
    /// computers (room-only caller). Never changes when a computer is added.
    pub default_computer: Option<String>,
    /// Chat rooms this caller is a member of for native MCP tools.
    pub rooms: BTreeSet<String>,
    /// Optional room allowlist for `provision_session_clients` (#64).
    /// `None` means omitted (fall back to `rooms`); `Some(set)` overrides
    /// `rooms` for provisioning authorization without granting data-plane
    /// membership.
    pub provision_rooms: Option<BTreeSet<String>>,
    /// Whether this client can create and manage runtime-created rooms (#53).
    pub manage_rooms: bool,
    /// Whether this client can provision/revoke session-scoped room clients (#50).
    pub provision_session_clients: bool,
    /// Allowed R2 object key prefixes for `r2_presign_put` (PUT-only).
    pub r2_prefixes: BTreeSet<String>,
    /// This caller's in-flight cap on one computer. `None` = half the live
    /// socket's `max_inflight`, rounded up.
    pub max_inflight: Option<usize>,
    /// Optional per-caller override for global `audit_args`.
    pub audit_args: Option<bool>,
}

impl Principal {
    /// Resolve one request's computer against this caller's allowlist. `None`
    /// means not allowed — the caller is told the same thing as for a computer
    /// that does not exist. For bare `POST /mcp` (`computer == None`), a
    /// room-only principal resolves with `computer: None`.
    pub fn resolve(&self, computer: Option<&str>) -> Option<Caller> {
        match computer {
            Some(name) => {
                let tools = self.computers.tools_on(name)?;
                Some(Caller {
                    principal: self.name.clone(),
                    computer: Some(name.to_owned()),
                    tools: Some(tools.clone()),
                    rooms: self.rooms.clone(),
                    manage_rooms: self.manage_rooms,
                    provision_session_clients: self.provision_session_clients,
                    r2_prefixes: self.r2_prefixes.clone(),
                    max_inflight: self.max_inflight,
                    audit_args: self.audit_args,
                    wildcard: self.computers.is_any(),
                    client_token: None,
                    is_session: false,
                    session_room_identity: None,
                    expires_at: None,
                })
            }
            None => match &self.default_computer {
                Some(name) => {
                    let tools = self.computers.tools_on(name)?;
                    Some(Caller {
                        principal: self.name.clone(),
                        computer: Some(name.to_owned()),
                        tools: Some(tools.clone()),
                        rooms: self.rooms.clone(),
                        manage_rooms: self.manage_rooms,
                        provision_session_clients: self.provision_session_clients,
                        r2_prefixes: self.r2_prefixes.clone(),
                        max_inflight: self.max_inflight,
                        audit_args: self.audit_args,
                        wildcard: self.computers.is_any(),
                        client_token: None,
                        is_session: false,
                        session_room_identity: None,
                        expires_at: None,
                    })
                }
                None => {
                    (!self.rooms.is_empty() || self.manage_rooms || !self.r2_prefixes.is_empty())
                        .then(|| Caller {
                            principal: self.name.clone(),
                            computer: None,
                            tools: None,
                            rooms: self.rooms.clone(),
                            manage_rooms: self.manage_rooms,
                            provision_session_clients: self.provision_session_clients,
                            r2_prefixes: self.r2_prefixes.clone(),
                            max_inflight: self.max_inflight,
                            audit_args: self.audit_args,
                            wildcard: false,
                            client_token: None,
                            is_session: false,
                            session_room_identity: None,
                            expires_at: None,
                        })
                }
            },
        }
    }
}

/// One request's resolved identity: who, optional computer, allowed tools,
/// allowed rooms. Policy is evaluated once, here, before any frame is sent.
#[derive(Debug, Clone)]
pub struct Caller {
    pub principal: String,
    pub computer: Option<String>,
    pub tools: Option<ToolAllow>,
    pub rooms: BTreeSet<String>,
    pub manage_rooms: bool,
    pub provision_session_clients: bool,
    pub r2_prefixes: BTreeSet<String>,
    pub max_inflight: Option<usize>,
    /// Optional per-caller override for global `audit_args`.
    pub audit_args: Option<bool>,
    /// The principal's `computers` is `"*"`.
    pub wildcard: bool,
    /// For `[[client]]` requests, the token verifier that authenticated the
    /// caller, used to verify live room membership across SIGHUP reloads.
    pub client_token: Option<Verifier>,
    /// True when this caller is a dynamically provisioned session-scoped client.
    pub is_session: bool,
    /// Room instance identity bound to this session caller (#50, R4-1).
    pub session_room_identity: Option<crate::chat::RoomIdentity>,
    /// Unix-epoch expiry timestamp (seconds) for session-scoped callers (#63).
    pub expires_at: Option<u64>,
}

impl Caller {
    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        self.expires_at.is_some_and(|exp| now_secs >= exp)
    }

    pub fn is_expired(&self) -> bool {
        self.is_expired_at(crate::session_clients::current_unix_secs())
    }
}

#[derive(Debug, Clone)]
pub struct Computer {
    pub name: String,
    pub secret: Verifier,
    pub max_inflight: usize,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub principal: Principal,
    pub token: Verifier,
    /// Set to `Some(room)` for dynamically provisioned session-scoped clients (#50).
    pub session_room: Option<String>,
    /// Room instance identity bound to this session client (#50, R4-1).
    pub session_room_identity: Option<crate::chat::RoomIdentity>,
    /// Unix-epoch expiry timestamp (seconds) for session-scoped clients (#63).
    pub expires_at: Option<u64>,
    /// Session identifier recorded at provisioning time (#63).
    pub session_id: Option<String>,
    /// Optional Tailscale user login (`Tailscale-User-Login`) required for `/mcp`, `/mcp/{computer}`, and `/computers` (#20).
    pub require_user: Option<String>,
    /// Reserved/unsupported: `require_tag` is rejected at config load (requires LocalAPI WhoIs).
    pub require_tag: Option<String>,
}

impl Client {
    /// Resolve one request's computer for this `[[client]]`, recording the
    /// authenticated token verifier for live room-membership checks.
    pub fn resolve(&self, computer: Option<&str>) -> Option<Caller> {
        let mut caller = self.principal.resolve(computer)?;
        caller.client_token = Some(self.token.clone());
        caller.is_session = self.is_session_client();
        caller.session_room_identity = self.session_room_identity.clone();
        caller.expires_at = self.expires_at;
        Some(caller)
    }

    pub fn is_session_client(&self) -> bool {
        self.session_room.is_some()
    }

    pub fn is_expired_at(&self, now_secs: u64) -> bool {
        self.expires_at.is_some_and(|exp| now_secs >= exp)
    }
}

/// One chat room (issue #26): a name and the verifier of its shared secret.
/// The secret alone is the credential — there is no per-member identity.
#[derive(Debug, Clone)]
pub struct ChatRoom {
    pub name: String,
    pub secret: Verifier,
}

#[derive(Debug, Clone)]
pub struct PtyAttach {
    pub principal: Principal,
    pub url: String,
    pub secret_file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Timeouts {
    pub default: Duration,
    pub control: Duration,
    pub tools: BTreeMap<String, Duration>,
}

impl Timeouts {
    pub fn for_tool(&self, tool: &str) -> Duration {
        self.tools.get(tool).copied().unwrap_or(self.default)
    }
}

impl Default for Timeouts {
    fn default() -> Self {
        let mut tools = BTreeMap::new();
        tools.insert("screenshot".to_owned(), DEFAULT_SCREENSHOT_TIMEOUT);
        Self {
            default: DEFAULT_TOOL_TIMEOUT,
            control: DEFAULT_CONTROL_TIMEOUT,
            tools,
        }
    }
}

/// The credentials part of the config: everything that SIGHUP reloads.
#[derive(Debug, Clone)]
pub struct Auth {
    pub computers: Vec<Computer>,
    pub clients: Vec<Client>,
    pub chat_rooms: Vec<ChatRoom>,
}

impl Auth {
    pub fn any_require_user(&self) -> bool {
        self.clients.iter().any(|c| c.require_user.is_some())
    }
    /// Constant-time lookup of a presented northbound bearer.
    pub fn client_for(&self, token: &str) -> Option<&Client> {
        let now = crate::session_clients::current_unix_secs();
        let presented = Verifier::of_secret(token);
        // Compare against every entry so timing does not reveal the position.
        let mut found = None;
        for client in &self.clients {
            if client.token.matches(&presented) && !client.is_expired_at(now) && found.is_none() {
                found = Some(client);
            }
        }
        found
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// Per-computer default for `max_inflight`.
    pub max_inflight: usize,
    pub audit_args: bool,
    pub audit_path: Option<PathBuf>,
    /// Added to the audit's built-in redaction set; never replaces it.
    pub audit_redact_keys: Vec<String>,
    pub room_cursors_path: Option<PathBuf>,
    pub timeouts: Timeouts,
    pub auth: Auth,
    pub pty_attach: Vec<PtyAttach>,
    pub r2_transfer: Option<crate::r2::R2Config>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let raw: RawConfig = toml::from_str(text)?;

        let listen: SocketAddr = raw
            .listen
            .as_deref()
            .unwrap_or(DEFAULT_LISTEN)
            .parse()
            .context("`listen` must be ip:port")?;
        if !listen.ip().is_loopback() && !raw.allow_insecure_bind {
            bail!(
                "`listen = \"{listen}\"` is not loopback. Front the switchboard with \
                 `tailscale serve` or a tunnel, or set `allow_insecure_bind = true` if \
                 this network is private and you accept bearer tokens in clear"
            );
        }

        let max_inflight = raw.max_inflight.unwrap_or(DEFAULT_MAX_INFLIGHT);
        if !(1..=MAX_MAX_INFLIGHT).contains(&max_inflight) {
            bail!("`max_inflight` must be 1..={MAX_MAX_INFLIGHT}");
        }

        let secs = |name: &str, value: u64| -> Result<Duration> {
            if value == 0 || value > MAX_TIMEOUT_SECS {
                bail!("timeout `{name}` must be 1..={MAX_TIMEOUT_SECS} seconds");
            }
            Ok(Duration::from_secs(value))
        };
        let mut timeouts = Timeouts::default();
        if let Some(v) = raw.timeouts.default_secs {
            timeouts.default = secs("default_secs", v)?;
        }
        if let Some(v) = raw.timeouts.control_secs {
            timeouts.control = secs("control_secs", v)?;
        }
        for (tool, v) in &raw.timeouts.tools {
            timeouts.tools.insert(tool.clone(), secs(tool, *v)?);
        }

        // ---- computers -------------------------------------------------
        if raw.vm.is_some() && !raw.computers.is_empty() {
            bail!(
                "[vm] and [[computer]] are both present. [vm] is the v1 form of a single \
                 computer named `{DEFAULT_COMPUTER}`; write every computer as a \
                 [[computer]] block instead"
            );
        }
        let v2_blocks = !raw.computers.is_empty();
        let mut computers: Vec<Computer> = Vec::new();
        if let Some(vm) = &raw.vm {
            computers.push(Computer {
                name: DEFAULT_COMPUTER.to_owned(),
                secret: Verifier::parse(&vm.secret_sha256).context("[vm].secret_sha256")?,
                max_inflight,
            });
        }
        for c in &raw.computers {
            let owner = format!("[[computer]] {:?}", c.name);
            check_computer_name(&c.name, &owner)?;
            if computers.iter().any(|other| other.name == c.name) {
                bail!("{owner}: duplicate name");
            }
            let secret = Verifier::parse(&c.secret_sha256).with_context(|| owner.clone())?;
            if computers.iter().any(|other| other.secret == secret) {
                bail!(
                    "{owner}: `secret_sha256` is already another computer's. The secret \
                     alone selects the slot, so one verifier is one computer"
                );
            }
            computers.push(Computer {
                name: c.name.clone(),
                secret,
                max_inflight: in_flight_cap(c.max_inflight, &owner)?.unwrap_or(max_inflight),
            });
        }
        if computers.is_empty() && raw.chat_rooms.is_empty() && raw.r2_transfer.is_none() {
            bail!("nothing configured: add a [[computer]] or a [[chat_room]]");
        }
        let configured: Vec<&str> = computers.iter().map(|c| c.name.as_str()).collect();

        // ---- r2 transfer -----------------------------------------------
        let r2_transfer = match raw.r2_transfer {
            Some(r2) => {
                let cfg = crate::r2::R2Config {
                    account_id: r2.account_id,
                    bucket: r2.bucket,
                    credentials_file: expand_home(&r2.credentials_file),
                    default_ttl_secs: r2.default_ttl_secs.unwrap_or(crate::r2::DEFAULT_TTL_SECS),
                    max_ttl_secs: r2.max_ttl_secs.unwrap_or(crate::r2::MAX_TTL_SECS),
                    max_content_length_bytes: r2
                        .max_content_length_bytes
                        .unwrap_or(crate::r2::DEFAULT_MAX_CONTENT_LENGTH_BYTES),
                    max_requests_per_minute: r2
                        .max_requests_per_minute
                        .unwrap_or(crate::r2::DEFAULT_MAX_REQUESTS_PER_MINUTE),
                    max_bytes_per_hour: r2
                        .max_bytes_per_hour
                        .unwrap_or(crate::r2::DEFAULT_MAX_BYTES_PER_HOUR),
                };
                cfg.validate()?;
                Some(cfg)
            }
            None => None,
        };

        // ---- chat rooms --------------------------------------------------
        let mut chat_rooms: Vec<ChatRoom> = Vec::new();
        for r in &raw.chat_rooms {
            let owner = format!("[[chat_room]] {:?}", r.name);
            check_name(&r.name, &owner)?;
            if r.name == "." || r.name == ".." {
                bail!("{owner}: `.` and `..` are not room names: they vanish from a URL path");
            }
            if chat_rooms.iter().any(|other| other.name == r.name) {
                bail!("{owner}: duplicate name");
            }
            let secret = Verifier::parse(&r.secret_sha256).with_context(|| owner.clone())?;
            if chat_rooms.iter().any(|other| other.secret == secret) {
                bail!(
                    "{owner}: `secret_sha256` is already another room's. The secret \
                     alone is the room's credential, so one verifier is one room"
                );
            }
            if let Some(computer) = computers.iter().find(|m| m.secret == secret) {
                bail!(
                    "{owner}: secret equals computer {:?}'s secret; they must differ",
                    computer.name
                );
            }
            chat_rooms.push(ChatRoom {
                name: r.name.clone(),
                secret,
            });
        }
        let configured_rooms: Vec<&str> = chat_rooms.iter().map(|r| r.name.as_str()).collect();

        // ---- clients ---------------------------------------------------
        let mut names = HashSet::new();
        let mut clients: Vec<Client> = Vec::new();
        for c in raw.clients {
            let owner = format!("[[client]] {:?}", c.name);
            check_name(&c.name, &owner)?;
            if !names.insert(c.name.clone()) {
                bail!("{owner}: duplicate name");
            }
            let token = Verifier::parse(&c.token_sha256).with_context(|| owner.clone())?;
            if let Some(computer) = computers.iter().find(|m| m.secret == token) {
                bail!(
                    "{owner}: token equals computer {:?}'s secret; they must differ",
                    computer.name
                );
            }
            if let Some(room) = chat_rooms.iter().find(|r| r.secret == token) {
                bail!(
                    "{owner}: token equals chat_room {:?}'s secret; they must differ",
                    room.name
                );
            }
            if clients.iter().any(|other| other.token == token) {
                bail!("{owner}: token is shared with another client");
            }
            let rooms = parse_rooms(&c.rooms, &configured_rooms, &owner, "rooms")?;
            let provision_rooms = c
                .provision_rooms
                .as_deref()
                .map(|list| parse_rooms(list, &configured_rooms, &owner, "provision_rooms"))
                .transpose()?;
            let mut r2_prefixes = BTreeSet::new();
            for raw_prefix in &c.r2_prefixes {
                let normalized = crate::r2::validate_prefix(raw_prefix)
                    .with_context(|| format!("{owner}: `r2_prefixes` entry {raw_prefix:?}"))?;
                r2_prefixes.insert(normalized);
            }
            if !r2_prefixes.is_empty() && r2_transfer.is_none() {
                bail!("{owner}: `r2_prefixes` is set, but `[r2_transfer]` is not configured");
            }
            let access = match (c.tools.as_deref(), c.computers.as_ref()) {
                (Some(_), Some(_)) => bail!(
                    "{owner}: `tools` and `computers` are both set. `tools` is the v1 form \
                     (one computer); keep `computers` only"
                ),
                (Some(tools), None) => {
                    if v2_blocks || computers.is_empty() {
                        bail!(
                            "{owner}: `tools` is the v1 form and names no computer, but this \
                             config has [[computer]] blocks (or no [vm]). Write \
                             `computers = {{ <name> = [...] }}`"
                        );
                    }
                    ComputerAccess::one(DEFAULT_COMPUTER, ToolAllow::parse(tools, &owner)?)
                }
                (None, Some(map)) => ComputerAccess::parse(map, &owner)?,
                (None, None) => {
                    if rooms.is_empty()
                        && !c.manage_rooms
                        && !c.provision_session_clients
                        && r2_prefixes.is_empty()
                    {
                        bail!(
                            "{owner}: no `computers`, no `rooms`, and no `r2_prefixes`; name at \
                             least one computer and its tools (or {{ \"*\" = [\"*\"] }}), list \
                             `rooms`, or list `r2_prefixes`"
                        );
                    }
                    ComputerAccess::None
                }
            };
            check_names_exist(&access, &configured, &owner)?;
            let default_computer =
                resolve_default(c.default_computer.as_deref(), &access, &configured, &owner)?;
            clients.push(Client {
                principal: Principal {
                    name: c.name,
                    computers: access,
                    default_computer,
                    rooms,
                    provision_rooms,
                    manage_rooms: c.manage_rooms,
                    provision_session_clients: c.provision_session_clients,
                    r2_prefixes,
                    max_inflight: in_flight_cap(c.max_inflight, &owner)?,
                    audit_args: c.audit_args,
                },
                token,
                session_room: None,
                session_room_identity: None,
                expires_at: None,
                session_id: None,
                require_user: match c.require_user {
                    Some(u) => {
                        let trimmed = u.trim().to_string();
                        if trimmed.is_empty() {
                            anyhow::bail!("{owner}: require_user must not be empty");
                        }
                        if !listen.ip().is_loopback() {
                            anyhow::bail!(
                                "{owner}: require_user requires a loopback listen address behind tailscale serve (direct-bind cannot trust Tailscale-User-Login headers)"
                            );
                        }
                        if c.manage_rooms || c.provision_session_clients {
                            anyhow::bail!(
                                "{owner}: require_user cannot be combined with manage_rooms or provision_session_clients"
                            );
                        }
                        Some(trimmed)
                    }
                    None => None,
                },
                require_tag: if c.require_tag.is_some() {
                    anyhow::bail!(
                        "{owner}: require_tag is not supported via tailscale serve headers (requires LocalAPI WhoIs)"
                    );
                } else {
                    None
                },
            });
        }

        // ---- pty attaches ----------------------------------------------
        let mut pty_attach: Vec<PtyAttach> = Vec::new();
        for p in raw.pty_attach {
            let owner = format!("[[pty_attach]] {:?}", p.name);
            check_name(&p.name, &owner)?;
            if !names.insert(p.name.clone()) {
                bail!("{owner}: name is already used by a client or attach");
            }
            check_transport_url(
                &p.url,
                "wss",
                "ws",
                p.allow_insecure_transport,
                &owner,
                "`ws://` to a non-loopback host sends the attach secret in clear; use `wss://` \
                 or set `allow_insecure_transport = true` (acceptable over a tailnet IP)",
            )?;
            if pty_attach
                .iter()
                .any(|other: &PtyAttach| other.url == p.url)
            {
                bail!(
                    "{owner}: another [[pty_attach]] already dials this url; \
                     two dialers on one session evict each other"
                );
            }
            let rooms = parse_rooms(&p.rooms, &configured_rooms, &owner, "rooms")?;
            let (access, default_computer) = match (p.computer.as_deref(), p.tools.as_deref()) {
                (Some(name), Some(raw_tools)) => {
                    if !configured.contains(&name) {
                        bail!("{owner}: `computer = {name:?}` is not a configured computer");
                    }
                    let tools = ToolAllow::parse(raw_tools, &owner)?;
                    (ComputerAccess::one(name, tools), Some(name.to_owned()))
                }
                (Some(name), None) => {
                    if !configured.contains(&name) {
                        bail!("{owner}: `computer = {name:?}` is not a configured computer");
                    }
                    bail!("{owner}: `tools` is required when `computer` is set");
                }
                (None, Some(raw_tools)) => {
                    if configured.len() == 1 {
                        let name = configured[0].to_owned();
                        let tools = ToolAllow::parse(raw_tools, &owner)?;
                        (ComputerAccess::one(&name, tools), Some(name))
                    } else if configured.is_empty() {
                        bail!("{owner}: `tools` is set, but no [[computer]] is configured");
                    } else {
                        bail!(
                            "{owner}: `computer` is required: {} computers are configured, so which \
                             one is lent to this session cannot be guessed",
                            configured.len()
                        );
                    }
                }
                (None, None) => {
                    if rooms.is_empty() {
                        bail!("{owner}: must configure `tools` (for a computer) or `rooms`");
                    }
                    (ComputerAccess::None, None)
                }
            };
            pty_attach.push(PtyAttach {
                principal: Principal {
                    name: p.name,
                    computers: access,
                    default_computer,
                    rooms,
                    provision_rooms: None,
                    manage_rooms: false,
                    provision_session_clients: false,
                    r2_prefixes: BTreeSet::new(),
                    max_inflight: in_flight_cap(p.max_inflight, &owner)?,
                    audit_args: None,
                },
                url: p.url,
                secret_file: expand_home(&p.secret_file),
            });
        }

        for key in &raw.audit_redact_keys {
            let trimmed = key.trim();
            if trimmed.is_empty() || trimmed.chars().count() > MAX_REDACT_KEY_CHARS {
                bail!("audit_redact_keys: {key:?} must be 1-{MAX_REDACT_KEY_CHARS} characters");
            }
            // Separators are ignored when names are compared, so a name made only
            // of them would match nothing.
            if crate::audit::normalise(trimmed).is_empty() {
                bail!("audit_redact_keys: {key:?} has no letters or digits, so it matches nothing");
            }
        }

        let room_only = computers.is_empty() && !chat_rooms.is_empty();
        if clients.is_empty() && pty_attach.is_empty() && !room_only {
            bail!(
                "no [[client]] and no [[pty_attach]]: nothing could ever call a computer \
                 (add a [[client]], a [[pty_attach]], or omit [[computer]] for room-only [[chat_room]] mode)"
            );
        }

        Ok(Self {
            listen,
            max_inflight,
            audit_args: raw.audit_args,
            audit_path: raw.audit_path.as_deref().map(expand_home),
            audit_redact_keys: raw.audit_redact_keys,
            room_cursors_path: raw.room_cursors_path.as_deref().map(expand_home),
            timeouts,
            auth: Auth {
                computers,
                clients,
                chat_rooms,
            },
            pty_attach,
            r2_transfer,
        })
    }

    /// Human-readable startup mode line (`room-only` when no `[[computer]]` is
    /// configured, `relay` otherwise).
    pub fn mode_summary(&self) -> String {
        let computers = self.auth.computers.len();
        let rooms = self.auth.chat_rooms.len();
        let room_word = if rooms == 1 { "room" } else { "rooms" };
        if computers == 0 {
            format!("mode: room-only (0 computers, {rooms} {room_word})")
        } else {
            let comp_word = if computers == 1 {
                "computer"
            } else {
                "computers"
            };
            format!("mode: relay ({computers} {comp_word}, {rooms} {room_word})")
        }
    }

    /// Every caller that may reach every computer, now and later. Startup and
    /// `check` name these, because adding a computer widens them silently.
    pub fn wildcard_clients(&self) -> Vec<&str> {
        self.auth
            .clients
            .iter()
            .filter(|c| c.principal.computers.is_any())
            .map(|c| c.principal.name.as_str())
            .collect()
    }

    /// Computers no client and no pty attach may use. `check` warns about them:
    /// a configured computer nobody can reach is either a typo or dead config.
    pub fn unused_computers(&self) -> Vec<&str> {
        let principals = || {
            self.auth
                .clients
                .iter()
                .map(|c| &c.principal)
                .chain(self.pty_attach.iter().map(|p| &p.principal))
        };
        if principals().any(|p| p.computers.is_any()) {
            return Vec::new();
        }
        let mut used: BTreeSet<&str> = BTreeSet::new();
        for principal in principals() {
            if let Some(names) = principal.computers.names() {
                used.extend(names);
            }
        }
        self.auth
            .computers
            .iter()
            .map(|c| c.name.as_str())
            .filter(|name| !used.contains(name))
            .collect()
    }

    /// Whether any `[[client]]` or `[[pty_attach]]` has `rooms` configured
    /// while `room_cursors_path` is unset.
    pub fn has_unpersisted_room_cursors(&self) -> bool {
        let any_room_members = self
            .auth
            .clients
            .iter()
            .map(|c| &c.principal)
            .chain(self.pty_attach.iter().map(|p| &p.principal))
            .any(|p| !p.rooms.is_empty());
        any_room_members && self.room_cursors_path.is_none()
    }
}

/// `default_computer`, or the only reachable computer when there is exactly one.
fn resolve_default(
    wanted: Option<&str>,
    access: &ComputerAccess,
    configured: &[&str],
    owner: &str,
) -> Result<Option<String>> {
    if let Some(name) = wanted {
        if !configured.contains(&name) {
            bail!("{owner}: `default_computer = {name:?}` is not a configured computer");
        }
        if access.tools_on(name).is_none() {
            bail!(
                "{owner}: `default_computer = {name:?}` is not in this caller's `computers`, \
                 so POST /mcp would resolve to a computer it may not use"
            );
        }
        return Ok(Some(name.to_owned()));
    }
    match access {
        ComputerAccess::None => Ok(None),
        // `"*"` reaches computers that do not exist yet, so bare /mcp must be
        // pinned by hand or its meaning would depend on the config order.
        ComputerAccess::Any(_) => bail!(
            "{owner}: `computers = {{ \"*\" = … }}` reaches every computer, so \
             `default_computer` is required to fix what POST /mcp means"
        ),
        ComputerAccess::Named(named) if named.len() == 1 => {
            Ok(Some(named.keys().next().expect("len == 1").clone()))
        }
        ComputerAccess::Named(named) => bail!(
            "{owner}: {} computers are reachable, so `default_computer` is required to fix \
             what POST /mcp means",
            named.len()
        ),
    }
}

fn parse_rooms(
    rooms: &[String],
    configured_rooms: &[&str],
    owner: &str,
    field: &str,
) -> Result<BTreeSet<String>> {
    let mut set = BTreeSet::new();
    for r in rooms {
        if !configured_rooms.contains(&r.as_str()) {
            bail!(
                "{owner}: `{field}` names {r:?}, which is not a configured [[chat_room]]. \
                 A room that exists later would inherit this grant"
            );
        }
        set.insert(r.clone());
    }
    Ok(set)
}

/// Validate a URL for TLS vs loopback-only plaintext transport.
pub fn check_transport_url(
    url: &str,
    tls_scheme: &str,
    plain_scheme: &str,
    allow_insecure: bool,
    owner: &str,
    insecure_msg: &str,
) -> Result<()> {
    let uri: tokio_tungstenite::tungstenite::http::Uri = url
        .parse()
        .with_context(|| format!("{owner}: `url` is not a valid URL"))?;
    let host = uri
        .host()
        .with_context(|| format!("{owner}: `url` has no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match uri.scheme_str() {
        Some(s) if s == tls_scheme => Ok(()),
        Some(s) if s == plain_scheme => {
            let loopback = host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            if !loopback && !allow_insecure {
                bail!("{owner}: {insecure_msg}");
            }
            Ok(())
        }
        _ => bail!("{owner}: `url` must be {plain_scheme}:// or {tls_scheme}://"),
    }
}

/// Every computer a caller names must already be configured. Without this a
/// typo grants nothing today and pre-grants access to whatever takes that name
/// later.
fn check_names_exist(access: &ComputerAccess, configured: &[&str], owner: &str) -> Result<()> {
    let Some(names) = access.names() else {
        return Ok(());
    };
    for name in names {
        if !configured.contains(&name) {
            bail!(
                "{owner}: `computers` names {name:?}, which is not a configured [[computer]]. \
                 A name that exists later would inherit this grant"
            );
        }
    }
    Ok(())
}

fn in_flight_cap(value: Option<usize>, owner: &str) -> Result<Option<usize>> {
    if let Some(n) = value {
        if !(1..=MAX_MAX_INFLIGHT).contains(&n) {
            bail!("{owner}: `max_inflight` must be 1..={MAX_MAX_INFLIGHT}");
        }
    }
    Ok(value)
}

/// Whether `name` satisfies the client / pty-attach naming rule:
/// 1-64 characters of `[A-Za-z0-9._-]`.
pub fn is_valid_client_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Client and pty-attach names. v1's rule, `.` included.
fn check_name(name: &str, owner: &str) -> Result<()> {
    if !is_valid_client_name(name) {
        bail!("{owner}: name must be 1-64 chars of [A-Za-z0-9._-]");
    }
    Ok(())
}

/// Computer names. Stricter than [`check_name`]: no `.`, because a bare TOML
/// key such as `rpi1.local` is a dotted key and would make a nested table.
fn check_computer_name(name: &str, owner: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if !ok {
        if name.contains('.') {
            bail!(
                "{owner}: a computer name may not contain `.`: as a bare TOML key \
                 `{name}` is a dotted key and would make a nested table. Use \
                 `{}` instead",
                name.replace('.', "-")
            );
        }
        bail!("{owner}: a computer name must be 1-64 chars of [A-Za-z0-9_-]");
    }
    Ok(())
}

pub fn expand_home(path: &str) -> PathBuf {
    match path.strip_prefix("~/") {
        Some(rest) => std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(rest),
        None => PathBuf::from(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(secret: &str) -> String {
        Verifier::of_secret(secret).render()
    }

    /// A v1 file: `[vm]` plus a client with `tools`.
    fn base(extra: &str) -> String {
        format!(
            "[vm]\nsecret_sha256 = \"{}\"\n\n[[client]]\nname = \"connect\"\ntoken_sha256 = \"{}\"\ntools = [\"screenshot\", \"sys_info\"]\n{extra}",
            v("vm"),
            v("c1")
        )
    }

    /// A v2 file with `n` computers (`m1`, `m2`, …) and no clients.
    fn computers(n: usize) -> String {
        (1..=n)
            .map(|i| {
                format!(
                    "[[computer]]\nname = \"m{i}\"\nsecret_sha256 = \"{}\"\n\n",
                    v(&format!("m{i}"))
                )
            })
            .collect()
    }

    fn client(extra: &str) -> String {
        format!(
            "[[client]]\nname = \"c\"\ntoken_sha256 = \"{}\"\n{extra}",
            v("ct")
        )
    }

    fn err(text: &str) -> String {
        format!("{:#}", Config::parse(text).unwrap_err())
    }

    #[test]
    fn minimal_config_has_narrow_defaults() {
        let c = Config::parse(&base("")).unwrap();
        assert_eq!(c.listen.to_string(), DEFAULT_LISTEN);
        assert_eq!(c.max_inflight, DEFAULT_MAX_INFLIGHT);
        assert_eq!(
            c.timeouts.for_tool("screenshot"),
            DEFAULT_SCREENSHOT_TIMEOUT
        );
        assert_eq!(c.timeouts.for_tool("bash"), DEFAULT_TOOL_TIMEOUT);
        let client = c.auth.client_for("c1").unwrap();
        let caller = client.principal.resolve(None).unwrap();
        assert!(caller.tools.as_ref().unwrap().allows("screenshot"));
        assert!(!caller.tools.as_ref().unwrap().allows("bash"));
        assert!(c.auth.client_for("vm").is_none());
    }

    // ---- v1 compatibility -------------------------------------------------

    #[test]
    fn a_v1_config_maps_to_the_default_computer_exactly() {
        let attach = "[[pty_attach]]\nname = \"pod\"\nurl = \"ws://127.0.0.1:8091/tools/attach/s\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n";
        let c = Config::parse(&base(attach)).unwrap();
        // [vm] became one computer named `default`, with the global max_inflight.
        assert_eq!(c.auth.computers.len(), 1);
        assert_eq!(c.auth.computers[0].name, DEFAULT_COMPUTER);
        assert_eq!(c.auth.computers[0].max_inflight, DEFAULT_MAX_INFLIGHT);
        assert!(c.auth.computers[0].secret == Verifier::of_secret("vm"));
        // `tools` became computers = { default = [...] }, default_computer = default.
        let p = &c.auth.client_for("c1").unwrap().principal;
        assert_eq!(p.default_computer.as_deref(), Some(DEFAULT_COMPUTER));
        assert!(!p.computers.is_any());
        assert!(p.computers.tools_on(DEFAULT_COMPUTER).is_some());
        assert!(p.computers.tools_on("macmini").is_none());
        assert_eq!(p.max_inflight, None);
        // [[pty_attach]] without `computer` targets `default`.
        assert_eq!(
            c.pty_attach[0].principal.default_computer.as_deref(),
            Some(DEFAULT_COMPUTER)
        );
        assert!(c.unused_computers().is_empty());
    }

    #[test]
    fn refuses_vm_together_with_computer_blocks() {
        let block = format!(
            "\n[[computer]]\nname = \"m1\"\nsecret_sha256 = \"{}\"\n",
            v("m1")
        );
        let text = format!("{}{block}", base(""));
        assert!(err(&text).contains("[vm] and [[computer]]"));
    }

    #[test]
    fn refuses_v1_tools_beside_computer_blocks() {
        let text = format!("{}{}", computers(1), client("tools = [\"*\"]\n"));
        assert!(err(&text).contains("v1 form"));
        // ... and `tools` beside `computers` on one client.
        let both = format!(
            "{}{}",
            computers(1),
            client("tools = [\"*\"]\ncomputers = { m1 = [\"*\"] }\n")
        );
        assert!(err(&both).contains("both set"));
        // ... and neither.
        assert!(err(&format!("{}{}", computers(1), client(""))).contains("no `computers`"));
    }

    // ---- computer identity ------------------------------------------------

    #[test]
    fn refuses_a_duplicate_verifier_anywhere() {
        // computer against computer
        let dup = format!(
            "{}[[computer]]\nname = \"m2\"\nsecret_sha256 = \"{}\"\n{}",
            computers(1),
            v("m1"),
            client("computers = { m1 = [\"*\"] }\n")
        );
        assert!(err(&dup).contains("already another computer's"));
        // computer against client
        let shared = format!(
            "{}[[client]]\nname = \"c\"\ntoken_sha256 = \"{}\"\ncomputers = {{ m1 = [\"*\"] }}\n",
            computers(1),
            v("m1")
        );
        assert!(err(&shared).contains("must differ"));
        // client against client (v1 rule kept)
        let twice = format!(
            "{}{}[[client]]\nname = \"d\"\ntoken_sha256 = \"{}\"\ncomputers = {{ m1 = [\"*\"] }}\n",
            computers(1),
            client("computers = { m1 = [\"*\"] }\n"),
            v("ct")
        );
        assert!(err(&twice).contains("shared with another client"));
        // duplicate computer name
        let same_name = format!(
            "{}[[computer]]\nname = \"m1\"\nsecret_sha256 = \"{}\"\n{}",
            computers(1),
            v("other"),
            client("computers = { m1 = [\"*\"] }\n")
        );
        assert!(err(&same_name).contains("duplicate name"));
    }

    #[test]
    fn refuses_a_dot_in_a_computer_name() {
        let text = format!(
            "[[computer]]\nname = \"rpi1.local\"\nsecret_sha256 = \"{}\"\n{}",
            v("m1"),
            client("computers = { m1 = [\"*\"] }\n")
        );
        let message = err(&text);
        assert!(message.contains("may not contain `.`"), "{message}");
        assert!(message.contains("rpi1-local"), "{message}");
        // The same rule applies to a `computers` key.
        let key = format!(
            "{}{}",
            computers(1),
            client("computers = { \"m1.local\" = [\"*\"] }\n")
        );
        assert!(err(&key).contains("may not contain `.`"));
        // Clients keep v1's rule, `.` included.
        let dotted = format!(
            "{}[[client]]\nname = \"a.b\"\ntoken_sha256 = \"{}\"\ncomputers = {{ m1 = [\"*\"] }}\n",
            computers(1),
            v("ct")
        );
        assert!(Config::parse(&dotted).is_ok());
    }

    #[test]
    fn per_computer_max_inflight_overrides_the_global_default() {
        let text = format!(
            "max_inflight = 8\n[[computer]]\nname = \"m1\"\nsecret_sha256 = \"{}\"\nmax_inflight = 4\n{}",
            v("m1"),
            client("computers = { m1 = [\"*\"] }\n")
        );
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.auth.computers[0].max_inflight, 4);
        let bad = text.replace("max_inflight = 4", "max_inflight = 65");
        assert!(err(&bad).contains("must be 1..=64"));
    }

    // ---- per-caller access ------------------------------------------------

    #[test]
    fn refuses_wildcard_mixed_with_named_computers() {
        let text = format!(
            "{}{}",
            computers(1),
            client("default_computer = \"m1\"\ncomputers = { \"*\" = [\"*\"], m1 = [\"*\"] }\n")
        );
        assert!(err(&text).contains("mixes \"*\" with computer names"));
    }

    #[test]
    fn refuses_an_empty_computers_table() {
        let text = format!("{}{}", computers(1), client("computers = {}\n"));
        assert!(err(&text).contains("`computers` is empty"));
        // An empty tool list on a named computer is v1's rule.
        let empty_tools = format!("{}{}", computers(1), client("computers = { m1 = [] }\n"));
        assert!(err(&empty_tools).contains("`tools` is empty"));
        let mixed = format!(
            "{}{}",
            computers(1),
            client("computers = { m1 = [\"*\", \"bash\"] }\n")
        );
        assert!(err(&mixed).contains("mixes \"*\" with names"));
    }

    #[test]
    fn requires_default_computer_when_more_than_one_is_reachable() {
        // One named computer: optional, and it is the default.
        let one = format!(
            "{}{}",
            computers(2),
            client("computers = { m1 = [\"*\"] }\n")
        );
        let c = Config::parse(&one).unwrap();
        assert_eq!(
            c.auth.clients[0].principal.default_computer.as_deref(),
            Some("m1")
        );
        // Two named: required.
        let two = format!(
            "{}{}",
            computers(2),
            client("computers = { m1 = [\"*\"], m2 = [\"*\"] }\n")
        );
        assert!(err(&two).contains("`default_computer` is required"));
        let fixed = format!(
            "{}{}",
            computers(2),
            client("default_computer = \"m2\"\ncomputers = { m1 = [\"*\"], m2 = [\"*\"] }\n")
        );
        assert_eq!(
            Config::parse(&fixed).unwrap().auth.clients[0]
                .principal
                .default_computer
                .as_deref(),
            Some("m2")
        );
        // `"*"` reaches computers added later, so it always needs one.
        let any = format!(
            "{}{}",
            computers(1),
            client("computers = { \"*\" = [\"*\"] }\n")
        );
        assert!(err(&any).contains("`default_computer` is required"));
        let any_ok = format!(
            "{}{}",
            computers(1),
            client("default_computer = \"m1\"\ncomputers = { \"*\" = [\"*\"] }\n")
        );
        let c = Config::parse(&any_ok).unwrap();
        assert!(c.auth.clients[0].principal.computers.is_any());
        assert_eq!(c.wildcard_clients(), vec!["c"]);
    }

    #[test]
    fn refuses_a_computer_name_that_is_not_configured() {
        let typo = format!(
            "{}{}",
            computers(1),
            client("computers = { macmni = [\"*\"] }\n")
        );
        assert!(err(&typo).contains("not a configured [[computer]]"));
        let default_typo = format!(
            "{}{}",
            computers(1),
            client("default_computer = \"nope\"\ncomputers = { m1 = [\"*\"] }\n")
        );
        assert!(err(&default_typo).contains("not a configured computer"));
        // Configured, but not this caller's.
        let unreachable = format!(
            "{}{}",
            computers(2),
            client("default_computer = \"m2\"\ncomputers = { m1 = [\"*\"] }\n")
        );
        assert!(err(&unreachable).contains("not in this caller's `computers`"));
        let attach_typo = format!(
            "{}{}{}",
            computers(1),
            client("computers = { m1 = [\"*\"] }\n"),
            "[[pty_attach]]\nname = \"pod\"\ncomputer = \"nope\"\nurl = \"ws://127.0.0.1:1/t\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n"
        );
        assert!(err(&attach_typo).contains("is not a configured computer"));
    }

    #[test]
    fn refuses_a_per_caller_max_inflight_out_of_range() {
        for bad in ["0", "65"] {
            let text = format!(
                "{}{}",
                computers(1),
                client(&format!(
                    "computers = {{ m1 = [\"*\"] }}\nmax_inflight = {bad}\n"
                ))
            );
            assert!(err(&text).contains("must be 1..=64"), "{bad}");
        }
        let ok = format!(
            "{}{}",
            computers(1),
            client("computers = { m1 = [\"*\"] }\nmax_inflight = 4\n")
        );
        assert_eq!(
            Config::parse(&ok).unwrap().auth.clients[0]
                .principal
                .max_inflight,
            Some(4)
        );
    }

    // ---- pty attaches -----------------------------------------------------

    #[test]
    fn pty_attach_names_its_computer_when_there_are_several() {
        let attach = |extra: &str| {
            format!(
                "{}{}[[pty_attach]]\nname = \"pod\"\n{extra}url = \"ws://127.0.0.1:8091/tools/attach/s\"\nsecret_file = \"/tmp/x\"\ntools = [\"screenshot\"]\n",
                computers(2),
                client("computers = { m1 = [\"*\"] }\n"),
            )
        };
        assert!(err(&attach("")).contains("`computer` is required"));
        let c = Config::parse(&attach("computer = \"m2\"\n")).unwrap();
        let p = &c.pty_attach[0].principal;
        assert_eq!(p.default_computer.as_deref(), Some("m2"));
        assert!(p.computers.tools_on("m2").unwrap().allows("screenshot"));
        assert!(p.computers.tools_on("m1").is_none());
        // One computer: `computer` may be left out.
        let single = format!(
            "{}{}[[pty_attach]]\nname = \"pod\"\nurl = \"ws://127.0.0.1:8091/t\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\nmax_inflight = 3\n",
            computers(1),
            client("computers = { m1 = [\"*\"] }\n"),
        );
        let c = Config::parse(&single).unwrap();
        assert_eq!(
            c.pty_attach[0].principal.default_computer.as_deref(),
            Some("m1")
        );
        assert_eq!(c.pty_attach[0].principal.max_inflight, Some(3));
    }

    #[test]
    fn check_warns_about_a_computer_no_caller_may_use() {
        let text = format!(
            "{}{}",
            computers(2),
            client("computers = { m1 = [\"*\"] }\n")
        );
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.unused_computers(), vec!["m2"]);
        // A pty attach counts as a caller.
        let lent = format!(
            "{}{}[[pty_attach]]\nname = \"pod\"\ncomputer = \"m2\"\nurl = \"ws://127.0.0.1:1/t\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n",
            computers(2),
            client("computers = { m1 = [\"*\"] }\n"),
        );
        assert!(Config::parse(&lent).unwrap().unused_computers().is_empty());
        // So does a `"*"` client, including for computers added later.
        let any = format!(
            "{}{}",
            computers(2),
            client("default_computer = \"m1\"\ncomputers = { \"*\" = [\"*\"] }\n")
        );
        assert!(Config::parse(&any).unwrap().unused_computers().is_empty());
    }

    // ---- unchanged v1 rules ----------------------------------------------

    #[test]
    fn refuses_public_bind_unless_asked() {
        let text = format!("listen = \"0.0.0.0:8790\"\n{}", base(""));
        assert!(Config::parse(&text).is_err());
        let text = format!(
            "listen = \"0.0.0.0:8790\"\nallow_insecure_bind = true\n{}",
            base("")
        );
        assert!(Config::parse(&text).is_ok());
    }

    #[test]
    fn refuses_plaintext_to_a_remote_pod_unless_asked() {
        let attach = "[[pty_attach]]\nname = \"pod\"\nurl = \"ws://100.67.90.88:8091/tools/attach/s\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n";
        assert!(Config::parse(&base(attach)).is_err());
        let attach_ok = format!("{attach}allow_insecure_transport = true\n");
        assert!(Config::parse(&base(&attach_ok)).is_ok());
        let local = "[[pty_attach]]\nname = \"pod\"\nurl = \"ws://127.0.0.1:8091/tools/attach/s\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n";
        assert!(Config::parse(&base(local)).is_ok());
        let v6 = "[[pty_attach]]\nname = \"pod\"\nurl = \"ws://[::1]:8091/tools/attach/s\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n";
        assert!(Config::parse(&base(v6)).is_ok(), "[::1] is loopback");
        let dup = format!("{local}[[pty_attach]]\nname = \"pod2\"\nurl = \"ws://127.0.0.1:8091/tools/attach/s\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n");
        assert!(
            Config::parse(&base(&dup)).is_err(),
            "two dialers on one session"
        );
        let http = "[[pty_attach]]\nname = \"pod\"\nurl = \"https://x/tools/attach/s\"\nsecret_file = \"/tmp/x\"\ntools = [\"*\"]\n";
        assert!(Config::parse(&base(http)).is_err());
    }

    #[test]
    fn refuses_shared_or_reused_credentials_and_bad_lists() {
        let dup = format!(
            "[[client]]\nname = \"pty\"\ntoken_sha256 = \"{}\"\ntools = [\"*\"]\n",
            v("c1")
        );
        assert!(Config::parse(&base(&dup)).is_err());
        let vm_reuse = format!(
            "[[client]]\nname = \"pty\"\ntoken_sha256 = \"{}\"\ntools = [\"*\"]\n",
            v("vm")
        );
        assert!(Config::parse(&base(&vm_reuse)).is_err());
        let mixed = format!(
            "[[client]]\nname = \"pty\"\ntoken_sha256 = \"{}\"\ntools = [\"*\", \"bash\"]\n",
            v("c2")
        );
        assert!(Config::parse(&base(&mixed)).is_err());
        assert!(Config::parse(&format!("max_inflight = 0\n{}", base(""))).is_err());
        assert!(Config::parse(&format!("max_inflight = 65\n{}", base(""))).is_err());
    }

    #[test]
    fn refuses_a_config_with_no_computer() {
        let text = client("computers = { m1 = [\"*\"] }\n");
        assert!(err(&text).contains("nothing configured: add a [[computer]] or a [[chat_room]]"));
    }

    #[test]
    fn mode_summary_reports_room_only_and_relay() {
        let room_only = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"agent\"\ntoken_sha256 = \"{}\"\nrooms = [\"ops\"]\n",
            v("r1"),
            v("c1")
        );
        assert_eq!(
            Config::parse(&room_only).unwrap().mode_summary(),
            "mode: room-only (0 computers, 1 room)"
        );

        let two_rooms = format!(
            "{room_only}[[chat_room]]\nname = \"dev\"\nsecret_sha256 = \"{}\"\n",
            v("r2")
        );
        assert_eq!(
            Config::parse(&two_rooms).unwrap().mode_summary(),
            "mode: room-only (0 computers, 2 rooms)"
        );

        assert_eq!(
            Config::parse(&base("")).unwrap().mode_summary(),
            "mode: relay (1 computer, 0 rooms)"
        );
    }

    #[test]
    fn shipped_example_parses_once_filled_in() {
        let example = include_str!("../openab-sb.toml.example");
        let parts: Vec<&str> = example.split("sha256:REPLACE_ME").collect();
        let mut filled = parts[0].to_owned();
        for (i, part) in parts[1..].iter().enumerate() {
            filled.push_str(&v(&format!("secret-{i}")));
            filled.push_str(part);
        }
        let c = Config::parse(&filled).unwrap();
        assert_eq!(c.auth.computers.len(), 2);
        assert_eq!(c.auth.clients.len(), 2);
        assert_eq!(c.timeouts.for_tool("bash"), Duration::from_secs(60));
        assert!(c.unused_computers().is_empty());
        assert_eq!(c.wildcard_clients(), vec!["agent"]);
    }

    #[test]
    fn shipped_rooms_example_parses_once_filled_in() {
        let example = include_str!("../openab-sb.rooms.toml.example");
        let parts: Vec<&str> = example.split("sha256:REPLACE_ME").collect();
        let mut filled = parts[0].to_owned();
        for (i, part) in parts[1..].iter().enumerate() {
            filled.push_str(&v(&format!("rooms-secret-{i}")));
            filled.push_str(part);
        }
        let c = Config::parse(&filled).unwrap();
        assert!(c.auth.computers.is_empty());
        assert_eq!(c.auth.chat_rooms.len(), 1);
        assert_eq!(c.auth.chat_rooms[0].name, "ops");
        assert_eq!(c.auth.clients.len(), 1);
        assert_eq!(c.auth.clients[0].principal.name, "agent");
        assert_eq!(c.mode_summary(), "mode: room-only (0 computers, 1 room)");
    }

    #[test]
    fn audit_redact_keys_are_read_and_checked() {
        assert!(Config::parse(&base(""))
            .unwrap()
            .audit_redact_keys
            .is_empty());
        let text = format!("audit_redact_keys = [\"otp_code\"]\n{}", base(""));
        assert_eq!(
            Config::parse(&text).unwrap().audit_redact_keys,
            vec!["otp_code"]
        );
        let text = format!("audit_redact_keys = [\" \"]\n{}", base(""));
        assert!(err(&text).contains("audit_redact_keys"));
        let text = format!("audit_redact_keys = [\"_-.\"]\n{}", base(""));
        assert!(err(&text).contains("matches nothing"));
    }

    #[test]
    fn rejects_unknown_keys() {
        let text = format!("lisen = \"127.0.0.1:1\"\n{}", base(""));
        assert!(Config::parse(&text).is_err());
    }

    #[test]
    fn chat_rooms_parse_and_authenticate() {
        let text = base(&format!(
            "\n[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n",
            v("room-secret")
        ));
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.auth.chat_rooms.len(), 1);
        // The credential check itself lives in `ChatStore::open`.
        assert_eq!(c.auth.chat_rooms[0].name, "ops");
        assert!(c.auth.chat_rooms[0]
            .secret
            .matches(&Verifier::of_secret("room-secret")));
    }

    #[test]
    fn chat_rooms_reject_duplicates_and_borrowed_secrets() {
        let room = |name: &str, secret: &str| {
            format!(
                "\n[[chat_room]]\nname = \"{name}\"\nsecret_sha256 = \"{}\"\n",
                v(secret)
            )
        };
        // Duplicate name.
        let text = base(&format!("{}{}", room("ops", "s1"), room("ops", "s2")));
        assert!(err(&text).contains("duplicate name"));
        // One secret, two rooms: the secret alone is the credential.
        let text = base(&format!("{}{}", room("ops", "s1"), room("dev", "s1")));
        assert!(err(&text).contains("already another room's"));
        // A room secret that is the computer's secret (base's [vm] is "vm").
        let text = base(&room("ops", "vm"));
        assert!(err(&text).contains("must differ"));
        // A room secret that is a client's token (base's client is "c1").
        let text = base(&room("ops", "c1"));
        assert!(err(&text).contains("must differ"));
        // `.` and `..` vanish from `/chat/{room}/...` paths.
        for name in [".", ".."] {
            let text = base(&room(name, "s1"));
            assert!(err(&text).contains("not room names"), "{name}");
        }
    }

    #[test]
    fn room_only_config_and_room_membership_parse_cleanly() {
        let text = format!(
            r#"
room_cursors_path = "/tmp/test-cursors.json"

[[chat_room]]
name = "ops"
secret_sha256 = "{room}"

[[client]]
name = "agent-a"
token_sha256 = "{ca}"
rooms = ["ops"]

[[pty_attach]]
name = "pod-1"
url = "ws://127.0.0.1:8091/tools/attach/s"
secret_file = "/tmp/s"
rooms = ["ops"]
"#,
            room = v("room-s"),
            ca = v("tok-a"),
        );
        let c = Config::parse(&text).unwrap();
        assert!(c.auth.computers.is_empty());
        assert_eq!(
            c.room_cursors_path,
            Some(PathBuf::from("/tmp/test-cursors.json"))
        );
        let p = &c.auth.client_for("tok-a").unwrap().principal;
        assert!(p.computers.is_none());
        assert!(p.default_computer.is_none());
        assert!(p.rooms.contains("ops"));
        let caller = p.resolve(None).unwrap();
        assert!(caller.computer.is_none());
        assert!(caller.rooms.contains("ops"));
        // Named computer lookup still refuses for a room-only caller.
        assert!(p.resolve(Some("m1")).is_none());

        let attach_caller = c.pty_attach[0].principal.resolve(None).unwrap();
        assert!(attach_caller.computer.is_none());
        assert!(attach_caller.rooms.contains("ops"));
    }

    #[test]
    fn refuses_unknown_rooms_empty_clients_and_token_reuse_with_rooms() {
        let text = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"a\"\ntoken_sha256 = \"{}\"\nrooms = [\"nope\"]\n",
            v("rs"),
            v("ta")
        );
        assert!(err(&text).contains("not a configured [[chat_room]]"));

        let text = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"a\"\ntoken_sha256 = \"{}\"\n",
            v("rs"),
            v("ta")
        );
        assert!(err(&text).contains("no `computers`"));

        let text = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"a\"\ntoken_sha256 = \"{}\"\nrooms = [\"ops\"]\n",
            v("rs"),
            v("rs")
        );
        assert!(err(&text).contains("must differ"));

        let text = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[pty_attach]]\nname = \"pod\"\nurl = \"ws://127.0.0.1:1/t\"\nsecret_file = \"/tmp/x\"\n",
            v("rs")
        );
        assert!(err(&text).contains("must configure `tools` (for a computer) or `rooms`"));
    }

    #[test]
    fn manage_rooms_defaults_false_and_allows_empty_rooms() {
        let text = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"a\"\ntoken_sha256 = \"{}\"\nrooms = [\"ops\"]\n\
             [[client]]\nname = \"creator\"\ntoken_sha256 = \"{}\"\nmanage_rooms = true\n",
            v("rs"),
            v("ta"),
            v("tb")
        );
        let c = Config::parse(&text).unwrap();
        assert!(!c.auth.client_for("ta").unwrap().principal.manage_rooms);
        let creator = c
            .auth
            .client_for("tb")
            .unwrap()
            .principal
            .resolve(None)
            .unwrap();
        assert!(creator.manage_rooms);
        assert!(!creator.provision_session_clients);
        assert!(creator.rooms.is_empty());
        assert!(creator.computer.is_none());
    }

    #[test]
    fn provision_session_clients_defaults_false_and_allows_provision_only_client() {
        let text = format!(
            "[[computer]]\nname = \"m1\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"prov\"\ntoken_sha256 = \"{}\"\nprovision_session_clients = true\n",
            v("m1"),
            v("prov"),
        );
        let c = Config::parse(&text).unwrap();
        let prov = &c.auth.client_for("prov").unwrap().principal;
        assert!(prov.provision_session_clients);
        assert!(!prov.manage_rooms);
        assert!(prov.rooms.is_empty());
        assert!(prov.provision_rooms.is_none());
        assert!(prov.computers.is_none());
    }

    #[test]
    fn provision_rooms_parses_independently_and_validates_configured_rooms() {
        let text = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"prov\"\ntoken_sha256 = \"{}\"\n\
             provision_session_clients = true\nprovision_rooms = [\"ops\"]\n\
             [[client]]\nname = \"explicit-empty\"\ntoken_sha256 = \"{}\"\n\
             provision_session_clients = true\nrooms = [\"ops\"]\nprovision_rooms = []\n",
            v("room-ops"),
            v("prov"),
            v("empty"),
        );
        let c = Config::parse(&text).unwrap();
        let prov = &c.auth.client_for("prov").unwrap().principal;
        assert!(prov.rooms.is_empty());
        assert_eq!(
            prov.provision_rooms.as_ref().unwrap(),
            &BTreeSet::from(["ops".to_owned()])
        );

        let explicit_empty = &c.auth.client_for("empty").unwrap().principal;
        assert_eq!(explicit_empty.rooms, BTreeSet::from(["ops".to_owned()]));
        assert_eq!(explicit_empty.provision_rooms, Some(BTreeSet::new()));

        let bad = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n\
             [[client]]\nname = \"prov\"\ntoken_sha256 = \"{}\"\n\
             provision_session_clients = true\nprovision_rooms = [\"missing\"]\n",
            v("room-ops"),
            v("prov"),
        );
        let err = Config::parse(&bad).unwrap_err().to_string();
        assert!(err.contains("provision_rooms"), "unexpected err: {err}");
    }

    #[test]
    fn per_client_audit_args_parses_and_propagates_to_caller() {
        let text = format!(
            r#"[[computer]]
name = "mac-1"
secret_sha256 = "{}"
[[client]]
name = "muse"
token_sha256 = "{}"
computers = {{ mac-1 = ["browser_navigate"] }}
audit_args = false
[[client]]
name = "agent"
token_sha256 = "{}"
computers = {{ mac-1 = ["*"] }}
"#,
            v("mac"),
            v("muse"),
            v("agent"),
        );
        let c = Config::parse(&text).unwrap();
        assert!(c.audit_args);
        let muse = c
            .auth
            .client_for("muse")
            .unwrap()
            .resolve(Some("mac-1"))
            .unwrap();
        assert_eq!(muse.audit_args, Some(false));
        let agent = c
            .auth
            .client_for("agent")
            .unwrap()
            .resolve(Some("mac-1"))
            .unwrap();
        assert_eq!(agent.audit_args, None);
    }

    #[test]
    fn chat_only_config_without_computers_or_clients_parses() {
        let chat_only = format!(
            "[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n",
            v("room-ops")
        );
        let cfg = Config::parse(&chat_only).unwrap();
        assert!(cfg.auth.computers.is_empty());
        assert!(cfg.auth.clients.is_empty());
        assert!(cfg.pty_attach.is_empty());
        assert_eq!(cfg.auth.chat_rooms.len(), 1);
        assert_eq!(cfg.mode_summary(), "mode: room-only (0 computers, 1 room)");
    }

    #[test]
    fn gate_one_rejects_empty_client_only_and_pty_attach_only() {
        let empty_err = err("");
        assert!(
            empty_err.contains("nothing configured: add a [[computer]] or a [[chat_room]]"),
            "unexpected empty config error: {empty_err}"
        );

        let client_only = format!(
            "[[client]]\nname = \"c\"\ntoken_sha256 = \"{}\"\n",
            v("client-only")
        );
        assert!(
            err(&client_only).contains("nothing configured: add a [[computer]] or a [[chat_room]]")
        );

        let pty_only =
            "[[pty_attach]]\nname = \"p\"\nurl = \"http://127.0.0.1:9000/mcp\"\nsecret_file = \"/tmp/sec\"\n";
        assert!(err(pty_only).contains("nothing configured: add a [[computer]] or a [[chat_room]]"));
    }

    #[test]
    fn gate_two_rejects_computer_only_and_computer_with_room_but_no_caller() {
        let computer_only = format!(
            "[[computer]]\nname = \"mac\"\nsecret_sha256 = \"{}\"\n",
            v("comp-only")
        );
        let comp_err = err(&computer_only);
        assert!(
            comp_err.contains("no [[client]] and no [[pty_attach]]")
                && comp_err.contains("[[chat_room]]"),
            "unexpected gate 2 error for computer-only: {comp_err}"
        );

        let comp_and_room_no_caller = format!(
            "[[computer]]\nname = \"mac\"\nsecret_sha256 = \"{}\"\n\
             [[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{}\"\n",
            v("comp"),
            v("room")
        );
        let both_err = err(&comp_and_room_no_caller);
        assert!(
            both_err.contains("no [[client]] and no [[pty_attach]]")
                && both_err.contains("[[chat_room]]"),
            "unexpected gate 2 error for computer+room without caller: {both_err}"
        );

        let comp_room_client = format!(
            "{comp_and_room_no_caller}[[client]]\nname = \"c\"\ntoken_sha256 = \"{}\"\nrooms = [\"ops\"]\n",
            v("caller")
        );
        let cfg = Config::parse(&comp_room_client).unwrap();
        assert_eq!(cfg.auth.computers.len(), 1);
        assert_eq!(cfg.auth.chat_rooms.len(), 1);
        assert_eq!(cfg.auth.clients.len(), 1);
    }

    #[test]
    fn require_user_requires_loopback_and_non_empty_and_rejects_require_tag() {
        let tok1 = Verifier::of_secret("tok1").render();
        let tok2 = Verifier::of_secret("tok2").render();
        let ok = format!(
            "listen = \"127.0.0.1:8796\"\n[[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{tok1}\"\n[[client]]\nname = \"c1\"\ntoken_sha256 = \"{tok2}\"\nrooms = [\"ops\"]\nrequire_user = \"alice@example.com\"\n"
        );
        assert!(Config::parse(&ok).is_ok());

        let empty = ok.replace("alice@example.com", "   ");
        assert!(Config::parse(&empty).is_err());

        let non_loopback = format!(
            "allow_insecure_bind = true\n{}",
            ok.replace("127.0.0.1:8796", "0.0.0.0:8796")
        );
        let err = Config::parse(&non_loopback).unwrap_err().to_string();
        assert!(err.contains("loopback"), "unexpected err: {err}");

        let v6_ok = ok.replace("127.0.0.1:8796", "[::1]:8796");
        assert!(Config::parse(&v6_ok).is_ok());

        let v6_bad = format!(
            "allow_insecure_bind = true\n{}",
            ok.replace("127.0.0.1:8796", "[::]:8796")
        );
        let err_v6 = Config::parse(&v6_bad).unwrap_err().to_string();
        assert!(err_v6.contains("loopback"), "unexpected v6 err: {err_v6}");

        let tag = ok.replace(
            "require_user = \"alice@example.com\"",
            "require_tag = \"tag:grok\"",
        );
        let tag_err = Config::parse(&tag).unwrap_err().to_string();
        assert!(tag_err.contains("WhoIs"), "unexpected tag err: {tag_err}");

        for extra in [
            "manage_rooms = true",
            "provision_session_clients = true",
            "manage_rooms = true\nprovision_session_clients = true",
        ] {
            let combo = format!("{ok}{extra}\n");
            let combo_err = Config::parse(&combo).unwrap_err().to_string();
            assert!(
                combo_err.contains("require_user cannot be combined with manage_rooms or provision_session_clients"),
                "unexpected combo err for {extra:?}: {combo_err}"
            );
        }
    }
}
