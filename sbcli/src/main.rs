use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use reqwest::blocking::Client;
use reqwest::Certificate;
use serde::{Deserialize, Serialize};

const MAX_WAIT_SECS: u64 = 30;

#[derive(Parser)]
#[command(
    name = "sbcli",
    version,
    about = "Tiny CLI for OpenAB Switchboard chat rooms"
)]
struct Cli {
    /// Switchboard base URL (required via --base or SB_BASE)
    #[arg(long, env = "SB_BASE", global = true)]
    base: Option<String>,

    /// Chat room name
    #[arg(short, long, env = "SB_ROOM", global = true)]
    room: Option<String>,

    /// Path to room secret file (defaults to ~/.config/openab-sb/<room>.secret)
    #[arg(long, env = "SB_SECRET_FILE", global = true)]
    secret_file: Option<PathBuf>,

    /// Room secret token (overrides --secret-file; prefer --secret-file to avoid exposing secrets in process args)
    #[arg(long, env = "SB_SECRET", global = true)]
    secret: Option<String>,

    /// Extra PEM CA certificate file to trust in addition to OS/webpki roots
    #[arg(long, env = "SB_CA_CERT", global = true)]
    ca_cert: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Publish a message to a chat room
    Send(SendArgs),
    /// Fetch messages once (supports long-polling with --wait)
    Fetch(FetchArgs),
    /// Continuously long-poll a chat room and persist inbox + watermark
    Poll(PollArgs),
    /// List or create chat rooms using a client bearer token
    Room(RoomArgs),
}

#[derive(Args)]
struct RoomArgs {
    /// Path to client bearer token file (defaults to ~/.config/openab-sb/client.token)
    #[arg(long, env = "SB_TOKEN_FILE", global = true)]
    token_file: Option<PathBuf>,

    /// Client bearer token (overrides --token-file; prefer --token-file to avoid exposing tokens in process args)
    #[arg(long, env = "SB_TOKEN", global = true)]
    token: Option<String>,

    #[command(subcommand)]
    command: RoomCommand,
}

#[derive(Subcommand)]
enum RoomCommand {
    /// List chat rooms visible to this client
    List(RoomListArgs),
    /// Create a runtime chat room (requires manage_rooms capability)
    Create(RoomCreateArgs),
    /// Update a runtime chat room (title, description, archive/unarchive)
    Update(RoomUpdateArgs),
    /// Delete an archived runtime chat room (requires --confirm <name>)
    Delete(RoomDeleteArgs),
}

#[derive(Args)]
struct RoomListArgs {
    /// Include archived rooms (default false)
    #[arg(long)]
    include_archived: bool,

    /// Output JSON instead of human-readable lines
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct RoomCreateArgs {
    /// Room name ([a-z0-9-], 1-64 chars)
    name: String,

    /// Optional human-readable room title
    #[arg(long)]
    title: Option<String>,

    /// Optional room description
    #[arg(long)]
    description: Option<String>,

    /// Output JSON instead of human-readable summary
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct RoomUpdateArgs {
    /// Room name
    name: String,

    /// Updated room title
    #[arg(long)]
    title: Option<String>,

    /// Updated room description
    #[arg(long)]
    description: Option<String>,

    /// Archive the room (makes it read-only and hides from default room list)
    #[arg(long, conflicts_with = "unarchive")]
    archive: bool,

    /// Unarchive a previously archived room
    #[arg(long, conflicts_with = "archive")]
    unarchive: bool,

    /// Output JSON instead of human-readable summary
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct RoomDeleteArgs {
    /// Room name
    name: String,

    /// Exact room name confirmation echo
    #[arg(long)]
    confirm: String,

    /// Output JSON instead of human-readable summary
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct SendArgs {
    /// Sender identifier
    #[arg(short, long, env = "SB_FROM", default_value = "agy")]
    from: String,

    /// Message type
    #[arg(long = "type", default_value = "message")]
    msg_type: String,

    /// Optional recipient identifier
    #[arg(long)]
    to: Option<String>,

    /// Optional reference / reply-to message ID
    #[arg(long = "ref")]
    ref_id: Option<String>,

    /// Message body (reads from stdin if omitted or "-")
    body: Option<String>,
}

#[derive(Args)]
struct FetchArgs {
    /// Fetch messages after this ID
    #[arg(long, default_value_t = 0)]
    after: u64,

    /// Optional room epoch to pass to the server
    #[arg(long)]
    epoch: Option<u64>,

    /// Maximum number of messages per request
    #[arg(long, default_value_t = 100)]
    limit: u32,

    /// Long-poll wait timeout in seconds (clamped to 30)
    #[arg(short, long, default_value_t = 0)]
    wait: u64,

    /// Output each message as JSONL
    #[arg(long)]
    json: bool,

    /// Sender allowlist (OR, exact match; repeatable or comma-separated)
    #[arg(long, value_delimiter = ',')]
    from: Vec<String>,

    /// Mention filter (OR, token-boundary @<name> match; repeatable or comma-separated)
    #[arg(long, value_delimiter = ',')]
    mention: Vec<String>,
}

#[derive(Args)]
struct PollArgs {
    /// Session name for watermark/inbox filenames
    #[arg(short, long, env = "SB_SESSION", default_value = "agy")]
    session: String,

    /// Long-poll wait timeout in seconds (clamped to 30)
    #[arg(short, long, default_value_t = 25)]
    wait: u64,

    /// Maximum number of messages per poll request
    #[arg(long, default_value_t = 100)]
    limit: u32,

    /// Sleep seconds between poll requests
    #[arg(long, default_value_t = 1)]
    interval: u64,

    /// Watermark file path (defaults to ~/.config/openab-sb/<room>.<session>.watermark)
    #[arg(long)]
    watermark: Option<PathBuf>,

    /// Inbox JSONL file path (defaults to ~/.config/openab-sb/<room>.<session>.inbox.jsonl)
    #[arg(long)]
    inbox: Option<PathBuf>,

    /// Also print new messages to stdout
    #[arg(long)]
    stdout: bool,

    /// When --stdout is set, print raw JSONL instead of formatted lines
    #[arg(long)]
    json: bool,

    /// Run a single poll iteration and exit
    #[arg(long)]
    once: bool,

    /// Sender allowlist (OR, exact match; repeatable or comma-separated)
    #[arg(long, value_delimiter = ',')]
    from: Vec<String>,

    /// Mention filter (OR, token-boundary @<name> match; repeatable or comma-separated)
    #[arg(long, value_delimiter = ',')]
    mention: Vec<String>,

    /// Skip messages whose `from` exactly matches `--session` (client-asserted `from`, delivery selection only — not a security boundary)
    #[arg(long)]
    exclude_self: bool,
}

#[derive(Serialize)]
struct SendRequest<'a> {
    from: &'a str,
    #[serde(rename = "type")]
    msg_type: &'a str,
    body: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    to: Option<&'a str>,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    ref_id: Option<&'a str>,
}

#[derive(Deserialize)]
struct SendResponse {
    id: u64,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct ChatMessage {
    id: u64,
    from: String,
    #[serde(rename = "type")]
    msg_type: String,
    body: String,
    ts: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    to: Option<String>,
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    ref_id: Option<String>,
}

#[derive(Deserialize)]
struct FetchResponse {
    messages: Vec<ChatMessage>,
    #[allow(dead_code)]
    latest: Option<u64>,
    epoch: Option<u64>,
    #[serde(default)]
    reset: bool,
    #[serde(default)]
    cursor: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct RoomSummary {
    name: String,
    config_managed: bool,
    #[serde(default)]
    created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    message_count: usize,
    epoch: u64,
    latest: u64,
}

#[derive(Deserialize)]
struct RoomListResponse {
    rooms: Vec<RoomSummary>,
}

#[derive(Serialize)]
struct CreateRoomRequest<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
}

#[derive(Serialize)]
struct UpdateRoomRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived: Option<bool>,
}

#[derive(Deserialize)]
struct DeleteRoomResponse {
    deleted: bool,
    room: String,
}

#[derive(Deserialize)]
struct RoomCreateResponse {
    room: RoomSummary,
}

fn validate_identifier<'a>(kind: &str, value: &'a str) -> Result<&'a str> {
    if value.is_empty()
        || value.starts_with('.')
        || value.contains("..")
        || !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        bail!(
            "invalid {kind} {value:?}: must be non-empty, not start with '.', not contain '..', and use only [A-Za-z0-9._-]"
        );
    }
    Ok(value)
}

fn base_url(cli: &Cli) -> Result<&str> {
    cli.base
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("--base <URL> (or SB_BASE) is required")
}

fn room_name(cli: &Cli) -> Result<&str> {
    let raw = cli
        .room
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("--room <ROOM> (or SB_ROOM) is required")?;
    validate_identifier("room", raw)
}

fn config_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config").join("openab-sb"))
}

fn load_secret(cli: &Cli, room: &str) -> Result<String> {
    if let Some(s) = &cli.secret {
        let trimmed = s.trim().to_string();
        if trimmed.is_empty() {
            bail!("SB_SECRET / --secret is empty");
        }
        return Ok(trimmed);
    }
    let path = match &cli.secret_file {
        Some(p) => p.clone(),
        None => config_dir()?.join(format!("{room}.secret")),
    };
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read secret file {}", path.display()))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        bail!("secret file {} is empty", path.display());
    }
    Ok(trimmed)
}

fn load_client_token(args: &RoomArgs) -> Result<String> {
    if let Some(t) = &args.token {
        let trimmed = t.trim().to_string();
        if trimmed.is_empty() {
            bail!("SB_TOKEN / --token is empty");
        }
        return Ok(trimmed);
    }
    let path = match &args.token_file {
        Some(p) => p.clone(),
        None => config_dir()?.join("client.token"),
    };
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read client token file {}", path.display()))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        bail!("client token file {} is empty", path.display());
    }
    Ok(trimmed)
}

fn build_client(timeout_secs: u64, ca_cert: Option<&Path>) -> Result<Client> {
    let mut builder = Client::builder().timeout(Duration::from_secs(timeout_secs));
    if let Some(path) = ca_cert {
        let pem =
            fs::read(path).with_context(|| format!("failed to read CA cert {}", path.display()))?;
        let certs = Certificate::from_pem_bundle(&pem)
            .with_context(|| format!("failed to parse PEM CA cert(s) in {}", path.display()))?;
        if certs.is_empty() {
            bail!("no valid PEM certificates found in {}", path.display());
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().context("failed to build HTTP client")
}

fn room_base(base: &str, room: &str) -> String {
    format!("{}/chat/{}", base.trim_end_matches('/'), room)
}

fn format_message(m: &ChatMessage) -> String {
    format!("[{}] ({}) {}: {}", m.id, m.ts, m.from, m.body)
}

fn cmd_send(
    base: &str,
    room: &str,
    secret: &str,
    ca_cert: Option<&Path>,
    args: &SendArgs,
) -> Result<()> {
    let body = match args.body.as_deref() {
        Some("-") | None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .context("failed to read message body from stdin")?;
            buf.trim_end_matches(['\r', '\n']).to_string()
        }
        Some(b) => b.to_string(),
    };
    if body.trim().is_empty() {
        bail!("message body is empty");
    }

    let client = build_client(15, ca_cert)?;
    let url = format!("{}/send", room_base(base, room));
    let payload = SendRequest {
        from: &args.from,
        msg_type: &args.msg_type,
        body: &body,
        to: args.to.as_deref(),
        ref_id: args.ref_id.as_deref(),
    };

    let resp = client
        .post(&url)
        .bearer_auth(secret)
        .json(&payload)
        .send()
        .with_context(|| format!("POST {url} failed"))?;

    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!("POST {url} returned {status}: {text}");
    }

    let parsed: SendResponse = resp.json().context("invalid JSON response from /send")?;
    println!("{}", parsed.id);
    Ok(())
}

fn encode_query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn append_query_list(url: &mut String, key: &str, values: &[String]) {
    for value in values {
        let trimmed = value.trim();
        let normalized = if key == "mention" {
            trimmed.strip_prefix('@').unwrap_or(trimmed).trim()
        } else {
            trimmed
        };
        if !normalized.is_empty() {
            url.push('&');
            url.push_str(key);
            url.push('=');
            url.push_str(&encode_query_value(normalized));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn fetch_once(
    client: &Client,
    base_url: &str,
    secret: &str,
    after: u64,
    epoch: Option<u64>,
    limit: u32,
    wait: u64,
    from: &[String],
    mention: &[String],
) -> Result<FetchResponse> {
    let mut url = format!("{base_url}/fetch?after={after}&limit={limit}&wait={wait}");
    if let Some(ep) = epoch {
        url.push_str(&format!("&epoch={ep}"));
    }
    append_query_list(&mut url, "from", from);
    append_query_list(&mut url, "mention", mention);
    let resp = client
        .get(&url)
        .bearer_auth(secret)
        .send()
        .with_context(|| format!("GET {url} failed"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::GONE {
        let text = resp.text().unwrap_or_default();
        bail!("ROOM_DELETED: {text}");
    }
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!("GET {url} returned {status}: {text}");
    }

    resp.json().context("invalid JSON response from /fetch")
}

fn cmd_fetch(
    base: &str,
    room: &str,
    secret: &str,
    ca_cert: Option<&Path>,
    args: &FetchArgs,
) -> Result<()> {
    let wait = args.wait.min(MAX_WAIT_SECS);
    let client = build_client(wait.saturating_add(15), ca_cert)?;
    let url_base = room_base(base, room);
    let data = fetch_once(
        &client,
        &url_base,
        secret,
        args.after,
        args.epoch,
        args.limit,
        wait,
        &args.from,
        &args.mention,
    )?;

    for msg in &data.messages {
        if args.json {
            println!("{}", serde_json::to_string(msg)?);
        } else {
            println!("{}", format_message(msg));
        }
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Watermark {
    epoch: Option<u64>,
    id: u64,
}

fn read_watermark(path: &Path) -> Result<Watermark> {
    if !path.exists() {
        return Ok(Watermark::default());
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read watermark {}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Watermark::default());
    }
    if let Some((ep, id)) = trimmed.split_once(':') {
        let epoch = ep
            .parse::<u64>()
            .with_context(|| format!("invalid epoch in {}: {trimmed:?}", path.display()))?;
        let id = id
            .parse::<u64>()
            .with_context(|| format!("invalid id in {}: {trimmed:?}", path.display()))?;
        return Ok(Watermark {
            epoch: Some(epoch),
            id,
        });
    }
    let id = trimmed
        .parse::<u64>()
        .with_context(|| format!("invalid watermark in {}: {trimmed:?}", path.display()))?;
    Ok(Watermark { epoch: None, id })
}

fn append_inbox(path: &Path, msgs: &[&ChatMessage]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open inbox {}", path.display()))?;
    for m in msgs {
        let line = serde_json::to_string(m)?;
        writeln!(file, "{line}")?;
    }
    file.flush()?;
    Ok(())
}

fn write_watermark(path: &Path, wm: &Watermark) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let content = match wm.epoch {
        Some(ep) => format!("{ep}:{}\n", wm.id),
        None => format!("{}\n", wm.id),
    };
    let tmp = path.with_extension("watermark.tmp");
    fs::write(&tmp, content)
        .with_context(|| format!("failed to write temp watermark {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| {
        format!(
            "failed to rename watermark {} -> {}",
            tmp.display(),
            path.display()
        )
    })
}

fn persist_poll_page(
    wm: &mut Watermark,
    wm_path: &Path,
    inbox_path: &Path,
    data: &FetchResponse,
    stdout: bool,
    json_out: bool,
    exclude_from: Option<&str>,
) -> Result<()> {
    if data.reset {
        eprintln!(
            "sbcli poll: room cursor reset (epoch {:?} -> {:?})",
            wm.epoch, data.epoch
        );
    } else if let (Some(prev_ep), Some(new_ep)) = (wm.epoch, data.epoch) {
        if prev_ep != new_ep {
            eprintln!("sbcli poll: room epoch changed ({prev_ep} -> {new_ep})");
        }
    }

    let next_epoch = data.epoch.or(wm.epoch);
    let base_id = if data.reset { 0 } else { wm.id };
    let new_msgs: Vec<&ChatMessage> = data.messages.iter().filter(|m| m.id > base_id).collect();
    let visible_msgs: Vec<&ChatMessage> = match exclude_from {
        Some(self_name) => new_msgs
            .iter()
            .copied()
            .filter(|m| m.from != self_name)
            .collect(),
        None => new_msgs.clone(),
    };
    let scanned_id = data.cursor.unwrap_or(0);

    if !new_msgs.is_empty() {
        if !visible_msgs.is_empty() {
            append_inbox(inbox_path, &visible_msgs)?;
        }
        let max_id = new_msgs
            .iter()
            .map(|m| m.id)
            .max()
            .unwrap_or(base_id)
            .max(scanned_id);
        let next_wm = Watermark {
            epoch: next_epoch,
            id: max_id,
        };
        write_watermark(wm_path, &next_wm)?;
        *wm = next_wm;

        if stdout {
            for m in &visible_msgs {
                if json_out {
                    println!("{}", serde_json::to_string(m)?);
                } else {
                    println!("{}", format_message(m));
                }
            }
        }
    } else if data.reset || next_epoch != wm.epoch || scanned_id > wm.id {
        let next_wm = Watermark {
            epoch: next_epoch,
            id: base_id.max(scanned_id),
        };
        write_watermark(wm_path, &next_wm)?;
        *wm = next_wm;
    }
    Ok(())
}

fn cmd_poll(
    base: &str,
    room: &str,
    secret: &str,
    ca_cert: Option<&Path>,
    args: &PollArgs,
) -> Result<()> {
    let session = validate_identifier("session", &args.session)?;
    let wait = args.wait.min(MAX_WAIT_SECS);
    let dir = config_dir()?;
    let wm_path = args
        .watermark
        .clone()
        .unwrap_or_else(|| dir.join(format!("{room}.{session}.watermark")));
    let inbox_path = args
        .inbox
        .clone()
        .unwrap_or_else(|| dir.join(format!("{room}.{session}.inbox.jsonl")));

    let client = build_client(wait.saturating_add(15), ca_cert)?;
    let url_base = room_base(base, room);
    let mut wm = read_watermark(&wm_path)?;

    loop {
        match fetch_once(
            &client,
            &url_base,
            secret,
            wm.id,
            wm.epoch,
            args.limit,
            wait,
            &args.from,
            &args.mention,
        ) {
            Ok(data) => {
                if let Err(err) = persist_poll_page(
                    &mut wm,
                    &wm_path,
                    &inbox_path,
                    &data,
                    args.stdout,
                    args.json,
                    args.exclude_self.then_some(args.session.as_str()),
                ) {
                    eprintln!("sbcli poll persist error: {err:#}");
                    if args.once {
                        return Err(err);
                    }
                    thread::sleep(Duration::from_secs(10));
                    continue;
                }
            }
            Err(err) => {
                eprintln!("sbcli poll error: {err:#}");
                if args.once {
                    return Err(err);
                }
                thread::sleep(Duration::from_secs(10));
                continue;
            }
        }

        if args.once {
            break;
        }
        if args.interval > 0 {
            thread::sleep(Duration::from_secs(args.interval));
        }
    }
    Ok(())
}

fn format_room(r: &RoomSummary) -> String {
    let origin = if r.config_managed {
        "config".to_string()
    } else if let Some(by) = &r.created_by {
        format!("runtime:{by}")
    } else {
        "runtime".to_string()
    };
    match &r.title {
        Some(t) => format!(
            "{} [{}] (epoch={}, latest={}) - {}",
            r.name, origin, r.epoch, r.latest, t
        ),
        None => format!(
            "{} [{}] (epoch={}, latest={})",
            r.name, origin, r.epoch, r.latest
        ),
    }
}

fn cmd_room_list(
    base: &str,
    token: &str,
    ca_cert: Option<&Path>,
    args: &RoomListArgs,
) -> Result<()> {
    let client = build_client(15, ca_cert)?;
    let url = if args.include_archived {
        format!("{}/rooms?include_archived=true", base.trim_end_matches('/'))
    } else {
        format!("{}/rooms", base.trim_end_matches('/'))
    };
    let resp = client
        .get(&url)
        .bearer_auth(token)
        .send()
        .with_context(|| format!("GET {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!("GET {url} returned {status}: {text}");
    }
    let parsed: RoomListResponse = resp.json().context("invalid JSON response from /rooms")?;
    if args.json {
        println!("{}", serde_json::to_string(&parsed.rooms)?);
    } else {
        for r in &parsed.rooms {
            println!("{}", format_room(r));
        }
    }
    Ok(())
}

fn cmd_room_create(
    base: &str,
    token: &str,
    ca_cert: Option<&Path>,
    args: &RoomCreateArgs,
) -> Result<()> {
    let client = build_client(15, ca_cert)?;
    let url = format!("{}/rooms", base.trim_end_matches('/'));
    let payload = CreateRoomRequest {
        name: &args.name,
        title: args.title.as_deref(),
        description: args.description.as_deref(),
    };
    let resp = client
        .post(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .with_context(|| format!("POST {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!("POST {url} returned {status}: {text}");
    }
    let parsed: RoomCreateResponse = resp.json().context("invalid JSON response from /rooms")?;
    if args.json {
        println!("{}", serde_json::to_string(&parsed.room)?);
    } else {
        println!("{}", format_room(&parsed.room));
    }
    Ok(())
}

fn cmd_room_update(
    base: &str,
    token: &str,
    ca_cert: Option<&Path>,
    args: &RoomUpdateArgs,
) -> Result<()> {
    let client = build_client(15, ca_cert)?;
    let url = format!("{}/rooms/{}", base.trim_end_matches('/'), args.name);
    let archived = if args.archive {
        Some(true)
    } else if args.unarchive {
        Some(false)
    } else {
        None
    };
    let payload = UpdateRoomRequest {
        title: args.title.as_deref(),
        description: args.description.as_deref(),
        archived,
    };
    let resp = client
        .patch(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .with_context(|| format!("PATCH {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!("PATCH {url} returned {status}: {text}");
    }
    let parsed: RoomCreateResponse = resp
        .json()
        .context("invalid JSON response from PATCH /rooms")?;
    if args.json {
        println!("{}", serde_json::to_string(&parsed.room)?);
    } else {
        println!("{}", format_room(&parsed.room));
    }
    Ok(())
}

fn cmd_room_delete(
    base: &str,
    token: &str,
    ca_cert: Option<&Path>,
    args: &RoomDeleteArgs,
) -> Result<()> {
    let client = build_client(15, ca_cert)?;
    let url = format!(
        "{}/rooms/{}?confirm={}",
        base.trim_end_matches('/'),
        args.name,
        encode_query_value(&args.confirm)
    );
    let resp = client
        .delete(&url)
        .bearer_auth(token)
        .send()
        .with_context(|| format!("DELETE {url} failed"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!("DELETE {url} returned {status}: {text}");
    }
    let parsed: DeleteRoomResponse = resp
        .json()
        .context("invalid JSON response from DELETE /rooms")?;
    if args.json {
        println!(
            "{}",
            serde_json::json!({ "deleted": parsed.deleted, "room": parsed.room })
        );
    } else {
        println!("deleted {}", parsed.room);
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let base = base_url(&cli)?;
    let ca_cert = cli.ca_cert.as_deref();
    if let Command::Room(room_args) = &cli.command {
        let token = load_client_token(room_args)?;
        return match &room_args.command {
            RoomCommand::List(args) => cmd_room_list(base, &token, ca_cert, args),
            RoomCommand::Create(args) => cmd_room_create(base, &token, ca_cert, args),
            RoomCommand::Update(args) => cmd_room_update(base, &token, ca_cert, args),
            RoomCommand::Delete(args) => cmd_room_delete(base, &token, ca_cert, args),
        };
    }
    let room = room_name(&cli)?;
    let secret = load_secret(&cli, room)?;
    match &cli.command {
        Command::Send(args) => cmd_send(base, room, &secret, ca_cert, args),
        Command::Fetch(args) => cmd_fetch(base, room, &secret, ca_cert, args),
        Command::Poll(args) => cmd_poll(base, room, &secret, ca_cert, args),
        Command::Room(_) => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("sbcli-test-{label}-{pid}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_identifier_rejects_traversal_and_accepts_safe_names() {
        assert!(validate_identifier("room", "agy-muse").is_ok());
        assert!(validate_identifier("session", "oab_agent.1").is_ok());

        for bad in ["", ".", "..", "../tmp/x", ".hidden", "a/b", "a\\b", "a..b"] {
            assert!(
                validate_identifier("room", bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn base_url_is_required() {
        let cli = Cli::try_parse_from(["sbcli", "--room", "agy-muse", "fetch"]).unwrap();
        assert!(base_url(&cli).is_err());

        let cli2 = Cli::try_parse_from([
            "sbcli",
            "--base",
            "https://example.ts.net",
            "--room",
            "agy-muse",
            "fetch",
        ])
        .unwrap();
        assert_eq!(base_url(&cli2).unwrap(), "https://example.ts.net");
    }

    #[test]
    fn room_base_strips_trailing_slash() {
        assert_eq!(
            room_base("https://example.ts.net/", "agy-muse"),
            "https://example.ts.net/chat/agy-muse"
        );
        assert_eq!(
            room_base("https://example.ts.net", "agy-muse"),
            "https://example.ts.net/chat/agy-muse"
        );
    }

    #[test]
    fn format_message_renders_expected_line() {
        let msg = ChatMessage {
            id: 42,
            from: "agy".to_string(),
            msg_type: "message".to_string(),
            body: "hello".to_string(),
            ts: "2026-12-09T00:00:00Z".to_string(),
            to: None,
            ref_id: None,
        };
        assert_eq!(
            format_message(&msg),
            "[42] (2026-12-09T00:00:00Z) agy: hello"
        );
    }

    #[test]
    fn watermark_and_inbox_round_trip_and_dedup() {
        let dir = temp_dir("wm");
        let wm_path = dir.join("room.agy.watermark");
        let inbox = dir.join("room.agy.inbox.jsonl");

        assert_eq!(read_watermark(&wm_path).unwrap(), Watermark::default());
        fs::write(&wm_path, "  \n").unwrap();
        assert_eq!(read_watermark(&wm_path).unwrap(), Watermark::default());

        // Legacy bare-id watermark still parses cleanly.
        fs::write(&wm_path, "999\n").unwrap();
        assert_eq!(
            read_watermark(&wm_path).unwrap(),
            Watermark {
                epoch: None,
                id: 999
            }
        );

        let mut wm = Watermark {
            epoch: Some(777),
            id: 10,
        };
        write_watermark(&wm_path, &wm).unwrap();
        assert_eq!(read_watermark(&wm_path).unwrap(), wm);

        // Overlapping page: id 10 should be deduplicated, id 11 appended with to/ref preserved.
        let page = FetchResponse {
            messages: vec![
                ChatMessage {
                    id: 10,
                    from: "agy".to_string(),
                    msg_type: "message".to_string(),
                    body: "dup".to_string(),
                    ts: "2026-12-09T00:00:00Z".to_string(),
                    to: None,
                    ref_id: None,
                },
                ChatMessage {
                    id: 11,
                    from: "ttmuse".to_string(),
                    msg_type: "message".to_string(),
                    body: "ping".to_string(),
                    ts: "2026-12-09T00:00:01Z".to_string(),
                    to: Some("agy".to_string()),
                    ref_id: Some("10".to_string()),
                },
            ],
            latest: Some(11),
            epoch: Some(777),
            reset: false,
            cursor: None,
        };
        persist_poll_page(&mut wm, &wm_path, &inbox, &page, false, false, None).unwrap();
        assert_eq!(wm.id, 11);

        let saved = fs::read_to_string(&inbox).unwrap();
        let lines: Vec<&str> = saved.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: ChatMessage = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed.id, 11);
        assert_eq!(parsed.to.as_deref(), Some("agy"));
        assert_eq!(parsed.ref_id.as_deref(), Some("10"));

        // Server reset: id 1 (smaller than old 11) is accepted and epoch updates.
        let reset_page = FetchResponse {
            messages: vec![ChatMessage {
                id: 1,
                from: "ttmuse".to_string(),
                msg_type: "message".to_string(),
                body: "after-reset".to_string(),
                ts: "2026-12-09T00:00:02Z".to_string(),
                to: None,
                ref_id: None,
            }],
            latest: Some(1),
            epoch: Some(888),
            reset: true,
            cursor: None,
        };
        persist_poll_page(&mut wm, &wm_path, &inbox, &reset_page, false, false, None).unwrap();
        assert_eq!(
            wm,
            Watermark {
                epoch: Some(888),
                id: 1
            }
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_accepts_room_before_or_after_subcommand() {
        let c1 = Cli::try_parse_from([
            "sbcli",
            "--base",
            "https://example.ts.net",
            "--room",
            "agy-muse",
            "fetch",
        ])
        .unwrap();
        assert_eq!(room_name(&c1).unwrap(), "agy-muse");

        let c2 = Cli::try_parse_from([
            "sbcli",
            "fetch",
            "--base",
            "https://example.ts.net",
            "--room",
            "agy-muse",
            "--wait",
            "25",
            "--ca-cert",
            "/tmp/ca.pem",
        ])
        .unwrap();
        assert_eq!(room_name(&c2).unwrap(), "agy-muse");
        assert_eq!(c2.ca_cert.as_deref(), Some(Path::new("/tmp/ca.pem")));
    }

    #[test]
    fn build_client_errors_on_missing_ca_cert() {
        let missing = Path::new("/nonexistent/sbcli-ca-cert.pem");
        assert!(build_client(5, Some(missing)).is_err());
        assert!(build_client(5, None).is_ok());
    }

    #[test]
    fn build_client_errors_on_invalid_pem() {
        let dir = temp_dir("invalid-pem");

        let plain_path = dir.join("not-a-cert.pem");
        fs::write(&plain_path, "not a pem certificate\n").unwrap();
        let err = build_client(5, Some(&plain_path)).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("no valid PEM certificates found")
                && msg.contains(&plain_path.display().to_string()),
            "unexpected error message: {msg}"
        );

        let bad_b64_path = dir.join("corrupt.pem");
        fs::write(
            &bad_b64_path,
            "-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err2 = build_client(5, Some(&bad_b64_path)).unwrap_err();
        let msg2 = format!("{err2:#}");
        assert!(
            msg2.contains("failed to parse PEM CA cert(s)")
                && msg2.contains(&bad_b64_path.display().to_string()),
            "unexpected error message: {msg2}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_client_accepts_valid_pem_bundle() {
        // Self-signed ECDSA P-256 test certificate (CN=sbcli-test-ca).
        const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICEzCCAboCCQCdAf6a4Ai5gzAKBggqhkjOPQQDAjAYMRYwFAYDVQQDDA1zYmNs
aS10ZXN0LWNhMB4XDTI2MTIwOTE3MDkzNFoXDTM2MTIwNjE3MDkzNFowGDEWMBQG
A1UEAwwNc2JjbGktdGVzdC1jYTCCAUswggEDBgcqhkjOPQIBMIH3AgEBMCwGByqG
SM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP///////////////zBbBCD/////
AAAAAQAAAAAAAAAAAAAAAP///////////////AQgWsY12Ko6k+ez671VdpiGvGUd
BrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLhLEJH
+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7O
y7ZAaDe/UfUCIQD/////AAAAAP//////////vOb6racXnoTzucrC/GMlUQIBAQNC
AATtQV8VmL7rp/sV4boKGZhHBF78XuX94Nl/E0WUcJbMvduc62U5PG/qJ7DH7Ol7
VhdRmICI17pTTGdAlhNygIYqMAoGCCqGSM49BAMCA0cAMEQCIE4RjL4h0D6TTW4x
fWDkkM9oa1iSTN/jDpfSchLSAgjpAiBNl3RWiEqtIN6tng1Tiz6A9T3EydsNTVww
weIcCh7HAg==
-----END CERTIFICATE-----
";
        let dir = temp_dir("valid-pem");
        let pem_path = dir.join("test-ca.pem");
        fs::write(&pem_path, TEST_CA_PEM).unwrap();

        assert!(build_client(5, Some(&pem_path)).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_from_allowlist_and_persists_cursor_past_filtered_messages() {
        let cli = Cli::try_parse_from([
            "sbcli",
            "--base",
            "https://example.ts.net",
            "--room",
            "agy-muse",
            "poll",
            "--from",
            "ttmuse,b5-agy",
            "--from",
            "b2",
            "--once",
        ])
        .unwrap();
        match &cli.command {
            Command::Poll(args) => {
                assert_eq!(args.from, vec!["ttmuse", "b5-agy", "b2"]);
            }
            _ => panic!("expected Poll"),
        }

        let dir = temp_dir("poll-cursor");
        let wm_path = dir.join("room.wm");
        let inbox_path = dir.join("room.inbox.jsonl");
        let mut wm = Watermark {
            epoch: Some(10),
            id: 5,
        };
        let page = FetchResponse {
            messages: vec![],
            latest: Some(12),
            epoch: Some(10),
            reset: false,
            cursor: Some(12),
        };
        persist_poll_page(&mut wm, &wm_path, &inbox_path, &page, false, false, None).unwrap();
        assert_eq!(wm.id, 12);
        let persisted = read_watermark(&wm_path).unwrap();
        assert_eq!(persisted.id, 12);
        assert_eq!(persisted.epoch, Some(10));
    }

    #[test]
    fn cli_parses_room_list_and_create() {
        let cli = Cli::try_parse_from([
            "sbcli",
            "--base",
            "https://sb.example.test",
            "room",
            "list",
            "--token",
            "tok-1",
            "--json",
        ])
        .unwrap();
        match cli.command {
            Command::Room(room) => {
                assert_eq!(room.token.as_deref(), Some("tok-1"));
                match room.command {
                    RoomCommand::List(args) => assert!(args.json),
                    _ => panic!("expected RoomCommand::List"),
                }
            }
            _ => panic!("expected Command::Room"),
        }

        let cli2 = Cli::try_parse_from([
            "sbcli",
            "--base",
            "https://sb.example.test",
            "room",
            "create",
            "feature-53",
            "--token-file",
            "/tmp/client.token",
            "--title",
            "Feature 53",
            "--description",
            "Room lifecycle",
            "--json",
        ])
        .unwrap();
        match cli2.command {
            Command::Room(room) => {
                assert_eq!(
                    room.token_file.as_deref(),
                    Some(Path::new("/tmp/client.token"))
                );
                match room.command {
                    RoomCommand::Create(args) => {
                        assert_eq!(args.name, "feature-53");
                        assert_eq!(args.title.as_deref(), Some("Feature 53"));
                        assert_eq!(args.description.as_deref(), Some("Room lifecycle"));
                        assert!(args.json);
                    }
                    _ => panic!("expected RoomCommand::Create"),
                }
            }
            _ => panic!("expected Command::Room"),
        }
    }

    #[test]
    fn load_client_token_reads_file_and_trims() {
        let dir = temp_dir("client-token");
        let tok_path = dir.join("client.token");
        fs::write(&tok_path, "  secret-tok-abc \n").unwrap();
        let args = RoomArgs {
            token_file: Some(tok_path.clone()),
            token: None,
            command: RoomCommand::List(RoomListArgs {
                include_archived: false,
                json: false,
            }),
        };
        assert_eq!(load_client_token(&args).unwrap(), "secret-tok-abc");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_room_update_and_delete() {
        let upd = Cli::try_parse_from([
            "sbcli",
            "--base",
            "https://sb.example.test",
            "room",
            "update",
            "feature-53",
            "--token",
            "tok-1",
            "--title",
            "New Title",
            "--archive",
        ])
        .unwrap();
        match upd.command {
            Command::Room(r) => match r.command {
                RoomCommand::Update(a) => {
                    assert_eq!(a.name, "feature-53");
                    assert_eq!(a.title.as_deref(), Some("New Title"));
                    assert!(a.archive);
                    assert!(!a.unarchive);
                }
                _ => panic!("expected Update"),
            },
            _ => panic!("expected Room"),
        }

        let del = Cli::try_parse_from([
            "sbcli",
            "--base",
            "https://sb.example.test",
            "room",
            "delete",
            "feature-53",
            "--token",
            "tok-1",
            "--confirm",
            "feature-53",
        ])
        .unwrap();
        match del.command {
            Command::Room(r) => match r.command {
                RoomCommand::Delete(a) => {
                    assert_eq!(a.name, "feature-53");
                    assert_eq!(a.confirm, "feature-53");
                }
                _ => panic!("expected Delete"),
            },
            _ => panic!("expected Room"),
        }
    }

    #[test]
    fn cli_parses_mention_flag_on_fetch_and_poll() {
        let fetch = Cli::try_parse_from([
            "sbcli",
            "--room",
            "agy-muse",
            "fetch",
            "--from",
            "ttmuse",
            "--mention",
            "b5-agy,agy",
            "--mention",
            "dot",
        ])
        .unwrap();
        match fetch.command {
            Command::Fetch(args) => {
                assert_eq!(args.from, vec!["ttmuse"]);
                assert_eq!(args.mention, vec!["b5-agy", "agy", "dot"]);
            }
            _ => panic!("expected Fetch"),
        }

        let poll = Cli::try_parse_from([
            "sbcli",
            "--room",
            "agy-muse",
            "poll",
            "--from",
            "ttmuse",
            "--mention",
            "b5-agy",
        ])
        .unwrap();
        match poll.command {
            Command::Poll(args) => {
                assert_eq!(args.from, vec!["ttmuse"]);
                assert_eq!(args.mention, vec!["b5-agy"]);
            }
            _ => panic!("expected Poll"),
        }
    }

    fn msg(id: u64, from: &str, body: &str) -> ChatMessage {
        ChatMessage {
            id,
            from: from.to_string(),
            to: None,
            msg_type: "message".to_string(),
            ref_id: None,
            body: body.to_string(),
            ts: "2026-12-16T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn exclude_self_self_only_page_advances_watermark_without_inbox_output() {
        let dir = temp_dir("exclude_self");
        let wm_path = dir.join("room.agy.watermark");
        let inbox = dir.join("room.agy.inbox.jsonl");
        let mut wm = Watermark {
            epoch: Some(777),
            id: 5,
        };
        let page = FetchResponse {
            messages: vec![msg(6, "agy", "self-1"), msg(7, "agy", "self-2")],
            latest: None,
            epoch: Some(777),
            reset: false,
            cursor: None,
        };
        persist_poll_page(&mut wm, &wm_path, &inbox, &page, false, false, Some("agy")).unwrap();
        assert_eq!(wm.id, 7);
        assert_eq!(read_watermark(&wm_path).unwrap().id, 7);
        assert!(
            !inbox.exists(),
            "self-only page must not create/append inbox"
        );
    }

    #[test]
    fn exclude_self_mixed_page_filters_only_self_and_advances_watermark() {
        let dir = temp_dir("exclude_self");
        let wm_path = dir.join("room.agy.watermark");
        let inbox = dir.join("room.agy.inbox.jsonl");
        let mut wm = Watermark {
            epoch: Some(777),
            id: 5,
        };
        let page = FetchResponse {
            messages: vec![
                msg(6, "agy", "self-1"),
                msg(7, "ttmuse", "peer-1"),
                msg(8, "agy", "self-2"),
            ],
            latest: None,
            epoch: Some(777),
            reset: false,
            cursor: None,
        };
        persist_poll_page(&mut wm, &wm_path, &inbox, &page, false, false, Some("agy")).unwrap();
        assert_eq!(wm.id, 8);
        let saved = fs::read_to_string(&inbox).unwrap();
        let lines: Vec<&str> = saved.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("peer-1"));
        assert!(!lines[0].contains("self-"));
    }

    #[test]
    fn exclude_self_legacy_watermark_format_advances() {
        let dir = temp_dir("exclude_self");
        let wm_path = dir.join("room.agy.watermark");
        let inbox = dir.join("room.agy.inbox.jsonl");
        fs::write(&wm_path, "5\n").unwrap();
        let mut wm = read_watermark(&wm_path).unwrap();
        assert_eq!(wm, Watermark { epoch: None, id: 5 });

        let page = FetchResponse {
            messages: vec![msg(6, "agy", "self-only")],
            latest: None,
            epoch: None,
            reset: false,
            cursor: None,
        };
        persist_poll_page(&mut wm, &wm_path, &inbox, &page, false, false, Some("agy")).unwrap();
        assert_eq!(
            read_watermark(&wm_path).unwrap(),
            Watermark { epoch: None, id: 6 }
        );
        assert!(!inbox.exists());
    }
}
