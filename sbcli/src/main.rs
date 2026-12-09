use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};

const DEFAULT_BASE: &str = "https://p1sb.tailb836bb.ts.net";

#[derive(Parser)]
#[command(
    name = "sbcli",
    version,
    about = "Tiny CLI for OpenAB Switchboard chat rooms"
)]
struct Cli {
    /// Switchboard base URL
    #[arg(long, env = "SB_BASE", default_value = DEFAULT_BASE, global = true)]
    base: String,

    /// Chat room name
    #[arg(short, long, env = "SB_ROOM", global = true)]
    room: Option<String>,

    /// Path to room secret file (defaults to ~/.config/openab-sb/<room>.secret)
    #[arg(long, env = "SB_SECRET_FILE", global = true)]
    secret_file: Option<PathBuf>,

    /// Room secret token (overrides --secret-file; prefer --secret-file to avoid exposing secrets in process args)
    #[arg(long, env = "SB_SECRET", global = true)]
    secret: Option<String>,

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
}

#[derive(Args)]
struct SendArgs {
    /// Sender identifier
    #[arg(short, long, env = "SB_FROM", default_value = "agy")]
    from: String,

    /// Message type
    #[arg(long = "type", default_value = "message")]
    msg_type: String,

    /// Message body (reads from stdin if omitted or "-")
    body: Option<String>,
}

#[derive(Args)]
struct FetchArgs {
    /// Fetch messages after this ID
    #[arg(long, default_value_t = 0)]
    after: u64,

    /// Maximum number of messages per request
    #[arg(long, default_value_t = 100)]
    limit: u32,

    /// Long-poll wait timeout in seconds
    #[arg(short, long, default_value_t = 0)]
    wait: u64,

    /// Output each message as JSONL
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct PollArgs {
    /// Session name for watermark/inbox filenames
    #[arg(short, long, env = "SB_SESSION", default_value = "agy")]
    session: String,

    /// Long-poll wait timeout in seconds
    #[arg(short, long, default_value_t = 25)]
    wait: u64,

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
}

#[derive(Serialize)]
struct SendRequest<'a> {
    from: &'a str,
    #[serde(rename = "type")]
    msg_type: &'a str,
    body: &'a str,
}

#[derive(Deserialize)]
struct SendResponse {
    id: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct ChatMessage {
    id: u64,
    from: String,
    #[serde(rename = "type")]
    msg_type: String,
    body: String,
    ts: String,
}

#[derive(Deserialize)]
struct FetchResponse {
    messages: Vec<ChatMessage>,
    #[allow(dead_code)]
    latest: Option<u64>,
    epoch: Option<u64>,
}

fn config_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config").join("openab-sb"))
}

fn room_name(cli: &Cli) -> Result<&str> {
    cli.room
        .as_deref()
        .filter(|s| !s.is_empty())
        .context("--room <ROOM> (or SB_ROOM) is required")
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

fn build_client(timeout_secs: u64) -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("failed to build HTTP client")
}

fn room_base(base: &str, room: &str) -> String {
    format!("{}/chat/{}", base.trim_end_matches('/'), room)
}

fn format_message(m: &ChatMessage) -> String {
    format!("[{}] ({}) {}: {}", m.id, m.ts, m.from, m.body)
}

fn cmd_send(cli: &Cli, room: &str, secret: &str, args: &SendArgs) -> Result<()> {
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
    if body.is_empty() {
        bail!("message body is empty");
    }

    let client = build_client(15)?;
    let url = format!("{}/send", room_base(&cli.base, room));
    let payload = SendRequest {
        from: &args.from,
        msg_type: &args.msg_type,
        body: &body,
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

fn fetch_once(
    client: &Client,
    base_url: &str,
    secret: &str,
    after: u64,
    limit: u32,
    wait: u64,
) -> Result<FetchResponse> {
    let url = format!("{base_url}/fetch?after={after}&limit={limit}&wait={wait}");
    let resp = client
        .get(&url)
        .bearer_auth(secret)
        .send()
        .with_context(|| format!("GET {url} failed"))?;

    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        bail!("GET {url} returned {status}: {text}");
    }

    resp.json().context("invalid JSON response from /fetch")
}

fn cmd_fetch(cli: &Cli, room: &str, secret: &str, args: &FetchArgs) -> Result<()> {
    let client = build_client(args.wait.saturating_add(15))?;
    let base_url = room_base(&cli.base, room);
    let data = fetch_once(
        &client, &base_url, secret, args.after, args.limit, args.wait,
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

fn append_inbox(path: &Path, msgs: &[ChatMessage]) -> Result<()> {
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

fn cmd_poll(cli: &Cli, room: &str, secret: &str, args: &PollArgs) -> Result<()> {
    let dir = config_dir()?;
    let wm_path = args
        .watermark
        .clone()
        .unwrap_or_else(|| dir.join(format!("{room}.{}.watermark", args.session)));
    let inbox_path = args
        .inbox
        .clone()
        .unwrap_or_else(|| dir.join(format!("{room}.{}.inbox.jsonl", args.session)));

    let client = build_client(args.wait.saturating_add(15))?;
    let base_url = room_base(&cli.base, room);
    let mut wm = read_watermark(&wm_path)?;

    loop {
        match fetch_once(&client, &base_url, secret, wm.id, 100, args.wait) {
            Ok(data) => {
                if let (Some(prev_ep), Some(new_ep)) = (wm.epoch, data.epoch) {
                    if prev_ep != new_ep {
                        eprintln!("sbcli poll: room epoch changed ({prev_ep} -> {new_ep})");
                    }
                }
                let next_epoch = data.epoch.or(wm.epoch);
                if !data.messages.is_empty() {
                    append_inbox(&inbox_path, &data.messages)?;
                    if let Some(max_id) = data.messages.iter().map(|m| m.id).max() {
                        let next_wm = Watermark {
                            epoch: next_epoch,
                            id: max_id,
                        };
                        write_watermark(&wm_path, &next_wm)?;
                        wm = next_wm;
                    }
                    if args.stdout {
                        for m in &data.messages {
                            if args.json {
                                println!("{}", serde_json::to_string(m)?);
                            } else {
                                println!("{}", format_message(m));
                            }
                        }
                    }
                } else if next_epoch != wm.epoch {
                    let next_wm = Watermark {
                        epoch: next_epoch,
                        id: wm.id,
                    };
                    write_watermark(&wm_path, &next_wm)?;
                    wm = next_wm;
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    let room = room_name(&cli)?;
    let secret = load_secret(&cli, room)?;
    match &cli.command {
        Command::Send(args) => cmd_send(&cli, room, &secret, args),
        Command::Fetch(args) => cmd_fetch(&cli, room, &secret, args),
        Command::Poll(args) => cmd_poll(&cli, room, &secret, args),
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
        let dir = std::env::temp_dir().join(format!("sbcli-test-{label}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn room_base_strips_trailing_slash() {
        assert_eq!(
            room_base("https://p1sb.tailb836bb.ts.net/", "agy-muse"),
            "https://p1sb.tailb836bb.ts.net/chat/agy-muse"
        );
        assert_eq!(
            room_base("https://p1sb.tailb836bb.ts.net", "agy-muse"),
            "https://p1sb.tailb836bb.ts.net/chat/agy-muse"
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
        };
        assert_eq!(
            format_message(&msg),
            "[42] (2026-12-09T00:00:00Z) agy: hello"
        );
    }

    #[test]
    fn watermark_and_inbox_round_trip() {
        let dir = temp_dir("wm");
        let wm = dir.join("room.agy.watermark");
        let inbox = dir.join("room.agy.inbox.jsonl");

        assert_eq!(read_watermark(&wm).unwrap(), Watermark::default());
        fs::write(&wm, "  \n").unwrap();
        assert_eq!(read_watermark(&wm).unwrap(), Watermark::default());

        // Legacy bare-id watermark still parses cleanly.
        fs::write(&wm, "999\n").unwrap();
        assert_eq!(
            read_watermark(&wm).unwrap(),
            Watermark {
                epoch: None,
                id: 999
            }
        );

        let expected = Watermark {
            epoch: Some(777),
            id: 12345,
        };
        write_watermark(&wm, &expected).unwrap();
        assert_eq!(read_watermark(&wm).unwrap(), expected);

        let msgs = vec![ChatMessage {
            id: 12346,
            from: "ttmuse".to_string(),
            msg_type: "message".to_string(),
            body: "ping".to_string(),
            ts: "2026-12-09T00:00:01Z".to_string(),
        }];
        append_inbox(&inbox, &msgs).unwrap();
        let saved = fs::read_to_string(&inbox).unwrap();
        let parsed: ChatMessage = serde_json::from_str(saved.trim()).unwrap();
        assert_eq!(parsed.id, 12346);
        assert_eq!(parsed.from, "ttmuse");
        assert_eq!(parsed.body, "ping");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_accepts_room_before_or_after_subcommand() {
        let c1 = Cli::try_parse_from(["sbcli", "--room", "agy-muse", "fetch"]).unwrap();
        assert_eq!(room_name(&c1).unwrap(), "agy-muse");

        let c2 =
            Cli::try_parse_from(["sbcli", "fetch", "--room", "agy-muse", "--wait", "25"]).unwrap();
        assert_eq!(room_name(&c2).unwrap(), "agy-muse");
    }
}
