use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use openab_sb::audit::Audit;
use openab_sb::auth::{generate_secret, Verifier};
use openab_sb::config::{expand_home, Config};
use openab_sb::relay::{ClientTokenSource, Relay, RelayConfig};
use openab_sb::App;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "openab-sb", version, about = "OpenAB Switchboard")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the switchboard.
    Serve {
        #[arg(short, long, default_value = "openab-sb.toml")]
        config: PathBuf,
    },
    /// Validate a config file and exit.
    Check {
        #[arg(short, long, default_value = "openab-sb.toml")]
        config: PathBuf,
    },
    /// Print a fresh secret and its verifier. The secret goes to the other party;
    /// only the verifier goes into openab-sb.toml.
    GenSecret,
    /// Read a secret on stdin and print its verifier.
    Hash,
    /// Run a lender-side transparent MCP relay from an openab-pty WebSocket
    /// to a switchboard's northbound POST /mcp endpoint.
    Relay(RelayArgs),
}

#[derive(Args)]
struct RelayArgs {
    /// WebSocket URL on openab-pty (ws:// or wss://.../tools/attach/{session}).
    #[arg(long, env = "OPENAB_RELAY_ATTACH_URL")]
    attach_url: String,
    /// File holding the openab-pty attach bearer secret (re-read on every dial).
    #[arg(long, env = "OPENAB_RELAY_ATTACH_SECRET_FILE")]
    attach_secret_file: PathBuf,
    /// Switchboard northbound MCP endpoint URL (https://.../mcp or http://127.0.0.1:.../mcp).
    #[arg(long, env = "OPENAB_RELAY_MCP_URL")]
    mcp_url: String,
    /// File holding the session's switchboard [[client]] bearer token (re-read per request).
    #[arg(
        long,
        env = "OPENAB_RELAY_CLIENT_TOKEN_FILE",
        conflicts_with = "client_token"
    )]
    client_token_file: Option<PathBuf>,
    /// Session's switchboard [[client]] bearer token (prefer --client-token-file or env).
    #[arg(long, env = "OPENAB_RELAY_CLIENT_TOKEN", hide_env_values = true)]
    client_token: Option<String>,
    /// Allow ws:// or http:// to a non-loopback host (e.g., over a tailnet IP).
    #[arg(long, default_value_t = false)]
    allow_insecure_transport: bool,
    /// Optional PEM CA certificate file to trust for HTTPS to the switchboard.
    #[arg(long, env = "OPENAB_RELAY_CA_CERT")]
    ca_cert: Option<PathBuf>,
    /// Maximum concurrent in-flight MCP requests per attach session.
    #[arg(long, default_value_t = 64)]
    max_concurrent: usize,
    /// Upstream HTTP request timeout in seconds.
    #[arg(long, default_value_t = 120)]
    timeout_secs: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::GenSecret => {
            let secret = generate_secret()?;
            println!("secret:   {secret}");
            println!("verifier: {}", Verifier::of_secret(&secret).render());
            Ok(())
        }
        Command::Hash => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            println!("{}", Verifier::of_secret(text.trim()).render());
            Ok(())
        }
        Command::Check { config } => {
            let parsed = Config::load(&config)?;
            let mut problems = 0;
            // A computer nobody may reach is either a typo or dead config: it
            // accepts an attach and then serves no one.
            for name in parsed.unused_computers() {
                problems += 1;
                eprintln!(
                    "warning: [[computer]] {name:?}: no [[client]] and no [[pty_attach]] may \
                     use it"
                );
            }
            for name in parsed.wildcard_clients() {
                eprintln!(
                    "note: [[client]] {name:?} has `computers = {{ \"*\" = … }}`: it reaches \
                     every computer, including ones added later"
                );
            }
            if let Some(msg) = unpersisted_room_cursors_note(&parsed) {
                eprintln!("note: {msg}");
            }
            for attach in &parsed.pty_attach {
                match std::fs::read_to_string(&attach.secret_file) {
                    Ok(text) if !text.trim().is_empty() => {}
                    Ok(_) => {
                        problems += 1;
                        eprintln!(
                            "warning: [[pty_attach]] {:?}: {} is empty",
                            attach.principal.name,
                            attach.secret_file.display()
                        );
                    }
                    Err(error) => {
                        problems += 1;
                        eprintln!(
                            "warning: [[pty_attach]] {:?}: cannot read {}: {error}",
                            attach.principal.name,
                            attach.secret_file.display()
                        );
                    }
                }
            }
            println!("{}", parsed.mode_summary());
            println!(
                "ok: listen {}, {} computer(s), {} client(s), {} pty attach(es), {} chat room(s){}",
                parsed.listen,
                parsed.auth.computers.len(),
                parsed.auth.clients.len(),
                parsed.pty_attach.len(),
                parsed.auth.chat_rooms.len(),
                if problems > 0 {
                    format!(", {problems} warning(s)")
                } else {
                    String::new()
                }
            );
            Ok(())
        }
        Command::Serve { config } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "openab_sb=info".into()),
                )
                .with_writer(std::io::stderr)
                .init();
            tokio::runtime::Runtime::new()?.block_on(serve(config))
        }
        Command::Relay(args) => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "openab_sb=info".into()),
                )
                .with_writer(std::io::stderr)
                .init();
            tokio::runtime::Runtime::new()?.block_on(run_relay(args))
        }
    }
}

async fn run_relay(args: RelayArgs) -> Result<()> {
    let client_token = match (args.client_token_file, args.client_token) {
        (Some(path), None) => ClientTokenSource::File(expand_home(
            path.to_str().context("--client-token-file is not UTF-8")?,
        )),
        (None, Some(token)) => ClientTokenSource::Inline(token),
        (None, None) => bail!(
            "either --client-token-file (OPENAB_RELAY_CLIENT_TOKEN_FILE) or \
             OPENAB_RELAY_CLIENT_TOKEN / --client-token is required"
        ),
        (Some(_), Some(_)) => bail!("specify only one of --client-token-file and --client-token"),
    };
    let attach_secret_file = expand_home(
        args.attach_secret_file
            .to_str()
            .context("--attach-secret-file is not UTF-8")?,
    );
    let ca_cert = match args.ca_cert {
        Some(path) => Some(expand_home(
            path.to_str().context("--ca-cert is not UTF-8")?,
        )),
        None => None,
    };
    let relay = Relay::new(RelayConfig {
        attach_url: args.attach_url,
        attach_secret_file,
        mcp_url: args.mcp_url,
        client_token,
        allow_insecure_transport: args.allow_insecure_transport,
        ca_cert,
        max_concurrent: args.max_concurrent,
        timeout: Duration::from_secs(args.timeout_secs),
    })?;
    tokio::select! {
        () = relay.run() => {}
        () = shutdown_signal() => {
            tracing::info!("relay shutting down");
        }
    }
    Ok(())
}

async fn serve(path: PathBuf) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = Config::load(&path)?;
    let audit = Audit::open(config.audit_path.as_deref(), config.audit_args)
        .context("opening the audit log")?
        .with_redact_keys(&config.audit_redact_keys);
    let app = App::open(&config, audit).context("opening the room cursor store")?;
    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("binding {}", config.listen))?;
    let computers: Vec<&str> = config
        .auth
        .computers
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    tracing::info!(listen = %config.listen, computers = ?computers,
                   clients = config.auth.clients.len(),
                   pty_attach = config.pty_attach.len(),
                   chat_rooms = config.auth.chat_rooms.len(), "openab-sb listening");
    tracing::info!("{}", config.mode_summary());
    for name in config.unused_computers() {
        tracing::warn!(computer = %name, "no client or pty attach may use this computer");
    }
    // Widening by itself when a computer is added, so it is named out loud.
    for name in config.wildcard_clients() {
        tracing::info!(client = %name, "reaches every computer, including ones added later");
    }
    if let Some(msg) = unpersisted_room_cursors_note(&config) {
        tracing::warn!("{msg}");
    }
    let attachers = app.spawn_pty_attachers(config.pty_attach.clone());

    #[cfg(unix)]
    {
        let app = app.clone();
        let path = path.clone();
        let bound_listen = config.listen;
        let running_audit = (
            config.audit_path.clone(),
            config.audit_args,
            config.audit_redact_keys.clone(),
        );
        let running_cursors_path = config.room_cursors_path.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                return;
            };
            while hup.recv().await.is_some() {
                match Config::load(&path) {
                    Ok(fresh) => {
                        let reloaded_audit = (
                            fresh.audit_path.clone(),
                            fresh.audit_args,
                            fresh.audit_redact_keys.clone(),
                        );
                        if reloaded_audit != running_audit {
                            tracing::warn!(
                                "audit_path, audit_args or audit_redact_keys changed; the running \
                                 audit keeps its old settings until a restart"
                            );
                        }
                        if fresh.room_cursors_path != running_cursors_path {
                            tracing::warn!(
                                "room_cursors_path changed; keeping the old cursor and session-clients files until a \
                                 restart"
                            );
                        }
                        if !reload_permits_auth(bound_listen, &fresh.auth) {
                            tracing::error!(
                                "reload rejected: require_user requires a loopback bound listener; \
                                 keeping the old credentials"
                            );
                            app.record_reload_failed(
                                "require_user requires a loopback bound listener",
                            );
                            continue;
                        }
                        let auth = fresh.auth;
                        app.reload_auth(auth, &fresh.pty_attach);
                        app.reload_r2(fresh.r2_transfer.as_ref());
                        tracing::info!(
                            "clients, computers, chat rooms, in-flight limits, r2 credentials and \
                             pty-attach policies reloaded (listen, timeouts, audit settings and \
                             the attach urls need a restart)"
                        );
                    }
                    Err(error) => {
                        tracing::error!(%error, "reload failed; keeping the old credentials");
                        app.record_reload_failed(&error.to_string());
                    }
                }
            }
        });
    }

    let app_for_shutdown = app.clone();
    axum::serve(
        listener,
        app.router()
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        tracing::info!("shutting down");
        app_for_shutdown.shut_down();
    })
    .await?;
    for attacher in attachers {
        attacher.abort();
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn unpersisted_room_cursors_note(config: &Config) -> Option<&'static str> {
    config.has_unpersisted_room_cursors().then_some(
        "`room_cursors_path` is not set; MCP room read cursors stay in memory and reset on restart",
    )
}

fn reload_permits_auth(bound_listen: std::net::SocketAddr, auth: &openab_sb::config::Auth) -> bool {
    bound_listen.ip().is_loopback() || !auth.any_require_user()
}

#[cfg(test)]
mod tests {
    use super::reload_permits_auth;
    use super::*;

    #[test]
    fn unpersisted_room_cursors_note_matches_room_members_and_path() {
        let base = format!(
            "
[[chat_room]]
name = \"ops\"
secret_sha256 = \"{ops}\"

[[client]]
name = \"alice\"
token_sha256 = \"{alice}\"
rooms = [\"ops\"]
",
            ops = Verifier::of_secret("ops-secret").render(),
            alice = Verifier::of_secret("alice-token").render(),
        );
        let without_path = Config::parse(&base).unwrap();
        assert!(unpersisted_room_cursors_note(&without_path).is_some());

        let with_path = Config::parse(&format!(
            "room_cursors_path = \"/tmp/openab-sb-test-cursors.json\"\n{base}"
        ))
        .unwrap();
        assert!(unpersisted_room_cursors_note(&with_path).is_none());
    }

    #[test]
    fn reload_rejects_require_user_on_non_loopback_bound_listener() {
        let tok1 = openab_sb::auth::Verifier::of_secret("t1").render();
        let tok2 = openab_sb::auth::Verifier::of_secret("t2").render();
        let cfg = openab_sb::config::Config::parse(&format!(
            "listen = \"127.0.0.1:0\"\n             [[chat_room]]\nname = \"ops\"\nsecret_sha256 = \"{tok1}\"\n             [[client]]\nname = \"c1\"\ntoken_sha256 = \"{tok2}\"\nrooms = [\"ops\"]\nrequire_user = \"alice@example.com\"\n"
        ))
        .unwrap();
        assert!(!reload_permits_auth(
            "0.0.0.0:8796".parse().unwrap(),
            &cfg.auth
        ));
        assert!(reload_permits_auth(
            "127.0.0.1:8796".parse().unwrap(),
            &cfg.auth
        ));
    }
}
