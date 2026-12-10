//! Lender-side transparent MCP relay for `openab-pty` sessions.
//!
//! Dials `WS /tools/attach/{session}` on `openab-pty` using the attach secret
//! (`CLIENT-CONTRACT §9.2`) and forwards every JSON-RPC MCP frame verbatim to
//! a switchboard's northbound `POST /mcp` endpoint using the session's
//! `[[client]]` bearer token.
//!
//! This module is intentionally a dumb pipe:
//! - zero room logic,
//! - zero room secret,
//! - zero cursor state.
//!
//! Revoking either the `openab-pty` attach grant or the session's switchboard
//! `[[client]]` token cuts off access without rotating anything pod-side.

use crate::config::check_transport_url;
use crate::hub::rpc_error;
use crate::pty::{run_ws_attach_loop, WsAttachHooks, WsAttachTarget};
use anyhow::{bail, Context, Result};
use reqwest::{Certificate, Client, StatusCode};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Maximum upstream MCP response size accepted by the relay.
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum ClientTokenSource {
    File(PathBuf),
    Inline(String),
}

impl ClientTokenSource {
    fn read(&self) -> Result<String> {
        match self {
            Self::Inline(token) => {
                let trimmed = token.trim();
                if trimmed.is_empty() {
                    bail!("client token is empty");
                }
                Ok(trimmed.to_owned())
            }
            Self::File(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading client token from {}", path.display()))?;
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    bail!("client token file {} is empty", path.display());
                }
                Ok(trimmed.to_owned())
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub attach_url: String,
    pub attach_secret_file: PathBuf,
    pub mcp_url: String,
    pub client_token: ClientTokenSource,
    pub allow_insecure_transport: bool,
    pub ca_cert: Option<PathBuf>,
    pub max_concurrent: usize,
    pub timeout: Duration,
}

#[derive(Clone)]
pub struct Relay {
    config: Arc<RelayConfig>,
    http: Client,
}

struct RelayHooks {
    mcp_url: String,
}

impl WsAttachHooks for RelayHooks {
    fn on_connected(&self) {
        tracing::info!(mcp_url = %self.mcp_url, "transparent MCP relay connected to openab-pty");
    }

    fn on_disconnected(&self, code: Option<u16>) {
        tracing::info!(?code, "transparent MCP relay disconnected from openab-pty");
    }

    fn on_stopped(&self, code: u16) {
        tracing::info!(
            code,
            "transparent MCP relay stopped by openab-pty close code"
        );
    }

    fn on_refused(&self, status: u16) {
        tracing::warn!(status, "openab-pty refused relay attach");
    }
}

impl Relay {
    pub fn new(config: RelayConfig) -> Result<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        check_transport_url(
            &config.attach_url,
            "wss",
            "ws",
            config.allow_insecure_transport,
            "relay --attach-url",
            "`ws://` to a non-loopback host sends the attach secret in clear; use `wss://` or pass `--allow-insecure-transport`",
        )?;
        check_transport_url(
            &config.mcp_url,
            "https",
            "http",
            config.allow_insecure_transport,
            "relay --mcp-url",
            "`http://` to a non-loopback host sends the client bearer token in clear; use `https://` or pass `--allow-insecure-transport`",
        )?;
        if config.max_concurrent == 0 || config.max_concurrent > 256 {
            bail!("--max-concurrent must be 1..=256");
        }
        if config.timeout.is_zero() {
            bail!("--timeout-secs must be >= 1");
        }
        if let ClientTokenSource::Inline(t) = &config.client_token {
            if t.trim().is_empty() {
                bail!("--client-token / OPENAB_RELAY_CLIENT_TOKEN must not be empty");
            }
        }

        let mut builder = Client::builder().timeout(config.timeout);
        if let Some(ca_path) = &config.ca_cert {
            let pem = std::fs::read(ca_path)
                .with_context(|| format!("reading CA cert {}", ca_path.display()))?;
            let certs = Certificate::from_pem_bundle(&pem)
                .with_context(|| format!("parsing PEM CA cert(s) in {}", ca_path.display()))?;
            if certs.is_empty() {
                bail!("no valid PEM certificates found in {}", ca_path.display());
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder.build().context("building HTTP client")?;
        Ok(Self {
            config: Arc::new(config),
            http,
        })
    }

    pub async fn run(self) {
        let target = WsAttachTarget {
            name: "relay".to_owned(),
            url: self.config.attach_url.clone(),
            secret_file: self.config.attach_secret_file.clone(),
            max_concurrent: self.config.max_concurrent,
        };
        let hooks = RelayHooks {
            mcp_url: self.config.mcp_url.clone(),
        };
        run_ws_attach_loop(target, hooks, move |request| {
            let relay = self.clone();
            async move { relay.forward(request).await }
        })
        .await;
    }

    /// Forward one JSON-RPC message verbatim to the switchboard's `POST /mcp`
    /// endpoint. Notifications (`202 Accepted` or no `id`) return `None`.
    pub async fn forward(&self, request: Value) -> Option<Value> {
        let id = request.get("id").cloned();
        let token = match self.config.client_token.read() {
            Ok(token) => token,
            Err(error) => {
                tracing::warn!(%error, "relay cannot read client token");
                return id.map(|id| rpc_error(id, -32001, "relay client token unavailable"));
            }
        };

        let response = match self
            .http
            .post(&self.config.mcp_url)
            .bearer_auth(&token)
            .json(&request)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(error) => {
                let timeout = error.is_timeout();
                tracing::warn!(timeout, "upstream MCP POST failed");
                return id.map(|id| {
                    if timeout {
                        rpc_error(id, -32003, "upstream MCP request timed out")
                    } else {
                        rpc_error(id, -32004, "upstream MCP unreachable")
                    }
                });
            }
        };

        let status = response.status();
        if status == StatusCode::ACCEPTED {
            return None;
        }
        let bytes = match response.bytes().await {
            Ok(bytes) if bytes.len() <= MAX_RESPONSE_BYTES => bytes,
            Ok(_) => {
                return id.map(|id| rpc_error(id, -32603, "upstream MCP response too large"));
            }
            Err(_) => {
                return id.map(|id| rpc_error(id, -32004, "failed reading upstream MCP response"));
            }
        };

        if status.is_success() {
            if bytes.is_empty() {
                return None;
            }
            return match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => Some(value),
                Err(_) => id.map(|id| rpc_error(id, -32603, "upstream MCP returned invalid JSON")),
            };
        }

        if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
            if value.get("error").is_some() {
                return Some(value);
            }
        }
        id.map(|id| {
            rpc_error(
                id,
                -32001,
                &format!("upstream MCP returned HTTP {}", status.as_u16()),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_cfg() -> RelayConfig {
        RelayConfig {
            attach_url: "ws://127.0.0.1:8091/tools/attach/s".into(),
            attach_secret_file: PathBuf::from("/tmp/attach.secret"),
            mcp_url: "http://127.0.0.1:8790/mcp".into(),
            client_token: ClientTokenSource::Inline("tok".into()),
            allow_insecure_transport: false,
            ca_cert: None,
            max_concurrent: 64,
            timeout: Duration::from_secs(60),
        }
    }

    #[test]
    fn validates_transport_urls_and_bounds() {
        assert!(Relay::new(base_cfg()).is_ok());

        let mut bad_attach = base_cfg();
        bad_attach.attach_url = "ws://100.64.0.10:8091/tools/attach/s".into();
        assert!(Relay::new(bad_attach.clone()).is_err());
        bad_attach.allow_insecure_transport = true;
        assert!(Relay::new(bad_attach).is_ok());

        let mut bad_mcp = base_cfg();
        bad_mcp.mcp_url = "http://100.64.0.11:8790/mcp".into();
        assert!(Relay::new(bad_mcp.clone()).is_err());
        bad_mcp.allow_insecure_transport = true;
        assert!(Relay::new(bad_mcp).is_ok());

        let mut empty_tok = base_cfg();
        empty_tok.client_token = ClientTokenSource::Inline("   ".into());
        assert!(Relay::new(empty_tok).is_err());
    }
}
