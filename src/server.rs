//! HTTP surface: one listener, one endpoint per computer.
//!
//! ```text
//!   POST /mcp              MCP for the caller's default_computer            Bearer <client token>
//!   POST /mcp/{computer}   MCP for one computer                            Bearer <client token>
//!   GET  /computers        the computers this caller may use, and liveness  Bearer <client token>
//!   GET  /vm/attach        southbound WebSocket, a computer dials in        Bearer <computer secret>
//!   GET  /room/{room}           room metadata (issue #33)                   Bearer <room secret>
//!   POST /room/{room}/messages  post a message (alias of /chat/{room}/send)   Bearer <room secret>
//!   GET  /room/{room}/messages  messages after a watermark, `wait` long-poll  Bearer <room secret>
//!   GET  /room/{room}/attach    live room WebSocket (alias of /chat/{room}/attach) Bearer <room secret>
//!   POST /chat/{room}/send    post a message to a chat room (issue #26)      Bearer <room secret>
//!   GET  /chat/{room}/fetch   messages after a watermark (`?after=<id>`)     Bearer <room secret>
//!   GET  /chat/{room}/attach  live room WebSocket: backlog, then new posts   Bearer <room secret>
//!   GET  /healthz          200 while the switchboard runs (no auth). Connect probes this
//!                          before calling `sys_info`, so it must not depend on a computer
//!   GET  /readyz           200 when any computer is ready, else 503 (no auth, no names)
//!   GET  /readyz/{computer} 200 when that computer is ready, else 503       Bearer <client token>
//!   GET  /status           switchboard + per-computer state as JSON         Bearer <client token>
//! ```
//!
//! Order of checks on every northbound request: the bearer token first, so
//! `/mcp/{unknown}` without a token tells nothing; then the computer against
//! the caller's allowlist, where "not allowed" and "unknown" are the same
//! answer; then tool policy.

use crate::audit::{audit_room, Audit};
use crate::auth::{bearer, Verifier};
use crate::chat::{self, ChatStore};
use crate::config::{Auth, Caller, Client, Config, Principal, PtyAttach};
use crate::cursors::CursorStore;
use crate::hub::{
    close_code, rpc_error, Hub, MAX_SILENT_INTERVALS, MAX_VM_FRAME_BYTES, PING_INTERVAL,
};
use crate::mcp::Mcp;
use crate::pty::Attacher;
use crate::session_clients::{CreateSessionClientError, SessionClientStore};
use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Largest northbound request body. Tool arguments are small; screenshots flow
/// the other way.
pub const MAX_MCP_BODY_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
pub struct App {
    mcp: Mcp,
    auth: Arc<RwLock<Auth>>,
    /// The `[[pty_attach]]` dialers running in this process. A reload re-points
    /// each one at the computer its block now names, so a renamed computer does
    /// not silently cut a pod off.
    attachers: Arc<RwLock<Vec<Arc<Attacher>>>>,
    audit: Audit,
    /// Chat room logs (issue #26). Deliberately outside `auth`: a credential
    /// reload swaps which rooms exist and what their secrets are, but must
    /// not drop messages already posted to a room that survives the reload.
    chat: ChatStore,
    /// Held for a whole reload, and taken by shutdown to mark the end: a
    /// reload either finishes before shutdown starts or does not start.
    /// `true` once shutdown has begun.
    lifecycle: Arc<parking_lot::Mutex<bool>>,
    auth_mutation: Arc<parking_lot::Mutex<()>>,
    disabled_session_clients: Arc<parking_lot::Mutex<std::collections::HashSet<String>>>,
    session_clients: SessionClientStore,
    session_create_rate_limiter: crate::session_clients::SessionClientRateLimiter,
    #[cfg(test)]
    before_auth_mutation: Arc<parking_lot::Mutex<Option<Arc<tokio::sync::Notify>>>>,
}

impl App {
    pub fn open(config: &Config, audit: Audit) -> anyhow::Result<Self> {
        let hub = Hub::new(&config.auth.computers, audit.clone());
        let chat = ChatStore::new(&config.auth.chat_rooms);
        let cursors = CursorStore::open(config.room_cursors_path.as_deref())?;
        let session_clients_path = config
            .room_cursors_path
            .as_deref()
            .map(|p| p.with_file_name("session-clients.json"));
        let session_clients = SessionClientStore::open(session_clients_path.as_deref())?;
        let pty_map = pty_rooms_map(&config.pty_attach);
        let pty_names: std::collections::HashSet<String> = pty_map.keys().cloned().collect();
        let disabled_session_clients =
            Arc::new(parking_lot::Mutex::new(std::collections::HashSet::new()));
        let now_secs = crate::session_clients::current_unix_secs();
        prune_expired_session_clients(
            &session_clients,
            None,
            &disabled_session_clients,
            &audit,
            "expired_on_startup",
            now_secs,
        )?;
        prune_session_clients_for_removed_rooms(
            &session_clients,
            |rec| {
                let live = chat.room_identity(&rec.room);
                live.is_some() && live == rec.room_identity()
            },
            &disabled_session_clients,
            &audit,
            "startup_orphan_room",
        )?;
        let mut initial_auth = config.auth.clone();
        merge_session_clients_strict(
            &mut initial_auth,
            &session_clients,
            &pty_names,
            &disabled_session_clients,
            &audit,
        )?;
        let auth = Arc::new(RwLock::new(initial_auth));
        let pty_rooms = Arc::new(RwLock::new(pty_map));
        let (reload_tx, _) = tokio::sync::watch::channel(0u64);
        let auth_mutation = Arc::new(parking_lot::Mutex::new(()));
        let r2 = match &config.r2_transfer {
            Some(r2_cfg) => Some(crate::r2::R2Service::open(r2_cfg.clone())?),
            None => None,
        };
        Ok(Self {
            mcp: Mcp {
                hub,
                chat: chat.clone(),
                cursors,
                auth: auth.clone(),
                pty_rooms,
                reload_tx,
                timeouts: config.timeouts.clone(),
                audit: audit.clone(),
                session_clients: session_clients.clone(),
                auth_mutation: auth_mutation.clone(),
                r2,
            },
            auth,
            attachers: Arc::new(RwLock::new(Vec::new())),
            audit,
            chat,
            lifecycle: Arc::new(parking_lot::Mutex::new(false)),
            auth_mutation,
            disabled_session_clients,
            session_clients,
            session_create_rate_limiter: crate::session_clients::SessionClientRateLimiter::default(
            ),
            #[cfg(test)]
            before_auth_mutation: Arc::new(parking_lot::Mutex::new(None)),
        })
    }

    pub fn new(config: &Config, audit: Audit) -> Self {
        Self::open(config, audit).expect("opening cursor store")
    }

    pub fn hub(&self) -> Arc<Hub> {
        self.mcp.hub.clone()
    }

    /// Override the `POST /v1/session-clients` per-principal rate limit
    /// (intended for tests and custom deployments).
    pub fn set_session_create_rate_limit(&self, max_requests: usize, window: Duration) {
        self.session_create_rate_limiter
            .configure(max_requests, window);
    }

    #[cfg(test)]
    fn notify_before_auth_mutation(&self) {
        if let Some(notify) = self.before_auth_mutation.lock().take() {
            notify.notify_one();
        }
    }

    /// Fetch waits parked right now (see [`ChatStore::park`]).
    pub fn parked_waiters(&self) -> usize {
        self.chat.parked_waiters()
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(
                "/mcp",
                post(post_mcp)
                    .get(mcp_method_not_allowed)
                    .delete(mcp_method_not_allowed),
            )
            .route(
                "/mcp/{computer}",
                post(post_mcp_for)
                    .get(mcp_method_not_allowed)
                    .delete(mcp_method_not_allowed),
            )
            .route("/computers", get(computers))
            .route("/vm/attach", get(vm_attach))
            .route(
                "/chat/{room}/send",
                post(chat_send).layer(DefaultBodyLimit::max(chat::MAX_POST_BYTES)),
            )
            .route("/chat/{room}/fetch", get(chat_fetch))
            .route("/chat/{room}/attach", get(chat_attach))
            // The canonical room URI (issue #33). Same handlers as the
            // `/chat/{room}/…` routes above; the secret is only ever a bearer
            // header, never part of the URI.
            .route("/room/{room}", get(room_info))
            .route(
                "/room/{room}/messages",
                post(chat_send)
                    .layer(DefaultBodyLimit::max(chat::MAX_POST_BYTES))
                    .get(chat_fetch),
            )
            .route("/room/{room}/attach", get(chat_attach))
            .route("/rooms", get(rooms_list).post(rooms_create))
            .route("/rooms/{name}", patch(rooms_update).delete(rooms_delete))
            .route("/v1/session-clients", post(session_clients_create))
            .route(
                "/v1/session-clients/{client_name}",
                patch(session_clients_update).delete(session_clients_delete),
            )
            .route("/healthz", get(|| async { "ok" }))
            .route("/readyz", get(readyz))
            .route("/readyz/{computer}", get(readyz_for))
            .route("/status", get(status))
            .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
            .with_state(self.clone())
    }

    /// Swap credentials (SIGHUP): clients, their allowlists, the computer
    /// table, and the policy each running `[[pty_attach]]` serves. A socket
    /// whose secret is no longer configured is closed with `4003`; a renamed one
    /// is relabelled and stays. Northbound tokens apply from the next request.
    ///
    /// `pty_attach` is the reloaded list, not a new set of dialers: a block that
    /// appeared, vanished, or changed its `url`/`secret_file` still needs a
    /// restart, and is reported by [`crate::pty::relabel`].
    pub fn reload_auth(&self, auth: Auth, pty_attach: &[PtyAttach]) {
        // After shutdown began nothing reloads: a SIGHUP racing SIGTERM must
        // not re-point the hub, the tokens or the pod policies on the way out.
        // The lock is held to the end of the reload, so shutdown waits for a
        // reload already under way instead of overlapping it.
        let shutting_down = self.lifecycle.lock();
        if *shutting_down {
            tracing::warn!("reload ignored: the switchboard is shutting down");
            return;
        }
        // Hub first: an upgrade that passes the new check below must find the
        // new verifier at install, not be refused with 4003 (which tells the
        // daemon to stop).
        self.mcp.hub.set_computers(&auth.computers);
        // Chat rooms carry their own verifiers in the store: a room whose
        // secret changed or that was removed revokes every ticket and live
        // socket opened with the old secret (closed with `4003`).
        let _auth_guard = self.auth_mutation.lock();
        let revoked_rooms = self.chat.reconcile(&auth.chat_rooms);
        for room in &revoked_rooms {
            self.audit
                .event("chat_room_revoked", json!({ "room": room }));
        }
        let revoked_set: std::collections::HashSet<&str> =
            revoked_rooms.iter().map(String::as_str).collect();
        let now_secs = crate::session_clients::current_unix_secs();
        let _ = prune_expired_session_clients(
            &self.session_clients,
            None,
            &self.disabled_session_clients,
            &self.audit,
            "expired_on_reload",
            now_secs,
        );
        let _ = prune_session_clients_for_removed_rooms(
            &self.session_clients,
            |rec| {
                !revoked_set.contains(rec.room.as_str()) && {
                    let live = self.chat.room_identity(&rec.room);
                    live.is_some() && live == rec.room_identity()
                }
            },
            &self.disabled_session_clients,
            &self.audit,
            "room_removed_on_reload",
        );
        let pty_names: std::collections::HashSet<String> = pty_attach
            .iter()
            .map(|p| p.principal.name.clone())
            .collect();
        let mut auth = auth;
        merge_session_clients(
            &mut auth,
            &self.session_clients,
            &pty_names,
            &self.disabled_session_clients,
            &self.audit,
        );
        *self.auth.write() = auth;
        drop(_auth_guard);
        // A running attacher holds an attach name, not a computer, so follow
        // the label: otherwise a same-verifier rename leaves the pod's CLI
        // asking for a computer that no longer exists.
        // Not atomic with the hub swap: a pod request that read its policy just
        // before this line can meet the renamed hub once and get one -32001.
        crate::pty::relabel(&self.attachers.read(), pty_attach);
        *self.mcp.pty_rooms.write() = pty_rooms_map(pty_attach);
        self.mcp.reload_tx.send_modify(|seq| *seq += 1);
        self.audit.event("config_reloaded", json!({}));
    }

    /// Emit an audit event when a SIGHUP reload fails before auth or R2 state is swapped.
    pub fn record_reload_failed(&self, reason: &str) {
        self.audit
            .event("config_reload_failed", json!({ "reason": reason }));
    }

    /// Reload R2 transfer credentials and settings from the mounted Secret file.
    /// On failure, the previously loaded credentials remain active.
    pub fn reload_r2(&self, r2_config: Option<&crate::r2::R2Config>) {
        match (&self.mcp.r2, r2_config) {
            (Some(service), Some(cfg)) => match service.reload(cfg.clone()) {
                Ok(report) => {
                    self.audit.event(
                        "r2_credentials_reloaded",
                        json!({
                            "fingerprint": report.fingerprint,
                            "previous_fingerprint": report.previous_fingerprint,
                            "changed": report.changed,
                        }),
                    );
                }
                Err(error) => {
                    tracing::error!(%error, "R2 credential reload failed; keeping previous credentials");
                    self.audit.event(
                        "r2_credentials_reload_failed",
                        json!({ "reason": error.to_string() }),
                    );
                }
            },
            (None, Some(_)) => {
                tracing::warn!(
                    "[r2_transfer] added after startup; restart required to enable r2_presign_put"
                );
            }
            (Some(_), None) => {
                tracing::warn!(
                    "[r2_transfer] removed from config; restart required to disable the service \
                     (clients with removed r2_prefixes are revoked immediately)"
                );
            }
            (None, None) => {}
        }
    }

    pub fn spawn_pty_attachers(
        &self,
        attaches: Vec<PtyAttach>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut running = self.attachers.write();
        let mut handles = Vec::new();
        for attach in attaches {
            if let Some((attacher, handle)) =
                crate::pty::spawn(self.mcp.clone(), attach, self.audit.clone())
            {
                running.push(attacher);
                handles.push(handle);
            }
        }
        handles
    }

    /// The authenticated `[[client]]` behind a bearer token, or `None`.
    fn client(&self, headers: &HeaderMap) -> Option<Client> {
        let auth = self.auth.read();
        authorization(headers)
            .and_then(|token| auth.client_for(token))
            .cloned()
    }

    /// The caller behind a bearer token, or `None`.
    fn principal(&self, headers: &HeaderMap) -> Option<Principal> {
        self.client(headers).map(|client| client.principal)
    }

    /// Resolve one request's computer. A computer the caller may not use and
    /// one that does not exist are the same answer, so a token cannot be used
    /// to enumerate computers. For bare `POST /mcp`, a room-only caller
    /// resolves with `computer: None`.
    fn resolve(&self, principal: &Principal, computer: Option<&str>) -> Option<Caller> {
        self.check_computer(principal.resolve(computer)?)
    }

    fn resolve_client(&self, client: &Client, computer: Option<&str>) -> Option<Caller> {
        self.check_computer(client.resolve(computer)?)
    }

    fn check_computer(&self, caller: Caller) -> Option<Caller> {
        match &caller.computer {
            Some(name) => self.mcp.hub.exists(name).then_some(caller),
            None => Some(caller),
        }
    }

    /// The computers this caller may use, in config order. A `"*"` caller gets
    /// whatever is configured now, including computers added after it.
    fn reachable(&self, principal: &Principal) -> Vec<String> {
        match principal.computers.names() {
            None => self.mcp.hub.computer_names(),
            Some(names) => names
                .into_iter()
                .filter(|name| self.mcp.hub.exists(name))
                .map(str::to_owned)
                .collect(),
        }
    }
}

/// Longest forwarded-identity header copied into an audit line.
const MAX_PEER_HEADER_CHARS: usize = 128;

/// Peer for audit lines. A forwarded-identity header (set by `tailscale serve`
/// or a tunnel) is recorded next to the socket address, truncated, and never
/// trusted for anything: a direct caller can send any value.
fn peer_label(addr: SocketAddr, headers: &HeaderMap) -> String {
    let forwarded = headers
        .get("tailscale-user-login")
        .or_else(|| headers.get("x-forwarded-for"))
        .and_then(|v| v.to_str().ok());
    match forwarded {
        Some(f) => {
            let f: String = f
                .chars()
                .filter(|c| !c.is_control())
                .take(MAX_PEER_HEADER_CHARS)
                .collect();
            format!("{f} via {addr}")
        }
        None => addr.to_string(),
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer realm=\"openab-sb\"")],
        "unauthorized",
    )
        .into_response()
}

/// The one answer for "no such computer" and "not yours": byte-identical, on
/// every route.
fn no_such_computer() -> Response {
    (StatusCode::NOT_FOUND, "no such computer").into_response()
}

fn authorization(headers: &HeaderMap) -> Option<&str> {
    bearer(
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok()),
    )
}

async fn post_mcp(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_request(app, addr, headers, None, raw_query, body).await
}

async fn post_mcp_for(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(computer): Path<String>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp_request(app, addr, headers, Some(computer), raw_query, body).await
}

/// Verify `Tailscale-User-Login` (exact case-sensitive match after trim; multi-value headers rejected).
fn check_tailscale_identity(
    headers: &HeaderMap,
    require_user: Option<&str>,
    _require_tag: Option<&str>,
) -> Result<(), &'static str> {
    if let Some(expected_user) = require_user {
        let mut values = headers.get_all("tailscale-user-login").iter();
        let Some(first) = values.next() else {
            return Err("missing Tailscale-User-Login");
        };
        if values.next().is_some() {
            return Err("ambiguous Tailscale-User-Login");
        }
        let actual = first
            .to_str()
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("missing Tailscale-User-Login")?;
        if actual != expected_user {
            return Err("Tailscale-User-Login mismatch");
        }
    }
    Ok(())
}

async fn mcp_request(
    app: App,
    addr: SocketAddr,
    headers: HeaderMap,
    computer: Option<String>,
    raw_query: Option<String>,
    body: Bytes,
) -> Response {
    // 1. The token, before the path is even looked at.
    let Some(client) = app.client(&headers) else {
        app.audit.auth_failure(
            "client_auth_fail",
            json!({ "peer": peer_label(addr, &headers) }),
        );
        return unauthorized();
    };
    if let Err(reason) = check_tailscale_identity(
        &headers,
        client.require_user.as_deref(),
        client.require_tag.as_deref(),
    ) {
        app.audit.auth_failure(
            "client_tailscale_identity_denied",
            json!({
                "principal": client.principal.name,
                "peer": peer_label(addr, &headers),
                "reason": reason,
            }),
        );
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }
    // 2. The computer, against this caller's allowlist.
    if computer.is_some() && client.is_session_client() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!(
                    "session-scoped client `{}` cannot access computers",
                    client.principal.name
                ),
                "code": "FORBIDDEN",
            })),
        )
            .into_response();
    }
    let Some(caller) = app.resolve_client(&client, computer.as_deref()) else {
        return no_such_computer();
    };
    // 3. Tool policy and forwarding, as in v1.
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(rpc_error(Value::Null, -32700, "parse error")),
            )
                .into_response()
        }
    };
    if request.is_array() {
        return (
            StatusCode::BAD_REQUEST,
            Json(rpc_error(
                Value::Null,
                -32600,
                "JSON-RPC batches are not supported",
            )),
        )
            .into_response();
    }
    let default_from = parse_from_query(raw_query.as_deref());
    let default_mention = parse_list_query(raw_query.as_deref(), "mention");
    let peer = peer_label(addr, &headers);
    let mut req_id_bytes = [0u8; 8];
    let request_id = getrandom::fill(&mut req_id_bytes)
        .ok()
        .map(|()| hex::encode(req_id_bytes));
    match app
        .mcp
        .handle_with_defaults(
            &caller,
            request,
            default_from.as_deref(),
            default_mention.as_deref(),
            Some(&peer),
            request_id.as_deref(),
        )
        .await
    {
        Some(response) => Json(response).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// There is no server-to-client stream; saying so beats an SSE stream that never
/// carries a frame.
async fn mcp_method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "POST only",
    )
        .into_response()
}

/// No auth and no names: an unauthenticated probe learns that something can
/// serve, not which computers exist or how many.
async fn readyz(State(app): State<App>) -> Response {
    if app.mcp.hub.any_ready() {
        (StatusCode::OK, "ok").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "vm offline").into_response()
    }
}

/// Per-computer readiness, for monitoring that holds a token scoped to the
/// computers it watches.
async fn readyz_for(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(computer): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(principal) = app.principal(&headers) else {
        app.audit.auth_failure(
            "client_auth_fail",
            json!({ "peer": peer_label(addr, &headers) }),
        );
        return unauthorized();
    };
    let Some(caller) = app.resolve(&principal, Some(&computer)) else {
        return no_such_computer();
    };
    let Some(name) = caller.computer.as_deref() else {
        return no_such_computer();
    };
    if app.mcp.hub.is_ready(name) {
        (StatusCode::OK, "ok").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "vm offline").into_response()
    }
}

/// The picker's list. Pickers are HTTP clients, not models, which is why there
/// is no `list_computers` MCP tool.
async fn computers(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let Some(client) = app.client(&headers) else {
        app.audit.auth_failure(
            "client_auth_fail",
            json!({ "peer": peer_label(addr, &headers) }),
        );
        return unauthorized();
    };
    if let Err(reason) = check_tailscale_identity(
        &headers,
        client.require_user.as_deref(),
        client.require_tag.as_deref(),
    ) {
        app.audit.auth_failure(
            "client_tailscale_identity_denied",
            json!({
                "principal": client.principal.name,
                "peer": peer_label(addr, &headers),
                "reason": reason,
            }),
        );
        return (StatusCode::FORBIDDEN, "forbidden\n").into_response();
    }
    let principal = client.principal;
    let hub = &app.mcp.hub;
    let list: Vec<Value> = app
        .reachable(&principal)
        .into_iter()
        .map(|name| {
            json!({
                "name": name,
                "default": principal.default_computer.as_deref() == Some(name.as_str()),
                "attached": hub.is_attached(&name),
                "ready": hub.is_ready(&name),
            })
        })
        .collect();
    Json(list).into_response()
}

async fn status(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let Some(principal) = app.principal(&headers) else {
        app.audit.auth_failure(
            "client_auth_fail",
            json!({ "peer": peer_label(addr, &headers) }),
        );
        return unauthorized();
    };
    let hub = &app.mcp.hub;
    let show = hub.shows_internals(principal.computers.is_any());
    let computers: Vec<Value> = app
        .reachable(&principal)
        .into_iter()
        .map(|name| hub.status(&name, show))
        .collect();
    let vm = principal
        .default_computer
        .as_deref()
        .map(|name| hub.status(name, show));
    Json(json!({
        "switchboard": { "name": "openab-sb", "version": env!("CARGO_PKG_VERSION") },
        // v1's key, kept: the caller's default computer, which is the one its
        // bare /mcp talks to (null for a room-only caller).
        "vm": vm,
        "computers": computers,
    }))
    .into_response()
}

async fn vm_attach(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let peer = peer_label(addr, &headers);
    // The secret alone selects the computer, and the hub owns that table, so a
    // reload cannot leave this check and the install disagreeing.
    let presented = authorization(&headers).map(Verifier::of_secret);
    let verified = presented.as_ref().is_some_and(|p| app.mcp.hub.accepts(p));
    let (true, Some(secret)) = (verified, presented) else {
        app.audit
            .auth_failure("vm_auth_fail", json!({ "peer": peer }));
        return unauthorized();
    };
    let hub = app.mcp.hub.clone();
    ws.max_message_size(MAX_VM_FRAME_BYTES)
        .max_frame_size(MAX_VM_FRAME_BYTES)
        .on_upgrade(move |socket| async move { hub.serve(socket, peer, secret).await })
}

// ---- chat mode (issue #26) ------------------------------------------------
//
// The room's shared secret is the only credential on these routes: it
// selects the room and authorizes the caller in one check, and an unknown
// room answers exactly like a wrong secret. The check lives in the
// `ChatStore`, next to the log, so a reload that rotates or removes a room
// revokes every ticket opened with the old secret, including live sockets.
// Message bodies are never audited — only room, sender label and id, like
// call metadata elsewhere.

fn pty_rooms_map(attaches: &[PtyAttach]) -> HashMap<String, BTreeSet<String>> {
    attaches
        .iter()
        .map(|p| (p.principal.name.clone(), p.principal.rooms.clone()))
        .collect()
}

struct OpenedTicket {
    ticket: chat::Ticket,
    session_verifier: Option<Verifier>,
    session_expires_at: Option<u64>,
}

impl App {
    /// Open a chat ticket for `room` using either a room secret or a
    /// session-scoped client token bound to `room`.
    fn open_chat_ticket(
        &self,
        addr: SocketAddr,
        headers: &HeaderMap,
        room: &str,
    ) -> Result<OpenedTicket, Box<Response>> {
        let Some(token) = authorization(headers) else {
            self.audit.auth_failure(
                "chat_auth_fail",
                json!({ "peer": peer_label(addr, headers), "room": audit_room(room) }),
            );
            return Err(Box::new(unauthorized()));
        };
        if let Some(ticket) = self.chat.open(room, &Verifier::of_secret(token)) {
            return Ok(OpenedTicket {
                ticket,
                session_verifier: None,
                session_expires_at: None,
            });
        }
        let session_client = self
            .auth
            .read()
            .client_for(token)
            .filter(|c| c.is_session_client())
            .cloned();
        if let Some(client) = session_client {
            if client.session_room.as_deref() == Some(room) {
                let live_id = self.chat.room_identity(room);
                if live_id.is_none() || live_id != client.session_room_identity {
                    self.audit.auth_failure(
                        "chat_room_identity_mismatch",
                        json!({
                            "principal": client.principal.name,
                            "room": audit_room(room),
                        }),
                    );
                    return Err(Box::new(unauthorized()));
                }
                if let Some(ticket) = self.chat.open_member(room) {
                    return Ok(OpenedTicket {
                        ticket,
                        session_verifier: Some(client.token),
                        session_expires_at: client.expires_at,
                    });
                }
                if self.chat.is_deleted(room) {
                    return Err(Box::new(
                        (
                            StatusCode::GONE,
                            Json(serde_json::json!({
                                "error": format!("room `{room}` has been deleted"),
                                "code": "ROOM_DELETED",
                                "reset": true,
                                "deleted": true,
                            })),
                        )
                            .into_response(),
                    ));
                }
                return Err(Box::new(unauthorized()));
            }
            self.audit.auth_failure(
                "chat_cross_room_denied",
                json!({
                    "principal": client.principal.name,
                    "allowed_room": client.session_room.as_deref().map(audit_room),
                    "room": audit_room(room),
                }),
            );
            return Err(Box::new(
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": format!(
                            "session client `{}` is not scoped to room `{room}`",
                            client.principal.name
                        ),
                        "code": "FORBIDDEN",
                    })),
                )
                    .into_response(),
            ));
        }
        self.audit.auth_failure(
            "chat_auth_fail",
            json!({ "peer": peer_label(addr, headers), "room": audit_room(room) }),
        );
        Err(Box::new(unauthorized()))
    }

    fn audit_chat_send(&self, message: &chat::Message, room: &str, via: &str) {
        self.audit.event(
            "chat_send",
            json!({ "room": room, "from": message.from, "id": message.id, "via": via }),
        );
    }

    /// Begin shutdown: no reload runs after this returns, every computer
    /// socket closes with `1001` and every chat socket with `1001`. Waits for
    /// a reload that is already under way.
    pub fn shut_down(&self) {
        {
            let _auth_guard = self.auth_mutation.lock();
            flush_disabled_session_clients(
                &self.session_clients,
                &self.disabled_session_clients,
                &self.audit,
            );
        }
        let mut shutting_down = self.lifecycle.lock();
        *shutting_down = true;
        self.mcp.hub.close_all(crate::hub::close_code::GOING_AWAY);
        self.chat.close_all();
    }

    /// Close every live chat socket with `1001` (part of [`Self::shut_down`]).
    pub fn close_chat(&self) {
        self.chat.close_all();
    }
}

#[derive(Deserialize)]
struct FetchParams {
    after: Option<u64>,
    epoch: Option<u64>,
    limit: Option<usize>,
    /// Seconds to wait for a message (issue #32). Clamped to `0..=30`; text
    /// that is not a number counts as 0.
    wait: Option<String>,
}

#[derive(Deserialize)]
struct AttachParams {
    after: Option<u64>,
    epoch: Option<u64>,
}

fn bad_post(problem: String) -> Response {
    (StatusCode::BAD_REQUEST, problem).into_response()
}

async fn chat_send(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(room): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ticket = match app.open_chat_ticket(addr, &headers, &room) {
        Ok(opened) => opened.ticket,
        Err(resp) => return *resp,
    };
    let post: chat::Post = match serde_json::from_slice(&body) {
        Ok(post) => post,
        Err(error) => return bad_post(format!("invalid message: {error}")),
    };
    if let Err(problem) = chat::validate(&post) {
        return bad_post(problem);
    }
    if app.chat.is_archived(&room) {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("room `{room}` is archived and read-only"),
                "code": "ROOM_ARCHIVED",
            })),
        )
            .into_response();
    }
    // `None`: a reload revoked the secret between the check and the post.
    let Some(message) = app.chat.post(&ticket, post) else {
        return unauthorized();
    };
    app.audit_chat_send(&message, ticket.room(), "http");
    Json(json!({ "id": message.id })).into_response()
}

#[derive(Deserialize)]
struct CreateRoomRequest {
    name: String,
    title: Option<String>,
    description: Option<String>,
}

#[derive(Deserialize)]
struct ListRoomsParams {
    #[serde(default)]
    include_archived: bool,
}

#[derive(Deserialize)]
struct UpdateRoomRequest {
    title: Option<String>,
    description: Option<String>,
    archived: Option<bool>,
}

#[derive(Deserialize, Default)]
struct DeleteRoomQuery {
    confirm: Option<String>,
}

#[derive(Deserialize, Default)]
struct DeleteRoomBody {
    confirm: Option<String>,
}

fn authenticate_client(app: &App, headers: &HeaderMap) -> Option<Client> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let token = bearer(Some(raw))?;
    app.auth.read().client_for(token).cloned()
}

fn forbidden_manage_rooms(principal: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": format!("caller `{principal}` lacks `manage_rooms` capability"),
            "code": "FORBIDDEN",
        })),
    )
        .into_response()
}

async fn rooms_list(
    State(app): State<App>,
    Query(params): Query<ListRoomsParams>,
    headers: HeaderMap,
) -> Response {
    let Some(client) = authenticate_client(&app, &headers) else {
        return unauthorized();
    };
    let owner_name = if client.is_session_client() {
        ""
    } else {
        client.principal.name.as_str()
    };
    let mut rooms =
        app.chat
            .list_rooms_for(owner_name, &client.principal.rooms, params.include_archived);
    if client.is_session_client() {
        rooms.retain(|r| {
            let live_id = app.chat.room_identity(&r.name);
            live_id.is_some() && live_id == client.session_room_identity
        });
    }
    Json(serde_json::json!({ "rooms": rooms })).into_response()
}

async fn rooms_create(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<CreateRoomRequest>,
) -> Response {
    let Some(client) = authenticate_client(&app, &headers) else {
        return unauthorized();
    };
    if !client.principal.manage_rooms {
        app.audit.event(
            "room_create_denied",
            serde_json::json!({
                "principal": client.principal.name,
                "reason": "missing_manage_rooms_capability",
            }),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!("caller `{}` lacks `manage_rooms` capability", client.principal.name),
                "code": "FORBIDDEN",
            })),
        )
            .into_response();
    }
    match app.chat.create_runtime_room(
        &req.name,
        &client.principal.name,
        req.title,
        req.description,
    ) {
        Ok(summary) => {
            app.audit.event(
                "room_create",
                serde_json::json!({
                    "principal": client.principal.name,
                    "room": audit_room(&summary.name),
                    "config_managed": summary.config_managed,
                }),
            );
            (StatusCode::CREATED, Json(serde_json::json!({ "room": summary }))).into_response()
        }
        Err(chat::CreateRoomError::InvalidName(msg)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": msg, "code": "INVALID_NAME" })),
        )
            .into_response(),
        Err(chat::CreateRoomError::ConfigManaged) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("room `{}` is managed by config and is read-only", req.name),
                "code": "ROOM_CONFIG_MANAGED",
            })),
        )
            .into_response(),
        Err(chat::CreateRoomError::AlreadyExists) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("room `{}` already exists", req.name),
                "code": "ROOM_ALREADY_EXISTS",
            })),
        )
            .into_response(),
        Err(chat::CreateRoomError::Closed) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "switchboard is shutting down", "code": "SHUTTING_DOWN" })),
        )
            .into_response(),
    }
}

async fn rooms_update(
    State(app): State<App>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateRoomRequest>,
) -> Response {
    let Some(client) = authenticate_client(&app, &headers) else {
        return unauthorized();
    };
    if !client.principal.manage_rooms {
        app.audit.event(
            "room_update_denied",
            serde_json::json!({
                "principal": client.principal.name,
                "room": audit_room(&name),
                "reason": "missing_manage_rooms_capability",
            }),
        );
        return forbidden_manage_rooms(&client.principal.name);
    }
    match app.chat.update_runtime_room(
        &name,
        &client.principal.name,
        req.title,
        req.description,
        req.archived,
    ) {
        Ok(summary) => {
            app.audit.event(
                "room_update",
                serde_json::json!({
                    "principal": client.principal.name,
                    "room": audit_room(&summary.name),
                    "archived": summary.archived,
                }),
            );
            Json(serde_json::json!({ "room": summary })).into_response()
        }
        Err(chat::UpdateRoomError::NotFound) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("room `{name}` not found"), "code": "ROOM_NOT_FOUND" })),
        )
            .into_response(),
        Err(chat::UpdateRoomError::ConfigManaged) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("room `{name}` is managed by config and is read-only"),
                "code": "ROOM_CONFIG_MANAGED",
            })),
        )
            .into_response(),
        Err(chat::UpdateRoomError::Forbidden) => {
            app.audit.event(
                "room_update_denied",
                serde_json::json!({
                    "principal": client.principal.name,
                    "room": audit_room(&name),
                    "reason": "not_room_creator",
                }),
            );
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": format!("caller `{}` is not the creator of room `{name}`", client.principal.name),
                    "code": "FORBIDDEN",
                })),
            )
                .into_response()
        }
        Err(chat::UpdateRoomError::Closed) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "switchboard is shutting down", "code": "SHUTTING_DOWN" })),
        )
            .into_response(),
    }
}

async fn rooms_delete(
    State(app): State<App>,
    Path(name): Path<String>,
    Query(query): Query<DeleteRoomQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(client) = authenticate_client(&app, &headers) else {
        return unauthorized();
    };
    if !client.principal.manage_rooms {
        app.audit.event(
            "room_delete_denied",
            serde_json::json!({
                "principal": client.principal.name,
                "room": audit_room(&name),
                "reason": "missing_manage_rooms_capability",
            }),
        );
        return forbidden_manage_rooms(&client.principal.name);
    }
    let body_confirm = if body.is_empty() {
        None
    } else {
        serde_json::from_slice::<DeleteRoomBody>(&body)
            .ok()
            .and_then(|b| b.confirm)
    };
    let confirm = query.confirm.or(body_confirm).unwrap_or_default();
    let _auth_guard = app.auth_mutation.lock();
    if let Err(err) = app
        .chat
        .check_delete_runtime_room(&name, &confirm, &client.principal.name)
    {
        return delete_room_error_response(&app, &client.principal.name, &name, err);
    }
    let revoked_sessions = match app.session_clients.delete_for_room(&name) {
        Ok(removed) => removed,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("failed to revoke room session clients: {err}"),
                    "code": "INTERNAL_ERROR",
                })),
            )
                .into_response();
        }
    };
    match app
        .chat
        .delete_runtime_room(&name, &confirm, &client.principal.name)
    {
        Ok(()) => {
            finish_room_session_revocation(
                &app.auth,
                &app.mcp.reload_tx,
                &app.audit,
                &name,
                revoked_sessions,
            );
            app.audit.event(
                "room_delete",
                serde_json::json!({
                    "principal": client.principal.name,
                    "room": audit_room(&name),
                }),
            );
            Json(serde_json::json!({ "deleted": true, "room": name })).into_response()
        }
        Err(err) => {
            finish_room_session_revocation(
                &app.auth,
                &app.mcp.reload_tx,
                &app.audit,
                &name,
                revoked_sessions,
            );
            delete_room_error_response(&app, &client.principal.name, &name, err)
        }
    }
}

fn delete_room_error_response(
    app: &App,
    principal: &str,
    name: &str,
    err: chat::DeleteRoomError,
) -> Response {
    match err {
        chat::DeleteRoomError::NotFound => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": format!("room `{name}` not found"), "code": "ROOM_NOT_FOUND" })),
        )
            .into_response(),
        chat::DeleteRoomError::ConfigManaged => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("room `{name}` is managed by config and is read-only"),
                "code": "ROOM_CONFIG_MANAGED",
            })),
        )
            .into_response(),
        chat::DeleteRoomError::Forbidden => {
            app.audit.event(
                "room_delete_denied",
                serde_json::json!({
                    "principal": principal,
                    "room": audit_room(name),
                    "reason": "not_room_creator",
                }),
            );
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": format!("caller `{principal}` is not the creator of room `{name}`"),
                    "code": "FORBIDDEN",
                })),
            )
                .into_response()
        }
        chat::DeleteRoomError::ConfirmationMismatch => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": format!("confirm must echo room name `{name}`"),
                "code": "CONFIRMATION_MISMATCH",
            })),
        )
            .into_response(),
        chat::DeleteRoomError::NotArchived => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("room `{name}` must be archived before deletion"),
                "code": "ROOM_NOT_ARCHIVED",
            })),
        )
            .into_response(),
        chat::DeleteRoomError::Closed => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "switchboard is shutting down", "code": "SHUTTING_DOWN" })),
        )
            .into_response(),
    }
}

pub(crate) fn finish_room_session_revocation(
    auth: &RwLock<Auth>,
    reload_tx: &tokio::sync::watch::Sender<u64>,
    audit: &Audit,
    room: &str,
    removed: Vec<crate::session_clients::SessionClientRecord>,
) {
    if removed.is_empty() {
        return;
    }
    auth.write()
        .clients
        .retain(|c| c.session_room.as_deref() != Some(room));
    reload_tx.send_modify(|seq| *seq += 1);
    for rec in removed {
        audit.event(
            "session_client_revoked",
            serde_json::json!({
                "principal": "system",
                "client_name": rec.client_name,
                "room": audit_room(&rec.room),
                "session_id": rec.session_id,
                "reason": "room_deleted",
            }),
        );
    }
}

fn prune_expired_session_clients(
    store: &SessionClientStore,
    auth: Option<&Arc<RwLock<Auth>>>,
    disabled: &parking_lot::Mutex<std::collections::HashSet<String>>,
    audit: &Audit,
    reason: &str,
    now_secs: u64,
) -> anyhow::Result<()> {
    match store.prune_where(|rec| !rec.is_expired_at(now_secs)) {
        Ok(removed) => {
            if !removed.is_empty() {
                let mut dis = disabled.lock();
                for rec in &removed {
                    dis.remove(&rec.client_name);
                }
                if let Some(auth) = auth {
                    auth.write()
                        .clients
                        .retain(|c| !(c.is_session_client() && c.is_expired_at(now_secs)));
                }
            }
            for rec in removed {
                audit.event(
                    "session_client_expired",
                    serde_json::json!({
                        "principal": "system",
                        "client_name": rec.client_name,
                        "room": audit_room(&rec.room),
                        "session_id": rec.session_id,
                        "expires_at": rec.expires_at,
                        "reason": reason,
                    }),
                );
            }
            Ok(())
        }
        Err(err) => {
            tracing::error!(error = %err, reason = %reason, "failed to prune expired session clients");
            Err(err)
        }
    }
}

fn prune_session_clients_for_removed_rooms(
    store: &SessionClientStore,
    keep_rec: impl Fn(&crate::session_clients::SessionClientRecord) -> bool,
    disabled: &parking_lot::Mutex<std::collections::HashSet<String>>,
    audit: &Audit,
    reason: &str,
) -> anyhow::Result<()> {
    match store.prune_where(keep_rec) {
        Ok(removed) => {
            if !removed.is_empty() {
                let mut dis = disabled.lock();
                for rec in &removed {
                    dis.remove(&rec.client_name);
                }
            }
            for rec in removed {
                audit.event(
                    "session_client_revoked",
                    serde_json::json!({
                        "principal": "system",
                        "client_name": rec.client_name,
                        "room": audit_room(&rec.room),
                        "session_id": rec.session_id,
                        "reason": reason,
                    }),
                );
            }
            Ok(())
        }
        Err(err) => {
            tracing::error!(error = %err, reason = %reason, "failed to prune orphan session clients");
            let mut dis = disabled.lock();
            for sc in store.clients() {
                dis.insert(sc.principal.name);
            }
            Err(err)
        }
    }
}

/// Best-effort flush of in-memory collision tombstones to `session-clients.json`
/// whenever the directory is writable (called on `POST`, `DELETE`, and
/// `shut_down`, while `reload_auth` retries `already_disabled` in `merge_session_clients`). Residual window: if the directory remains non-writable (`0500`
/// / disk full) and the process crashes before any writable operation, an
/// in-memory tombstone cannot be written to disk (though `R4-1` still blocks
/// any runtime-room token across restart).
fn flush_disabled_session_clients(
    store: &SessionClientStore,
    disabled: &parking_lot::Mutex<std::collections::HashSet<String>>,
    audit: &Audit,
) {
    let pending: Vec<String> = disabled.lock().iter().cloned().collect();
    for name in pending {
        match store.delete(&name) {
            Ok(Some(rec)) => {
                disabled.lock().remove(&name);
                audit.event(
                    "session_client_collision_disabled",
                    serde_json::json!({
                        "client_name": rec.client_name,
                        "room": audit_room(&rec.room),
                        "session_id": rec.session_id,
                    }),
                );
            }
            Ok(None) => {
                disabled.lock().remove(&name);
            }
            Err(_) => {}
        }
    }
}

fn merge_session_clients_strict(
    auth: &mut Auth,
    store: &SessionClientStore,
    pty_names: &std::collections::HashSet<String>,
    disabled: &parking_lot::Mutex<std::collections::HashSet<String>>,
    audit: &Audit,
) -> anyhow::Result<()> {
    merge_session_clients_inner(auth, store, pty_names, disabled, audit, true)
}

fn merge_session_clients(
    auth: &mut Auth,
    store: &SessionClientStore,
    pty_names: &std::collections::HashSet<String>,
    disabled: &parking_lot::Mutex<std::collections::HashSet<String>>,
    audit: &Audit,
) {
    let _ = merge_session_clients_inner(auth, store, pty_names, disabled, audit, false);
}

fn merge_session_clients_inner(
    auth: &mut Auth,
    store: &SessionClientStore,
    pty_names: &std::collections::HashSet<String>,
    disabled: &parking_lot::Mutex<std::collections::HashSet<String>>,
    audit: &Audit,
    fail_on_persist_err: bool,
) -> anyhow::Result<()> {
    for sc in store.clients() {
        let already_disabled = disabled.lock().contains(&sc.principal.name);
        let collides = auth
            .clients
            .iter()
            .any(|existing| existing.principal.name == sc.principal.name)
            || pty_names.contains(&sc.principal.name);
        if collides || already_disabled {
            disabled.lock().insert(sc.principal.name.clone());
            match store.delete(&sc.principal.name) {
                Ok(Some(_)) => {
                    disabled.lock().remove(&sc.principal.name);
                    tracing::error!(
                        client_name = %sc.principal.name,
                        "disabled session client due to namespace collision on config load/reload"
                    );
                    audit.event(
                        "session_client_collision_disabled",
                        serde_json::json!({
                            "client_name": sc.principal.name,
                            "room": sc.session_room.as_deref().map(audit_room),
                            "session_id": sc.session_id,
                        }),
                    );
                }
                Ok(None) => {
                    disabled.lock().remove(&sc.principal.name);
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        client_name = %sc.principal.name,
                        "failed to persist collision disable; keeping in-memory tombstone"
                    );
                    if fail_on_persist_err {
                        return Err(err);
                    }
                }
            }
        } else {
            auth.clients.push(sc);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProvisionScopeSource {
    ProvisionRooms,
    Rooms,
    RuntimeCreator,
}

impl ProvisionScopeSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::ProvisionRooms => "provision_rooms",
            Self::Rooms => "rooms",
            Self::RuntimeCreator => "runtime_creator",
        }
    }
}

fn provision_scope_source(app: &App, caller: &Client, room: &str) -> Option<ProvisionScopeSource> {
    if let Some(prov_rooms) = &caller.principal.provision_rooms {
        if prov_rooms.contains(room) {
            return Some(ProvisionScopeSource::ProvisionRooms);
        }
    } else if caller.principal.rooms.contains(room) {
        return Some(ProvisionScopeSource::Rooms);
    }
    if app.chat.is_runtime_creator(room, &caller.principal.name) {
        return Some(ProvisionScopeSource::RuntimeCreator);
    }
    None
}

fn configured_provision_scope_label(caller: &Client) -> &'static str {
    if caller.principal.provision_rooms.is_some() {
        "provision_rooms"
    } else {
        "rooms"
    }
}

fn forbidden_provision_session_clients(principal: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "error": format!("caller `{principal}` lacks `provision_session_clients` capability"),
            "code": "FORBIDDEN",
        })),
    )
        .into_response()
}

fn authenticate_provisioner(
    app: &App,
    headers: &HeaderMap,
    denied_event: &'static str,
    client_name: Option<&str>,
) -> Result<Client, Box<Response>> {
    let Some(caller) = authenticate_client(app, headers) else {
        return Err(Box::new(unauthorized()));
    };
    if !caller.principal.provision_session_clients {
        let mut payload = serde_json::json!({
            "principal": caller.principal.name,
            "reason": "missing_provision_capability",
        });
        if let Some(name) = client_name {
            payload["client_name"] = serde_json::Value::String(name.to_owned());
        }
        app.audit.event(denied_event, payload);
        return Err(Box::new(forbidden_provision_session_clients(
            &caller.principal.name,
        )));
    }
    Ok(caller)
}

#[derive(Deserialize)]
struct CreateSessionClientRequest {
    room: String,
    client_name: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default)]
    expires_at: Option<u64>,
}

fn is_valid_session_id(session_id: &str) -> bool {
    !session_id.trim().is_empty()
        && session_id.chars().count() <= 128
        && !session_id.chars().any(char::is_control)
}

async fn session_clients_create(
    State(app): State<App>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionClientRequest>,
) -> Response {
    let caller =
        match authenticate_provisioner(&app, &headers, "session_client_create_denied", None) {
            Ok(caller) => caller,
            Err(resp) => return *resp,
        };
    if let Err(retry_after) = app
        .session_create_rate_limiter
        .check_and_record(&caller.principal.name)
    {
        let validated_client_name =
            crate::config::is_valid_client_name(&req.client_name).then_some(&req.client_name);
        let validated_session_id = req
            .session_id
            .as_deref()
            .filter(|sid| is_valid_session_id(sid));
        app.audit.event(
            "session_client_create_rate_limited",
            serde_json::json!({
                "principal": caller.principal.name,
                "room": audit_room(&req.room),
                "client_name": validated_client_name,
                "session_id": validated_session_id,
            }),
        );
        let retry_secs = crate::session_clients::retry_after_ceil_secs(retry_after).to_string();
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_secs)],
            Json(serde_json::json!({
                "error": "session client creation rate limit exceeded",
                "code": "RATE_LIMITED",
            })),
        )
            .into_response();
    }
    if !crate::config::is_valid_client_name(&req.client_name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "client_name must be 1-64 chars of [A-Za-z0-9._-]",
                "code": "INVALID_CLIENT_NAME",
            })),
        )
            .into_response();
    }
    if let Some(ref sid) = req.session_id {
        if !is_valid_session_id(sid) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "session_id must be 1-128 non-control characters",
                    "code": "INVALID_SESSION_ID",
                })),
            )
                .into_response();
        }
    }
    let now_secs = crate::session_clients::current_unix_secs();
    let resolved_expires_at = match (req.ttl, req.expires_at) {
        (Some(_), Some(_)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "specify at most one of `ttl` or `expires_at`",
                    "code": "INVALID_TTL",
                })),
            )
                .into_response();
        }
        (Some(0), None) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "`ttl` must be a positive number of seconds",
                    "code": "INVALID_TTL",
                })),
            )
                .into_response();
        }
        (Some(ttl), None) => {
            let Some(exp) = now_secs.checked_add(ttl) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "`ttl` overflows timestamp range",
                        "code": "INVALID_TTL",
                    })),
                )
                    .into_response();
            };
            Some(exp)
        }
        (None, Some(exp)) => {
            if exp <= now_secs {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "`expires_at` must be in the future",
                        "code": "INVALID_EXPIRES_AT",
                    })),
                )
                    .into_response();
            }
            Some(exp)
        }
        (None, None) => None,
    };

    let secret = match crate::auth::generate_secret() {
        Ok(s) => s,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("failed to mint session token: {err}"),
                    "code": "INTERNAL_ERROR",
                })),
            )
                .into_response();
        }
    };
    let token = format!("oab_sc_{secret}");
    let verifier = Verifier::of_secret(&token);
    let token_sha256 = verifier.render();

    #[cfg(test)]
    app.notify_before_auth_mutation();
    let _auth_guard = app.auth_mutation.lock();
    // Re-validate after acquiring `auth_mutation` so a concurrent `reload_auth`
    // cannot be bypassed via a stale pre-lock principal clone.
    let caller =
        match authenticate_provisioner(&app, &headers, "session_client_create_denied", None) {
            Ok(caller) => caller,
            Err(resp) => return *resp,
        };
    flush_disabled_session_clients(
        &app.session_clients,
        &app.disabled_session_clients,
        &app.audit,
    );
    let _ = prune_expired_session_clients(
        &app.session_clients,
        Some(&app.auth),
        &app.disabled_session_clients,
        &app.audit,
        "expired",
        now_secs,
    );
    let Some(scope_source) = provision_scope_source(&app, &caller, &req.room) else {
        app.audit.event(
            "session_client_create_denied",
            serde_json::json!({
                "principal": caller.principal.name,
                "room": audit_room(&req.room),
                "scope": configured_provision_scope_label(&caller),
                "session_id": req.session_id,
                "reason": "room_not_allowed",
            }),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!(
                    "caller `{}` does not have access to room `{}`",
                    caller.principal.name, req.room
                ),
                "code": "FORBIDDEN",
            })),
        )
            .into_response();
    };
    let Some(room_identity) = app.chat.room_identity(&req.room) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("room `{}` not found", req.room),
                "code": "ROOM_NOT_FOUND",
            })),
        )
            .into_response();
    };
    if app
        .auth
        .read()
        .clients
        .iter()
        .any(|c| c.principal.name == req.client_name)
        || app.mcp.pty_rooms.read().contains_key(&req.client_name)
    {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": format!("client `{}` already exists", req.client_name),
                "code": "CLIENT_NAME_TAKEN",
            })),
        )
            .into_response();
    }

    let record = match app.session_clients.create(
        req.client_name.clone(),
        req.room.clone(),
        room_identity,
        token_sha256,
        req.session_id.clone(),
        resolved_expires_at,
        caller.principal.audit_args,
    ) {
        Ok(rec) => rec,
        Err(CreateSessionClientError::AlreadyExists) => {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": format!("client `{}` already exists", req.client_name),
                    "code": "CLIENT_NAME_TAKEN",
                })),
            )
                .into_response();
        }
        Err(CreateSessionClientError::Io(err)) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("failed to persist session client: {err}"),
                    "code": "INTERNAL_ERROR",
                })),
            )
                .into_response();
        }
    };

    let new_client = match record.to_client() {
        Ok(c) => c,
        Err(err) => {
            let _ = app.session_clients.delete(&record.client_name);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("failed to build session client: {err}"),
                    "code": "INTERNAL_ERROR",
                })),
            )
                .into_response();
        }
    };

    app.auth.write().clients.push(new_client);

    app.audit.event(
        "session_client_created",
        serde_json::json!({
            "principal": caller.principal.name,
            "client_name": record.client_name,
            "room": audit_room(&record.room),
            "session_id": record.session_id,
            "expires_at": record.expires_at,
            "token_tag": verifier.tag(),
            "scope": scope_source.as_str(),
        }),
    );

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "client_name": record.client_name,
            "room": record.room,
            "session_id": record.session_id,
            "token": token,
            "created_at": record.created_at,
            "expires_at": record.expires_at,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct UpdateSessionClientRequest {
    room: String,
}

/// Rebuild live `app.auth` from current static clients and the session-client store,
/// respecting disabled tombstones and static/pty collisions, then notify waiters.
/// Caller must hold `app.auth_mutation`.
fn reconcile_live_auth_from_store(app: &App) {
    let pty_names: std::collections::HashSet<String> =
        app.mcp.pty_rooms.read().keys().cloned().collect();
    let mut rebuilt = {
        let current = app.auth.read();
        Auth {
            computers: current.computers.clone(),
            clients: current
                .clients
                .iter()
                .filter(|c| !c.is_session_client())
                .cloned()
                .collect(),
            chat_rooms: current.chat_rooms.clone(),
        }
    };
    merge_session_clients(
        &mut rebuilt,
        &app.session_clients,
        &pty_names,
        &app.disabled_session_clients,
        &app.audit,
    );
    *app.auth.write() = rebuilt;
    app.mcp.reload_tx.send_modify(|seq| *seq += 1);
}

fn rollback_or_reconcile_update(
    app: &App,
    client_name: &str,
    old_record: &crate::session_clients::SessionClientRecord,
    new_room: &str,
) -> &'static str {
    match old_record.room_identity() {
        Some(old_id) => {
            match app
                .session_clients
                .update_room(client_name, old_record.room.clone(), old_id)
            {
                Ok(Some(_)) => "rolled_back",
                Ok(None) => {
                    tracing::error!(
                        client_name = %client_name,
                        old_room = %old_record.room,
                        new_room = %new_room,
                        "session client vanished during rollback; reconciling live auth from store"
                    );
                    reconcile_live_auth_from_store(app);
                    "reconciled_from_store"
                }
                Err(rb_err) => {
                    tracing::error!(
                        error = %rb_err,
                        client_name = %client_name,
                        old_room = %old_record.room,
                        new_room = %new_room,
                        "failed to roll back persisted session client room binding; reconciling live auth from store"
                    );
                    reconcile_live_auth_from_store(app);
                    "reconciled_from_store"
                }
            }
        }
        None => {
            tracing::error!(
                client_name = %client_name,
                old_room = %old_record.room,
                new_room = %new_room,
                "missing prior room identity during rollback; reconciling live auth from store"
            );
            reconcile_live_auth_from_store(app);
            "reconciled_from_store"
        }
    }
}

/// Atomically switch a session client's room grant and current-room default (#51).
///
/// Any in-flight `room_poll` held by the session client for its previous room is
/// woken via `reload_tx`, re-checks live room membership, and returns a denial
/// error for the previous room rather than waiting for the poll timeout. A poll
/// that already fetched unread messages before the switch completed may finish
/// delivering them if the switch lands after the final membership check.
async fn session_clients_update(
    State(app): State<App>,
    Path(client_name): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateSessionClientRequest>,
) -> Response {
    if let Err(resp) = authenticate_provisioner(
        &app,
        &headers,
        "session_client_update_denied",
        Some(&client_name),
    ) {
        return *resp;
    }

    #[cfg(test)]
    app.notify_before_auth_mutation();
    let _auth_guard = app.auth_mutation.lock();
    // Re-validate after acquiring `auth_mutation` so a concurrent `reload_auth`
    // cannot be bypassed via a stale pre-lock principal clone.
    let caller = match authenticate_provisioner(
        &app,
        &headers,
        "session_client_update_denied",
        Some(&client_name),
    ) {
        Ok(caller) => caller,
        Err(resp) => return *resp,
    };
    flush_disabled_session_clients(
        &app.session_clients,
        &app.disabled_session_clients,
        &app.audit,
    );
    let _ = prune_expired_session_clients(
        &app.session_clients,
        Some(&app.auth),
        &app.disabled_session_clients,
        &app.audit,
        "expired",
        crate::session_clients::current_unix_secs(),
    );
    let Some(target) = app.session_clients.get(&client_name) else {
        let is_static = app
            .auth
            .read()
            .clients
            .iter()
            .any(|c| c.principal.name == client_name && !c.is_session_client())
            || app.mcp.pty_rooms.read().contains_key(&client_name);
        if is_static {
            app.audit.event(
                "session_client_update_denied",
                serde_json::json!({
                    "principal": caller.principal.name,
                    "client_name": client_name,
                    "reason": "static_config_client",
                }),
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": format!("cannot update static config client `{client_name}`"),
                    "code": "FORBIDDEN",
                })),
            )
                .into_response();
        }
        app.audit.event(
            "session_client_update_denied",
            serde_json::json!({
                "principal": caller.principal.name,
                "client_name": client_name,
                "scope": configured_provision_scope_label(&caller),
                "reason": "client_not_found",
            }),
        );
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("session client `{client_name}` not found"),
                "code": "CLIENT_NOT_FOUND",
            })),
        )
            .into_response();
    };
    if provision_scope_source(&app, &caller, &target.room).is_none() {
        app.audit.event(
            "session_client_update_denied",
            serde_json::json!({
                "principal": caller.principal.name,
                "client_name": client_name,
                "room": audit_room(&target.room),
                "scope": configured_provision_scope_label(&caller),
                "reason": "room_not_allowed",
            }),
        );
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("session client `{client_name}` not found"),
                "code": "CLIENT_NOT_FOUND",
            })),
        )
            .into_response();
    }
    let Some(room_identity) = app.chat.room_identity(&req.room) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("room `{}` not found", req.room),
                "code": "ROOM_NOT_FOUND",
            })),
        )
            .into_response();
    };
    let Some(target_scope_source) = provision_scope_source(&app, &caller, &req.room) else {
        app.audit.event(
            "session_client_update_denied",
            serde_json::json!({
                "principal": caller.principal.name,
                "client_name": client_name,
                "old_room": audit_room(&target.room),
                "room": audit_room(&req.room),
                "scope": configured_provision_scope_label(&caller),
                "session_id": target.session_id,
                "reason": "target_room_not_allowed",
            }),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": format!(
                    "caller `{}` does not have access to room `{}`",
                    caller.principal.name, req.room
                ),
                "code": "FORBIDDEN",
            })),
        )
            .into_response();
    };

    let (old_record, updated_record) =
        match app
            .session_clients
            .update_room(&client_name, req.room.clone(), room_identity)
        {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({
                        "error": format!("session client `{client_name}` not found"),
                        "code": "CLIENT_NOT_FOUND",
                    })),
                )
                    .into_response();
            }
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": format!("failed to persist session client: {err}"),
                        "code": "INTERNAL_ERROR",
                    })),
                )
                    .into_response();
            }
        };

    let updated_client = match updated_record.to_client() {
        Ok(c) => c,
        Err(err) => {
            let outcome =
                rollback_or_reconcile_update(&app, &client_name, &old_record, &updated_record.room);
            tracing::error!(
                error = %err,
                client_name = %client_name,
                old_room = %old_record.room,
                new_room = %updated_record.room,
                outcome,
                "failed to build updated session client during room switch"
            );
            app.audit.event(
                "session_client_update_failed",
                serde_json::json!({
                    "principal": caller.principal.name,
                    "client_name": client_name,
                    "old_room": audit_room(&old_record.room),
                    "new_room": audit_room(&updated_record.room),
                    "session_id": updated_record.session_id,
                    "reason": "build_client_failed",
                    "outcome": outcome,
                }),
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": format!("failed to build session client: {err}"),
                    "code": "INTERNAL_ERROR",
                })),
            )
                .into_response();
        }
    };

    let is_disabled = app.disabled_session_clients.lock().contains(&client_name);
    let slot_updated = if is_disabled {
        false
    } else {
        let mut auth = app.auth.write();
        if let Some(slot) = auth
            .clients
            .iter_mut()
            .find(|c| c.principal.name == client_name && c.is_session_client())
        {
            *slot = updated_client;
            true
        } else {
            false
        }
    };
    if !slot_updated {
        let reason = if is_disabled {
            "session_client_disabled"
        } else {
            "live_slot_missing"
        };
        let outcome =
            rollback_or_reconcile_update(&app, &client_name, &old_record, &updated_record.room);
        tracing::error!(
            client_name = %client_name,
            old_room = %old_record.room,
            new_room = %updated_record.room,
            reason,
            outcome,
            "refused to resurrect missing or disabled live session client during room switch"
        );
        app.audit.event(
            "session_client_update_failed",
            serde_json::json!({
                "principal": caller.principal.name,
                "client_name": client_name,
                "old_room": audit_room(&old_record.room),
                "new_room": audit_room(&updated_record.room),
                "session_id": updated_record.session_id,
                "reason": reason,
                "outcome": outcome,
            }),
        );
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("session client `{client_name}` is not active in live auth"),
                "code": "INTERNAL_ERROR",
            })),
        )
            .into_response();
    }
    app.mcp.reload_tx.send_modify(|seq| *seq += 1);

    app.audit.event(
        "session_client_room_changed",
        serde_json::json!({
            "principal": caller.principal.name,
            "client_name": updated_record.client_name,
            "old_room": audit_room(&old_record.room),
            "new_room": audit_room(&updated_record.room),
            "scope": target_scope_source.as_str(),
            "session_id": updated_record.session_id,
        }),
    );

    Json(serde_json::json!({
        "client_name": updated_record.client_name,
        "room": updated_record.room,
        "old_room": old_record.room,
        "session_id": updated_record.session_id,
        "created_at": updated_record.created_at,
        "expires_at": updated_record.expires_at,
    }))
    .into_response()
}

async fn session_clients_delete(
    State(app): State<App>,
    Path(client_name): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = authenticate_provisioner(
        &app,
        &headers,
        "session_client_revoke_denied",
        Some(&client_name),
    ) {
        return *resp;
    }

    #[cfg(test)]
    app.notify_before_auth_mutation();
    let _auth_guard = app.auth_mutation.lock();
    // Re-validate after acquiring `auth_mutation` so a concurrent `reload_auth`
    // cannot be bypassed via a stale pre-lock principal clone.
    let caller = match authenticate_provisioner(
        &app,
        &headers,
        "session_client_revoke_denied",
        Some(&client_name),
    ) {
        Ok(caller) => caller,
        Err(resp) => return *resp,
    };
    flush_disabled_session_clients(
        &app.session_clients,
        &app.disabled_session_clients,
        &app.audit,
    );
    let _ = prune_expired_session_clients(
        &app.session_clients,
        Some(&app.auth),
        &app.disabled_session_clients,
        &app.audit,
        "expired",
        crate::session_clients::current_unix_secs(),
    );
    let Some(target) = app.session_clients.get(&client_name) else {
        let is_static = app
            .auth
            .read()
            .clients
            .iter()
            .any(|c| c.principal.name == client_name && !c.is_session_client())
            || app.mcp.pty_rooms.read().contains_key(&client_name);
        if is_static {
            app.audit.event(
                "session_client_revoke_denied",
                serde_json::json!({
                    "principal": caller.principal.name,
                    "client_name": client_name,
                    "reason": "static_config_client",
                }),
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": format!("cannot delete static config client `{client_name}`"),
                    "code": "FORBIDDEN",
                })),
            )
                .into_response();
        }
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("session client `{client_name}` not found"),
                "code": "CLIENT_NOT_FOUND",
            })),
        )
            .into_response();
    };
    let Some(scope_source) = provision_scope_source(&app, &caller, &target.room) else {
        app.audit.event(
            "session_client_revoke_denied",
            serde_json::json!({
                "principal": caller.principal.name,
                "client_name": client_name,
                "room": audit_room(&target.room),
                "scope": configured_provision_scope_label(&caller),
                "reason": "room_not_allowed",
            }),
        );
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("session client `{client_name}` not found"),
                "code": "CLIENT_NOT_FOUND",
            })),
        )
            .into_response();
    };

    match app.session_clients.delete(&client_name) {
        Ok(Some(removed)) => {
            app.auth
                .write()
                .clients
                .retain(|c| !(c.principal.name == client_name && c.is_session_client()));
            app.mcp.reload_tx.send_modify(|seq| *seq += 1);
            app.audit.event(
                "session_client_revoked",
                serde_json::json!({
                    "principal": caller.principal.name,
                    "client_name": removed.client_name,
                    "room": audit_room(&removed.room),
                    "scope": scope_source.as_str(),
                    "session_id": removed.session_id,
                }),
            );
            Json(serde_json::json!({
                "revoked": true,
                "client_name": removed.client_name,
                "room": removed.room,
            }))
            .into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("session client `{client_name}` not found"),
                "code": "CLIENT_NOT_FOUND",
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("failed to persist session client revocation: {err}"),
                "code": "INTERNAL_ERROR",
            })),
        )
            .into_response(),
    }
}

async fn room_info(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(room): Path<String>,
    headers: HeaderMap,
) -> Response {
    let ticket = match app.open_chat_ticket(addr, &headers, &room) {
        Ok(opened) => opened.ticket,
        Err(resp) => return *resp,
    };
    match app.chat.meta(&ticket) {
        Some(meta) => Json(meta).into_response(),
        None => unauthorized(),
    }
}

/// Parses optional `from=` allowlist entries from a raw query string, supporting
/// both repeated (`?from=a&from=b`) and comma-separated (`?from=a,b`) forms.
fn parse_from_query(raw: Option<&str>) -> Option<Vec<String>> {
    parse_list_query(raw, "from")
}

/// Parses optional repeated/comma-separated query list entries (e.g. `from=a,b`
/// or `mention=a&mention=b`) from a raw query string.
fn parse_list_query(raw: Option<&str>, key: &str) -> Option<Vec<String>> {
    let raw = raw?;
    let mut out = Vec::new();
    for pair in raw.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k != key {
            continue;
        }
        let decoded = url_decode_query_component(v);
        for item in decoded.split(',') {
            let trimmed = item.trim();
            let normalized = if key == "mention" {
                trimmed.strip_prefix('@').unwrap_or(trimmed).trim()
            } else {
                trimmed
            };
            if !normalized.is_empty() && !out.iter().any(|existing| existing == normalized) {
                out.push(normalized.to_owned());
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn url_decode_query_component(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &s[i + 1..i + 3];
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn chat_fetch(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(room): Path<String>,
    Query(params): Query<FetchParams>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    // Auth first: a wrong secret answers now, never after a wait.
    let opened = match app.open_chat_ticket(addr, &headers, &room) {
        Ok(opened) => opened,
        Err(resp) => {
            if resp.status() == StatusCode::UNAUTHORIZED {
                if let Some(token) = authorization(&headers) {
                    if app.chat.verify_deleted(&room, &Verifier::of_secret(token)) {
                        return (
                            StatusCode::GONE,
                            Json(serde_json::json!({
                                "error": format!("room `{room}` has been deleted"),
                                "code": "ROOM_DELETED",
                                "reset": true,
                                "deleted": true,
                            })),
                        )
                            .into_response();
                    }
                }
            }
            return *resp;
        }
    };
    let ticket = opened.ticket;
    let session_expires_at = opened.session_expires_at;
    let limit = params
        .limit
        .unwrap_or(chat::DEFAULT_FETCH_LIMIT)
        .clamp(1, chat::MAX_FETCH_LIMIT);
    let after = params.after.unwrap_or(0);
    let wait = chat::parse_wait(params.wait.as_deref());
    let from_filter = parse_from_query(raw_query.as_deref());
    let mention_filter = parse_list_query(raw_query.as_deref(), "mention");
    if wait.is_zero() {
        return match app.chat.fetch_filtered(
            &ticket,
            after,
            params.epoch,
            limit,
            from_filter.as_deref(),
            mention_filter.as_deref(),
        ) {
            Some(page) => Json(page).into_response(),
            None => unauthorized(),
        };
    }
    let Some(token) = authorization(&headers).map(str::to_owned) else {
        return unauthorized();
    };
    let reload_rx = app.mcp.reload_tx.subscribe();
    chat_fetch_wait_with_auth(
        &app.chat,
        Some(&app.auth),
        Some(reload_rx),
        session_expires_at,
        ticket,
        &token,
        after,
        params.epoch,
        limit,
        wait,
        from_filter.as_deref(),
        mention_filter.as_deref(),
    )
    .await
}

/// The ticket that is current for a waiter. A ticket revoked since it was
/// opened is re-opened with the waiter's own secret: a room re-created under
/// the same secret answers with its new state, and a secret that no longer
/// opens any room is `None` (the same 401 as any other refusal).
fn current_ticket(
    store: &ChatStore,
    auth: Option<&Arc<RwLock<Auth>>>,
    ticket: &chat::Ticket,
    token: &str,
) -> Option<chat::Ticket> {
    // A refused waiter writes no `chat_auth_fail` line: the request already
    // passed authentication, and the wait ends on the same 401 answer.
    if let Some(t) = store.open(ticket.room(), &Verifier::of_secret(token)) {
        return Some(t);
    }
    let live_id = store.room_identity(ticket.room());
    let session_valid = live_id.is_some()
        && auth.is_some_and(|a| {
            a.read().client_for(token).is_some_and(|c| {
                c.session_room.as_deref() == Some(ticket.room())
                    && c.session_room_identity == live_id
            })
        });
    if !session_valid {
        return None;
    }
    if store.is_current(ticket) {
        return Some(ticket.clone());
    }
    store.open_member(ticket.room())
}

/// A fetch that waits up to `wait` for a message past the watermark (issue
/// #32). It returns at once when there is work: a message to deliver, or a
/// reset (the watermark is from another sequence). Otherwise it waits for the
/// next post, a revocation, or the deadline, and at the deadline answers 200
/// with the room's current state and no messages. A reset during the wait
/// ends it at once with the new state. A room at its receiver cap has no
/// receiver left for the wait, so the fetch answers at once as an immediate
/// read (issue #32 AC8).
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
async fn chat_fetch_wait(
    store: &ChatStore,
    ticket: chat::Ticket,
    token: &str,
    after: u64,
    epoch: Option<u64>,
    limit: usize,
    wait: Duration,
    from_filter: Option<&[String]>,
    mention_filter: Option<&[String]>,
) -> Response {
    chat_fetch_wait_with_auth(
        store,
        None,
        None,
        None,
        ticket,
        token,
        after,
        epoch,
        limit,
        wait,
        from_filter,
        mention_filter,
    )
    .await
}

async fn wait_reload(rx: Option<&mut tokio::sync::watch::Receiver<u64>>) {
    match rx {
        Some(rx) => {
            let _ = rx.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn sleep_until_optional(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending::<()>().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn chat_fetch_wait_with_auth(
    store: &ChatStore,
    auth: Option<&Arc<RwLock<Auth>>>,
    mut reload_rx: Option<tokio::sync::watch::Receiver<u64>>,
    session_expires_at: Option<u64>,
    mut ticket: chat::Ticket,
    token: &str,
    after: u64,
    epoch: Option<u64>,
    limit: usize,
    wait: Duration,
    from_filter: Option<&[String]>,
    mention_filter: Option<&[String]>,
) -> Response {
    let deadline = tokio::time::Instant::now() + wait;
    // The epoch the caller was admitted under. Every read is compared with it,
    // so a room re-created after admission is a reset too, even when the
    // caller sent no `epoch`.
    let admitted_epoch = ticket.epoch();
    let mut scan_after = after;
    loop {
        if let Some(rx) = reload_rx.as_mut() {
            let _ = rx.borrow_and_update();
        }
        let Some(current) = current_ticket(store, auth, &ticket, token) else {
            if store.verify_deleted(ticket.room(), &Verifier::of_secret(token)) {
                return (
                    StatusCode::GONE,
                    Json(serde_json::json!({
                        "error": format!("room `{}` has been deleted", ticket.room()),
                        "code": "ROOM_DELETED",
                        "reset": true,
                        "deleted": true,
                    })),
                )
                    .into_response();
            }
            return unauthorized();
        };
        ticket = current;
        // Subscribe before reading: a message that lands after the read below
        // is already queued on `news`, so the wait cannot miss it.
        let news = match store.subscribe(&ticket) {
            Ok(news) => Some(news),
            Err(chat::Refused::Revoked) => continue,
            Err(chat::Refused::Full) => None,
        };
        let Some(mut page) = store.fetch_filtered(
            &ticket,
            scan_after,
            epoch,
            limit,
            from_filter,
            mention_filter,
        ) else {
            continue;
        };
        // A caller epoch that differs, or an epoch that changed since admission,
        // is a reset. `fetch` alone only reports one when `after > 0`.
        let moved = epoch.is_some_and(|sent| sent != page.epoch) || page.epoch != admitted_epoch;
        page.reset |= moved;
        if let Some(cursor) = page.cursor {
            scan_after = cursor;
        }
        let answer_now = !page.messages.is_empty() || page.reset;
        // No receiver (the room is at its cap) or nothing to wait for: answer.
        let Some(mut news) = news.filter(|_| !answer_now && tokio::time::Instant::now() < deadline)
        else {
            return Json(page).into_response();
        };
        let _parked = store.park();
        let session_deadline = crate::session_clients::next_expiry_wakeup(session_expires_at);
        tokio::select! {
            () = ticket.revoked() => {}
            _ = wait_reload(reload_rx.as_mut()) => {}
            // Any message, a lag, or a closed channel (the room was removed or
            // the server shuts down) sends the next pass back to the log, which
            // re-opens the room or refuses.
            _ = news.recv() => {}
            () = tokio::time::sleep_until(deadline) => {}
            () = sleep_until_optional(session_deadline) => {}
        }
    }
}

async fn chat_attach(
    State(app): State<App>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(room): Path<String>,
    Query(params): Query<AttachParams>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let opened = match app.open_chat_ticket(addr, &headers, &room) {
        Ok(opened) => opened,
        Err(resp) => return *resp,
    };
    let ticket = opened.ticket;
    let session_verifier = opened.session_verifier;
    let session_expires_at = opened.session_expires_at;
    let reload_rx = session_verifier
        .as_ref()
        .map(|_| app.mcp.reload_tx.subscribe());
    // Subscribe before the upgrade: the per-room socket cap is checked
    // and taken in one step, and a full room gets a plain 429. Posts made
    // from here on wait on the channel; the watermark drops the overlap
    // with the backlog.
    let live = match app.chat.subscribe(&ticket) {
        Ok(live) => live,
        Err(chat::Refused::Revoked) => return unauthorized(),
        Err(chat::Refused::Full) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "room has too many live members\n",
            )
                .into_response()
        }
    };
    let after = params.after.unwrap_or(0);
    let epoch = params.epoch;
    ws.max_message_size(chat::MAX_POST_BYTES)
        .max_frame_size(chat::MAX_POST_BYTES)
        .on_upgrade(move |socket| async move {
            serve_chat(
                socket,
                app,
                ticket,
                live,
                after,
                epoch,
                session_verifier,
                session_expires_at,
                reload_rx,
            )
            .await
        })
}

/// Why a chat socket stopped.
enum ChatEnd {
    /// The peer went away, stalled or the socket failed; nothing more to send.
    Gone,
    /// Close with this code (`4003` revoked, `1001` shutting down).
    Close(u16),
}

type ChatSink = futures_util::stream::SplitSink<WebSocket, WsMessage>;

/// Longest one frame may take to reach a chat member. A member that stops
/// reading is dropped after this, like one that stops sending: otherwise a
/// stalled peer would pin its task and ignore ping, revocation and shutdown.
const CHAT_SEND_TIMEOUT: Duration =
    Duration::from_secs(PING_INTERVAL.as_secs() * MAX_SILENT_INTERVALS as u64);
/// How long the final close frame may take.
const CHAT_CLOSE_GRACE: Duration = Duration::from_secs(2);

/// Send one frame, giving up when the peer has not taken it within
/// [`CHAT_SEND_TIMEOUT`] (`Gone`), or as soon as the ticket is revoked or
/// the switchboard shuts down (`4003` / `1001`) — a send blocked on a peer
/// that stopped reading must not outlive the credential.
struct ChatSession<'a> {
    app: &'a App,
    room: &'a str,
    verifier: Option<&'a Verifier>,
    expires_at: Option<u64>,
}

impl<'a> ChatSession<'a> {
    fn is_valid(&self) -> bool {
        session_ticket_still_valid(self.app, self.room, self.verifier)
    }
}

async fn wait_session_revoked(
    session: &ChatSession<'_>,
    mut reload_rx: Option<&mut tokio::sync::watch::Receiver<u64>>,
) {
    if reload_rx.is_none() && session.expires_at.is_none() {
        std::future::pending::<()>().await;
        return;
    }
    loop {
        if !session.is_valid() {
            return;
        }
        let expiry_deadline = crate::session_clients::next_expiry_wakeup(session.expires_at);
        tokio::select! {
            changed = async {
                match reload_rx.as_deref_mut() {
                    Some(rx) => rx.changed().await.is_ok(),
                    None => std::future::pending::<bool>().await,
                }
            } => {
                if !changed {
                    reload_rx = None;
                    if expiry_deadline.is_none() {
                        std::future::pending::<()>().await;
                        return;
                    }
                }
            }
            () = sleep_until_optional(expiry_deadline) => {}
        }
    }
}

/// Send one frame, giving up when the peer has not taken it within
/// [`CHAT_SEND_TIMEOUT`] (`Gone`), or as soon as the ticket or session
/// credential is revoked or the switchboard shuts down (`4003` / `1001`).
async fn chat_send_frame(
    sink: &mut ChatSink,
    store: &ChatStore,
    ticket: &chat::Ticket,
    session: &ChatSession<'_>,
    reload_rx: Option<&mut tokio::sync::watch::Receiver<u64>>,
    frame: WsMessage,
) -> Result<(), ChatEnd> {
    if !session.is_valid() {
        return Err(ChatEnd::Close(close_code::REVOKED));
    }
    tokio::select! {
        biased;
        () = ticket.revoked() => Err(revoked_or_going_away(store)),
        () = wait_session_revoked(session, reload_rx) => Err(ChatEnd::Close(close_code::REVOKED)),
        sent = tokio::time::timeout(CHAT_SEND_TIMEOUT, sink.send(frame)) => match sent {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) | Err(_) => Err(ChatEnd::Gone),
        },
    }
}

/// Live-reader state: `sent_upto` is the highest id delivered to this socket
/// (or skipped as the socket's own post), and `own` holds ids this socket
/// posted that the broadcast has not yet handed back. Echo suppression goes
/// by `own`, never by moving `sent_upto` ahead of delivery, so another
/// member's earlier message still queued on the channel is not dropped.
struct ChatReader {
    sent_upto: u64,
    own: std::collections::HashSet<u64>,
}

impl ChatReader {
    /// Record a post made on this socket, so its broadcast copy is skipped.
    fn posted(&mut self, id: u64) {
        self.own.insert(id);
    }

    /// Whether `id` is delivered: not already delivered and not our own.
    /// Moves the watermark either way, but never past an id not yet seen.
    fn admit(&mut self, id: u64) -> bool {
        if self.own.remove(&id) {
            self.sent_upto = self.sent_upto.max(id);
            return false;
        }
        if id <= self.sent_upto {
            return false;
        }
        self.sent_upto = id;
        true
    }

    /// [`Self::admit`], after checking the ticket still opens the room.
    fn admit_current(
        &mut self,
        store: &ChatStore,
        ticket: &chat::Ticket,
        id: u64,
    ) -> Result<bool, ChatEnd> {
        if !store.is_current(ticket) {
            return Err(revoked_or_going_away(store));
        }
        Ok(self.admit(id))
    }

    /// Deliver one message if it belongs to this reader's stream.
    async fn deliver(
        &mut self,
        sink: &mut ChatSink,
        store: &ChatStore,
        ticket: &chat::Ticket,
        session: &ChatSession<'_>,
        reload_rx: Option<&mut tokio::sync::watch::Receiver<u64>>,
        message: &chat::Message,
    ) -> Result<(), ChatEnd> {
        if !session.is_valid() {
            return Err(ChatEnd::Close(close_code::REVOKED));
        }
        if !self.admit_current(store, ticket, message.id)? {
            return Ok(());
        }
        let Ok(text) = serde_json::to_string(message) else {
            return Ok(());
        };
        chat_send_frame(
            sink,
            store,
            ticket,
            session,
            reload_rx,
            WsMessage::Text(text.into()),
        )
        .await
    }

    /// Send the log after `sent_upto`, page by page, up to the room's latest
    /// id when the drain started. Used for the initial backlog and after a
    /// broadcast lag. The target is fixed so a busy room cannot keep the
    /// socket here forever: later posts wait on the channel (or lag it again,
    /// which starts another bounded drain).
    async fn drain(
        &mut self,
        sink: &mut ChatSink,
        store: &ChatStore,
        ticket: &chat::Ticket,
        session: &ChatSession<'_>,
        mut reload_rx: Option<&mut tokio::sync::watch::Receiver<u64>>,
    ) -> Result<(), ChatEnd> {
        let mut target = None;
        loop {
            if !session.is_valid() {
                return Err(ChatEnd::Close(close_code::REVOKED));
            }
            let Some(page) = store.fetch(ticket, self.sent_upto, None, chat::MAX_FETCH_LIMIT)
            else {
                return Err(revoked_or_going_away(store));
            };
            let target = *target.get_or_insert(page.latest);
            let mut in_range = 0;
            for message in page.messages.iter().filter(|m| m.id <= target) {
                in_range += 1;
                self.deliver(
                    sink,
                    store,
                    ticket,
                    session,
                    reload_rx.as_deref_mut(),
                    message,
                )
                .await?;
            }
            // Done at the target, or when nothing up to it is left (evicted).
            if in_range == 0 || self.sent_upto >= target {
                // Anything we posted is now at or below the watermark.
                let upto = self.sent_upto;
                self.own.retain(|id| *id > upto);
                return Ok(());
            }
        }
    }
}

fn revoked_or_going_away(store: &ChatStore) -> ChatEnd {
    if store.is_shutting_down() {
        ChatEnd::Close(close_code::GOING_AWAY)
    } else {
        ChatEnd::Close(close_code::REVOKED)
    }
}

/// One live room member: send the backlog after its watermark, then every
/// new post as it lands; posts arriving on the socket go into the same log.
/// The socket closes with `4003` when a reload rotates or removes the room's
/// secret or revokes the session token, with `1001` on shutdown, and is dropped
/// when the peer stays silent past the ping budget or stops reading for
/// [`CHAT_SEND_TIMEOUT`].
#[allow(clippy::too_many_arguments)]
async fn serve_chat(
    socket: WebSocket,
    app: App,
    ticket: chat::Ticket,
    live: tokio::sync::broadcast::Receiver<Arc<chat::Message>>,
    after: u64,
    epoch: Option<u64>,
    session_verifier: Option<Verifier>,
    session_expires_at: Option<u64>,
    reload_rx: Option<tokio::sync::watch::Receiver<u64>>,
) {
    let (mut sink, stream) = socket.split();
    let end = run_chat(
        &mut sink,
        stream,
        &app,
        &ticket,
        live,
        after,
        epoch,
        session_verifier,
        session_expires_at,
        reload_rx,
    )
    .await;
    if let ChatEnd::Close(code) = end {
        let reason = match code {
            close_code::GOING_AWAY => "switchboard shutting down",
            _ => "room secret revoked or rotated",
        };
        let close = WsMessage::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }));
        let _ = tokio::time::timeout(CHAT_CLOSE_GRACE, sink.send(close)).await;
    }
}

fn session_ticket_still_valid(app: &App, room: &str, session_verifier: Option<&Verifier>) -> bool {
    let Some(verifier) = session_verifier else {
        return true;
    };
    let now = crate::session_clients::current_unix_secs();
    let live_id = app.chat.room_identity(room);
    live_id.is_some()
        && app.auth.read().clients.iter().any(|c| {
            c.session_room.as_deref() == Some(room)
                && c.session_room_identity == live_id
                && !c.is_expired_at(now)
                && c.token.matches(verifier)
        })
}

#[allow(clippy::too_many_arguments)]
async fn run_chat(
    sink: &mut ChatSink,
    mut stream: futures_util::stream::SplitStream<WebSocket>,
    app: &App,
    ticket: &chat::Ticket,
    mut live: tokio::sync::broadcast::Receiver<Arc<chat::Message>>,
    after: u64,
    epoch: Option<u64>,
    session_verifier: Option<Verifier>,
    session_expires_at: Option<u64>,
    mut reload_rx: Option<tokio::sync::watch::Receiver<u64>>,
) -> ChatEnd {
    let store = &app.chat;
    let session = ChatSession {
        app,
        room: ticket.room(),
        verifier: session_verifier.as_ref(),
        expires_at: session_expires_at,
    };
    if let Some(rx) = reload_rx.as_mut() {
        let _ = rx.borrow_and_update();
    }
    if !session.is_valid() {
        return ChatEnd::Close(close_code::REVOKED);
    }
    // The first frame says which sequence this is, and whether the
    // watermark the member brought belongs to another one (then the
    // backlog starts from the oldest message). It has no `id`, so it is
    // never mistaken for a message.
    let Some(head) = store.fetch(ticket, after, epoch, 0) else {
        return revoked_or_going_away(store);
    };
    let hello = json!({ "epoch": head.epoch, "latest": head.latest, "reset": head.reset });
    if let Err(end) = chat_send_frame(
        sink,
        store,
        ticket,
        &session,
        reload_rx.as_mut(),
        WsMessage::Text(hello.to_string().into()),
    )
    .await
    {
        return end;
    }
    let mut reader = ChatReader {
        sent_upto: if head.reset { 0 } else { after },
        own: Default::default(),
    };
    if let Err(end) = reader
        .drain(sink, store, ticket, &session, reload_rx.as_mut())
        .await
    {
        return end;
    }
    let mut ping = tokio::time::interval(PING_INTERVAL);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await;
    let mut silent: u32 = 0;
    loop {
        tokio::select! {
            biased;
            () = wait_session_revoked(&session, reload_rx.as_mut()) => {
                return ChatEnd::Close(close_code::REVOKED);
            }
            incoming = stream.next() => {
                let Some(Ok(frame)) = incoming else { return ChatEnd::Gone };
                silent = 0;
                let text = match frame {
                    WsMessage::Text(text) => text.to_string(),
                    WsMessage::Binary(bytes) => match String::from_utf8(bytes.to_vec()) {
                        Ok(text) => text,
                        Err(_) => {
                            if let Err(end) = chat_error(
                                sink,
                                store,
                                ticket,
                                &session,
                                reload_rx.as_mut(),
                                "message is not UTF-8".to_owned(),
                            )
                            .await
                            {
                                return end;
                            }
                            continue;
                        }
                    },
                    WsMessage::Close(_) => return ChatEnd::Gone,
                    WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
                };
                let post: chat::Post = match serde_json::from_str(&text) {
                    Ok(post) => post,
                    Err(error) => {
                        if let Err(end) = chat_error(
                            sink,
                            store,
                            ticket,
                            &session,
                            reload_rx.as_mut(),
                            format!("invalid message: {error}"),
                        )
                        .await
                        {
                            return end;
                        }
                        continue;
                    }
                };
                if let Err(problem) = chat::validate(&post) {
                    if let Err(end) = chat_error(
                        sink,
                        store,
                        ticket,
                        &session,
                        reload_rx.as_mut(),
                        problem,
                    )
                    .await
                    {
                        return end;
                    }
                    continue;
                }
                if !session.is_valid() {
                    return ChatEnd::Close(close_code::REVOKED);
                }
                let Some(posted) = store.post(ticket, post) else {
                    return revoked_or_going_away(store);
                };
                app.audit_chat_send(&posted, ticket.room(), "ws");
                reader.posted(posted.id);
            }
            received = live.recv() => {
                match received {
                    Ok(message) => {
                        if let Err(end) = reader
                            .deliver(sink, store, ticket, &session, reload_rx.as_mut(), &message)
                            .await
                        {
                            return end;
                        }
                    }
                    // The reader fell a whole channel behind: resync from
                    // the log by watermark.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if let Err(end) = reader
                            .drain(sink, store, ticket, &session, reload_rx.as_mut())
                            .await
                        {
                            return end;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        return revoked_or_going_away(store);
                    }
                }
            }
        _ = ping.tick() => {
                silent += 1;
                if silent >= MAX_SILENT_INTERVALS {
                    tracing::info!(room = %ticket.room(), "chat member silent past the ping budget");
                    return ChatEnd::Gone;
                }
                if let Err(end) = chat_send_frame(sink, store, ticket, &session, reload_rx.as_mut(), WsMessage::Ping(Vec::new().into())).await {
                    return end;
                }
            }
        }
    }
}

async fn chat_error(
    sink: &mut ChatSink,
    store: &ChatStore,
    ticket: &chat::Ticket,
    session: &ChatSession<'_>,
    reload_rx: Option<&mut tokio::sync::watch::Receiver<u64>>,
    problem: String,
) -> Result<(), ChatEnd> {
    let note = json!({ "error": problem });
    chat_send_frame(
        sink,
        store,
        ticket,
        session,
        reload_rx,
        WsMessage::Text(note.to_string().into()),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reader(sent_upto: u64) -> ChatReader {
        ChatReader {
            sent_upto,
            own: Default::default(),
        }
    }

    #[test]
    fn own_post_does_not_hide_an_earlier_queued_message() {
        // Another member's 11 is queued on the broadcast when this socket
        // posts 12; then the broadcast hands back 11, 12, 13.
        let mut r = reader(10);
        r.posted(12);
        assert!(r.admit(11), "another member's earlier message is delivered");
        assert!(!r.admit(12), "our own post is not echoed");
        assert!(r.admit(13));
        assert!(r.own.is_empty());
    }

    fn store_and_ticket(name: &str, secret: &str) -> (ChatStore, chat::Ticket) {
        let room = crate::config::ChatRoom {
            name: name.to_owned(),
            secret: Verifier::of_secret(secret),
        };
        let store = ChatStore::new(&[room]);
        let ticket = store.open(name, &Verifier::of_secret(secret)).unwrap();
        (store, ticket)
    }

    #[tokio::test]
    async fn a_room_recreated_before_the_first_read_is_a_reset() {
        // The caller is admitted under the old room. The room is removed and
        // re-added under the same secret before the wait's first read, and the
        // caller sends no epoch with an `after=0` watermark. Without the
        // admission epoch the wait would see no change and run to its deadline.
        let (store, ticket) = store_and_ticket("dev", "room-secret");
        let room = crate::config::ChatRoom {
            name: "dev".to_owned(),
            secret: Verifier::of_secret("room-secret"),
        };
        let old_epoch = ticket.epoch();
        store.reconcile(&[]);
        store.reconcile(std::slice::from_ref(&room));
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            chat_fetch_wait(
                &store,
                ticket,
                "room-secret",
                0,
                None,
                10,
                Duration::from_secs(30),
                None,
                None,
            ),
        )
        .await
        .expect("the wait ran to its deadline instead of returning the reset");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(page["reset"], true);
        assert_ne!(page["epoch"].as_u64(), Some(old_epoch));
        assert!(page["messages"].as_array().unwrap().is_empty());
    }

    #[test]
    fn shutdown_waits_for_a_reload_under_way_and_then_blocks_reloads() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let config = Config::parse(
            "[vm]\nsecret_sha256 = \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"\n\
             [[client]]\nname = \"c\"\ntoken_sha256 = \"sha256:1111111111111111111111111111111111111111111111111111111111111111\"\ntools = [\"sys_info\"]\n",
        )
        .unwrap();
        let app = App::new(&config, Audit::null());
        // A reload is under way (holds the lifecycle lock) when shutdown starts.
        let reloading = app.lifecycle.lock();
        let done = Arc::new(AtomicBool::new(false));
        let shutter = {
            let (app, done) = (app.clone(), done.clone());
            std::thread::spawn(move || {
                app.shut_down();
                done.store(true, Ordering::SeqCst);
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !done.load(Ordering::SeqCst),
            "shutdown waited for the reload"
        );
        drop(reloading);
        shutter.join().unwrap();
        assert!(done.load(Ordering::SeqCst));
        // After shutdown, a reload that would drop the only client changes nothing.
        let mut emptied = config.auth.clone();
        emptied.clients.clear();
        app.reload_auth(emptied, &[]);
        assert_eq!(app.auth.read().clients.len(), 1);
    }

    #[test]
    fn a_revoked_ticket_admits_nothing_even_already_queued() {
        let (store, ticket) = store_and_ticket("room", "old");
        let mut r = reader(0);
        assert!(matches!(r.admit_current(&store, &ticket, 1), Ok(true)));
        store.reconcile(&[crate::config::ChatRoom {
            name: "room".to_owned(),
            secret: Verifier::of_secret("new"),
        }]);
        assert!(matches!(
            r.admit_current(&store, &ticket, 2),
            Err(ChatEnd::Close(close_code::REVOKED))
        ));
        store.close_all();
        assert!(matches!(
            r.admit_current(&store, &ticket, 3),
            Err(ChatEnd::Close(close_code::GOING_AWAY))
        ));
    }

    #[test]
    fn duplicates_at_or_below_the_watermark_are_skipped() {
        let mut r = reader(10);
        assert!(!r.admit(9));
        assert!(!r.admit(10));
        assert!(r.admit(11));
        assert!(!r.admit(11));
    }

    #[test]
    fn parse_from_query_supports_repeated_and_comma_separated() {
        assert_eq!(parse_from_query(None), None);
        assert_eq!(parse_from_query(Some("")), None);
        assert_eq!(parse_from_query(Some("after=0&wait=25")), None);
        assert_eq!(parse_from_query(Some("from=&from=%20,")), None);
        assert_eq!(
            parse_from_query(Some("after=0&from=alice,bob&from=carol&from=alice")),
            Some(vec![
                "alice".to_owned(),
                "bob".to_owned(),
                "carol".to_owned()
            ])
        );
        assert_eq!(
            parse_from_query(Some("from=alice%201,bob+2&from=%20carol%20")),
            Some(vec![
                "alice 1".to_owned(),
                "bob 2".to_owned(),
                "carol".to_owned()
            ])
        );
    }

    #[tokio::test]
    async fn filtered_chat_fetch_wait_ignores_non_matching_and_wakes_on_match() {
        let (store, ticket) = store_and_ticket("dev", "room-secret");
        let allow = vec!["ttmuse".to_owned()];
        let store_bg = store.clone();
        let ticket_bg = ticket.clone();
        let poster = tokio::spawn(async move {
            while store_bg.parked_waiters() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            store_bg
                .post(
                    &ticket_bg,
                    chat::Post {
                        from: "b5-agy".to_owned(),
                        kind: "message".to_owned(),
                        body: "noise".to_owned(),
                        to: None,
                        reference: None,
                    },
                )
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            store_bg
                .post(
                    &ticket_bg,
                    chat::Post {
                        from: "ttmuse".to_owned(),
                        kind: "message".to_owned(),
                        body: "signal".to_owned(),
                        to: None,
                        reference: None,
                    },
                )
                .unwrap()
        });

        let response = tokio::time::timeout(
            Duration::from_secs(5),
            chat_fetch_wait(
                &store,
                ticket.clone(),
                "room-secret",
                0,
                None,
                10,
                Duration::from_secs(5),
                Some(&allow),
                None,
            ),
        )
        .await
        .expect("filtered wait timed out");
        let match_msg = poster.await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(page["messages"].as_array().unwrap().len(), 1);
        assert_eq!(page["messages"][0]["from"], "ttmuse");
        assert_eq!(page["messages"][0]["id"], match_msg.id);
        assert_eq!(page["cursor"], match_msg.id);

        // Unfiltered fetch still sees both messages.
        let full = store.fetch(&ticket, 0, None, 10).unwrap();
        assert_eq!(full.messages.len(), 2);
    }

    #[test]
    fn parse_list_query_supports_mention_repeated_and_comma_separated() {
        assert_eq!(parse_list_query(None, "mention"), None);
        assert_eq!(
            parse_list_query(Some("after=0&mention=&mention=%20,"), "mention"),
            None
        );
        assert_eq!(
            parse_list_query(
                Some("from=ttmuse&mention=@b5-agy,agy&mention=ttmuse&mention=b5-agy&mention=@"),
                "mention"
            ),
            Some(vec![
                "b5-agy".to_owned(),
                "agy".to_owned(),
                "ttmuse".to_owned()
            ])
        );
    }

    #[tokio::test]
    async fn filtered_chat_fetch_wait_with_from_and_mention_ignores_non_matching_and_wakes_on_match(
    ) {
        let (store, ticket) = store_and_ticket("dev", "room-secret");
        let allow_from = vec!["ttmuse".to_owned()];
        let allow_mention = vec!["b5-agy".to_owned()];

        let store_bg = store.clone();
        let ticket_bg = ticket.clone();
        let poster = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            // Non-matching: wrong sender even with @b5-agy
            store_bg
                .post(
                    &ticket_bg,
                    chat::Post {
                        from: "agy".to_owned(),
                        kind: "message".to_owned(),
                        body: "hi @b5-agy".to_owned(),
                        to: None,
                        reference: None,
                    },
                )
                .unwrap();
            // Non-matching: right sender but mentions @agy (not @b5-agy)
            store_bg
                .post(
                    &ticket_bg,
                    chat::Post {
                        from: "ttmuse".to_owned(),
                        kind: "message".to_owned(),
                        body: "hi @agy".to_owned(),
                        to: None,
                        reference: None,
                    },
                )
                .unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            // Matching: right sender AND @b5-agy
            store_bg
                .post(
                    &ticket_bg,
                    chat::Post {
                        from: "ttmuse".to_owned(),
                        kind: "message".to_owned(),
                        body: "task for @b5-agy".to_owned(),
                        to: None,
                        reference: None,
                    },
                )
                .unwrap()
        });

        let response = tokio::time::timeout(
            Duration::from_secs(5),
            chat_fetch_wait(
                &store,
                ticket.clone(),
                "room-secret",
                0,
                None,
                10,
                Duration::from_secs(5),
                Some(&allow_from),
                Some(&allow_mention),
            ),
        )
        .await
        .expect("filtered wait timed out");
        let match_msg = poster.await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let page: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(page["messages"].as_array().unwrap().len(), 1);
        assert_eq!(page["messages"][0]["from"], "ttmuse");
        assert_eq!(page["messages"][0]["id"], match_msg.id);
        assert_eq!(page["cursor"], match_msg.id);
    }

    #[test]
    fn r2_3_deterministic_reload_auth_and_delete_serialization() {
        let dir = std::env::temp_dir().join(format!("oab-r2-3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");

        let toml = format!(
            r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
manage_rooms = true
"#,
            cursors = cursors_path.to_string_lossy(),
            ops = Verifier::of_secret("ops-secret").render(),
            admin = Verifier::of_secret("admin-secret").render(),
        );
        let cfg = Config::parse(&toml).unwrap();
        let app = App::open(&cfg, Audit::null()).unwrap();

        let token = "oab_sc_deterministic_test_token";
        let verifier = Verifier::of_secret(token).render();
        let rec = app
            .session_clients
            .create(
                "sess-det".to_owned(),
                "ops".to_owned(),
                app.chat.room_identity("ops").unwrap(),
                verifier,
                None,
                None,
                None,
            )
            .unwrap();
        app.auth.write().clients.push(rec.to_client().unwrap());

        let guard = app.auth_mutation.lock();
        let app_reload = app.clone();
        let reload_cfg = cfg.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let reload_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reload_done_bg = reload_done.clone();

        let handle = std::thread::spawn(move || {
            tx.send(()).unwrap();
            app_reload.reload_auth(reload_cfg.auth, &reload_cfg.pty_attach);
            reload_done_bg.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(!reload_done.load(std::sync::atomic::Ordering::SeqCst));

        app.session_clients.delete("sess-det").unwrap();
        app.auth
            .write()
            .clients
            .retain(|c| !(c.principal.name == "sess-det" && c.is_session_client()));
        drop(guard);

        handle.join().unwrap();
        assert!(reload_done.load(std::sync::atomic::Ordering::SeqCst));
        assert!(app.auth.read().client_for(token).is_none());
        assert!(app.session_clients.get("sess-det").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn collision_delete_persist_failure_stays_permanently_disabled() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("oab-r3-2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");
        let audit_path = dir.join("audit.jsonl");

        let toml_base = format!(
            r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops"]
provision_session_clients = true
"#,
            cursors = cursors_path.to_string_lossy(),
            ops = Verifier::of_secret("ops-secret").render(),
            admin = Verifier::of_secret("admin-secret").render(),
        );
        let cfg = Config::parse(&toml_base).unwrap();
        let audit = Audit::open(Some(&audit_path), true).unwrap();
        let app = App::open(&cfg, audit).unwrap();

        let token = "oab_sc_r3_2_persist_fail_token";
        let verifier = Verifier::of_secret(token).render();
        let rec = app
            .session_clients
            .create(
                "sess-r3-2".to_owned(),
                "ops".to_owned(),
                app.chat.room_identity("ops").unwrap(),
                verifier,
                None,
                None,
                None,
            )
            .unwrap();
        app.auth.write().clients.push(rec.to_client().unwrap());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

        let toml_collide = format!(
            r#"
{toml_base}

[[client]]
name = "sess-r3-2"
token_sha256 = {static_tok:?}
rooms = ["ops"]
"#,
            static_tok = Verifier::of_secret("static-override").render(),
        );
        let cfg_collide = Config::parse(&toml_collide).unwrap();
        app.reload_auth(cfg_collide.auth, &cfg_collide.pty_attach);

        let audit_after_fail = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!audit_after_fail.contains("session_client_collision_disabled"));

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cfg_clean = Config::parse(&toml_base).unwrap();
        app.reload_auth(cfg_clean.auth, &cfg_clean.pty_attach);

        assert!(app.auth.read().client_for(token).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn r4_collision_tombstone_survives_restart() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("oab-r4-4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");

        let toml_base = format!(
            r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops"]
provision_session_clients = true
"#,
            cursors = cursors_path.to_string_lossy(),
            ops = Verifier::of_secret("ops-secret").render(),
            admin = Verifier::of_secret("admin-secret").render(),
        );
        let cfg = Config::parse(&toml_base).unwrap();
        let app = App::open(&cfg, Audit::null()).unwrap();

        let token = "oab_sc_r4_4_restart_token";
        let verifier = Verifier::of_secret(token).render();
        let rec = app
            .session_clients
            .create(
                "sess-r4-4".to_owned(),
                "ops".to_owned(),
                app.chat.room_identity("ops").unwrap(),
                verifier,
                None,
                None,
                None,
            )
            .unwrap();
        app.auth.write().clients.push(rec.to_client().unwrap());

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let toml_collide = format!(
            r#"
{toml_base}

[[client]]
name = "sess-r4-4"
token_sha256 = {static_tok:?}
rooms = ["ops"]
"#,
            static_tok = Verifier::of_secret("static-override").render(),
        );
        let cfg_collide = Config::parse(&toml_collide).unwrap();
        app.reload_auth(cfg_collide.auth, &cfg_collide.pty_attach);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        app.shut_down();
        drop(app);

        let app2 = App::open(&cfg, Audit::null()).unwrap();
        assert!(app2.auth.read().client_for(token).is_none());
        assert!(app2.session_clients.get("sess-r4-4").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn r4_3_post_and_room_delete_serialization() {
        let dir = std::env::temp_dir().join(format!("oab-r4-3-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");

        let toml = format!(
            r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "creator"
token_sha256 = {creator:?}
manage_rooms = true
provision_session_clients = true
"#,
            cursors = cursors_path.to_string_lossy(),
            ops = Verifier::of_secret("ops-secret").render(),
            creator = Verifier::of_secret("creator-secret").render(),
        );
        let cfg = Config::parse(&toml).unwrap();
        let app = App::open(&cfg, Audit::null()).unwrap();
        app.chat
            .create_runtime_room("rt-race", "creator", None, None)
            .unwrap();
        app.chat
            .update_runtime_room("rt-race", "creator", None, None, Some(true))
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = app.router();
        let (tx_done, rx_done) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx_done.await;
            })
            .await
            .unwrap();
        });

        let guard = app.auth_mutation.lock();
        let ready = Arc::new(tokio::sync::Notify::new());
        let ready_bg = ready.clone();
        let http = reqwest::Client::new();
        let post_task = tokio::spawn(async move {
            ready_bg.notify_one();
            http.post(format!("http://{addr}/v1/session-clients"))
                .bearer_auth("creator-secret")
                .json(&json!({ "room": "rt-race", "client_name": "sess-race" }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });

        ready.notified().await;
        tokio::task::yield_now().await;

        app.chat
            .delete_runtime_room("rt-race", "rt-race", "creator")
            .unwrap();
        drop(guard);

        let status = post_task.await.unwrap();
        assert!(matches!(status, 403 | 404), "unexpected status {status}");
        assert!(app.session_clients.get("sess-race").is_none());

        let _ = tx_done.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[allow(clippy::await_holding_lock)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn r4_4_reload_auth_toctou_serialization() {
        let dir = std::env::temp_dir().join(format!("oab-r4-4-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");

        let make_cfg = |provision: bool, rooms: &str| {
            let toml = format!(
                r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = {rooms}
provision_session_clients = {provision}
"#,
                cursors = cursors_path.to_string_lossy(),
                ops = Verifier::of_secret("ops-secret").render(),
                admin = Verifier::of_secret("admin-secret").render(),
            );
            Config::parse(&toml).unwrap()
        };

        let initial_cfg = make_cfg(true, r#"["ops"]"#);
        let app = App::open(&initial_cfg, Audit::null()).unwrap();

        let existing_verifier = Verifier::of_secret("oab_sc_existing_seed").render();
        let existing_rec = app
            .session_clients
            .create(
                "sess-existing".to_owned(),
                "ops".to_owned(),
                app.chat.room_identity("ops").unwrap(),
                existing_verifier,
                None,
                None,
                None,
            )
            .unwrap();
        app.auth
            .write()
            .clients
            .push(existing_rec.to_client().unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = app.router();
        let (tx_done, rx_done) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx_done.await;
            })
            .await
            .unwrap();
        });

        let http = reqwest::Client::new();
        let cases = [
            // (is_delete, provision_after, rooms_after, expected_status)
            (false, false, r#"["ops"]"#, 403u16),
            (false, true, "[]", 403u16),
            (true, false, r#"["ops"]"#, 403u16),
            (true, true, "[]", 404u16),
        ];

        for (idx, (is_delete, provision_after, rooms_after, expected_status)) in
            cases.into_iter().enumerate()
        {
            *app.auth.write() = make_cfg(true, r#"["ops"]"#).auth;

            let guard = app.auth_mutation.lock();
            let reached_lock = Arc::new(tokio::sync::Notify::new());
            *app.before_auth_mutation.lock() = Some(reached_lock.clone());

            let http_bg = http.clone();
            let req_task = tokio::spawn(async move {
                if is_delete {
                    http_bg
                        .delete(format!("http://{addr}/v1/session-clients/sess-existing"))
                        .bearer_auth("admin-secret")
                        .send()
                        .await
                        .unwrap()
                        .status()
                        .as_u16()
                } else {
                    http_bg
                        .post(format!("http://{addr}/v1/session-clients"))
                        .bearer_auth("admin-secret")
                        .json(&json!({
                            "room": "ops",
                            "client_name": format!("sess-toctou-{idx}"),
                        }))
                        .send()
                        .await
                        .unwrap()
                        .status()
                        .as_u16()
                }
            });

            // Wait until the handler has passed pre-lock authentication and is
            // about to block on `auth_mutation`.
            reached_lock.notified().await;
            tokio::task::yield_now().await;

            // Simulate a winning reload_auth mutating `app.auth` under `auth_mutation`.
            *app.auth.write() = make_cfg(provision_after, rooms_after).auth;
            drop(guard);

            let status = req_task.await.unwrap();
            assert_eq!(
                status, expected_status,
                "case {idx} (is_delete={is_delete}, provision_after={provision_after}, rooms_after={rooms_after})"
            );
            if is_delete {
                assert!(
                    app.session_clients.get("sess-existing").is_some(),
                    "target record must remain after denied DELETE (case {idx})"
                );
            } else {
                assert!(
                    app.session_clients
                        .get(&format!("sess-toctou-{idx}"))
                        .is_none(),
                    "no record may be persisted after denied POST (case {idx})"
                );
            }
        }

        let _ = tx_done.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r5_current_ticket_requires_room_identity() {
        let dir = std::env::temp_dir().join(format!("oab-r5-1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");

        let toml = format!(
            r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "creator"
token_sha256 = {creator:?}
manage_rooms = true
provision_session_clients = true
"#,
            cursors = cursors_path.to_string_lossy(),
            ops = Verifier::of_secret("ops-secret").render(),
            creator = Verifier::of_secret("creator-secret").render(),
        );
        let cfg = Config::parse(&toml).unwrap();
        let app = App::open(&cfg, Audit::null()).unwrap();
        app.chat
            .create_runtime_room("rt-r5-1", "creator", None, None)
            .unwrap();

        let token = "oab_sc_r5_1_stale_auth_token";
        let verifier = Verifier::of_secret(token).render();
        let rec = app
            .session_clients
            .create(
                "sess-r5-1".to_owned(),
                "rt-r5-1".to_owned(),
                app.chat.room_identity("rt-r5-1").unwrap(),
                verifier,
                None,
                None,
                None,
            )
            .unwrap();
        app.auth.write().clients.push(rec.to_client().unwrap());

        let ticket = app.chat.open_member("rt-r5-1").unwrap();
        assert!(current_ticket(&app.chat, Some(&app.auth), &ticket, token).is_some());

        app.chat
            .update_runtime_room("rt-r5-1", "creator", None, None, Some(true))
            .unwrap();
        app.chat
            .delete_runtime_room("rt-r5-1", "rt-r5-1", "creator")
            .unwrap();
        app.chat
            .create_runtime_room("rt-r5-1", "creator", None, None)
            .unwrap();

        assert!(current_ticket(&app.chat, Some(&app.auth), &ticket, token).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn r5_delete_post_cascade_failure_auth_consistency() {
        let dir = std::env::temp_dir().join(format!("oab-r5-3-http-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");

        let toml = format!(
            r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "creator"
token_sha256 = {creator:?}
manage_rooms = true
provision_session_clients = true
"#,
            cursors = cursors_path.to_string_lossy(),
            ops = Verifier::of_secret("ops-secret").render(),
            creator = Verifier::of_secret("creator-secret").render(),
        );
        let cfg = Config::parse(&toml).unwrap();
        let app = App::open(&cfg, Audit::null()).unwrap();
        app.chat
            .create_runtime_room("rt-r5-3", "creator", None, None)
            .unwrap();
        app.chat
            .update_runtime_room("rt-r5-3", "creator", None, None, Some(true))
            .unwrap();

        let token = "oab_sc_r5_3_token";
        let rec = app
            .session_clients
            .create(
                "sess-r5-3".to_owned(),
                "rt-r5-3".to_owned(),
                app.chat.room_identity("rt-r5-3").unwrap(),
                Verifier::of_secret(token).render(),
                None,
                None,
                None,
            )
            .unwrap();
        app.auth.write().clients.push(rec.to_client().unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = app.router();
        let (tx_done, rx_done) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx_done.await;
            })
            .await
            .unwrap();
        });

        app.chat.fail_next_delete_runtime_room();
        let resp = reqwest::Client::new()
            .delete(format!("http://{addr}/rooms/rt-r5-3?confirm=rt-r5-3"))
            .bearer_auth("creator-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 503);

        assert!(app.session_clients.get("sess-r5-3").is_none());
        assert!(app.auth.read().client_for(token).is_none());

        let _ = tx_done.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn r5_4_collision_tombstone_crash_path_without_shutdown() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("oab-r5-4-crash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cursors_path = dir.join("room-cursors.json");

        let toml_base = format!(
            r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops"]
provision_session_clients = true
"#,
            cursors = cursors_path.to_string_lossy(),
            ops = Verifier::of_secret("ops-secret").render(),
            admin = Verifier::of_secret("admin-secret").render(),
        );
        let cfg = Config::parse(&toml_base).unwrap();
        let app = App::open(&cfg, Audit::null()).unwrap();

        let token = "oab_sc_r5_4_crash_token";
        let rec = app
            .session_clients
            .create(
                "sess-r5-4".to_owned(),
                "ops".to_owned(),
                app.chat.room_identity("ops").unwrap(),
                Verifier::of_secret(token).render(),
                None,
                None,
                None,
            )
            .unwrap();
        app.auth.write().clients.push(rec.to_client().unwrap());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = app.router();
        let (tx_done, rx_done) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = rx_done.await;
            })
            .await
            .unwrap();
        });

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let toml_collide = format!(
            r#"
{toml_base}

[[client]]
name = "sess-r5-4"
token_sha256 = {static_tok:?}
rooms = ["ops"]
"#,
            static_tok = Verifier::of_secret("static-override").render(),
        );
        let cfg_collide = Config::parse(&toml_collide).unwrap();
        app.reload_auth(cfg_collide.auth, &cfg_collide.pty_attach);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let del_resp = reqwest::Client::new()
            .delete(format!("http://{addr}/v1/session-clients/nonexistent"))
            .bearer_auth("admin-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status().as_u16(), 404);

        let _ = tx_done.send(());
        drop(app);

        let app2 = App::open(&cfg, Audit::null()).unwrap();
        assert!(app2.auth.read().client_for(token).is_none());
        assert!(app2.session_clients.get("sess-r5-4").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_tailscale_identity_enforces_user_and_fails_closed() {
        let mut h = HeaderMap::new();
        assert!(check_tailscale_identity(&h, None, None).is_ok());
        assert_eq!(
            check_tailscale_identity(&h, Some("alice@example.com"), None),
            Err("missing Tailscale-User-Login")
        );
        h.insert("tailscale-user-login", "bob@example.com".parse().unwrap());
        assert_eq!(
            check_tailscale_identity(&h, Some("alice@example.com"), None),
            Err("Tailscale-User-Login mismatch")
        );
        h.insert("tailscale-user-login", "alice@example.com".parse().unwrap());
        assert!(check_tailscale_identity(&h, Some("alice@example.com"), None).is_ok());

        // Case-sensitive
        h.insert("tailscale-user-login", "Alice@example.com".parse().unwrap());
        assert_eq!(
            check_tailscale_identity(&h, Some("alice@example.com"), None),
            Err("Tailscale-User-Login mismatch")
        );

        // Trim + empty
        h.insert(
            "tailscale-user-login",
            "  alice@example.com  ".parse().unwrap(),
        );
        assert!(check_tailscale_identity(&h, Some("alice@example.com"), None).is_ok());
        h.insert("tailscale-user-login", "   ".parse().unwrap());
        assert_eq!(
            check_tailscale_identity(&h, Some("alice@example.com"), None),
            Err("missing Tailscale-User-Login")
        );

        // Non-UTF-8
        h.insert(
            "tailscale-user-login",
            axum::http::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
        );
        assert_eq!(
            check_tailscale_identity(&h, Some("alice@example.com"), None),
            Err("missing Tailscale-User-Login")
        );

        // Multi-value rejected as ambiguous
        h.insert("tailscale-user-login", "alice@example.com".parse().unwrap());
        h.append("tailscale-user-login", "bob@example.com".parse().unwrap());
        assert_eq!(
            check_tailscale_identity(&h, Some("alice@example.com"), None),
            Err("ambiguous Tailscale-User-Login")
        );
    }
}
