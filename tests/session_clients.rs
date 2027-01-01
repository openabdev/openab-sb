//! Integration tests for session-scoped room client provisioning (#50).

use futures_util::StreamExt;
use openab_sb::audit::Audit;
use openab_sb::auth::Verifier;
use openab_sb::config::Config;
use openab_sb::App;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message as WsMsg;

const M1_SECRET: &str = "sc-m1-secret";
const ADMIN_TOKEN: &str = "sc-admin-token";
const OPS_ADMIN_TOKEN: &str = "sc-ops-admin-token";
const PLAIN_TOKEN: &str = "sc-plain-token";
const OPS_ROOM_SECRET: &str = "sc-ops-room-secret";
const DEV_ROOM_SECRET: &str = "sc-dev-room-secret";

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn verifier(secret: &str) -> String {
    Verifier::of_secret(secret).render()
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "openab-sb-session-clients-{tag}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct Sb {
    addr: SocketAddr,
    http: reqwest::Client,
    app: App,
    shutdown: Option<oneshot::Sender<()>>,
}

impl Drop for Sb {
    fn drop(&mut self) {
        self.app.shut_down();
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

async fn start_sb(toml: &str, audit: Audit) -> Sb {
    let config = Config::parse(toml).expect("valid test config");
    let app = App::open(&config, audit).expect("open app");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app.router();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });
    Sb {
        addr,
        http: reqwest::Client::new(),
        app,
        shutdown: Some(tx),
    }
}

fn test_config(cursors_path: &Path) -> String {
    format!(
        r#"
room_cursors_path = {cursors:?}

[[computer]]
name = "m1"
secret_sha256 = {m1:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops", "dev"]
manage_rooms = true
provision_session_clients = true

[[client]]
name = "ops-admin"
token_sha256 = {ops_admin:?}
rooms = ["ops"]
manage_rooms = true
provision_session_clients = true

[[client]]
name = "plain"
token_sha256 = {plain:?}
rooms = ["ops"]
"#,
        cursors = cursors_path.to_string_lossy(),
        m1 = verifier(M1_SECRET),
        ops = verifier(OPS_ROOM_SECRET),
        dev = verifier(DEV_ROOM_SECRET),
        admin = verifier(ADMIN_TOKEN),
        ops_admin = verifier(OPS_ADMIN_TOKEN),
        plain = verifier(PLAIN_TOKEN),
    )
}

#[tokio::test]
async fn session_client_provisioning_auth_scope_persistence_and_revocation() {
    let dir = TempDir::new("lifecycle");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = test_config(&cursors_path);
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // 1. Auth checks on POST /v1/session-clients and DELETE /v1/session-clients/{name}.
    let unauth = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .json(&json!({ "room": "ops", "client_name": "sess-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let no_cap = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(PLAIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_cap.status().as_u16(), 403);

    let unauth_del = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-1", sb.addr))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_del.status().as_u16(), 401);

    let no_cap_del = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-1", sb.addr))
        .bearer_auth(PLAIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(no_cap_del.status().as_u16(), 403);

    // Caller with a `rooms` allowlist cannot provision for a room outside its allowlist.
    let cross_admin = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .json(&json!({ "room": "dev", "client_name": "sess-dev" }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_admin.status().as_u16(), 403);

    // Invalid client_name -> 400; out-of-scope missing room -> 403 (R3-3); static client collision -> 409.
    let bad_name = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "bad name!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_name.status().as_u16(), 400);

    let missing_room = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "nonexistent", "client_name": "sess-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_room.status().as_u16(), 403);

    let static_collision = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "plain" }))
        .send()
        .await
        .unwrap();
    assert_eq!(static_collision.status().as_u16(), 409);

    // 2. Provision session client `sess-ops` for room `ops`.
    let created = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-ops" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let created_json: Value = created.json().await.unwrap();
    assert_eq!(created_json["client_name"], "sess-ops");
    assert_eq!(created_json["room"], "ops");
    let session_token = created_json["token"].as_str().unwrap().to_owned();
    assert!(session_token.starts_with("oab_sc_"));

    // Duplicate session client name -> 409.
    let dup = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-ops" }))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status().as_u16(), 409);

    // Verify plaintext token is NOT in session-clients.json on disk, and exact verifier IS stored.
    let sc_disk = std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap();
    assert!(!sc_disk.contains(&session_token));
    let expected_verifier = Verifier::of_secret(&session_token).render();
    let sc_json: Value = serde_json::from_str(&sc_disk).unwrap();
    assert_eq!(
        sc_json["clients"]["sess-ops"]["token_sha256"].as_str(),
        Some(expected_verifier.as_str())
    );

    // 3. Use issued session token on HTTP /room/ops/messages and /chat/ops/{send,fetch}.
    let http_send = sb
        .http
        .post(format!("http://{}/room/ops/messages", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({ "from": "sess-ops", "body": "hello-http" }))
        .send()
        .await
        .unwrap();
    assert_eq!(http_send.status().as_u16(), 200);

    let http_fetch = sb
        .http
        .get(format!("http://{}/chat/ops/fetch?after=0", sb.addr))
        .bearer_auth(&session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(http_fetch.status().as_u16(), 200);
    let fetch_json: Value = http_fetch.json().await.unwrap();
    assert_eq!(fetch_json["messages"].as_array().unwrap().len(), 1);
    assert_eq!(fetch_json["messages"][0]["body"], "hello-http");

    // 4. Use issued session token on MCP (room_send, room_fetch, tools/list).
    let tools_resp: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut tool_names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    tool_names.sort();
    assert_eq!(tool_names, vec!["room_fetch", "room_poll", "room_send"]);

    // Post via HTTP as `plain` so `sess-ops` can fetch it via MCP `room_fetch`.
    let plain_post = sb
        .http
        .post(format!("http://{}/room/ops/messages", sb.addr))
        .bearer_auth(OPS_ROOM_SECRET)
        .json(&json!({ "from": "plain", "body": "for-sess-ops" }))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_post.status().as_u16(), 200);

    let mcp_fetch: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "room_fetch", "arguments": { "room": "ops" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(mcp_fetch["result"]["isError"], true, "{mcp_fetch}");
    let msgs = mcp_fetch["result"]["structuredContent"]["messages"]
        .as_array()
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["body"], "for-sess-ops");

    // 5. Permission boundary checks:
    // Cross-room HTTP fetch/send -> 403.
    let cross_http_fetch = sb
        .http
        .get(format!("http://{}/room/dev/messages?after=0", sb.addr))
        .bearer_auth(&session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_http_fetch.status().as_u16(), 403);

    let cross_http_send = sb
        .http
        .post(format!("http://{}/chat/dev/send", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({ "from": "sess-ops", "body": "nope" }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_http_send.status().as_u16(), 403);

    // Cross-room MCP -> denied (isError: true).
    let cross_mcp: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "room_fetch", "arguments": { "room": "dev" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cross_mcp["result"]["isError"], true);

    // manage_rooms / /rooms / /v1/session-clients -> 403.
    let manage_rooms_post = sb
        .http
        .post(format!("http://{}/rooms", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({ "name": "new-room" }))
        .send()
        .await
        .unwrap();
    assert_eq!(manage_rooms_post.status().as_u16(), 403);

    let nested_provision = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({ "room": "ops", "client_name": "sess-2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(nested_provision.status().as_u16(), 403);

    // Computer /mcp/{computer} -> 403.
    let computer_mcp = sb
        .http
        .post(format!("http://{}/mcp/m1", sb.addr))
        .bearer_auth(&session_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(computer_mcp.status().as_u16(), 403);

    // 6. Restart switchboard with same room_cursors_path -> session client survives restart!
    drop(sb);
    let audit2 = Audit::open(Some(&audit_path), true).unwrap();
    let sb2 = start_sb(&toml, audit2).await;

    let after_restart = sb2
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb2.addr))
        .bearer_auth(&session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_restart.status().as_u16(), 200);

    // 7. DELETE /v1/session-clients/{client_name}:
    // Cannot delete static config client -> 403.
    let del_static = sb2
        .http
        .delete(format!("http://{}/v1/session-clients/plain", sb2.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del_static.status().as_u16(), 403);

    // Unknown session client -> 404.
    let del_missing = sb2
        .http
        .delete(format!("http://{}/v1/session-clients/no-such", sb2.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del_missing.status().as_u16(), 404);

    // Delete `sess-ops` -> 200, and old token immediately returns 401 on HTTP & MCP.
    let del_ok = sb2
        .http
        .delete(format!("http://{}/v1/session-clients/sess-ops", sb2.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del_ok.status().as_u16(), 200);

    let revoked_http = sb2
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb2.addr))
        .bearer_auth(&session_token)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_http.status().as_u16(), 401);

    let revoked_mcp = sb2
        .http
        .post(format!("http://{}/mcp", sb2.addr))
        .bearer_auth(&session_token)
        .json(&json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }))
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_mcp.status().as_u16(), 401);

    // Repeat DELETE returns 404 (already revoked) and token remains 401.
    let del_again = sb2
        .http
        .delete(format!("http://{}/v1/session-clients/sess-ops", sb2.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del_again.status().as_u16(), 404);

    // Audit log must contain create & revoke events, and NEVER the plaintext token.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit_text.contains(&session_token));
    assert!(audit_text.contains("session_client_created"));
    assert!(audit_text.contains("session_client_revoked"));
}

#[tokio::test]
async fn f1_scoped_admin_cannot_delete_cross_room_session_client() {
    let dir = TempDir::new("f1-delete-scope");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&test_config(&cursors_path), audit).await;

    // Global admin creates a session client scoped to `dev`.
    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "dev", "client_name": "sess-dev" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dev_token = created["token"].as_str().unwrap();

    // Ops-scoped admin (`rooms = ["ops"]`) tries to DELETE `sess-dev` -> uniform 404 (R3-3).
    let denied = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-dev", sb.addr))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status().as_u16(), 404);

    // `dev_token` MUST still work afterward.
    let fetch = sb
        .http
        .get(format!("http://{}/room/dev/messages?after=0", sb.addr))
        .bearer_auth(dev_token)
        .send()
        .await
        .unwrap();
    assert_eq!(fetch.status().as_u16(), 200);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "ops-admin"
            && e["reason"] == "room_not_allowed"
    }));
}

#[tokio::test]
async fn f2a_delete_immediately_terminates_parked_http_long_poll() {
    let dir = TempDir::new("f2a-long-poll");
    let cursors_path = dir.path.join("room-cursors.json");
    let sb = start_sb(&test_config(&cursors_path), Audit::null()).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-poll" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = created["token"].as_str().unwrap().to_owned();

    let http = sb.http.clone();
    let addr = sb.addr;
    let wait_task = tokio::spawn(async move {
        http.get(format!("http://{addr}/room/ops/messages?after=0&wait=25"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    });

    for _ in 0..50 {
        if sb.app.parked_waiters() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(sb.app.parked_waiters(), 1);

    let del = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-poll", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 200);

    let status = tokio::time::timeout(Duration::from_secs(2), wait_task)
        .await
        .expect("long-poll did not terminate promptly on DELETE")
        .unwrap();
    assert_eq!(status, 401);
    assert_eq!(sb.app.parked_waiters(), 0);
}

#[tokio::test]
async fn f2b_delete_immediately_closes_established_chat_websocket() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    let dir = TempDir::new("f2b-ws");
    let cursors_path = dir.path.join("room-cursors.json");
    let sb = start_sb(&test_config(&cursors_path), Audit::null()).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-ws" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = created["token"].as_str().unwrap().to_owned();

    let mut req = format!("ws://{}/chat/ops/attach?after=0", sb.addr)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Expect hello frame first.
    let hello = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(hello, WsMsg::Text(_)));

    // Revoke session client -> WS must close with code 4003 promptly.
    let del = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-ws", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 200);

    let close_frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("WS did not close promptly on DELETE")
        .unwrap()
        .unwrap();
    match close_frame {
        WsMsg::Close(Some(frame)) => assert_eq!(u16::from(frame.code), 4003),
        other => panic!("expected Close(4003), got {other:?}"),
    }

    // Subsequent messages cannot be received after close.
    let post_after = sb
        .http
        .post(format!("http://{}/room/ops/messages", sb.addr))
        .bearer_auth(OPS_ROOM_SECRET)
        .json(&json!({ "from": "alice", "body": "after-revoke" }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_after.status().as_u16(), 200);
    let next_msg = tokio::time::timeout(Duration::from_millis(200), ws.next()).await;
    assert!(matches!(next_msg, Ok(None) | Ok(Some(Err(_)))));
}

#[tokio::test]
async fn f4_session_client_cannot_inherit_runtime_creator_override() {
    let dir = TempDir::new("f4-creator-iso");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml_with_owner = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops"]
manage_rooms = true
provision_session_clients = true

[[client]]
name = "owner"
token_sha256 = {owner:?}
manage_rooms = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        admin = verifier(ADMIN_TOKEN),
        owner = verifier("owner-static-token"),
    );
    let sb = start_sb(&toml_with_owner, Audit::null()).await;

    // 1. Static `owner` creates runtime room `rt`.
    let rt_create = sb
        .http
        .post(format!("http://{}/rooms", sb.addr))
        .bearer_auth("owner-static-token")
        .json(&json!({ "name": "rt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rt_create.status().as_u16(), 201);

    // 2. Reload removes static `owner`.
    let toml_without_owner = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops"]
manage_rooms = true
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        admin = verifier(ADMIN_TOKEN),
    );
    let reloaded_cfg = Config::parse(&toml_without_owner).unwrap();
    sb.app
        .reload_auth(reloaded_cfg.auth, &reloaded_cfg.pty_attach);

    // 3. Provision session client named `owner` scoped to `ops`.
    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "owner" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sess_owner_token = created["token"].as_str().unwrap();

    // 4. Session client `owner` MUST be denied `room_fetch(rt)` and must not see `rt` in room_list / GET /rooms.
    let fetch_rt: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(sess_owner_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "room_fetch", "arguments": { "room": "rt" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetch_rt["result"]["isError"], true, "{fetch_rt}");

    let list_http: Value = sb
        .http
        .get(format!("http://{}/rooms", sb.addr))
        .bearer_auth(sess_owner_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let room_names: Vec<&str> = list_http["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(room_names, vec!["ops"]);
}

#[tokio::test]
async fn f6_reload_auth_and_delete_interleaving_stress() {
    let dir = TempDir::new("f6-stress");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml = test_config(&cursors_path);
    let sb = start_sb(&toml, Audit::null()).await;

    for i in 0..20 {
        let name = format!("stress-{i}");
        let created: Value = sb
            .http
            .post(format!("http://{}/v1/session-clients", sb.addr))
            .bearer_auth(ADMIN_TOKEN)
            .json(&json!({ "room": "ops", "client_name": name }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = created["token"].as_str().unwrap().to_owned();

        let cfg = Config::parse(&toml).unwrap();
        let app_clone = sb.app.clone();
        let reload_task = tokio::task::spawn_blocking(move || {
            for _ in 0..5 {
                app_clone.reload_auth(cfg.auth.clone(), &cfg.pty_attach);
            }
        });
        let del_resp = sb
            .http
            .delete(format!("http://{}/v1/session-clients/{name}", sb.addr))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status().as_u16(), 200);
        reload_task.await.unwrap();

        // After DELETE completes, old token MUST be 401 and store must agree.
        let check = sb
            .http
            .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(
            check.status().as_u16(),
            401,
            "iteration {i} resurrected token"
        );
        let sc_disk = std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap();
        let sc_json: Value = serde_json::from_str(&sc_disk).unwrap();
        assert!(sc_json["clients"].get(&name).is_none());
    }
}

#[tokio::test]
async fn f10_mcp_room_send_poll_spoof_rejection_and_reprovision_after_delete() {
    let dir = TempDir::new("f10-mcp");
    let cursors_path = dir.path.join("room-cursors.json");
    let sb = start_sb(&test_config(&cursors_path), Audit::null()).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-mcp" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token1 = created["token"].as_str().unwrap().to_owned();

    // 1. Spoofing `from` in room_send arguments is rejected (-32602).
    let spoof: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&token1)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "room_send", "arguments": { "room": "ops", "from": "admin", "body": "spoof" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(spoof["result"]["isError"], true, "{spoof}");
    assert!(
        spoof["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("cannot set `from`"),
        "{spoof}"
    );
    let check_no_spoof: Value = sb
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
        .bearer_auth(OPS_ROOM_SECRET)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(check_no_spoof["messages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["from"] != "admin"));

    // 2. Valid room_send stamps `from` = `sess-mcp`.
    let send_ok: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&token1)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "room_send", "arguments": { "room": "ops", "body": "from-session" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(send_ok["result"]["isError"], true, "{send_ok}");
    assert_eq!(send_ok["result"]["structuredContent"]["from"], "sess-mcp");

    // 3. Cross-room room_poll -> isError: true.
    let cross_poll: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&token1)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "room_poll", "arguments": { "room": "dev", "wait_secs": 1 } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cross_poll["result"]["isError"], true);
    assert!(
        cross_poll["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not a member of room"),
        "{cross_poll}"
    );
    assert!(cross_poll["result"].get("structuredContent").is_none());

    // 4. Target-room room_poll wakes on message from another sender.
    let http = sb.http.clone();
    let addr = sb.addr;
    let tok = token1.clone();
    let poll_task = tokio::spawn(async move {
        http.post(format!("http://{addr}/mcp"))
            .bearer_auth(&tok)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "room_poll", "arguments": { "room": "ops", "wait_secs": 5 } }
            }))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    });
    for _ in 0..50 {
        if sb.app.parked_waiters() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(sb.app.parked_waiters(), 1);
    sb.http
        .post(format!("http://{}/room/ops/messages", sb.addr))
        .bearer_auth(OPS_ROOM_SECRET)
        .json(&json!({ "from": "alice", "body": "wake-poll" }))
        .send()
        .await
        .unwrap();
    let poll_res = tokio::time::timeout(Duration::from_secs(2), poll_task)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(poll_res["result"]["isError"], true, "{poll_res}");
    assert_eq!(
        poll_res["result"]["structuredContent"]["messages"][0]["body"],
        "wake-poll"
    );

    // 5. DELETE then re-provision with same `client_name` succeeds with fresh token; old token stays 401.
    let del = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-mcp", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 200);

    let recreated: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-mcp" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token2 = recreated["token"].as_str().unwrap();
    assert_ne!(token1, token2);

    let old_check = sb
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
        .bearer_auth(&token1)
        .send()
        .await
        .unwrap();
    assert_eq!(old_check.status().as_u16(), 401);

    let new_check = sb
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
        .bearer_auth(token2)
        .send()
        .await
        .unwrap();
    assert_eq!(new_check.status().as_u16(), 200);
}

#[tokio::test]
async fn r2_1_ws_backlog_drain_and_inbound_post_stop_immediately_on_revoke() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    let dir = TempDir::new("r2-1-ws-dataplane");
    let cursors_path = dir.path.join("room-cursors.json");
    let sb = start_sb(&test_config(&cursors_path), Audit::null()).await;

    // Prefill >1 page backlog (510 messages; MAX_FETCH_LIMIT is 500).
    let mut last_id = 0u64;
    for i in 0..510 {
        let resp: Value = sb
            .http
            .post(format!("http://{}/room/ops/messages", sb.addr))
            .bearer_auth(OPS_ROOM_SECRET)
            .json(&json!({ "from": "alice", "body": format!("backlog-{i}") }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        last_id = resp["id"].as_u64().unwrap();
    }

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-ws-dp" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = created["token"].as_str().unwrap().to_owned();

    let mut req = format!("ws://{}/chat/ops/attach?after=0", sb.addr)
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Read hello frame.
    let hello = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(hello, WsMsg::Text(_)));

    // Revoke immediately while >1 page backlog is available, then send an inbound WS post.
    let del = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-ws-dp", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 200);

    let _ = ws
        .send(WsMsg::Text(
            json!({ "from": "sess-ws-dp", "body": "post-after-revoke" })
                .to_string()
                .into(),
        ))
        .await;

    // Drain any already-in-flight frames until Close(4003), ensuring it ends with Close(4003)
    // and does NOT deliver all 510 backlog messages.
    let mut delivered = 0usize;
    let mut saw_close_4003 = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(2), ws.next()).await {
            Ok(Some(Ok(WsMsg::Text(_)))) => delivered += 1,
            Ok(Some(Ok(WsMsg::Close(Some(frame))))) => {
                assert_eq!(u16::from(frame.code), 4003);
                saw_close_4003 = true;
                break;
            }
            Ok(Some(Ok(WsMsg::Close(None)))) | Ok(None) | Ok(Some(Err(_))) => break,
            Ok(Some(Ok(_))) => continue,
            Err(_) => break,
        }
    }
    assert!(saw_close_4003, "expected Close(4003) after revocation");
    assert!(
        delivered < 510,
        "backlog continued delivering all {delivered} messages after revocation"
    );

    // Independent room-secret observer verifies zero session messages entered after `last_id`.
    let after_page: Value = sb
        .http
        .get(format!(
            "http://{}/room/ops/messages?after={last_id}",
            sb.addr
        ))
        .bearer_auth(OPS_ROOM_SECRET)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        after_page["messages"].as_array().unwrap().is_empty(),
        "session post entered room after revocation: {after_page}"
    );
}

#[tokio::test]
async fn r2_2_and_r2_5_pty_attach_collision_reload_disable_and_audited_403() {
    let dir = TempDir::new("r2-2-r2-5");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let pty_secret_file = dir.path.join("pty.secret");
    std::fs::write(&pty_secret_file, "pty-attach-secret").unwrap();

    let toml_with_pty = format!(
        r#"
room_cursors_path = {cursors:?}

[[computer]]
name = "m1"
secret_sha256 = {m1:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops"]
manage_rooms = true
provision_session_clients = true

[[client]]
name = "plain"
token_sha256 = {plain:?}
rooms = ["ops"]

[[pty_attach]]
name = "kiro-direct"
computer = "m1"
tools = ["sys_info"]
url = "ws://127.0.0.1:9999/tools/attach/s1"
secret_file = {pty_secret:?}
rooms = ["ops"]
"#,
        cursors = cursors_path.to_string_lossy(),
        m1 = verifier(M1_SECRET),
        ops = verifier(OPS_ROOM_SECRET),
        admin = verifier(ADMIN_TOKEN),
        plain = verifier(PLAIN_TOKEN),
        pty_secret = pty_secret_file.to_string_lossy(),
    );

    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml_with_pty, audit).await;

    // R2-2: POST /v1/session-clients with name colliding with [[pty_attach]] -> 409.
    let pty_coll = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "kiro-direct" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pty_coll.status().as_u16(), 409);

    // R2-5: DELETE static [[client]] and [[pty_attach]] -> audited 403 (`static_config_client`).
    for static_name in ["plain", "kiro-direct"] {
        let resp = sb
            .http
            .delete(format!(
                "http://{}/v1/session-clients/{static_name}",
                sb.addr
            ))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
    }

    // R2-2: Provision `sess-collide`, then reload introducing a static [[client]] `sess-collide`.
    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-collide" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sess_token = created["token"].as_str().unwrap().to_owned();

    let toml_with_collision = format!(
        r#"
{toml_with_pty}

[[client]]
name = "sess-collide"
token_sha256 = {sc_static:?}
rooms = ["ops"]
"#,
        sc_static = verifier("static-collide-token"),
    );
    let cfg_coll = Config::parse(&toml_with_collision).unwrap();
    sb.app.reload_auth(cfg_coll.auth, &cfg_coll.pty_attach);

    // Colliding dynamic credential is permanently disabled (401) and removed from disk.
    let check_disabled = sb
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
        .bearer_auth(&sess_token)
        .send()
        .await
        .unwrap();
    assert_eq!(check_disabled.status().as_u16(), 401);

    // Even after another reload removing the static client, the disabled dynamic token stays 401.
    let cfg_orig = Config::parse(&toml_with_pty).unwrap();
    sb.app.reload_auth(cfg_orig.auth, &cfg_orig.pty_attach);
    let check_still_disabled = sb
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
        .bearer_auth(&sess_token)
        .send()
        .await
        .unwrap();
    assert_eq!(check_still_disabled.status().as_u16(), 401);

    // T2: colliding record must be removed from session-clients.json on disk.
    let sc_disk = std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap();
    let sc_json: Value = serde_json::from_str(&sc_disk).unwrap();
    assert!(sc_json["clients"].get("sess-collide").is_none());

    // T2: structured audit assertions.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "admin"
            && e["reason"] == "static_config_client"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_collision_disabled" && e["client_name"] == "sess-collide"
    }));
}

// Note on M1 dual-gate behavior: `room-mgr` here has `rooms = []`, so even if
// `provision_session_clients` were bypassed, `caller_may_access_session_room`
// still denies with `403` (`room_not_allowed`), failing at the audit assertion;
// `f3_4` tests `mgr-only` with `rooms = ["ops"]`, where bypassing the cap gate
// causes `DELETE` to return `200` instead of `403`.
#[tokio::test]
async fn f3_1_manage_rooms_without_provision_capability_denied() {
    let dir = TempDir::new("f3-1");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "room-mgr"
token_sha256 = {mgr:?}
manage_rooms = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        mgr = verifier("room-mgr-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    let resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("room-mgr-token")
        .json(&json!({ "room": "ops", "client_name": "sess-blocked" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);

    // No session_client_created audit and no store record.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(!events
        .iter()
        .any(|e| e["event"] == "session_client_created"));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "room-mgr"
            && e["reason"] == "missing_provision_capability"
    }));
    assert!(!dir.path.join("session-clients.json").exists());
}

#[tokio::test]
async fn f3_2_provision_capability_decoupled_from_manage_rooms() {
    let dir = TempDir::new("f3-2");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "prov-ops"
token_sha256 = {prov:?}
rooms = ["ops"]
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        dev = verifier(DEV_ROOM_SECRET),
        prov = verifier("prov-ops-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // `ops` succeeds (201) even with manage_rooms = false.
    let ok_resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-ops-token")
        .json(&json!({ "room": "ops", "client_name": "sess-ops-only" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status().as_u16(), 201);

    // `dev` is outside `rooms` allowlist -> 403.
    let denied_resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-ops-token")
        .json(&json!({ "room": "dev", "client_name": "sess-dev-nope" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_resp.status().as_u16(), 403);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_created"
            && e["principal"] == "prov-ops"
            && e["client_name"] == "sess-ops-only"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "prov-ops"
            && e["reason"] == "room_not_allowed"
    }));
}

#[tokio::test]
async fn f3_3_empty_rooms_denies_static_allows_self_created_runtime_denies_others() {
    let dir = TempDir::new("f3-3");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "prov-a"
token_sha256 = {pa:?}
manage_rooms = true
provision_session_clients = true

[[client]]
name = "prov-b"
token_sha256 = {pb:?}
manage_rooms = true
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        pa = verifier("prov-a-token"),
        pb = verifier("prov-b-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // 1. Static config room `ops` is denied (403) when `rooms = []`.
    let static_denied = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-a-token")
        .json(&json!({ "room": "ops", "client_name": "sess-static-nope" }))
        .send()
        .await
        .unwrap();
    assert_eq!(static_denied.status().as_u16(), 403);

    // 2. `prov-a` creates runtime room `rt-a` -> `prov-a` CAN provision for `rt-a` (201).
    let rt_a = sb
        .http
        .post(format!("http://{}/rooms", sb.addr))
        .bearer_auth("prov-a-token")
        .json(&json!({ "name": "rt-a" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rt_a.status().as_u16(), 201);

    let self_rt_ok = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-a-token")
        .json(&json!({ "room": "rt-a", "client_name": "sess-rt-a" }))
        .send()
        .await
        .unwrap();
    assert_eq!(self_rt_ok.status().as_u16(), 201);

    // 3. `prov-b` CANNOT provision for `prov-a`'s runtime room `rt-a` (403).
    let other_rt_denied = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-b-token")
        .json(&json!({ "room": "rt-a", "client_name": "sess-rt-a-steal" }))
        .send()
        .await
        .unwrap();
    assert_eq!(other_rt_denied.status().as_u16(), 403);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "prov-a"
            && e["reason"] == "room_not_allowed"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_created"
            && e["principal"] == "prov-a"
            && e["client_name"] == "sess-rt-a"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "prov-b"
            && e["reason"] == "room_not_allowed"
    }));
}

#[tokio::test]
async fn f3_4_delete_same_matrix_and_distinct_audit_reasons() {
    let dir = TempDir::new("f3-4");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "prov-ops"
token_sha256 = {po:?}
rooms = ["ops"]
provision_session_clients = true

[[client]]
name = "prov-dev"
token_sha256 = {pd:?}
rooms = ["dev"]
provision_session_clients = true

[[client]]
name = "mgr-only"
token_sha256 = {mo:?}
rooms = ["ops"]
manage_rooms = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        dev = verifier(DEV_ROOM_SECRET),
        po = verifier("prov-ops-tok"),
        pd = verifier("prov-dev-tok"),
        mo = verifier("mgr-only-tok"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    let created = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-ops-tok")
        .json(&json!({ "room": "ops", "client_name": "sess-f3-4" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);

    // 1. Caller without `provision_session_clients` -> 403, reason = missing_provision_capability.
    let del_no_cap = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-f3-4", sb.addr))
        .bearer_auth("mgr-only-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del_no_cap.status().as_u16(), 403);

    // 2. Caller with `provision_session_clients` for `dev` only -> uniform 404 (R3-3), audit reason = room_not_allowed.
    let del_wrong_room = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-f3-4", sb.addr))
        .bearer_auth("prov-dev-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del_wrong_room.status().as_u16(), 404);

    // 3. Authorized caller (`prov-ops`) -> 200.
    let del_ok = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-f3-4", sb.addr))
        .bearer_auth("prov-ops-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del_ok.status().as_u16(), 200);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "mgr-only"
            && e["reason"] == "missing_provision_capability"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "prov-dev"
            && e["reason"] == "room_not_allowed"
    }));
}

// Note: exercises `sb.app.reload_auth(...)` directly (same handler as SIGHUP).
#[tokio::test]
async fn f3_5_sighup_revokes_provision_cap_without_revoking_existing_session_tokens() {
    let dir = TempDir::new("f3-5-sighup");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml_before = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "prov"
token_sha256 = {prov:?}
rooms = ["ops"]
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        dev = verifier(DEV_ROOM_SECRET),
        prov = verifier("prov-tok"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml_before, audit).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-tok")
        .json(&json!({ "room": "ops", "client_name": "sess-survive" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sess_token = created["token"].as_str().unwrap().to_owned();

    // 1. Reload shrinks `rooms` from ["ops"] to ["dev"] (keeps provision_session_clients = true).
    let toml_shrunk = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "prov"
token_sha256 = {prov:?}
rooms = ["dev"]
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        dev = verifier(DEV_ROOM_SECRET),
        prov = verifier("prov-tok"),
    );
    let cfg_shrunk = Config::parse(&toml_shrunk).unwrap();
    sb.app.reload_auth(cfg_shrunk.auth, &cfg_shrunk.pty_attach);

    // DELETE `sess-survive` (in `ops`, now outside shrunk allowlist) -> uniform 404 (R3-3),
    // audit `room_not_allowed`, token still 200, and store record still present.
    let del_shrunk = sb
        .http
        .delete(format!(
            "http://{}/v1/session-clients/sess-survive",
            sb.addr
        ))
        .bearer_auth("prov-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del_shrunk.status().as_u16(), 404);

    let still_ok_1 = sb
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
        .bearer_auth(&sess_token)
        .send()
        .await
        .unwrap();
    assert_eq!(still_ok_1.status().as_u16(), 200);

    let sc_disk = std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap();
    let sc_json: Value = serde_json::from_str(&sc_disk).unwrap();
    assert!(sc_json["clients"].get("sess-survive").is_some());

    // 2. Reload revokes `provision_session_clients` from `prov`.
    let toml_after = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "prov"
token_sha256 = {prov:?}
rooms = ["ops"]
provision_session_clients = false
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        dev = verifier(DEV_ROOM_SECRET),
        prov = verifier("prov-tok"),
    );
    let cfg_after = Config::parse(&toml_after).unwrap();
    sb.app.reload_auth(cfg_after.auth, &cfg_after.pty_attach);

    // New POST returns 403, and DELETE returns 403 (`missing_provision_capability`).
    let new_post = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-tok")
        .json(&json!({ "room": "ops", "client_name": "sess-after-sighup" }))
        .send()
        .await
        .unwrap();
    assert_eq!(new_post.status().as_u16(), 403);

    let del_after = sb
        .http
        .delete(format!(
            "http://{}/v1/session-clients/sess-survive",
            sb.addr
        ))
        .bearer_auth("prov-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del_after.status().as_u16(), 403);

    // Already-issued session token MUST still work.
    let still_ok_2 = sb
        .http
        .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
        .bearer_auth(&sess_token)
        .send()
        .await
        .unwrap();
    assert_eq!(still_ok_2.status().as_u16(), 200);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "prov"
            && e["reason"] == "room_not_allowed"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "prov"
            && e["reason"] == "missing_provision_capability"
    }));
}

#[tokio::test]
async fn r3_1_runtime_room_delete_and_restart_recreate_do_not_readmit_session_token() {
    let dir = TempDir::new("r3-1-runtime");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "creator-a"
token_sha256 = {ca:?}
manage_rooms = true
provision_session_clients = true

[[client]]
name = "creator-b"
token_sha256 = {cb:?}
manage_rooms = true
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        ca = verifier("creator-a-tok"),
        cb = verifier("creator-b-tok"),
    );
    let sb = start_sb(&toml, Audit::null()).await;

    // 1. `creator-a` creates runtime room `rt-1` and provisions `sess-rt-1`.
    assert_eq!(
        sb.http
            .post(format!("http://{}/rooms", sb.addr))
            .bearer_auth("creator-a-tok")
            .json(&json!({ "name": "rt-1" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let c1: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("creator-a-tok")
        .json(&json!({ "room": "rt-1", "client_name": "sess-rt-1" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok1 = c1["token"].as_str().unwrap().to_owned();

    // Archive and delete `rt-1` -> cascade-revokes `sess-rt-1`.
    assert_eq!(
        sb.http
            .patch(format!("http://{}/rooms/rt-1", sb.addr))
            .bearer_auth("creator-a-tok")
            .json(&json!({ "archived": true }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        sb.http
            .delete(format!("http://{}/rooms/rt-1?confirm=rt-1", sb.addr))
            .bearer_auth("creator-a-tok")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // `creator-b` recreates same-named `rt-1` -> old `tok1` MUST be 401 and record absent.
    assert_eq!(
        sb.http
            .post(format!("http://{}/rooms", sb.addr))
            .bearer_auth("creator-b-tok")
            .json(&json!({ "name": "rt-1" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/rt-1/messages?after=0", sb.addr))
            .bearer_auth(&tok1)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let sc_disk = std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap();
    let sc_json: Value = serde_json::from_str(&sc_disk).unwrap();
    assert!(sc_json["clients"].get("sess-rt-1").is_none());

    // 2. Restart case: provision `sess-rt-2` on `rt-1`, then restart switchboard ->
    // `sess-rt-2` is pruned on startup, and recreating `rt-1` does NOT re-admit `tok2`.
    let c2: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("creator-b-tok")
        .json(&json!({ "room": "rt-1", "client_name": "sess-rt-2" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok2 = c2["token"].as_str().unwrap().to_owned();

    drop(sb);
    let sb2 = start_sb(&toml, Audit::null()).await;
    assert_eq!(
        sb2.http
            .post(format!("http://{}/rooms", sb2.addr))
            .bearer_auth("creator-b-tok")
            .json(&json!({ "name": "rt-1" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        sb2.http
            .get(format!("http://{}/room/rt-1/messages?after=0", sb2.addr))
            .bearer_auth(&tok2)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
}

#[tokio::test]
async fn r3_1_config_room_remove_readd_does_not_readmit_session_token() {
    let dir = TempDir::new("r3-1-config");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml_with_dev = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "admin"
token_sha256 = {admin:?}
rooms = ["ops", "dev"]
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        dev = verifier(DEV_ROOM_SECRET),
        admin = verifier(ADMIN_TOKEN),
    );
    let sb = start_sb(&toml_with_dev, Audit::null()).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "dev", "client_name": "sess-dev-cfg" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok = created["token"].as_str().unwrap().to_owned();

    // Reload removes `dev`.
    let toml_no_dev = format!(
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
        ops = verifier(OPS_ROOM_SECRET),
        admin = verifier(ADMIN_TOKEN),
    );
    let cfg_no_dev = Config::parse(&toml_no_dev).unwrap();
    sb.app.reload_auth(cfg_no_dev.auth, &cfg_no_dev.pty_attach);

    // Reload re-adds `dev`.
    let cfg_readd = Config::parse(&toml_with_dev).unwrap();
    sb.app.reload_auth(cfg_readd.auth, &cfg_readd.pty_attach);

    // Old token MUST still be 401.
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/dev/messages?after=0", sb.addr))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
}

#[tokio::test]
async fn r3_3_session_client_provisioning_existence_responses_are_indistinguishable() {
    let dir = TempDir::new("r3-3-oracle");
    let cursors_path = dir.path.join("room-cursors.json");
    let sb = start_sb(&test_config(&cursors_path), Audit::null()).await;

    // Admin creates `sess-dev` in `dev`.
    assert_eq!(
        sb.http
            .post(format!("http://{}/v1/session-clients", sb.addr))
            .bearer_auth(ADMIN_TOKEN)
            .json(&json!({ "room": "dev", "client_name": "sess-dev" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );

    // 1. POST by `ops-admin` (`rooms = ["ops"]`):
    // out-of-scope existing room (`dev`) vs out-of-scope non-existent room (`no-such-room`)
    // MUST return identical status (403) and identical JSON error shape.
    let post_existing = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .json(&json!({ "room": "dev", "client_name": "probe-1" }))
        .send()
        .await
        .unwrap();
    let post_missing = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .json(&json!({ "room": "no-such-room", "client_name": "probe-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_existing.status().as_u16(), 403);
    assert_eq!(post_missing.status().as_u16(), 403);

    // 2. DELETE by `ops-admin`:
    // out-of-scope existing `sess-dev` vs non-existent `no-such-client`
    // MUST return identical status (404) and identical error code.
    let del_existing = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-dev", sb.addr))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    let del_missing = sb
        .http
        .delete(format!(
            "http://{}/v1/session-clients/no-such-client",
            sb.addr
        ))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del_existing.status().as_u16(), 404);
    assert_eq!(del_missing.status().as_u16(), 404);
    let j1: Value = del_existing.json().await.unwrap();
    let j2: Value = del_missing.json().await.unwrap();
    assert_eq!(j1["code"], j2["code"]);
}

#[tokio::test]
async fn r4_runtime_to_static_restart_does_not_readmit() {
    let dir = TempDir::new("r4-1-rt-to-static");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml_rt = format!(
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
        ops = verifier(OPS_ROOM_SECRET),
        creator = verifier("creator-tok"),
    );
    let sb = start_sb(&toml_rt, Audit::null()).await;

    assert_eq!(
        sb.http
            .post(format!("http://{}/rooms", sb.addr))
            .bearer_auth("creator-tok")
            .json(&json!({ "name": "rt" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("creator-tok")
        .json(&json!({ "room": "rt", "client_name": "sess-rt" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok = created["token"].as_str().unwrap().to_owned();

    // Shutdown and restart with `rt` added as a static [[chat_room]].
    drop(sb);
    let toml_static = format!(
        r#"
{toml_rt}

[[chat_room]]
name = "rt"
secret_sha256 = {rt_sec:?}
"#,
        rt_sec = verifier("rt-static-secret"),
    );
    let sb2 = start_sb(&toml_static, Audit::null()).await;

    // Old runtime session token MUST return 401 and record MUST be pruned.
    assert_eq!(
        sb2.http
            .get(format!("http://{}/room/rt/messages?after=0", sb2.addr))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let sc_disk = std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap();
    let sc_json: Value = serde_json::from_str(&sc_disk).unwrap();
    assert!(sc_json["clients"].get("sess-rt").is_none());
}

#[cfg(unix)]
#[tokio::test]
async fn r4_cascade_persist_failure_no_resurrect() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("r4-2-cascade-fail");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "creator-a"
token_sha256 = {ca:?}
manage_rooms = true
provision_session_clients = true

[[client]]
name = "creator-b"
token_sha256 = {cb:?}
manage_rooms = true
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        ca = verifier("creator-a-tok"),
        cb = verifier("creator-b-tok"),
    );
    let sb = start_sb(&toml, Audit::null()).await;

    // --- Part 1: HTTP DELETE /rooms/{name} ---
    assert_eq!(
        sb.http
            .post(format!("http://{}/rooms", sb.addr))
            .bearer_auth("creator-a-tok")
            .json(&json!({ "name": "rt-http" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let c1: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("creator-a-tok")
        .json(&json!({ "room": "rt-http", "client_name": "sess-http" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok_http = c1["token"].as_str().unwrap().to_owned();

    assert_eq!(
        sb.http
            .patch(format!("http://{}/rooms/rt-http", sb.addr))
            .bearer_auth("creator-a-tok")
            .json(&json!({ "archived": true }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Inject persist failure (0500 dir) -> HTTP DELETE /rooms/rt-http must fail (500) and NOT delete room.
    std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o500)).unwrap();
    let del_http_fail = sb
        .http
        .delete(format!("http://{}/rooms/rt-http?confirm=rt-http", sb.addr))
        .bearer_auth("creator-a-tok")
        .send()
        .await
        .unwrap();
    assert_eq!(del_http_fail.status().as_u16(), 500);

    // Immediate post-failure invariants: room still exists, old token can still read,
    // and session record is still on disk.
    let rooms_after_http_fail: Value = sb
        .http
        .get(format!("http://{}/rooms?include_archived=true", sb.addr))
        .bearer_auth("creator-a-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rooms_after_http_fail["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["name"] == "rt-http"));
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/rt-http/messages?after=0", sb.addr))
            .bearer_auth(&tok_http)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let sc_http_fail: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap(),
    )
    .unwrap();
    assert!(sc_http_fail["clients"].get("sess-http").is_some());

    // Restore permissions -> DELETE succeeds -> creator-b recreates `rt-http` -> old token MUST be 401.
    std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        sb.http
            .delete(format!("http://{}/rooms/rt-http?confirm=rt-http", sb.addr))
            .bearer_auth("creator-a-tok")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        sb.http
            .post(format!("http://{}/rooms", sb.addr))
            .bearer_auth("creator-b-tok")
            .json(&json!({ "name": "rt-http" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/rt-http/messages?after=0", sb.addr))
            .bearer_auth(&tok_http)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // --- Part 2: MCP room_delete ---
    assert_eq!(
        sb.http
            .post(format!("http://{}/rooms", sb.addr))
            .bearer_auth("creator-a-tok")
            .json(&json!({ "name": "rt-mcp" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    let c2: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("creator-a-tok")
        .json(&json!({ "room": "rt-mcp", "client_name": "sess-mcp-del" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok_mcp = c2["token"].as_str().unwrap().to_owned();

    assert_eq!(
        sb.http
            .patch(format!("http://{}/rooms/rt-mcp", sb.addr))
            .bearer_auth("creator-a-tok")
            .json(&json!({ "archived": true }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    // Inject persist failure -> MCP room_delete must fail (isError: true).
    std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o500)).unwrap();
    let del_mcp_fail: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth("creator-a-tok")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": "room_delete", "arguments": { "name": "rt-mcp", "confirm": "rt-mcp" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_mcp_fail["result"]["isError"], true);

    // Immediate post-failure invariants: room still exists, old token can still read,
    // and session record is still on disk.
    let rooms_after_mcp_fail: Value = sb
        .http
        .get(format!("http://{}/rooms?include_archived=true", sb.addr))
        .bearer_auth("creator-a-tok")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rooms_after_mcp_fail["rooms"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["name"] == "rt-mcp"));
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/rt-mcp/messages?after=0", sb.addr))
            .bearer_auth(&tok_mcp)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );
    let sc_mcp_fail: Value = serde_json::from_str(
        &std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap(),
    )
    .unwrap();
    assert!(sc_mcp_fail["clients"].get("sess-mcp-del").is_some());

    // Restore permissions -> MCP room_delete succeeds -> creator-b recreates `rt-mcp` -> old token MUST be 401.
    std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let del_mcp_ok: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth("creator-a-tok")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "room_delete", "arguments": { "name": "rt-mcp", "confirm": "rt-mcp" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(del_mcp_ok["result"]["isError"], true, "{del_mcp_ok}");

    assert_eq!(
        sb.http
            .post(format!("http://{}/rooms", sb.addr))
            .bearer_auth("creator-b-tok")
            .json(&json!({ "name": "rt-mcp" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/rt-mcp/messages?after=0", sb.addr))
            .bearer_auth(&tok_mcp)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
}

#[tokio::test]
async fn r5_static_rotation_reload_restart_parity() {
    let make_toml = |cursors: &Path, secret: &str| {
        format!(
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
            cursors = cursors.to_string_lossy(),
            ops = verifier(secret),
            admin = verifier(ADMIN_TOKEN),
        )
    };

    // Path A: SIGHUP (reload_auth) rotates `ops` secret -> revokes old session token.
    let dir_a = TempDir::new("r5-2-sighup");
    let cursors_a = dir_a.path.join("room-cursors.json");
    let sb_a = start_sb(&make_toml(&cursors_a, "ops-secret-v1"), Audit::null()).await;
    let c_a: Value = sb_a
        .http
        .post(format!("http://{}/v1/session-clients", sb_a.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-a" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok_a = c_a["token"].as_str().unwrap().to_owned();

    let cfg_a2 = Config::parse(&make_toml(&cursors_a, "ops-secret-v2")).unwrap();
    sb_a.app.reload_auth(cfg_a2.auth, &cfg_a2.pty_attach);
    assert_eq!(
        sb_a.http
            .get(format!("http://{}/room/ops/messages?after=0", sb_a.addr))
            .bearer_auth(&tok_a)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let disk_a: Value = serde_json::from_str(
        &std::fs::read_to_string(dir_a.path.join("session-clients.json")).unwrap(),
    )
    .unwrap();
    assert!(disk_a["clients"].get("sess-a").is_none());

    // Path B: Offline restart rotates `ops` secret -> identical 401 + pruned record.
    let dir_b = TempDir::new("r5-2-restart");
    let cursors_b = dir_b.path.join("room-cursors.json");
    let sb_b = start_sb(&make_toml(&cursors_b, "ops-secret-v1"), Audit::null()).await;
    let c_b: Value = sb_b
        .http
        .post(format!("http://{}/v1/session-clients", sb_b.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "sess-b" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok_b = c_b["token"].as_str().unwrap().to_owned();
    drop(sb_b);

    let sb_b2 = start_sb(&make_toml(&cursors_b, "ops-secret-v2"), Audit::null()).await;
    assert_eq!(
        sb_b2
            .http
            .get(format!("http://{}/room/ops/messages?after=0", sb_b2.addr))
            .bearer_auth(&tok_b)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    let disk_b: Value = serde_json::from_str(
        &std::fs::read_to_string(dir_b.path.join("session-clients.json")).unwrap(),
    )
    .unwrap();
    assert!(disk_b["clients"].get("sess-b").is_none());
}

#[tokio::test]
async fn provision_rooms_allows_mint_and_revoke_without_data_plane_membership() {
    let dir = TempDir::new("prov-rooms-64");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "prov-only"
token_sha256 = {prov:?}
rooms = []
provision_rooms = ["ops"]
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier("ops-secret"),
        dev = verifier("dev-secret"),
        prov = verifier("prov-only-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // 1. Provisioner with provision_rooms=["ops"] and rooms=[] CAN mint for "ops".
    let create_resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-only-token")
        .json(&json!({ "room": "ops", "client_name": "sess-ops" }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status().as_u16(), 201);
    let created: Value = create_resp.json().await.unwrap();
    let sess_token = created["token"].as_str().unwrap().to_owned();

    // 2. Provisioner CANNOT mint for "dev" (not in provision_rooms).
    let denied_resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-only-token")
        .json(&json!({ "room": "dev", "client_name": "sess-dev" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_resp.status().as_u16(), 403);

    // 3. Provisioner CANNOT read/write messages in "ops" (data-plane membership is rooms=[]).
    let mcp_init = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth("prov-only-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_init.status().as_u16(), 404);

    let mcp_send = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth("prov-only-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "room_send", "arguments": { "room": "ops", "body": "nope" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_send.status().as_u16(), 404);

    let rooms_list: Value = sb
        .http
        .get(format!("http://{}/rooms", sb.addr))
        .bearer_auth("prov-only-token")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rooms_list["rooms"].as_array().unwrap().len(), 0);

    assert_eq!(
        sb.http
            .post(format!("http://{}/room/ops/messages", sb.addr))
            .bearer_auth("prov-only-token")
            .json(&json!({ "from": "prov-only", "body": "nope" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
            .bearer_auth("prov-only-token")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // 4. The minted session client CAN post to "ops".
    let sess_send = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&sess_token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "room_send", "arguments": { "room": "ops", "body": "hello" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sess_send.status().as_u16(), 200);

    // 5. Provisioner CAN revoke the session client for "ops".
    let revoke_resp = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-ops", sb.addr))
        .bearer_auth("prov-only-token")
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);

    // 6. Audit logs record scope = "provision_rooms".
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_created"
            && e["principal"] == "prov-only"
            && e["client_name"] == "sess-ops"
            && e["scope"] == "provision_rooms"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "prov-only"
            && e["reason"] == "room_not_allowed"
            && e["scope"] == "provision_rooms"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoked"
            && e["principal"] == "prov-only"
            && e["client_name"] == "sess-ops"
            && e["scope"] == "provision_rooms"
    }));
}

#[tokio::test]
async fn provision_rooms_omitted_preserves_rooms_fallback_and_audits_scope() {
    let dir = TempDir::new("prov-rooms-fallback");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "legacy-prov"
token_sha256 = {prov:?}
rooms = ["ops"]
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier("ops-secret"),
        dev = verifier("dev-secret"),
        prov = verifier("legacy-prov-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    let create_resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("legacy-prov-token")
        .json(&json!({ "room": "ops", "client_name": "sess-legacy" }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_resp.status().as_u16(), 201);

    let denied_resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("legacy-prov-token")
        .json(&json!({ "room": "dev", "client_name": "sess-dev" }))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_resp.status().as_u16(), 403);

    let revoke_resp = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-legacy", sb.addr))
        .bearer_auth("legacy-prov-token")
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_created"
            && e["principal"] == "legacy-prov"
            && e["scope"] == "rooms"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "legacy-prov"
            && e["scope"] == "rooms"
            && e["reason"] == "room_not_allowed"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoked"
            && e["principal"] == "legacy-prov"
            && e["scope"] == "rooms"
    }));
}

#[tokio::test]
async fn provision_rooms_overrides_rooms_for_provisioning_without_affecting_data_plane() {
    let dir = TempDir::new("prov-rooms-override");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[chat_room]]
name = "dev"
secret_sha256 = {dev:?}

[[client]]
name = "split"
token_sha256 = {split:?}
rooms = ["ops"]
provision_rooms = ["dev"]
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier("ops-secret"),
        dev = verifier("dev-secret"),
        split = verifier("split-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // Can mint for "dev" (in provision_rooms), cannot mint for "ops" (only in rooms).
    assert_eq!(
        sb.http
            .post(format!("http://{}/v1/session-clients", sb.addr))
            .bearer_auth("split-token")
            .json(&json!({ "room": "dev", "client_name": "sess-dev" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        201
    );
    assert_eq!(
        sb.http
            .post(format!("http://{}/v1/session-clients", sb.addr))
            .bearer_auth("split-token")
            .json(&json!({ "room": "ops", "client_name": "sess-ops" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        403
    );

    // Data-plane membership is ONLY `rooms` ("ops"), NOT `provision_rooms` ("dev").
    let ops_send: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth("split-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "room_send", "arguments": { "room": "ops", "body": "ok" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ops_send.get("result").is_some() && ops_send["result"]["isError"] != true,
        "expected ops send to succeed: {ops_send}"
    );

    let dev_send: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth("split-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "room_send", "arguments": { "room": "dev", "body": "nope" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        dev_send["result"]["isError"],
        json!(true),
        "expected dev send to fail: {dev_send}"
    );
}

#[tokio::test]
async fn provision_rooms_explicit_empty_denies_create_and_revoke_even_with_rooms() {
    let dir = TempDir::new("prov-rooms-explicit-empty");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "ops-admin"
token_sha256 = {ops_admin:?}
rooms = ["ops"]
provision_session_clients = true

[[client]]
name = "explicit-empty"
token_sha256 = {explicit_empty:?}
rooms = ["ops"]
provision_rooms = []
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier("ops-secret"),
        ops_admin = verifier("ops-admin-token"),
        explicit_empty = verifier("explicit-empty-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // Seed an existing session client in "ops" via `ops-admin`.
    let seed_resp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("ops-admin-token")
        .json(&json!({ "room": "ops", "client_name": "sess-ops-other" }))
        .send()
        .await
        .unwrap();
    assert_eq!(seed_resp.status().as_u16(), 201);
    let seed_body: Value = seed_resp.json().await.unwrap();
    let seed_token = seed_body["token"].as_str().unwrap().to_owned();

    // `explicit-empty` has rooms=["ops"] but provision_rooms=[] -> POST ops is 403.
    let create_denied = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("explicit-empty-token")
        .json(&json!({ "room": "ops", "client_name": "sess-ops-nope" }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_denied.status().as_u16(), 403);

    // `explicit-empty` -> DELETE of `sess-ops-other` is 404 CLIENT_NOT_FOUND, record intact.
    let revoke_denied = sb
        .http
        .delete(format!(
            "http://{}/v1/session-clients/sess-ops-other",
            sb.addr
        ))
        .bearer_auth("explicit-empty-token")
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_denied.status().as_u16(), 404);
    let revoke_body: Value = revoke_denied.json().await.unwrap();
    assert_eq!(revoke_body["code"], "CLIENT_NOT_FOUND");

    // Existing session client remains intact and valid.
    assert_eq!(
        sb.http
            .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
            .bearer_auth(&seed_token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "explicit-empty"
            && e["reason"] == "room_not_allowed"
            && e["scope"] == "provision_rooms"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "explicit-empty"
            && e["client_name"] == "sess-ops-other"
            && e["reason"] == "room_not_allowed"
            && e["scope"] == "provision_rooms"
    }));
}

#[tokio::test]
async fn provision_rooms_explicit_empty_still_allows_runtime_creator_and_denies_non_creator() {
    let dir = TempDir::new("prov-rooms-runtime-creator");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
listen = "127.0.0.1:0"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "creator"
token_sha256 = {creator:?}
rooms = []
provision_rooms = []
manage_rooms = true
provision_session_clients = true

[[client]]
name = "other"
token_sha256 = {other:?}
rooms = []
provision_rooms = []
manage_rooms = true
provision_session_clients = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier("ops-secret"),
        creator = verifier("creator-token"),
        other = verifier("other-token"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // `creator` creates a runtime room `rt-room`.
    let create_room = sb
        .http
        .post(format!("http://{}/rooms", sb.addr))
        .bearer_auth("creator-token")
        .json(&json!({ "name": "rt-room" }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_room.status().as_u16(), 201);

    // `creator` can mint a session client for `rt-room` even with provision_rooms=[].
    let mint_ok = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("creator-token")
        .json(&json!({ "room": "rt-room", "client_name": "sess-rt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mint_ok.status().as_u16(), 201);

    // `other` (same config, non-creator) is denied create (403) and delete (404).
    let mint_denied = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("other-token")
        .json(&json!({ "room": "rt-room", "client_name": "sess-rt-other" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mint_denied.status().as_u16(), 403);

    let revoke_denied = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-rt", sb.addr))
        .bearer_auth("other-token")
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_denied.status().as_u16(), 404);

    // `creator` can revoke `sess-rt` (200).
    let revoke_ok = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-rt", sb.addr))
        .bearer_auth("creator-token")
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_ok.status().as_u16(), 200);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_created"
            && e["principal"] == "creator"
            && e["client_name"] == "sess-rt"
            && e["scope"] == "runtime_creator"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoked"
            && e["principal"] == "creator"
            && e["client_name"] == "sess-rt"
            && e["scope"] == "runtime_creator"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_denied"
            && e["principal"] == "other"
            && e["reason"] == "room_not_allowed"
            && e["scope"] == "provision_rooms"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoke_denied"
            && e["principal"] == "other"
            && e["client_name"] == "sess-rt"
            && e["reason"] == "room_not_allowed"
            && e["scope"] == "provision_rooms"
    }));
}

#[tokio::test]
async fn issue_63_ttl_validation_auth_expiry_and_inflight_enforcement() {
    let dir = TempDir::new("issue63-ttl");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = test_config(&cursors_path);
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // 1. Validation: ttl=0, both ttl+expires_at, past expires_at, invalid session_id.
    let ttl_zero = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "bad-ttl-0", "ttl": 0 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ttl_zero.status().as_u16(), 400);
    assert_eq!(
        ttl_zero.json::<Value>().await.unwrap()["code"],
        "INVALID_TTL"
    );

    let both_ttl_exp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "bad-both",
            "ttl": 60,
            "expires_at": 9_999_999_999u64
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(both_ttl_exp.status().as_u16(), 400);
    assert_eq!(
        both_ttl_exp.json::<Value>().await.unwrap()["code"],
        "INVALID_TTL"
    );

    let past_exp = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "bad-past",
            "expires_at": 1000
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(past_exp.status().as_u16(), 400);
    assert_eq!(
        past_exp.json::<Value>().await.unwrap()["code"],
        "INVALID_EXPIRES_AT"
    );

    let bad_sid = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "bad-sid",
            "session_id": "   "
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sid.status().as_u16(), 400);
    assert_eq!(
        bad_sid.json::<Value>().await.unwrap()["code"],
        "INVALID_SESSION_ID"
    );

    // 2. Provision a short-lived client (ttl = 2s) and open in-flight HTTP long-poll,
    // WebSocket attach, and MCP room_poll before it expires.
    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-ttl",
            "session_id": "oab-sess-ttl-1",
            "ttl": 2
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tok = created["token"].as_str().unwrap().to_owned();
    assert_eq!(created["session_id"], "oab-sess-ttl-1");
    assert!(created["expires_at"].as_u64().is_some());

    // Valid immediately: send a message over HTTP and check MCP room_list.
    let send_ok = sb
        .http
        .post(format!("http://{}/room/ops/messages", sb.addr))
        .bearer_auth(&tok)
        .json(&json!({ "from": "sess-ttl", "body": "hello before expiry" }))
        .send()
        .await
        .unwrap();
    assert_eq!(send_ok.status().as_u16(), 200);
    let sent_id = send_ok.json::<Value>().await.unwrap()["id"]
        .as_u64()
        .unwrap();

    // Connect WebSocket attach before expiry and consume initial hello + backlog.
    let ws_req = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(format!("ws://{}/room/ops/attach?after=0", sb.addr))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Host", sb.addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .body(())
        .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let hello = ws.next().await.unwrap().unwrap();
    assert!(matches!(hello, WsMsg::Text(_)));
    let backlog = ws.next().await.unwrap().unwrap();
    assert!(matches!(backlog, WsMsg::Text(_)));

    // Start an in-flight HTTP long-poll (wait=10) and an MCP room_poll (wait_secs=10).
    let http_poll_client = sb.http.clone();
    let http_poll_url = format!(
        "http://{}/room/ops/messages?after={sent_id}&wait=10",
        sb.addr
    );
    let tok_poll = tok.clone();
    let http_poll = tokio::spawn(async move {
        let resp = http_poll_client
            .get(http_poll_url)
            .bearer_auth(&tok_poll)
            .send()
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap();
        (status, body)
    });

    let mcp_poll_client = sb.http.clone();
    let mcp_poll_url = format!("http://{}/mcp", sb.addr);
    let tok_mcp = tok.clone();
    let mcp_poll = tokio::spawn(async move {
        let resp: Value = mcp_poll_client
            .post(mcp_poll_url)
            .bearer_auth(&tok_mcp)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "room_poll",
                    "arguments": { "room": "ops", "wait_secs": 10 }
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        resp
    });

    // All three in-flight operations must terminate on expiry (~2s, well before 10s).
    let ws_end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(WsMsg::Close(Some(frame)))) => break u16::from(frame.code),
                Some(Ok(_)) => continue,
                other => panic!("unexpected ws frame before close: {other:?}"),
            }
        }
    })
    .await
    .expect("ws should close on expiry");
    assert_eq!(ws_end, 4003);

    let (poll_status, poll_body) = tokio::time::timeout(Duration::from_secs(5), http_poll)
        .await
        .expect("http long-poll should end on expiry")
        .unwrap();
    assert_eq!(poll_status, 401, "http_poll body: {poll_body}");

    let mcp_resp = tokio::time::timeout(Duration::from_secs(5), mcp_poll)
        .await
        .expect("mcp room_poll should end on expiry")
        .unwrap();
    assert_eq!(mcp_resp["result"]["isError"], true);

    // 3. Post-expiry auth checks must all reject.
    assert_eq!(
        sb.http
            .post(format!("http://{}/room/ops/messages", sb.addr))
            .bearer_auth(&tok)
            .json(&json!({ "from": "sess-ttl", "body": "after expiry" }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        sb.http
            .get(format!("http://{}/rooms", sb.addr))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        sb.http
            .post(format!("http://{}/mcp", sb.addr))
            .bearer_auth(&tok)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "room_list", "arguments": {} }
            }))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16(),
        401
    );

    // 4. Expired client name is pruned on next POST and can be re-provisioned.
    let recreated = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-ttl",
            "session_id": "oab-sess-ttl-2",
            "ttl": 60
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(recreated.status().as_u16(), 201);

    // T4: Verify `session_client_expired` audit event includes `session_id`.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_expired"
            && e["client_name"] == "sess-ttl"
            && e["room"] == "ops"
            && e["session_id"] == "oab-sess-ttl-1"
    }));
}

#[tokio::test]
async fn issue_63_audit_session_id_and_creation_rate_limiting() {
    let dir = TempDir::new("issue63-audit-rl");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = test_config(&cursors_path);
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    // Configure a tight rate limit (2 creations per 1100ms) for testing.
    sb.app
        .set_session_create_rate_limit(2, Duration::from_millis(1100));

    // 1st and 2nd creations by `admin` succeed and carry `session_id`.
    let r1 = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-rl-1",
            "session_id": "sid-rl-1",
            "ttl": 60
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 201);

    let r2 = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-rl-2",
            "session_id": "sid-rl-2",
            "ttl": 60
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 201);

    // 3rd creation by `admin` hits 429 RATE_LIMITED with Retry-After.
    let r3 = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-rl-3",
            "session_id": "sid-rl-3"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status().as_u16(), 429);
    let retry_after: u64 = r3
        .headers()
        .get("retry-after")
        .expect("Retry-After header")
        .to_str()
        .unwrap()
        .parse()
        .expect("numeric Retry-After");
    // F5: 1100ms window with <100ms elapsed -> remaining > 1000ms -> ceiling is 2.
    assert_eq!(retry_after, 2);
    let r3_body: Value = r3.json().await.unwrap();
    assert_eq!(r3_body["code"], "RATE_LIMITED");

    // Another provisioning principal (`ops-admin`) is NOT rate-limited.
    let other = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(OPS_ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-rl-other",
            "session_id": "sid-rl-other"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(other.status().as_u16(), 201);

    // After the window elapses, `admin` can create again.
    tokio::time::sleep(Duration::from_millis(1150)).await;
    let r4 = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-rl-4",
            "session_id": "sid-rl-4"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status().as_u16(), 201);

    // Revoke sess-rl-1 and verify audit log records `session_id` on create,
    // rate-limit, and revoke events.
    let del = sb
        .http
        .delete(format!("http://{}/v1/session-clients/sess-rl-1", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 200);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert!(events.iter().any(|e| {
        e["event"] == "session_client_created"
            && e["client_name"] == "sess-rl-1"
            && e["room"] == "ops"
            && e["session_id"] == "sid-rl-1"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_create_rate_limited"
            && e["client_name"] == "sess-rl-3"
            && e["room"] == "ops"
            && e["session_id"] == "sid-rl-3"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_revoked"
            && e["client_name"] == "sess-rl-1"
            && e["room"] == "ops"
            && e["session_id"] == "sid-rl-1"
    }));
}

#[tokio::test]
async fn issue_63_far_future_expiry_never_panics() {
    let dir = TempDir::new("issue63-far-future");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml = test_config(&cursors_path);
    let sb = start_sb(&toml, Audit::null()).await;

    // Huge ttl that overflows u64::MAX is rejected cleanly with 400 INVALID_TTL.
    let overflow_ttl = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-overflow",
            "ttl": u64::MAX - 10
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(overflow_ttl.status().as_u16(), 400);
    assert_eq!(
        overflow_ttl.json::<Value>().await.unwrap()["code"],
        "INVALID_TTL"
    );

    // Huge valid ttl (u64::MAX / 2) succeeds without panic.
    let huge_ttl = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-huge-ttl",
            "ttl": u64::MAX / 2
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(huge_ttl.status().as_u16(), 201);

    // expires_at = u64::MAX succeeds and works across HTTP long-poll, WS attach, and MCP room_poll.
    let max_exp: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": "ops",
            "client_name": "sess-max-exp",
            "session_id": "sid-max-exp",
            "expires_at": u64::MAX
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(max_exp["expires_at"], u64::MAX);
    let tok = max_exp["token"].as_str().unwrap().to_owned();

    // 1. HTTP long-poll (wait=1) completes cleanly with 200.
    let poll = sb
        .http
        .get(format!(
            "http://{}/room/ops/messages?after=0&wait=1",
            sb.addr
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(poll.status().as_u16(), 200);

    // 2. WebSocket attach connects, receives hello, and closes cleanly.
    let ws_req = tokio_tungstenite::tungstenite::http::Request::builder()
        .uri(format!("ws://{}/room/ops/attach?after=0", sb.addr))
        .header("Authorization", format!("Bearer {tok}"))
        .header("Host", sb.addr.to_string())
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header(
            "Sec-WebSocket-Key",
            tokio_tungstenite::tungstenite::handshake::client::generate_key(),
        )
        .body(())
        .unwrap();
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_req).await.unwrap();
    let hello = ws.next().await.unwrap().unwrap();
    assert!(matches!(hello, WsMsg::Text(_)));
    let _ = ws.close(None).await;

    // 3. MCP room_poll (wait_secs=1) completes cleanly without panic.
    let mcp_resp: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&tok)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "room_poll",
                "arguments": { "room": "ops", "wait_secs": 1 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mcp_resp["result"]["isError"], false);
}

#[tokio::test]
async fn issue_63_rate_limited_audit_input_is_bounded() {
    let dir = TempDir::new("issue63-rl-audit");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = test_config(&cursors_path);
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    sb.app
        .set_session_create_rate_limit(2, Duration::from_secs(10));

    // 1st attempt: valid creation (201).
    let ok1 = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "rl-ok-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok1.status().as_u16(), 201);

    // 2nd attempt: invalid client_name (400) — still consumes quota.
    let bad2 = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({ "room": "ops", "client_name": "bad name!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad2.status().as_u16(), 400);

    // 3rd attempt: oversized + control-containing client_name & session_id.
    // Must return 429 (429-before-400 precedence) and never write raw invalid strings to audit.
    let evil_name = format!("bad\n\x00{}", "a".repeat(300));
    let evil_sid = format!("sid\r\x07{}", "b".repeat(300));
    let evil_room = format!("ops\n\x00{}", "c".repeat(200));
    let rl3 = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth(ADMIN_TOKEN)
        .json(&json!({
            "room": evil_room,
            "client_name": evil_name,
            "session_id": evil_sid
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rl3.status().as_u16(), 429);
    assert_eq!(rl3.json::<Value>().await.unwrap()["code"], "RATE_LIMITED");

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit_text.contains(&"a".repeat(300)));
    assert!(!audit_text.contains(&"b".repeat(300)));
    assert!(!audit_text.contains(&"c".repeat(200)));
    let events: Vec<Value> = audit_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit JSON line"))
        .collect();
    let rl_event = events
        .iter()
        .find(|e| e["event"] == "session_client_create_rate_limited")
        .expect("rate_limited audit event");
    assert_eq!(rl_event["client_name"], Value::Null);
    assert_eq!(rl_event["session_id"], Value::Null);
    assert_eq!(rl_event["room"].as_str().unwrap().chars().count(), 64);
}

#[tokio::test]
async fn session_client_inherits_parent_audit_args_across_reload() {
    let dir = TempDir::new("inherit-audit-args");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "ops"
secret_sha256 = {ops:?}

[[client]]
name = "muse-parent"
token_sha256 = {muse_parent:?}
rooms = ["ops"]
provision_session_clients = true
audit_args = false

[[client]]
name = "verbose-parent"
token_sha256 = {verbose_parent:?}
rooms = ["ops"]
provision_session_clients = true
audit_args = true
"#,
        cursors = cursors_path.to_string_lossy(),
        ops = verifier(OPS_ROOM_SECRET),
        muse_parent = verifier("muse-parent-tok"),
        verbose_parent = verifier("verbose-parent-tok"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    let resp_false = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("muse-parent-tok")
        .json(&json!({ "room": "ops", "client_name": "muse-sess-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_false.status().as_u16(), 201);

    let resp_true = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("verbose-parent-tok")
        .json(&json!({ "room": "ops", "client_name": "verbose-sess-1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_true.status().as_u16(), 201);

    // Trigger SIGHUP-equivalent reload_auth and verify the session clients still authenticate
    // and retain their inherited audit_args in the persisted store / rebuilt Client objects.
    let cfg_path = dir.path.join("reload.toml");
    std::fs::write(&cfg_path, &toml).unwrap();
    let fresh = openab_sb::config::Config::load(&cfg_path).unwrap();
    sb.app.reload_auth(fresh.auth, &fresh.pty_attach);

    let tok_false = resp_false.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let tok_true = resp_true.json::<Value>().await.unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    for tok in [&tok_false, &tok_true] {
        let history = sb
            .http
            .get(format!("http://{}/room/ops/messages?after=0", sb.addr))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        assert_eq!(history.status().as_u16(), 200);
    }

    // Re-open persisted session-clients store from disk and verify audit_args survived
    // both on the record and on the reconstructed Client principal.
    let sc_path = dir.path.join("session-clients.json");
    let reopened = openab_sb::session_clients::SessionClientStore::open(Some(&sc_path)).unwrap();
    assert_eq!(reopened.get("muse-sess-1").unwrap().audit_args, Some(false));
    assert_eq!(
        reopened.get("verbose-sess-1").unwrap().audit_args,
        Some(true)
    );
    let clients = reopened.clients();
    let muse_client = clients
        .iter()
        .find(|c| c.principal.name == "muse-sess-1")
        .expect("muse-sess-1 client");
    assert_eq!(muse_client.principal.audit_args, Some(false));
    let verbose_client = clients
        .iter()
        .find(|c| c.principal.name == "verbose-sess-1")
        .expect("verbose-sess-1 client");
    assert_eq!(verbose_client.principal.audit_args, Some(true));
}

async fn mcp_call(
    http: &reqwest::Client,
    addr: SocketAddr,
    token: &str,
    id: u64,
    tool: &str,
    arguments: Value,
) -> Value {
    http.post(format!("http://{addr}/mcp"))
        .bearer_auth(token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn session_client_patch_switches_room_default_revokes_old_and_audits() {
    let dir = TempDir::new("patch-switch-room");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "room-a"
secret_sha256 = {room_a:?}

[[chat_room]]
name = "room-b"
secret_sha256 = {room_b:?}

[[client]]
name = "prov"
token_sha256 = {prov:?}
rooms = ["room-a", "room-b"]
provision_session_clients = true

[[client]]
name = "peer"
token_sha256 = {peer:?}
rooms = ["room-a", "room-b"]
"#,
        cursors = cursors_path.to_string_lossy(),
        room_a = verifier("room-a-secret"),
        room_b = verifier("room-b-secret"),
        prov = verifier("prov-tok"),
        peer = verifier("peer-tok"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-tok")
        .json(&json!({
            "room": "room-a",
            "client_name": "sess-switch-1",
            "session_id": "sid-switch-1",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_tok = created["token"].as_str().unwrap().to_owned();

    // Send without explicit `room` -> lands in room-a.
    let send_a = mcp_call(
        &sb.http,
        sb.addr,
        &session_tok,
        1,
        "room_send",
        json!({ "body": "hello room-a" }),
    )
    .await;
    assert_eq!(send_a["result"]["isError"], false, "{send_a}");
    assert_eq!(send_a["result"]["structuredContent"]["room"], "room-a");

    // Switch session client from room-a to room-b.
    let patch_resp = sb
        .http
        .patch(format!(
            "http://{}/v1/session-clients/sess-switch-1",
            sb.addr
        ))
        .bearer_auth("prov-tok")
        .json(&json!({ "room": "room-b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_resp.status().as_u16(), 200);
    let patch_body: Value = patch_resp.json().await.unwrap();
    assert_eq!(patch_body["client_name"], "sess-switch-1");
    assert_eq!(patch_body["old_room"], "room-a");
    assert_eq!(patch_body["room"], "room-b");
    assert_eq!(patch_body["session_id"], "sid-switch-1");

    // tools/list reflects new room and documents optional current-room default.
    let tools_resp: Value = sb
        .http
        .post(format!("http://{}/mcp", sb.addr))
        .bearer_auth(&session_tok)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    let send_tool = tools.iter().find(|t| t["name"] == "room_send").unwrap();
    assert!(send_tool["description"]
        .as_str()
        .unwrap()
        .contains("current room"));
    assert!(send_tool["description"]
        .as_str()
        .unwrap()
        .contains("room-b"));
    assert_eq!(send_tool["inputSchema"]["required"], json!(["body"]));
    let poll_tool = tools.iter().find(|t| t["name"] == "room_poll").unwrap();
    assert!(poll_tool["description"]
        .as_str()
        .unwrap()
        .contains("returns a denial error for the previous room"));
    assert_eq!(poll_tool["inputSchema"]["required"], json!([]));

    // Next room_send without explicit `room` lands in room-b with the same token.
    let send_b = mcp_call(
        &sb.http,
        sb.addr,
        &session_tok,
        3,
        "room_send",
        json!({ "body": "hello room-b" }),
    )
    .await;
    assert_eq!(send_b["result"]["isError"], false, "{send_b}");
    assert_eq!(send_b["result"]["structuredContent"]["room"], "room-b");

    // Peer posts to room-b; session client's room_fetch without `room` reads from room-b.
    let peer_send = mcp_call(
        &sb.http,
        sb.addr,
        "peer-tok",
        4,
        "room_send",
        json!({ "room": "room-b", "body": "ping-b" }),
    )
    .await;
    assert_eq!(peer_send["result"]["isError"], false, "{peer_send}");

    let fetch_b = mcp_call(&sb.http, sb.addr, &session_tok, 5, "room_fetch", json!({})).await;
    assert_eq!(fetch_b["result"]["isError"], false, "{fetch_b}");
    assert_eq!(fetch_b["result"]["structuredContent"]["room"], "room-b");
    let msgs = fetch_b["result"]["structuredContent"]["messages"]
        .as_array()
        .unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0]["body"], "ping-b");

    // Explicit calls naming the old room are rejected immediately.
    let send_old = mcp_call(
        &sb.http,
        sb.addr,
        &session_tok,
        6,
        "room_send",
        json!({ "room": "room-a", "body": "should fail" }),
    )
    .await;
    assert_eq!(send_old["result"]["isError"], true, "{send_old}");

    let fetch_old = mcp_call(
        &sb.http,
        sb.addr,
        &session_tok,
        7,
        "room_fetch",
        json!({ "room": "room-a" }),
    )
    .await;
    assert_eq!(fetch_old["result"]["isError"], true, "{fetch_old}");

    // Persisted session-clients.json reflects room-b.
    let sc_path = dir.path.join("session-clients.json");
    let reopened = openab_sb::session_clients::SessionClientStore::open(Some(&sc_path)).unwrap();
    assert_eq!(reopened.get("sess-switch-1").unwrap().room, "room-b");

    // Audit log records the scope change with principal, client, old_room, and new_room.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let changed = events
        .iter()
        .find(|e| e["event"] == "session_client_room_changed")
        .expect("session_client_room_changed audit event");
    assert_eq!(changed["principal"], "prov");
    assert_eq!(changed["client_name"], "sess-switch-1");
    assert_eq!(changed["old_room"], "room-a");
    assert_eq!(changed["new_room"], "room-b");
    assert_eq!(changed["scope"], "rooms");
    assert_eq!(changed["session_id"], "sid-switch-1");
}

#[tokio::test]
async fn session_client_patch_error_cases_leave_grant_unchanged() {
    let dir = TempDir::new("patch-errors");
    let cursors_path = dir.path.join("room-cursors.json");
    let audit_path = dir.path.join("audit.jsonl");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "room-a"
secret_sha256 = {room_a:?}

[[chat_room]]
name = "room-b"
secret_sha256 = {room_b:?}

[[chat_room]]
name = "room-c"
secret_sha256 = {room_c:?}

[[client]]
name = "prov-a"
token_sha256 = {prov_a:?}
rooms = ["room-a"]
provision_session_clients = true

[[client]]
name = "prov-b"
token_sha256 = {prov_b:?}
rooms = ["room-b"]
provision_session_clients = true

[[client]]
name = "static-peer"
token_sha256 = {static_peer:?}
rooms = ["room-a"]
"#,
        cursors = cursors_path.to_string_lossy(),
        room_a = verifier("room-a-secret"),
        room_b = verifier("room-b-secret"),
        room_c = verifier("room-c-secret"),
        prov_a = verifier("prov-a-tok"),
        prov_b = verifier("prov-b-tok"),
        static_peer = verifier("static-peer-tok"),
    );
    let audit = Audit::open(Some(&audit_path), true).unwrap();
    let sb = start_sb(&toml, audit).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-a-tok")
        .json(&json!({ "room": "room-a", "client_name": "sess-a" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_tok = created["token"].as_str().unwrap().to_owned();

    // 1. Missing client -> 404 CLIENT_NOT_FOUND
    let missing_client = sb
        .http
        .patch(format!(
            "http://{}/v1/session-clients/no-such-client",
            sb.addr
        ))
        .bearer_auth("prov-a-tok")
        .json(&json!({ "room": "room-a" }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_client.status().as_u16(), 404);
    let missing_client_body: Value = missing_client.json().await.unwrap();
    assert_eq!(missing_client_body["code"], "CLIENT_NOT_FOUND");
    assert!(missing_client_body["error"]
        .as_str()
        .unwrap()
        .contains("no-such-client"));

    // 2. Nonexistent target room -> 404 ROOM_NOT_FOUND (distinct from CLIENT_NOT_FOUND)
    let missing_room = sb
        .http
        .patch(format!("http://{}/v1/session-clients/sess-a", sb.addr))
        .bearer_auth("prov-a-tok")
        .json(&json!({ "room": "missing-room" }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_room.status().as_u16(), 404);
    let missing_room_body: Value = missing_room.json().await.unwrap();
    assert_eq!(missing_room_body["code"], "ROOM_NOT_FOUND");
    assert!(missing_room_body["error"]
        .as_str()
        .unwrap()
        .contains("missing-room"));

    // 3. Unauthorized target room (outside caller's provision scope) -> 403 FORBIDDEN
    let forbidden_room = sb
        .http
        .patch(format!("http://{}/v1/session-clients/sess-a", sb.addr))
        .bearer_auth("prov-a-tok")
        .json(&json!({ "room": "room-c" }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_room.status().as_u16(), 403);
    let forbidden_room_body: Value = forbidden_room.json().await.unwrap();
    assert_eq!(forbidden_room_body["code"], "FORBIDDEN");
    assert!(forbidden_room_body["error"]
        .as_str()
        .unwrap()
        .contains("room-c"));

    // 4. Client outside caller's provision scope -> 404 CLIENT_NOT_FOUND
    let wrong_owner = sb
        .http
        .patch(format!("http://{}/v1/session-clients/sess-a", sb.addr))
        .bearer_auth("prov-b-tok")
        .json(&json!({ "room": "room-b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_owner.status().as_u16(), 404);
    let wrong_owner_body: Value = wrong_owner.json().await.unwrap();
    assert_eq!(wrong_owner_body["code"], "CLIENT_NOT_FOUND");
    assert!(wrong_owner_body["error"]
        .as_str()
        .unwrap()
        .contains("sess-a"));

    // 5. Static config client -> 403 FORBIDDEN
    let static_resp = sb
        .http
        .patch(format!("http://{}/v1/session-clients/static-peer", sb.addr))
        .bearer_auth("prov-a-tok")
        .json(&json!({ "room": "room-a" }))
        .send()
        .await
        .unwrap();
    assert_eq!(static_resp.status().as_u16(), 403);
    let static_body: Value = static_resp.json().await.unwrap();
    assert_eq!(static_body["code"], "FORBIDDEN");
    assert!(static_body["error"]
        .as_str()
        .unwrap()
        .contains("static config client"));

    // Grant must remain unchanged on room-a, both live and on disk.
    let still_a = mcp_call(
        &sb.http,
        sb.addr,
        &session_tok,
        10,
        "room_send",
        json!({ "body": "still in room-a" }),
    )
    .await;
    assert_eq!(still_a["result"]["isError"], false, "{still_a}");
    assert_eq!(still_a["result"]["structuredContent"]["room"], "room-a");

    let sc_path = dir.path.join("session-clients.json");
    let reopened = openab_sb::session_clients::SessionClientStore::open(Some(&sc_path)).unwrap();
    assert_eq!(reopened.get("sess-a").unwrap().room, "room-a");

    // Failed PATCH calls must never emit `session_client_room_changed`, and both
    // missing and cross-scope 404 paths emit `session_client_update_denied`.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        !events
            .iter()
            .any(|e| e["event"] == "session_client_room_changed"),
        "unexpected room_changed audit event on failed PATCHes: {events:?}"
    );
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_update_denied"
            && e["client_name"] == "no-such-client"
            && e["reason"] == "client_not_found"
    }));
    assert!(events.iter().any(|e| {
        e["event"] == "session_client_update_denied"
            && e["client_name"] == "sess-a"
            && e["reason"] == "room_not_allowed"
    }));
}

#[tokio::test]
async fn session_client_patch_terminates_inflight_room_poll_cleanly() {
    let dir = TempDir::new("patch-inflight-poll");
    let cursors_path = dir.path.join("room-cursors.json");
    let toml = format!(
        r#"
room_cursors_path = {cursors:?}

[[chat_room]]
name = "room-a"
secret_sha256 = {room_a:?}

[[chat_room]]
name = "room-b"
secret_sha256 = {room_b:?}

[[client]]
name = "prov"
token_sha256 = {prov:?}
rooms = ["room-a", "room-b"]
provision_session_clients = true

[[client]]
name = "peer"
token_sha256 = {peer:?}
rooms = ["room-b"]
"#,
        cursors = cursors_path.to_string_lossy(),
        room_a = verifier("room-a-secret"),
        room_b = verifier("room-b-secret"),
        prov = verifier("prov-tok"),
        peer = verifier("peer-tok"),
    );
    let sb = start_sb(&toml, Audit::null()).await;

    let created: Value = sb
        .http
        .post(format!("http://{}/v1/session-clients", sb.addr))
        .bearer_auth("prov-tok")
        .json(&json!({ "room": "room-a", "client_name": "sess-poll" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_tok = created["token"].as_str().unwrap().to_owned();

    let http = sb.http.clone();
    let addr = sb.addr;
    let tok_for_poll = session_tok.clone();
    let poll_task = tokio::spawn(async move {
        mcp_call(
            &http,
            addr,
            &tok_for_poll,
            1,
            "room_poll",
            json!({ "room": "room-a", "wait_secs": 30 }),
        )
        .await
    });

    // Wait deterministically until `room_poll` is parked on room-a.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if sb.app.parked_waiters() >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(sb.app.parked_waiters(), 1);

    let patch_resp = sb
        .http
        .patch(format!("http://{}/v1/session-clients/sess-poll", sb.addr))
        .bearer_auth("prov-tok")
        .json(&json!({ "room": "room-b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_resp.status().as_u16(), 200);

    let poll_result = tokio::time::timeout(Duration::from_secs(5), poll_task)
        .await
        .expect("in-flight room_poll must terminate promptly on room switch")
        .expect("poll task must not panic");
    assert_eq!(poll_result["result"]["isError"], true, "{poll_result}");
    let text = poll_result["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        text.contains("not a member of room `room-a`"),
        "unexpected poll error text: {text}"
    );

    // Subsequent room_poll without explicit `room` now polls room-b.
    let _ = mcp_call(
        &sb.http,
        sb.addr,
        "peer-tok",
        2,
        "room_send",
        json!({ "room": "room-b", "body": "after-switch" }),
    )
    .await;
    let poll_b = mcp_call(
        &sb.http,
        sb.addr,
        &session_tok,
        3,
        "room_poll",
        json!({ "wait_secs": 2 }),
    )
    .await;
    assert_eq!(poll_b["result"]["isError"], false, "{poll_b}");
    assert_eq!(poll_b["result"]["structuredContent"]["room"], "room-b");
    assert_eq!(
        poll_b["result"]["structuredContent"]["messages"][0]["body"],
        "after-switch"
    );
}
