//! Integration tests for session-scoped room client provisioning (#50).

use openab_sb::audit::Audit;
use openab_sb::auth::Verifier;
use openab_sb::config::Config;
use openab_sb::App;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::oneshot;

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
manage_rooms = true

[[client]]
name = "ops-admin"
token_sha256 = {ops_admin:?}
rooms = ["ops"]
manage_rooms = true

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

    // Invalid client_name -> 400; missing room -> 404; static client collision -> 409.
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
    assert_eq!(missing_room.status().as_u16(), 404);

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

    // Verify plaintext token is NOT in session-clients.json on disk.
    let sc_disk = std::fs::read_to_string(dir.path.join("session-clients.json")).unwrap();
    assert!(!sc_disk.contains(&session_token));
    assert!(sc_disk.contains("sha256:"));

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

    // Audit log must contain create & revoke events, and NEVER the plaintext token.
    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    assert!(!audit_text.contains(&session_token));
    assert!(audit_text.contains("session_client_created"));
    assert!(audit_text.contains("session_client_revoked"));
}
