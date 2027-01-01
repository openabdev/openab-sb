use openab_sb::audit::Audit;
use openab_sb::auth::Verifier;
use openab_sb::config::Config;
use openab_sb::App;
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::net::TcpListener;

fn write_temp_creds(tag: &str, access_key_id: &str, secret_access_key: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "openab-sb-test-r2-{tag}-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    std::fs::write(
        &path,
        json!({
            "access_key_id": access_key_id,
            "secret_access_key": secret_access_key,
        })
        .to_string(),
    )
    .unwrap();
    path
}

async fn start_server(app: App) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.router()
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (format!("http://{addr}"), handle)
}

async fn post_mcp(url: &str, token: &str, body: Value) -> (u16, Value) {
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{url}/mcp"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let val: Value = resp.json().await.unwrap();
    (status, val)
}

#[test]
fn config_validates_r2_transfer_and_prefixes() {
    let tok = Verifier::of_secret("alice-tok").render();
    let ok_cfg = format!(
        r#"
[r2_transfer]
account_id = "0123456789abcdef0123456789abcdef"
bucket = "muse-transfer"
credentials_file = "/tmp/nonexistent-r2.json"

[[client]]
name = "alice"
token_sha256 = "{tok}"
r2_prefixes = ["inbox/alice/"]
"#
    );
    let parsed = Config::parse(&ok_cfg).unwrap();
    assert!(parsed.r2_transfer.is_some());
    assert!(parsed.auth.clients[0].resolve(None).is_some());

    // max_ttl_secs > 900 rejected at config load time.
    let bad_ttl = ok_cfg.replace(
        "bucket = \"muse-transfer\"",
        "bucket = \"muse-transfer\"\nmax_ttl_secs = 901",
    );
    assert!(Config::parse(&bad_ttl).is_err());

    // Invalid prefix rejected.
    let bad_prefix = ok_cfg.replace("inbox/alice/", "inbox/../alice/");
    assert!(Config::parse(&bad_prefix).is_err());

    // r2_prefixes without [r2_transfer] rejected.
    let missing_section = format!(
        r#"
[[client]]
name = "alice"
token_sha256 = "{tok}"
r2_prefixes = ["inbox/alice/"]
"#
    );
    assert!(Config::parse(&missing_section).is_err());
}

#[tokio::test]
async fn r2_presign_put_three_path_visibility_call_audit_and_sighup_revoke() {
    let creds_path = write_temp_creds("e2e", "ACCESSKEYID4321", "SECRETKEYVALUE9876");
    let room_secret = "room-secret-r2";
    let auth_tok = "auth-tok-r2";
    let unauth_tok = "unauth-tok-r2";
    let manager_tok = "manager-tok-r2";

    let toml_cfg = |alice_prefixes: &str| {
        format!(
            r#"
[r2_transfer]
account_id = "0123456789abcdef0123456789abcdef"
bucket = "muse-transfer"
credentials_file = "{creds}"
default_ttl_secs = 300
max_ttl_secs = 900
max_content_length_bytes = 1048576

[[chat_room]]
name = "ops"
secret_sha256 = "{room}"

[[client]]
name = "alice"
token_sha256 = "{alice}"
rooms = ["ops"]
r2_prefixes = [{alice_prefixes}]

[[client]]
name = "bob"
token_sha256 = "{bob}"
rooms = ["ops"]

[[client]]
name = "mgr"
token_sha256 = "{mgr}"
rooms = ["ops"]
provision_session_clients = true
"#,
            creds = creds_path.display(),
            room = Verifier::of_secret(room_secret).render(),
            alice = Verifier::of_secret(auth_tok).render(),
            bob = Verifier::of_secret(unauth_tok).render(),
            mgr = Verifier::of_secret(manager_tok).render(),
        )
    };

    let cfg = Config::parse(&toml_cfg("\"inbox/alice/\"")).unwrap();
    let audit_file =
        std::env::temp_dir().join(format!("openab-sb-r2-audit-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_file);
    let audit = Audit::open(Some(&audit_file), true).unwrap();
    let app = App::open(&cfg, audit).unwrap();
    let (base, handle) = start_server(app.clone()).await;

    // Provision a session-scoped client.
    let http = reqwest::Client::new();
    let sess_resp: Value = http
        .post(format!("{base}/v1/session-clients"))
        .bearer_auth(manager_tok)
        .json(&json!({ "room": "ops", "client_name": "worker", "ttl": 300 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sess_tok = sess_resp["token"].as_str().unwrap().to_owned();

    // 1. tools/list 3 paths: authorized / unauthorized / session.
    let tool_names = |v: &Value| -> Vec<String> {
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    };

    let (st, list_auth) = post_mcp(
        &base,
        auth_tok,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(tool_names(&list_auth).contains(&"r2_presign_put".to_owned()));

    let (st, list_unauth) = post_mcp(
        &base,
        unauth_tok,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!tool_names(&list_unauth).contains(&"r2_presign_put".to_owned()));

    let (st, list_sess) = post_mcp(
        &base,
        &sess_tok,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    )
    .await;
    assert_eq!(st, 200);
    assert!(!tool_names(&list_sess).contains(&"r2_presign_put".to_owned()));

    // 2. Authorized tools/call succeeds with server-generated key and signed content-length.
    let (st, call_ok) = post_mcp(
        &base,
        auth_tok,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "r2_presign_put",
                "arguments": {
                    "prefix": "inbox/alice/",
                    "filename": "note.txt",
                    "content_length": 42,
                    "content_type": "text/plain",
                    "ttl_secs": 120
                }
            }
        }),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(call_ok["result"]["isError"], false);
    let sc = &call_ok["result"]["structuredContent"];
    assert_eq!(sc["method"], "PUT");
    assert_eq!(sc["bucket"], "muse-transfer");
    assert_eq!(sc["content_length"], 42);
    let key = sc["key"].as_str().unwrap();
    let rest = key.strip_prefix("inbox/alice/").unwrap();
    let parts: Vec<&str> = rest.split('/').collect();
    assert_eq!(parts.len(), 2, "expected <random-dir>/<filename>");
    assert_eq!(parts[0].len(), 32, "expected 128-bit hex directory segment");
    assert!(parts[0]
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(parts[1], "note.txt");
    let signed_url = sc["url"].as_str().unwrap();
    assert!(signed_url.contains(&format!("/muse-transfer/{key}?")));
    assert!(signed_url.contains("X-Amz-Signature="));
    assert!(signed_url.contains("X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost"));

    // Repeat call with identical prefix + filename produces a distinct key.
    let (st2, call_ok2) = post_mcp(
        &base,
        auth_tok,
        json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "r2_presign_put",
                "arguments": {
                    "prefix": "inbox/alice/",
                    "filename": "note.txt",
                    "content_length": 42,
                    "content_type": "text/plain",
                    "ttl_secs": 120
                }
            }
        }),
    )
    .await;
    assert_eq!(st2, 200);
    assert_eq!(call_ok2["result"]["isError"], false);
    let key2 = call_ok2["result"]["structuredContent"]["key"]
        .as_str()
        .unwrap();
    assert_ne!(key, key2);
    assert!(key2.starts_with("inbox/alice/") && key2.ends_with("/note.txt"));

    // 3. Unauthorized and session callers are refused in tools/call.
    let (_, call_unauth) = post_mcp(
        &base,
        unauth_tok,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "r2_presign_put",
                "arguments": { "prefix": "inbox/alice/", "content_length": 10 }
            }
        }),
    )
    .await;
    assert_eq!(call_unauth["result"]["isError"], true);
    assert_eq!(
        call_unauth["result"]["structuredContent"]["error"],
        "no_r2_prefixes"
    );
    assert!(call_unauth["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with("r2_presign_put refused: no_r2_prefixes"));

    let (_, call_sess) = post_mcp(
        &base,
        &sess_tok,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "r2_presign_put",
                "arguments": { "prefix": "inbox/alice/", "content_length": 10 }
            }
        }),
    )
    .await;
    assert_eq!(call_sess["result"]["isError"], true);
    assert_eq!(
        call_sess["result"]["structuredContent"]["error"],
        "session_client_forbidden"
    );
    assert!(call_sess["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with("r2_presign_put refused: session_client_forbidden"));

    // 4. Missing content_length and TTL > 900 are refused.
    let (_, call_no_len) = post_mcp(
        &base,
        auth_tok,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "r2_presign_put",
                "arguments": { "prefix": "inbox/alice/" }
            }
        }),
    )
    .await;
    assert_eq!(call_no_len["result"]["isError"], true);
    assert_eq!(
        call_no_len["result"]["structuredContent"]["error"],
        "missing_content_length"
    );
    assert!(call_no_len["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with("r2_presign_put refused: missing_content_length"));

    let (_, call_ttl_over) = post_mcp(
        &base,
        auth_tok,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "r2_presign_put",
                "arguments": { "prefix": "inbox/alice/", "content_length": 10, "ttl_secs": 901 }
            }
        }),
    )
    .await;
    assert_eq!(call_ttl_over["result"]["isError"], true);
    assert_eq!(
        call_ttl_over["result"]["structuredContent"]["error"],
        "invalid_ttl_secs"
    );
    assert!(call_ttl_over["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .starts_with("r2_presign_put refused: invalid_ttl_secs"));

    // 5. SIGHUP reload immediately revokes removed r2_prefixes and logs fingerprint change.
    std::fs::write(
        &creds_path,
        json!({
            "access_key_id": "ROTATEDKEY5555",
            "secret_access_key": "ROTATEDSECRET6666",
        })
        .to_string(),
    )
    .unwrap();
    let fresh = Config::parse(&toml_cfg("")).unwrap();
    app.reload_auth(fresh.auth, &fresh.pty_attach);
    app.reload_r2(fresh.r2_transfer.as_ref());

    let (_, list_after_revoke) = post_mcp(
        &base,
        auth_tok,
        json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" }),
    )
    .await;
    assert!(!tool_names(&list_after_revoke).contains(&"r2_presign_put".to_owned()));

    let (_, call_after_revoke) = post_mcp(
        &base,
        auth_tok,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "r2_presign_put",
                "arguments": { "prefix": "inbox/alice/", "content_length": 10 }
            }
        }),
    )
    .await;
    assert_eq!(call_after_revoke["result"]["isError"], true);

    // 6. Verify audit trail: records metadata + fingerprint, ZERO secrets or signatures.
    let raw_audit = std::fs::read_to_string(&audit_file).unwrap();
    assert!(!raw_audit.contains("SECRETKEYVALUE9876"));
    assert!(!raw_audit.contains("ACCESSKEYID4321"));
    assert!(!raw_audit.contains("ROTATEDSECRET6666"));
    assert!(!raw_audit.contains("ROTATEDKEY5555"));
    assert!(!raw_audit.contains("X-Amz-Signature"));
    assert!(!raw_audit.contains("r2.cloudflarestorage.com"));

    let events: Vec<Value> = raw_audit
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let ok_ev = events.iter().find(|e| e["event"] == "r2_presign").unwrap();
    assert_eq!(ok_ev["principal"], "alice");
    assert_eq!(ok_ev["bucket"], "muse-transfer");
    assert_eq!(ok_ev["content_length"], 42);
    assert_eq!(ok_ev["key_fingerprint"], "4321");
    assert!(ok_ev["peer"].is_string());
    assert!(ok_ev["request_id"].is_string());
    assert!(ok_ev["expires_at"].is_string());

    let reload_ev = events
        .iter()
        .find(|e| e["event"] == "r2_credentials_reloaded")
        .unwrap();
    assert_eq!(reload_ev["previous_fingerprint"], "4321");
    assert_eq!(reload_ev["fingerprint"], "5555");
    assert_eq!(reload_ev["changed"], true);

    assert!(events.iter().any(|e| e["event"] == "r2_presign_denied"));

    // 7. Verify record_reload_failed emits config_reload_failed without leaking secrets.
    app.record_reload_failed("simulated reload parse failure");
    let raw_audit_after = std::fs::read_to_string(&audit_file).unwrap();
    let fail_ev = raw_audit_after
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|e| e["event"] == "config_reload_failed")
        .unwrap();
    assert_eq!(fail_ev["reason"], "simulated reload parse failure");

    handle.abort();
    let _ = std::fs::remove_file(&creds_path);
    let _ = std::fs::remove_file(&audit_file);
}
