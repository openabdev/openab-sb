//! Chat mode (issue #26) end to end: a real switchboard on a loopback
//! port, room members over plain HTTP and over the live WebSocket.

use futures_util::{SinkExt, StreamExt};
use openab_sb::audit::Audit;
use openab_sb::auth::Verifier;
use openab_sb::config::Config;
use openab_sb::App;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

const VM_SECRET: &str = "chat-test-vm-secret";
const CLIENT_TOKEN: &str = "chat-test-client-token";
const ROOM_SECRET: &str = "chat-test-room-secret";
const ROOM2_SECRET: &str = "chat-test-room2-secret";
const ROTATED_SECRET: &str = "chat-test-room-secret-rotated";

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

fn verifier(secret: &str) -> String {
    Verifier::of_secret(secret).render()
}

/// `ops` uses `ops_secret`; `dev` is included when `with_dev`.
fn config_text(ops_secret: &str, with_dev: bool) -> String {
    let dev = if with_dev {
        format!(
            "\n[[chat_room]]\nname = \"dev\"\nsecret_sha256 = \"{}\"\n",
            verifier(ROOM2_SECRET)
        )
    } else {
        String::new()
    };
    format!(
        r#"[vm]
secret_sha256 = "{vm}"

[[client]]
name = "connect"
token_sha256 = "{client}"
tools = ["sys_info"]

[[chat_room]]
name = "ops"
secret_sha256 = "{room}"
{dev}"#,
        vm = verifier(VM_SECRET),
        client = verifier(CLIENT_TOKEN),
        room = verifier(ops_secret),
    )
}

struct Sb {
    addr: SocketAddr,
    http: reqwest::Client,
    app: App,
}

async fn start() -> Sb {
    start_with(Audit::null()).await
}

async fn start_with(audit: Audit) -> Sb {
    let config = Config::parse(&config_text(ROOM_SECRET, true)).expect("test config");
    let app = App::new(&config, audit);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = app.router();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Sb {
        addr,
        http: reqwest::Client::new(),
        app,
    }
}

impl Sb {
    fn reload(&self, text: &str) {
        let fresh = Config::parse(text).expect("reload config");
        self.app.reload_auth(fresh.auth, &fresh.pty_attach);
    }

    async fn send(&self, room: &str, secret: &str, body: Value) -> (u16, Value) {
        let response = self
            .http
            .post(format!("http://{}/chat/{room}/send", self.addr))
            .bearer_auth(secret)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    /// Post and return the assigned id.
    async fn post(&self, from: &str, body: &str) -> u64 {
        let (status, posted) = self
            .send("ops", ROOM_SECRET, json!({ "from": from, "body": body }))
            .await;
        assert_eq!(status, 200);
        posted["id"].as_u64().unwrap()
    }

    async fn fetch_page(&self, room: &str, secret: &str, query: &str) -> (u16, Value) {
        let response = self
            .http
            .get(format!("http://{}/chat/{room}/fetch?{query}", self.addr))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn fetch(&self, room: &str, secret: &str, after: u64) -> (u16, Value) {
        self.fetch_page(room, secret, &format!("after={after}"))
            .await
    }

    /// Attach and consume the hello frame.
    async fn attach(&self, room: &str, secret: &str, after: u64) -> Result<Ws, u16> {
        let (socket, _) = self
            .attach_query(room, secret, &format!("after={after}"))
            .await?;
        Ok(socket)
    }

    /// Attach with a raw query; returns the socket and its hello frame.
    async fn attach_query(
        &self,
        room: &str,
        secret: &str,
        query: &str,
    ) -> Result<(Ws, Value), u16> {
        let mut request = format!("ws://{}/chat/{room}/attach?{query}", self.addr)
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
        );
        match tokio_tungstenite::connect_async(request).await {
            Ok((mut socket, _)) => {
                let hello = next_json(&mut socket).await;
                assert!(
                    hello["epoch"].is_u64() && hello.get("id").is_none(),
                    "{hello}"
                );
                Ok((socket, hello))
            }
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                Err(response.status().as_u16())
            }
            Err(error) => panic!("dial failed: {error}"),
        }
    }
}

async fn next_frame(socket: &mut Ws) -> Message {
    tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("frame within 5s")
        .expect("stream open")
        .expect("clean frame")
}

/// The next text frame as JSON, skipping pings and pongs.
async fn next_json(socket: &mut Ws) -> Value {
    loop {
        match next_frame(socket).await {
            Message::Text(text) => return serde_json::from_str(&text).unwrap(),
            Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
}

async fn ws_post(socket: &mut Ws, from: &str, body: &str) {
    socket
        .send(Message::Text(
            json!({ "from": from, "body": body }).to_string().into(),
        ))
        .await
        .unwrap();
}

/// The close code the switchboard ends `socket` with.
async fn close_code(socket: &mut Ws) -> u16 {
    loop {
        match next_frame(socket).await {
            Message::Close(Some(frame)) => return u16::from(frame.code),
            Message::Close(None) => panic!("close without a code"),
            Message::Text(_) | Message::Ping(_) | Message::Pong(_) => continue,
            other => panic!("expected a close frame, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn http_send_fetch_round_trip_with_watermark() {
    let sb = start().await;
    let (status, posted) = sb
        .send(
            "ops",
            ROOM_SECRET,
            json!({ "from": "alice", "type": "task", "ref": "https://example.invalid/1", "body": "hello" }),
        )
        .await;
    assert_eq!(status, 200);
    let id = posted["id"].as_u64().unwrap();

    let (status, page) = sb.fetch("ops", ROOM_SECRET, 0).await;
    assert_eq!(status, 200);
    assert_eq!(page["latest"], id);
    let messages = page["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["id"], id);
    assert_eq!(messages[0]["from"], "alice");
    assert_eq!(messages[0]["type"], "task");
    assert_eq!(messages[0]["body"], "hello");

    // The watermark moves only when the reader moves it: a second fetch
    // past the end is empty, and rooms are isolated from each other.
    let (_, page) = sb.fetch("ops", ROOM_SECRET, id).await;
    assert!(page["messages"].as_array().unwrap().is_empty());
    let (_, page) = sb.fetch("dev", ROOM2_SECRET, 0).await;
    assert!(page["messages"].as_array().unwrap().is_empty());
    assert_eq!(page["latest"], 0, "an empty room has no latest id");
}

#[tokio::test]
async fn a_short_page_reports_latest_beyond_its_last_message() {
    let sb = start().await;
    let first = sb.post("alice", "one").await;
    sb.post("alice", "two").await;
    let third = sb.post("alice", "three").await;
    let (_, page) = sb.fetch_page("ops", ROOM_SECRET, "after=0&limit=2").await;
    let messages = page["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    assert_eq!(messages[0]["id"], first);
    // `latest` says more remain; the reader advances to the last id it got.
    assert_eq!(page["latest"], third);
    let last = messages[1]["id"].as_u64().unwrap();
    let (_, page) = sb.fetch("ops", ROOM_SECRET, last).await;
    assert_eq!(page["messages"][0]["id"], third);
}

#[tokio::test]
async fn wrong_secret_and_unknown_room_are_the_same_401() {
    let sb = start().await;
    for (room, secret) in [
        ("ops", "wrong-secret"),
        ("nope", ROOM_SECRET),
        ("ops", CLIENT_TOKEN),
        ("ops", VM_SECRET),
    ] {
        let (status, _) = sb
            .send(room, secret, json!({ "from": "a", "body": "x" }))
            .await;
        assert_eq!(status, 401, "send to {room} with {secret}");
        let (status, _) = sb.fetch(room, secret, 0).await;
        assert_eq!(status, 401, "fetch {room} with {secret}");
        assert_eq!(sb.attach(room, secret, 0).await.unwrap_err(), 401);
    }
    // No credential at all.
    let response = sb
        .http
        .post(format!("http://{}/chat/ops/send", sb.addr))
        .json(&json!({ "from": "a", "body": "x" }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
}

#[tokio::test]
async fn invalid_posts_are_400() {
    let sb = start().await;
    for body in [
        json!({ "from": "", "body": "x" }),
        json!({ "from": "  ", "body": "x" }),
        json!({ "from": "a", "body": "" }),
        json!({ "body": "x" }),
        json!({ "from": "a" }),
        json!({ "from": "a", "body": "x", "ref": "r".repeat(2049) }),
        json!({ "from": "a", "body": "x".repeat(64 * 1024 + 1) }),
    ] {
        let (status, _) = sb.send("ops", ROOM_SECRET, body).await;
        assert_eq!(status, 400);
    }
    // The largest valid post fits, even fully escaped.
    let (status, _) = sb
        .send(
            "ops",
            ROOM_SECRET,
            json!({ "from": "a", "body": "\u{1}".repeat(64 * 1024), "ref": "r".repeat(2048) }),
        )
        .await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn ws_and_http_members_exchange_both_ways() {
    let sb = start().await;
    // Posted before the WS member joins: it arrives as backlog.
    let early = sb.post("alice", "before you arrived").await;
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    let backlog = next_json(&mut ws).await;
    assert_eq!(backlog["body"], "before you arrived");
    assert_eq!(backlog["id"], early);

    // HTTP -> WS, live.
    let live_id = sb.post("alice", "live one").await;
    let live = next_json(&mut ws).await;
    assert_eq!(live["body"], "live one");

    // WS -> HTTP: the post lands in the same log, fetchable by watermark,
    // and is not echoed back to its own sender on the socket.
    ws_post(&mut ws, "bob", "from the socket").await;
    let mut messages = Vec::new();
    for _ in 0..50 {
        let (_, page) = sb.fetch("ops", ROOM_SECRET, live_id).await;
        messages = page["messages"].as_array().unwrap().clone();
        if !messages.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["from"], "bob");
    assert_eq!(messages[0]["body"], "from the socket");
    let socket_id = messages[0]["id"].as_u64().unwrap();

    // The next thing this socket sees is the next HTTP post, not its own.
    sb.post("alice", "after the socket post").await;
    assert_eq!(next_json(&mut ws).await["body"], "after the socket post");

    // A fresh attach at the end sees nothing old.
    let mut ws2 = sb.attach("ops", ROOM_SECRET, socket_id + 1).await.unwrap();
    sb.post("alice", "after").await;
    let first = next_json(&mut ws2).await;
    assert_eq!(first["body"], "after");
}

#[tokio::test]
async fn ws_backlog_delivers_every_retained_message_past_one_page() {
    let sb = start().await;
    let mut ids = Vec::new();
    for i in 0..700 {
        ids.push(sb.post("alice", &format!("m{i}")).await);
    }
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    for (i, id) in ids.iter().enumerate() {
        let message = next_json(&mut ws).await;
        assert_eq!(message["id"], *id, "message {i}");
    }
    // Then live delivery continues.
    let live = sb.post("alice", "live").await;
    assert_eq!(next_json(&mut ws).await["id"], live);
}

#[tokio::test]
async fn a_socket_post_never_hides_another_members_earlier_message() {
    let sb = start().await;
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    // Each round queues another member's message on the broadcast, then
    // posts on the socket before reading. Whichever the switchboard handles
    // first, the other member's message must still arrive, and the socket's
    // own post must not.
    for round in 0..20 {
        let theirs = sb.post("alice", &format!("alice {round}")).await;
        ws_post(&mut ws, "bob", &format!("bob {round}")).await;
        let got = next_json(&mut ws).await;
        assert_eq!(got["id"], theirs, "round {round}: {got}");
        assert_eq!(got["from"], "alice");
    }
    // Nothing else is pending: the next frame is the next HTTP post.
    let last = sb.post("alice", "done").await;
    assert_eq!(next_json(&mut ws).await["id"], last);
}

#[tokio::test]
async fn ws_rejects_invalid_and_non_utf8_posts_without_closing() {
    let sb = start().await;
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    ws.send(Message::Text(
        json!({ "from": "bob", "body": "x", "ref": "r".repeat(2049) })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    assert!(next_json(&mut ws).await["error"]
        .as_str()
        .unwrap()
        .contains("ref"));
    ws.send(Message::Binary(vec![0xff, 0xfe].into()))
        .await
        .unwrap();
    assert!(next_json(&mut ws).await["error"]
        .as_str()
        .unwrap()
        .contains("UTF-8"));
    let (_, page) = sb.fetch("ops", ROOM_SECRET, 0).await;
    assert!(page["messages"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn rotating_the_room_secret_closes_live_sockets_and_keeps_the_log() {
    let sb = start().await;
    let kept = sb.post("alice", "before rotation").await;
    let mut old = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    assert_eq!(next_json(&mut old).await["id"], kept);
    let mut other_room = sb.attach("dev", ROOM2_SECRET, 0).await.unwrap();

    sb.reload(&config_text(ROTATED_SECRET, true));

    assert_eq!(close_code(&mut old).await, 4003);
    let (status, _) = sb.fetch("ops", ROOM_SECRET, 0).await;
    assert_eq!(status, 401);
    let (status, _) = sb
        .send("ops", ROOM_SECRET, json!({ "from": "a", "body": "x" }))
        .await;
    assert_eq!(status, 401);
    assert_eq!(sb.attach("ops", ROOM_SECRET, 0).await.unwrap_err(), 401);

    // The new secret sees the log that survived the reload.
    let (status, page) = sb.fetch("ops", ROTATED_SECRET, 0).await;
    assert_eq!(status, 200);
    assert_eq!(page["messages"][0]["id"], kept);

    // A room whose secret did not change keeps its socket.
    let (status, posted) = sb
        .send(
            "dev",
            ROOM2_SECRET,
            json!({ "from": "a", "body": "still here" }),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(next_json(&mut other_room).await["id"], posted["id"]);
}

#[tokio::test]
async fn removing_a_room_closes_its_sockets_and_drops_its_log() {
    let sb = start().await;
    let (_, posted) = sb
        .send(
            "dev",
            ROOM2_SECRET,
            json!({ "from": "a", "body": "old news" }),
        )
        .await;
    assert!(posted["id"].is_u64());
    let mut ws = sb.attach("dev", ROOM2_SECRET, 0).await.unwrap();
    next_json(&mut ws).await;

    sb.reload(&config_text(ROOM_SECRET, false));
    assert_eq!(close_code(&mut ws).await, 4003);
    assert_eq!(sb.fetch("dev", ROOM2_SECRET, 0).await.0, 401);

    // Re-adding the same name with the same secret starts an empty room.
    sb.reload(&config_text(ROOM_SECRET, true));
    let (status, page) = sb.fetch("dev", ROOM2_SECRET, 0).await;
    assert_eq!(status, 200);
    assert!(page["messages"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn shutdown_closes_chat_sockets_with_going_away() {
    let sb = start().await;
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    sb.app.close_chat();
    assert_eq!(close_code(&mut ws).await, 1001);
}

#[tokio::test]
async fn sends_on_both_paths_are_audited_without_bodies() {
    let path =
        std::env::temp_dir().join(format!("openab-sb-chat-audit-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let sb = start_with(Audit::open(Some(path.as_path()), false).unwrap()).await;
    let http_id = sb.post("alice", "secret http body").await;
    let mut ws = sb.attach("ops", ROOM_SECRET, http_id).await.unwrap();
    ws_post(&mut ws, "bob", "secret ws body").await;
    // An unauthenticated room name is cleaned before it is logged.
    let (status, _) = sb
        .send(
            &format!("{}%0Aforged", "x".repeat(100)),
            ROOM_SECRET,
            json!({ "from": "a", "body": "x" }),
        )
        .await;
    assert_eq!(status, 401);

    let mut lines = Vec::new();
    for _ in 0..50 {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        lines = text
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect();
        let sends = lines.iter().filter(|l| l["event"] == "chat_send").count();
        let fails = lines
            .iter()
            .filter(|l| l["event"] == "chat_auth_fail")
            .count();
        if sends == 2 && fails == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = std::fs::remove_file(&path);
    let text = lines
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!text.contains("secret http body") && !text.contains("secret ws body"));
    let via: Vec<_> = lines
        .iter()
        .filter(|l| l["event"] == "chat_send")
        .map(|l| l["via"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(via, ["http", "ws"]);
    let fail = lines
        .iter()
        .find(|l| l["event"] == "chat_auth_fail")
        .expect("auth failure audited");
    let room = fail["room"].as_str().unwrap();
    assert!(room.chars().count() <= 64, "{room}");
    assert!(!room.chars().any(char::is_control), "{room:?}");
}

/// Fill `room` with `count` posts of `size` bytes each; returns the ids.
async fn fill(sb: &Sb, room: &str, secret: &str, count: usize, size: usize) -> Vec<u64> {
    let body = "x".repeat(size);
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
        let (status, posted) = sb
            .send(room, secret, json!({ "from": "filler", "body": body }))
            .await;
        assert_eq!(status, 200);
        ids.push(posted["id"].as_u64().unwrap());
    }
    ids
}

/// Read until the switchboard closes the socket; returns the bodies seen
/// and the close code (`None` if the stream just ended).
async fn read_to_close(socket: &mut Ws) -> (Vec<Value>, Option<u16>) {
    let mut seen = Vec::new();
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(10), socket.next())
            .await
            .expect("frame within 10s");
        match frame {
            Some(Ok(Message::Text(text))) => seen.push(serde_json::from_str(&text).unwrap()),
            Some(Ok(Message::Close(frame))) => return (seen, frame.map(|f| u16::from(f.code))),
            Some(Ok(_)) => continue,
            Some(Err(_)) | None => return (seen, None),
        }
    }
}

#[tokio::test]
async fn a_stalled_old_socket_gets_nothing_from_a_re_added_room() {
    let sb = start().await;
    // A backlog big enough that the switchboard blocks writing to a socket
    // that does not read, with pages already fetched.
    fill(&sb, "dev", ROOM2_SECRET, 1000, 60 * 1024).await;
    let mut old = sb.attach("dev", ROOM2_SECRET, 0).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Remove the room, then add it back under a new secret, and post there.
    sb.reload(&config_text(ROOM_SECRET, false));
    let readded =
        config_text(ROOM_SECRET, true).replace(&verifier(ROOM2_SECRET), &verifier(ROTATED_SECRET));
    sb.reload(&readded);
    let (status, _) = sb
        .send(
            "dev",
            ROTATED_SECRET,
            json!({ "from": "new", "body": "NEW-ROOM-ONLY" }),
        )
        .await;
    assert_eq!(status, 200);

    let (seen, code) = read_to_close(&mut old).await;
    assert!(
        seen.iter().all(|m| m["body"] != "NEW-ROOM-ONLY"),
        "old holder read the re-added room"
    );
    assert!(seen.len() < 1000, "delivery stopped at revocation");
    assert_eq!(code, Some(4003));
}

#[tokio::test]
async fn a_reader_that_falls_behind_gets_every_retained_message_in_order() {
    let sb = start().await;
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    // More than the broadcast holds, posted while the reader does not read.
    let ids = fill(&sb, "ops", ROOM_SECRET, 1300, 32 * 1024).await;
    let mut got = Vec::new();
    while got.last() != ids.last() {
        let message = next_json(&mut ws).await;
        got.push(message["id"].as_u64().unwrap());
    }
    assert!(got.windows(2).all(|w| w[0] < w[1]), "strictly increasing");
    // Whatever was skipped fell off the back of the log, not the middle:
    // every id the log still holds was delivered.
    let mut kept = Vec::new();
    let mut after = 0;
    loop {
        let (_, page) = sb
            .fetch_page("ops", ROOM_SECRET, &format!("after={after}&limit=500"))
            .await;
        let page: Vec<u64> = page["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_u64().unwrap())
            .collect();
        let Some(&last) = page.last() else { break };
        kept.extend(page);
        after = last;
    }
    assert!(!kept.is_empty());
    assert!(kept.iter().all(|id| got.contains(id)), "every retained id");
}

#[tokio::test]
async fn oversized_posts_are_refused_on_both_paths() {
    let sb = start().await;
    // Valid fields padded past the post limit with an unknown field.
    let padded = json!({ "from": "a", "body": "x", "pad": "p".repeat(600 * 1024) });
    let (status, _) = sb.send("ops", ROOM_SECRET, padded.clone()).await;
    assert_eq!(status, 413);
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    let _ = ws.send(Message::Text(padded.to_string().into())).await;
    let (seen, _) = read_to_close(&mut ws).await;
    assert!(seen.is_empty());
    let (_, page) = sb.fetch("ops", ROOM_SECRET, 0).await;
    assert!(page["messages"].as_array().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_silent_member_is_dropped_and_a_live_one_is_kept() {
    let sb = start().await;
    let mut silent = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    let mut live = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    // The live member keeps reading (which answers pings); the silent one
    // reads nothing for 70 s.
    let reader = tokio::spawn(async move {
        let mut pings = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(70);
        while let Ok(frame) = tokio::time::timeout_at(deadline, live.next()).await {
            match frame {
                Some(Ok(Message::Ping(_))) => pings += 1,
                Some(Ok(_)) => {}
                Some(Err(error)) => panic!("live member failed: {error}"),
                None => panic!("live member was dropped"),
            }
        }
        (pings, live)
    });
    tokio::time::sleep(Duration::from_secs(70)).await;
    let (pings, mut live) = reader.await.unwrap();
    assert!(pings >= 3, "pinged every 20 s, got {pings}");

    let mut silent_pings = 0;
    loop {
        match silent.next().await {
            Some(Ok(Message::Ping(_))) => silent_pings += 1,
            Some(Ok(other)) => panic!("unexpected frame {other:?}"),
            Some(Err(_)) | None => break,
        }
    }
    assert!(silent_pings >= 1, "the silent member was pinged first");

    // The live member is still attached and still gets posts.
    let id = sb.post("alice", "still there").await;
    loop {
        match next_frame(&mut live).await {
            Message::Text(text) => {
                let message: Value = serde_json::from_str(&text).unwrap();
                assert_eq!(message["id"], id);
                break;
            }
            _ => continue,
        }
    }
}

#[tokio::test]
async fn a_watermark_from_another_sequence_restarts_on_both_paths() {
    let sb = start().await;
    let first = sb.post("alice", "one").await;
    let (_, page) = sb.fetch("ops", ROOM_SECRET, 0).await;
    let epoch = page["epoch"].as_u64().unwrap();
    assert!(page.get("reset").is_none());

    // HTTP: a watermark beyond the room, or from another epoch.
    let far = first + 1_000_000;
    let (_, page) = sb.fetch("ops", ROOM_SECRET, far).await;
    assert_eq!(page["reset"], true);
    assert_eq!(page["messages"][0]["id"], first);
    let (_, page) = sb
        .fetch_page(
            "ops",
            ROOM_SECRET,
            &format!("after={first}&epoch={}", epoch + 1),
        )
        .await;
    assert_eq!(page["reset"], true);
    assert_eq!(page["messages"][0]["id"], first);
    let (_, page) = sb
        .fetch_page("ops", ROOM_SECRET, &format!("after={first}&epoch={epoch}"))
        .await;
    assert!(page.get("reset").is_none());
    assert!(page["messages"].as_array().unwrap().is_empty());

    // WebSocket: the hello says reset, then the backlog starts over, then live.
    for query in [
        format!("after={far}"),
        format!("after={first}&epoch={}", epoch + 1),
    ] {
        let (mut ws, hello) = sb.attach_query("ops", ROOM_SECRET, &query).await.unwrap();
        assert_eq!(hello["reset"], true, "{query}");
        assert_eq!(hello["epoch"], epoch);
        assert_eq!(next_json(&mut ws).await["id"], first, "{query}");
        let live = sb.post("alice", "live").await;
        // The rest of the backlog (earlier rounds' posts), then the live one.
        let mut last = first;
        while last != live {
            let id = next_json(&mut ws).await["id"].as_u64().unwrap();
            assert!(id > last, "{query}: {id} after {last}");
            last = id;
        }
    }
    let (_, hello) = sb
        .attach_query("ops", ROOM_SECRET, &format!("after={first}&epoch={epoch}"))
        .await
        .unwrap();
    assert_eq!(hello["reset"], false);
}

#[tokio::test(start_paused = true)]
async fn a_member_that_stops_reading_is_dropped() {
    let sb = start().await;
    // A backlog far larger than the socket buffers, so sends block.
    fill(&sb, "ops", ROOM_SECRET, 300, 60 * 1024).await;
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    tokio::time::sleep(Duration::from_secs(65)).await;
    let mut frames = 0;
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Text(_)))) => frames += 1,
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) | Ok(None) => break,
            Err(_) => panic!("socket still open after {frames} frames"),
        }
    }
    assert!(
        frames < 300,
        "dropped before the backlog finished: {frames}"
    );
}

/// Attach a member that does not read to a room with a backlog far larger
/// than the socket buffers, so the switchboard is blocked in a send.
async fn blocked_member(sb: &Sb) -> Ws {
    fill(sb, "dev", ROOM2_SECRET, 600, 60 * 1024).await;
    let ws = sb.attach("dev", ROOM2_SECRET, 0).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    ws
}

#[tokio::test]
async fn rotation_interrupts_a_blocked_send_with_4003() {
    let sb = start().await;
    let mut ws = blocked_member(&sb).await;
    let rotated =
        config_text(ROOM_SECRET, true).replace(&verifier(ROOM2_SECRET), &verifier(ROTATED_SECRET));
    let started = std::time::Instant::now();
    sb.reload(&rotated);
    // Posted with the new secret after the revocation: must never reach the
    // old socket, even through a frame that was in flight.
    let (status, _) = sb
        .send(
            "dev",
            ROTATED_SECRET,
            json!({ "from": "new", "body": "AFTER-REVOCATION" }),
        )
        .await;
    assert_eq!(status, 200);
    let (seen, code) = read_to_close(&mut ws).await;
    // Not the 60 s send deadline: the revocation ended the send.
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert!(seen.len() < 600);
    assert!(seen.iter().all(|m| m["body"] != "AFTER-REVOCATION"));
    // Everything that did arrive is the old backlog, in order, no gaps.
    let ids: Vec<u64> = seen.iter().map(|m| m["id"].as_u64().unwrap()).collect();
    assert!(ids.windows(2).all(|w| w[1] == w[0] + 1), "contiguous");
    assert_eq!(code, Some(4003));
}

#[tokio::test]
async fn shutdown_interrupts_a_blocked_send_with_1001() {
    let sb = start().await;
    let mut ws = blocked_member(&sb).await;
    let started = std::time::Instant::now();
    sb.app.close_chat();
    let (seen, code) = read_to_close(&mut ws).await;
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "{:?}",
        started.elapsed()
    );
    assert!(seen.len() < 600);
    assert_eq!(code, Some(1001));
}

#[tokio::test]
async fn a_reload_after_shutdown_changes_nothing() {
    let sb = start().await;
    sb.app.shut_down();
    // A reload that would revoke the client token must be ignored.
    let rotated = config_text(ROOM_SECRET, true)
        .replace(&verifier(CLIENT_TOKEN), &verifier("another-client-token"));
    sb.reload(&rotated);
    let response = sb
        .http
        .get(format!("http://{}/computers", sb.addr))
        .bearer_auth(CLIENT_TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
}

#[tokio::test]
async fn a_member_still_stalled_after_revocation_or_shutdown_is_dropped() {
    for shutdown in [false, true] {
        let sb = start().await;
        let mut ws = blocked_member(&sb).await;
        if shutdown {
            sb.app.close_chat();
        } else {
            sb.reload(&config_text(ROOM_SECRET, false));
        }
        // Keep not reading past the close grace (2 s). The switchboard must
        // have stopped the blocked send at once and dropped the socket; it
        // cannot hand a close frame to a member that is not reading, so the
        // stream just ends after the frames already in the socket buffers.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (seen, code) = read_to_close(&mut ws).await;
        assert!(seen.len() < 600, "shutdown={shutdown}: {}", seen.len());
        assert_eq!(code, None, "shutdown={shutdown}");
    }
}

#[tokio::test]
async fn a_full_room_refuses_another_live_member_with_429() {
    let sb = start().await;
    let mut members = Vec::new();
    for _ in 0..32 {
        members.push(sb.attach("ops", ROOM_SECRET, 0).await.unwrap());
    }
    assert_eq!(sb.attach("ops", ROOM_SECRET, 0).await.unwrap_err(), 429);
    // HTTP members are not counted.
    assert_eq!(sb.fetch("ops", ROOM_SECRET, 0).await.0, 200);
    // Another room has its own budget.
    assert!(sb.attach("dev", ROOM2_SECRET, 0).await.is_ok());
    // A member leaving frees its slot.
    members.pop().unwrap().close(None).await.unwrap();
    let mut joined = None;
    for _ in 0..50 {
        match sb.attach("ops", ROOM_SECRET, 0).await {
            Ok(ws) => {
                joined = Some(ws);
                break;
            }
            Err(429) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(other) => panic!("unexpected {other}"),
        }
    }
    assert!(joined.is_some(), "slot freed after a member left");
}
