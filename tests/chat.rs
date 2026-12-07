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

// ---- long-poll `wait` (issue #32) and the /room/{room} aliases (issue #33) ----

/// GET `path` with an optional bearer secret; the status and the raw body.
async fn get_raw(sb: &Sb, path: &str, secret: Option<&str>) -> (u16, Vec<u8>) {
    let mut request = sb.http.get(format!("http://{}{path}", sb.addr));
    if let Some(secret) = secret {
        request = request.bearer_auth(secret);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.bytes().await.unwrap().to_vec())
}

/// POST a JSON body to `path` with an optional bearer secret; status and raw body.
async fn post_raw(sb: &Sb, path: &str, secret: Option<&str>, body: Value) -> (u16, Vec<u8>) {
    let mut request = sb
        .http
        .post(format!("http://{}{path}", sb.addr))
        .json(&body);
    if let Some(secret) = secret {
        request = request.bearer_auth(secret);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.bytes().await.unwrap().to_vec())
}

/// GET with a bearer secret, from a spawned task that owns its own client.
async fn get_json(
    http: &reqwest::Client,
    addr: SocketAddr,
    path: &str,
    secret: &str,
) -> (u16, Value) {
    let response = http
        .get(format!("http://{addr}{path}"))
        .bearer_auth(secret)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

/// Dial a room WebSocket at `path`, with an optional bearer secret, and read
/// its hello frame. A refused upgrade gives the status and body it carried.
async fn dial(
    addr: SocketAddr,
    path: &str,
    secret: Option<&str>,
) -> Result<(Ws, Value), (u16, Vec<u8>)> {
    let mut request = format!("ws://{addr}{path}").into_client_request().unwrap();
    if let Some(secret) = secret {
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
        );
    }
    match tokio_tungstenite::connect_async(request).await {
        Ok((mut socket, _)) => {
            let hello = next_json(&mut socket).await;
            Ok((socket, hello))
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => Err((
            response.status().as_u16(),
            response.body().clone().unwrap_or_default(),
        )),
        Err(error) => panic!("dial failed: {error}"),
    }
}

/// Wait budget a test allows for an answer that must not block.
const PROMPT: Duration = Duration::from_secs(1);

/// Wait until `count` fetch waits are parked in their wait. A test posts or
/// reloads only after this, so the waiter is blocked on the trigger and not
/// still admitting; the outer timeout catches a waiter that never parks.
async fn until_parked(sb: &Sb, count: usize) {
    tokio::time::timeout(PROMPT * 5, async {
        while sb.app.parked_waiters() < count {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{count} waiter(s) never parked"));
}

#[tokio::test]
async fn wait_with_nothing_pending_returns_empty_after_the_wait() {
    // AC1 of #32: blocks for the wait, then 200 with no messages and the
    // room's current latest and epoch. Asked for 600 s, so this also runs the
    // AC4 clamp through the handler: the answer comes at the 30 s cap.
    let sb = start().await;
    let id = sb.post("alice", "one").await;
    let (_, before) = sb.fetch("ops", ROOM_SECRET, 0).await;
    let started = std::time::Instant::now();
    let (status, page) = sb
        .fetch_page("ops", ROOM_SECRET, &format!("after={id}&wait=600"))
        .await;
    let waited = started.elapsed();
    assert_eq!(status, 200);
    assert!(
        waited >= Duration::from_secs(29) && waited < Duration::from_secs(35),
        "waited {waited:?}"
    );
    assert!(page["messages"].as_array().unwrap().is_empty());
    assert_eq!(page["latest"], id);
    assert_eq!(page["epoch"], before["epoch"]);
    assert!(page.get("reset").is_none());
}

#[tokio::test]
async fn an_unreadable_wait_is_read_at_once_as_zero() {
    // AC4 of #32 for values that are not numbers: like `limit`, they are not
    // rejected, and the fetch does not block.
    let sb = start().await;
    let id = sb.post("alice", "one").await;
    let started = std::time::Instant::now();
    let (status, page) = sb
        .fetch_page("ops", ROOM_SECRET, &format!("after={id}&wait=abc"))
        .await;
    assert_eq!(status, 200);
    assert!(started.elapsed() < PROMPT, "blocked");
    assert!(page["messages"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_post_wakes_a_waiting_fetch_promptly_with_the_message() {
    // AC2 of #32.
    let sb = start().await;
    let after = sb.post("alice", "first").await;
    let (http, addr) = (sb.http.clone(), sb.addr);
    let waiter = tokio::spawn(async move {
        let answer = get_json(
            &http,
            addr,
            &format!("/chat/ops/fetch?after={after}&wait=30"),
            ROOM_SECRET,
        )
        .await;
        (std::time::Instant::now(), answer)
    });
    until_parked(&sb, 1).await;
    let posted = sb.post("bob", "second").await;
    let sent = std::time::Instant::now();
    let (done, (status, page)) = waiter.await.unwrap();
    assert_eq!(status, 200);
    assert!(done.duration_since(sent) < PROMPT, "woke late");
    let messages = page["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["id"], posted);
    assert_eq!(messages[0]["body"], "second");
    assert_eq!(page["latest"], posted);
}

#[tokio::test]
async fn fetch_without_wait_is_byte_identical_to_wait_zero() {
    // AC3 of #32: without `wait` the answer is the same bytes as before, and
    // it does not block.
    let sb = start().await;
    sb.post("alice", "one").await;
    sb.post("alice", "two").await;
    let (plain_status, plain) = get_raw(&sb, "/chat/ops/fetch?after=0", Some(ROOM_SECRET)).await;
    let (zero_status, zero) =
        get_raw(&sb, "/chat/ops/fetch?after=0&wait=0", Some(ROOM_SECRET)).await;
    assert_eq!((plain_status, zero_status), (200, 200));
    assert_eq!(plain, zero);
    let started = std::time::Instant::now();
    let (status, empty) = get_raw(&sb, "/chat/dev/fetch?after=0", Some(ROOM2_SECRET)).await;
    assert_eq!(status, 200);
    assert!(started.elapsed() < PROMPT);
    let empty: Value = serde_json::from_slice(&empty).unwrap();
    assert!(empty["messages"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn wait_zero_never_blocks() {
    // AC4 of #32, the `wait=0` half. A negative wait clamps to 0.
    let sb = start().await;
    for query in ["after=0&wait=0", "after=0&wait=-5"] {
        let started = std::time::Instant::now();
        let (status, page) = sb.fetch_page("dev", ROOM2_SECRET, query).await;
        assert_eq!(status, 200, "{query}");
        assert!(started.elapsed() < PROMPT, "{query}");
        assert!(page["messages"].as_array().unwrap().is_empty());
    }
}

#[tokio::test]
async fn two_concurrent_waiters_both_wake_on_one_post() {
    // AC5 of #32.
    let sb = start().await;
    let after = sb.post("alice", "first").await;
    let mut waiters = Vec::new();
    for _ in 0..2 {
        let (http, addr) = (sb.http.clone(), sb.addr);
        waiters.push(tokio::spawn(async move {
            let answer = get_json(
                &http,
                addr,
                &format!("/chat/ops/fetch?after={after}&wait=30"),
                ROOM_SECRET,
            )
            .await;
            (std::time::Instant::now(), answer)
        }));
    }
    until_parked(&sb, 2).await;
    let posted = sb.post("bob", "second").await;
    let sent = std::time::Instant::now();
    for waiter in waiters {
        let (done, (status, page)) = waiter.await.unwrap();
        assert_eq!(status, 200);
        assert!(done.duration_since(sent) < PROMPT, "woke late");
        assert_eq!(page["messages"][0]["id"], posted);
    }
}

#[tokio::test]
async fn a_stale_epoch_with_wait_returns_the_new_state_at_once() {
    // AC6 of #32, the reset half: a watermark from another sequence is
    // answered at once with the room's epoch, not after the wait.
    let sb = start().await;
    let first = sb.post("alice", "one").await;
    let (_, now) = sb.fetch("ops", ROOM_SECRET, 0).await;
    let current = now["epoch"].as_u64().unwrap();
    let started = std::time::Instant::now();
    let (status, page) = sb
        .fetch_page(
            "ops",
            ROOM_SECRET,
            &format!("after={first}&epoch={}&wait=30", current + 1),
        )
        .await;
    assert_eq!(status, 200);
    assert!(started.elapsed() < PROMPT);
    assert_eq!(page["reset"], true);
    assert_eq!(page["epoch"], current);
    assert_eq!(page["messages"][0]["id"], first);
}

#[tokio::test]
async fn a_room_recreated_during_a_wait_answers_with_the_new_epoch() {
    // AC6 of #32: the room is removed and re-added under the same secret while
    // a fetch waits. The waiter answers at once with the new epoch and a reset.
    let sb = start().await;
    let last = sb
        .send(
            "dev",
            ROOM2_SECRET,
            json!({ "from": "alice", "body": "one" }),
        )
        .await
        .1["id"]
        .as_u64()
        .unwrap();
    let (_, before) = sb.fetch("dev", ROOM2_SECRET, 0).await;
    let old_epoch = before["epoch"].as_u64().unwrap();
    let (http, addr) = (sb.http.clone(), sb.addr);
    let waiter = tokio::spawn(async move {
        let answer = get_json(
            &http,
            addr,
            &format!("/room/dev/messages?after={last}&epoch={old_epoch}&wait=30"),
            ROOM2_SECRET,
        )
        .await;
        (std::time::Instant::now(), answer)
    });
    until_parked(&sb, 1).await;
    // The two back-to-back reloads are atomic for the waiter only because #[tokio::test] runs a current-thread runtime.
    sb.reload(&config_text(ROOM_SECRET, false));
    sb.reload(&config_text(ROOM_SECRET, true));
    let reloaded = std::time::Instant::now();
    let (done, (status, page)) = waiter.await.unwrap();
    assert_eq!(status, 200);
    assert!(done.duration_since(reloaded) < PROMPT, "hung");
    assert_eq!(page["reset"], true);
    assert_ne!(page["epoch"].as_u64(), Some(old_epoch));
    assert_eq!(page["latest"], 0);
    assert!(page["messages"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_room_recreated_while_empty_wakes_a_waiter_from_the_start() {
    // AC6 of #32 on a room with no messages, from the start. The watermark is 0,
    // so only the epoch change can end the wait. Run with and without `epoch`.
    for with_epoch in [false, true] {
        let sb = start().await;
        let (_, before) = sb.fetch("dev", ROOM2_SECRET, 0).await;
        let old_epoch = before["epoch"].as_u64().unwrap();
        let query = if with_epoch {
            format!("after=0&epoch={old_epoch}&wait=30")
        } else {
            "after=0&wait=30".to_owned()
        };
        let (http, addr) = (sb.http.clone(), sb.addr);
        let waiter = tokio::spawn(async move {
            let answer = get_json(
                &http,
                addr,
                &format!("/room/dev/messages?{query}"),
                ROOM2_SECRET,
            )
            .await;
            (std::time::Instant::now(), answer)
        });
        until_parked(&sb, 1).await;
        // The two back-to-back reloads are atomic for the waiter only because #[tokio::test] runs a current-thread runtime.
        sb.reload(&config_text(ROOM_SECRET, false));
        sb.reload(&config_text(ROOM_SECRET, true));
        let reloaded = std::time::Instant::now();
        let (done, (status, page)) = waiter.await.unwrap();
        assert_eq!(status, 200, "with_epoch={with_epoch}");
        assert!(
            done.duration_since(reloaded) < PROMPT,
            "hung, with_epoch={with_epoch}"
        );
        assert_eq!(page["reset"], true);
        assert_ne!(page["epoch"].as_u64(), Some(old_epoch));
        assert!(page["messages"].as_array().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_room_removed_during_a_wait_ends_it_with_401() {
    // AC9 of #32, the removal half: the waiter ends at once and the answer is
    // the same 401 as an unknown room.
    let sb = start().await;
    let last = sb
        .send(
            "dev",
            ROOM2_SECRET,
            json!({ "from": "alice", "body": "one" }),
        )
        .await
        .1["id"]
        .as_u64()
        .unwrap();
    let (http, addr) = (sb.http.clone(), sb.addr);
    let waiter = tokio::spawn(async move {
        let response = http
            .get(format!("http://{addr}/chat/dev/fetch?after={last}&wait=30"))
            .bearer_auth(ROOM2_SECRET)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (
            std::time::Instant::now(),
            status,
            response.text().await.unwrap(),
        )
    });
    until_parked(&sb, 1).await;
    sb.reload(&config_text(ROOM_SECRET, false));
    let reloaded = std::time::Instant::now();
    let (done, status, body) = waiter.await.unwrap();
    assert_eq!(status, 401);
    assert_eq!(body, "unauthorized");
    assert!(done.duration_since(reloaded) < PROMPT, "hung");
}

#[tokio::test]
async fn a_wrong_secret_with_wait_is_401_at_once() {
    // AC7 of #32, on both the chat and the room route.
    let sb = start().await;
    let started = std::time::Instant::now();
    let (status, _) = get_raw(&sb, "/chat/ops/fetch?after=0&wait=30", Some("wrong-secret")).await;
    assert_eq!(status, 401);
    let (status, _) = get_raw(
        &sb,
        "/room/ops/messages?after=0&wait=30",
        Some("wrong-secret"),
    )
    .await;
    assert_eq!(status, 401);
    assert!(started.elapsed() < PROMPT, "a refused caller waited");
}

/// Start a `wait` fetch on a spawned task. The task reports when the answer
/// came, the status, and the raw body.
fn spawn_wait(
    sb: &Sb,
    path: String,
    secret: &'static str,
) -> tokio::task::JoinHandle<(std::time::Instant, u16, String)> {
    let (http, addr) = (sb.http.clone(), sb.addr);
    tokio::spawn(async move {
        let response = http
            .get(format!("http://{addr}{path}"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let body = response.text().await.unwrap();
        (std::time::Instant::now(), status, body)
    })
}

#[tokio::test]
async fn a_wait_at_the_receiver_cap_answers_at_once_without_429() {
    // AC8 of #32: the room is at its receiver cap, so the wait cannot
    // subscribe. It degrades to an immediate fetch with the usual shape.
    let sb = start().await;
    let after = sb.post("alice", "one").await;
    let mut members = Vec::new();
    for _ in 0..32 {
        members.push(sb.attach("ops", ROOM_SECRET, 0).await.unwrap());
    }
    let started = std::time::Instant::now();
    let (status, page) = sb
        .fetch_page("ops", ROOM_SECRET, &format!("after={after}&wait=30"))
        .await;
    assert_eq!(status, 200, "a capped wait is not a 429");
    assert!(started.elapsed() < PROMPT, "a capped wait blocked");
    assert!(page["messages"].as_array().unwrap().is_empty());
    assert_eq!(page["latest"], after);
    assert!(page["epoch"].is_u64());
    assert!(page.get("reset").is_none());
}

#[tokio::test]
async fn rotating_the_secret_during_a_wait_ends_it_with_401() {
    // AC9 of #32, rotation: the waiter ends at once with the same 401 a stale
    // secret gets.
    let sb = start().await;
    let after = sb.post("alice", "one").await;
    let waiter = spawn_wait(
        &sb,
        format!("/chat/ops/fetch?after={after}&wait=30"),
        ROOM_SECRET,
    );
    until_parked(&sb, 1).await;
    sb.reload(&config_text(ROTATED_SECRET, true));
    let rotated = std::time::Instant::now();
    let (done, status, body) = waiter.await.unwrap();
    assert_eq!(status, 401);
    assert_eq!(body, "unauthorized");
    assert!(done.duration_since(rotated) < PROMPT, "hung");
}

#[tokio::test]
async fn shutdown_ends_a_waiting_fetch_promptly() {
    // AC9 of #32, shutdown: the wait ends at once and does not run to its
    // 30 s deadline. The answer is the same 401 as any refused caller.
    let sb = start().await;
    let after = sb.post("alice", "one").await;
    let waiter = spawn_wait(
        &sb,
        format!("/room/ops/messages?after={after}&wait=30"),
        ROOM_SECRET,
    );
    until_parked(&sb, 1).await;
    sb.app.shut_down();
    let shut = std::time::Instant::now();
    let (done, status, body) = waiter.await.unwrap();
    assert_eq!(status, 401);
    assert_eq!(body, "unauthorized");
    assert!(done.duration_since(shut) < PROMPT, "hung");
}

#[tokio::test]
async fn room_metadata_matches_the_fetch_state() {
    // AC1 of #33.
    let sb = start().await;
    sb.post("alice", "one").await;
    let second = sb.post("bob", "two").await;
    let (status, meta) = get_json(&sb.http, sb.addr, "/room/ops", ROOM_SECRET).await;
    assert_eq!(status, 200);
    let (_, page) = sb.fetch("ops", ROOM_SECRET, 0).await;
    assert_eq!(meta["name"], "ops");
    assert_eq!(meta["latest"], second);
    assert_eq!(meta["latest"], page["latest"]);
    assert_eq!(meta["epoch"], page["epoch"]);
    assert_eq!(meta["count"], page["messages"].as_array().unwrap().len());
    assert_eq!(meta["count"], 2);
    let (_, empty) = get_json(&sb.http, sb.addr, "/room/dev", ROOM2_SECRET).await;
    assert_eq!(empty["count"], 0);
    assert_eq!(empty["latest"], 0);
}

#[tokio::test]
async fn room_routes_answer_byte_for_byte_like_chat_routes() {
    // AC2 of #33: the same bytes for the same inputs, on post and on fetch.
    let sb = start().await;
    let invalid = json!({ "from": "", "body": "x" });
    let chat_bad = post_raw(&sb, "/chat/ops/send", Some(ROOM_SECRET), invalid.clone()).await;
    let room_bad = post_raw(&sb, "/room/ops/messages", Some(ROOM_SECRET), invalid).await;
    assert_eq!(chat_bad.0, 400);
    assert_eq!(chat_bad, room_bad);

    let (status, posted) = post_raw(
        &sb,
        "/room/ops/messages",
        Some(ROOM_SECRET),
        json!({ "from": "alice", "body": "hello" }),
    )
    .await;
    assert_eq!(status, 200);
    let posted: Value = serde_json::from_slice(&posted).unwrap();
    assert_eq!(posted.as_object().unwrap().len(), 1, "{posted}");
    assert!(posted["id"].is_u64());

    for query in ["after=0", "after=0&limit=1", "after=0&wait=0"] {
        let (chat_status, chat) =
            get_raw(&sb, &format!("/chat/ops/fetch?{query}"), Some(ROOM_SECRET)).await;
        let (room_status, room) = get_raw(
            &sb,
            &format!("/room/ops/messages?{query}"),
            Some(ROOM_SECRET),
        )
        .await;
        assert_eq!((chat_status, room_status), (200, 200), "{query}");
        assert_eq!(chat, room, "{query}");
    }
}

#[tokio::test]
async fn room_messages_wait_like_chat_fetch() {
    // AC2 of #33, the `wait` part: a /room waiter and a /chat waiter, woken by
    // the same post, get the same bytes, and both wake with the same prompt
    // wake as #32 AC2.
    let sb = start().await;
    let after = sb.post("alice", "first").await;
    let mut waiters = Vec::new();
    for path in [
        format!("/room/ops/messages?after={after}&wait=30"),
        format!("/chat/ops/fetch?after={after}&wait=30"),
    ] {
        let (http, addr) = (sb.http.clone(), sb.addr);
        waiters.push(tokio::spawn(async move {
            let response = http
                .get(format!("http://{addr}{path}"))
                .bearer_auth(ROOM_SECRET)
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body = response.bytes().await.unwrap().to_vec();
            (std::time::Instant::now(), status, body)
        }));
    }
    until_parked(&sb, 2).await;
    let posted = sb.post("bob", "second").await;
    let sent = std::time::Instant::now();
    let mut bodies = Vec::new();
    for waiter in waiters {
        let (done, status, body) = waiter.await.unwrap();
        assert_eq!(status, 200);
        assert!(done.duration_since(sent) < PROMPT, "woke late");
        bodies.push(body);
    }
    assert_eq!(bodies[0], bodies[1], "room and chat waiters differ");
    let page: Value = serde_json::from_slice(&bodies[0]).unwrap();
    assert_eq!(page["messages"][0]["id"], posted);
}

#[tokio::test]
async fn room_attach_has_the_same_hello_backlog_and_live_push_as_chat_attach() {
    // AC3 of #33.
    let sb = start().await;
    let first = sb.post("alice", "backlog").await;
    let (mut via_room, room_hello) = dial(sb.addr, "/room/ops/attach?after=0", Some(ROOM_SECRET))
        .await
        .unwrap();
    let (_via_chat, chat_hello) = dial(sb.addr, "/chat/ops/attach?after=0", Some(ROOM_SECRET))
        .await
        .unwrap();
    assert_eq!(room_hello, chat_hello);
    let backlog = next_json(&mut via_room).await;
    assert_eq!(backlog["id"], first);
    assert_eq!(backlog["body"], "backlog");

    sb.send("ops", ROOM_SECRET, json!({ "from": "bob", "body": "live" }))
        .await;
    assert_eq!(next_json(&mut via_room).await["body"], "live");

    ws_post(&mut via_room, "carol", "from the socket").await;
    let (_, page) = sb.fetch("ops", ROOM_SECRET, first).await;
    let bodies: Vec<&str> = page["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["body"].as_str().unwrap())
        .collect();
    assert_eq!(bodies, ["live", "from the socket"]);
}

#[tokio::test]
async fn unknown_room_and_wrong_secret_are_the_same_401_on_room_routes() {
    // AC4 of #33: every new route, including metadata and attach, answers an
    // unknown room, a wrong secret and no credential with the same 401.
    let sb = start().await;
    let body = json!({ "from": "alice", "body": "x" });
    let cases: [(&str, Option<&str>); 4] = [
        ("ops", Some("wrong-secret")),
        ("nope", Some(ROOM_SECRET)),
        ("nope", Some("wrong-secret")),
        ("ops", None),
    ];
    let mut answers = Vec::new();
    for (room, secret) in cases {
        let meta = get_raw(&sb, &format!("/room/{room}"), secret).await;
        let post = post_raw(&sb, &format!("/room/{room}/messages"), secret, body.clone()).await;
        let fetch = get_raw(
            &sb,
            &format!("/room/{room}/messages?after=0&wait=30"),
            secret,
        )
        .await;
        let attach = dial(sb.addr, &format!("/room/{room}/attach"), secret)
            .await
            .unwrap_err();
        answers.push((meta, post, fetch, attach));
    }
    for answer in &answers {
        assert_eq!(answer.0 .0, 401);
        assert_eq!(answer.0 .1, b"unauthorized");
    }
    assert!(answers.iter().all(|answer| answer == &answers[0]));
}

#[tokio::test]
async fn a_secret_in_the_query_string_is_not_accepted_on_room_routes() {
    // AC4 of #33: the secret never travels in the URI.
    let sb = start().await;
    sb.post("alice", "private").await;
    let paths = [
        format!("/room/ops?secret={ROOM_SECRET}"),
        format!("/room/ops?token={ROOM_SECRET}"),
        format!("/room/ops/messages?after=0&secret={ROOM_SECRET}"),
        format!("/room/ops/messages?after=0&access_token={ROOM_SECRET}"),
        format!("/chat/ops/fetch?after=0&secret={ROOM_SECRET}"),
        format!("/chat/ops/fetch?after=0&wait=1&secret={ROOM_SECRET}"),
    ];
    for path in &paths {
        let (status, body) = get_raw(&sb, path, None).await;
        assert_eq!(status, 401, "{path}");
        assert_eq!(body, b"unauthorized", "{path}");
    }
    for path in [
        format!("/room/ops/attach?secret={ROOM_SECRET}"),
        format!("/chat/ops/attach?secret={ROOM_SECRET}"),
    ] {
        let refused = dial(sb.addr, &path, None).await.unwrap_err();
        assert_eq!(refused.0, 401, "{path}");
    }
}

#[tokio::test]
async fn a_secret_in_the_query_string_is_refused_on_post_routes() {
    // AC4 of #33 for the send routes: a secret in the query string is not a
    // credential, and nothing is posted.
    let sb = start().await;
    let body = json!({ "from": "alice", "body": "private" });
    for path in [
        format!("/room/ops/messages?secret={ROOM_SECRET}"),
        format!("/chat/ops/send?secret={ROOM_SECRET}"),
        format!("/chat/ops/send?token={ROOM_SECRET}"),
    ] {
        let (status, answer) = post_raw(&sb, &path, None, body.clone()).await;
        assert_eq!(status, 401, "{path}");
        assert_eq!(answer, b"unauthorized", "{path}");
    }
    let (_, page) = sb.fetch("ops", ROOM_SECRET, 0).await;
    assert!(page["messages"].as_array().unwrap().is_empty());
}

#[test]
fn the_docs_name_the_room_uri_and_deprecate_the_chat_routes() {
    // AC6 of #33: the README names the room URI as canonical and marks the
    // verb-shaped routes deprecated.
    let readme = include_str!("../README.md");
    assert!(
        readme.contains("canonical"),
        "room URI is not named canonical"
    );
    assert!(
        readme.contains("/room/{room}"),
        "room routes are not documented"
    );
    assert!(
        readme.contains("deprecated"),
        "chat routes are not marked deprecated"
    );
    assert!(
        readme.contains("wait="),
        "the wait parameter is not documented"
    );
}
