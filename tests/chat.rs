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

fn verifier(secret: &str) -> String {
    Verifier::of_secret(secret).render()
}

fn config_text() -> String {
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

[[chat_room]]
name = "dev"
secret_sha256 = "{room2}"
"#,
        vm = verifier(VM_SECRET),
        client = verifier(CLIENT_TOKEN),
        room = verifier(ROOM_SECRET),
        room2 = verifier(ROOM2_SECRET),
    )
}

struct Sb {
    addr: SocketAddr,
    http: reqwest::Client,
}

async fn start() -> Sb {
    let config = Config::parse(&config_text()).expect("test config");
    let app = App::new(&config, Audit::null());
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
    }
}

impl Sb {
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

    async fn fetch(&self, room: &str, secret: &str, after: u64) -> (u16, Value) {
        let response = self
            .http
            .get(format!(
                "http://{}/chat/{room}/fetch?after={after}",
                self.addr
            ))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let value = response.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    async fn attach(
        &self,
        room: &str,
        secret: &str,
        after: u64,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        u16,
    > {
        let mut request = format!("ws://{}/chat/{room}/attach?after={after}", self.addr)
            .into_client_request()
            .unwrap();
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
        );
        match tokio_tungstenite::connect_async(request).await {
            Ok((socket, _)) => Ok(socket),
            Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
                Err(response.status().as_u16())
            }
            Err(error) => panic!("dial failed: {error}"),
        }
    }
}

async fn next_json(
    socket: &mut tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
) -> Value {
    let frame = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("message within 5s")
        .expect("stream open")
        .expect("clean frame");
    match frame {
        Message::Text(text) => serde_json::from_str(&text).unwrap(),
        other => panic!("expected a text frame, got {other:?}"),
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
    assert_eq!(posted["id"], 1);

    let (status, page) = sb.fetch("ops", ROOM_SECRET, 0).await;
    assert_eq!(status, 200);
    assert_eq!(page["latest"], 1);
    let messages = page["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["from"], "alice");
    assert_eq!(messages[0]["type"], "task");
    assert_eq!(messages[0]["body"], "hello");

    // The watermark moves only when the reader moves it: a second fetch
    // past the end is empty, and rooms are isolated from each other.
    let (_, page) = sb.fetch("ops", ROOM_SECRET, 1).await;
    assert!(page["messages"].as_array().unwrap().is_empty());
    let (_, page) = sb.fetch("dev", ROOM2_SECRET, 0).await;
    assert!(page["messages"].as_array().unwrap().is_empty());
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
        json!({ "from": "a", "body": "" }),
        json!({ "body": "x" }),
        json!({ "from": "a" }),
    ] {
        let (status, _) = sb.send("ops", ROOM_SECRET, body).await;
        assert_eq!(status, 400);
    }
}

#[tokio::test]
async fn ws_and_http_members_exchange_both_ways() {
    let sb = start().await;
    // Posted before the WS member joins: it arrives as backlog.
    sb.send(
        "ops",
        ROOM_SECRET,
        json!({ "from": "alice", "body": "before you arrived" }),
    )
    .await;
    let mut ws = sb.attach("ops", ROOM_SECRET, 0).await.unwrap();
    let backlog = next_json(&mut ws).await;
    assert_eq!(backlog["body"], "before you arrived");
    assert_eq!(backlog["id"], 1);

    // HTTP -> WS, live.
    sb.send(
        "ops",
        ROOM_SECRET,
        json!({ "from": "alice", "body": "live one" }),
    )
    .await;
    let live = next_json(&mut ws).await;
    assert_eq!(live["body"], "live one");

    // WS -> HTTP: the post lands in the same log, fetchable by watermark,
    // and is not echoed back to its own sender on the socket.
    ws.send(Message::Text(
        json!({ "from": "bob", "body": "from the socket" })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    let (_, page) = sb.fetch("ops", ROOM_SECRET, 2).await;
    let messages = page["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["from"], "bob");
    assert_eq!(messages[0]["body"], "from the socket");

    // A fresh attach at the end sees nothing new.
    let mut ws2 = sb.attach("ops", ROOM_SECRET, 3).await.unwrap();
    sb.send(
        "ops",
        ROOM_SECRET,
        json!({ "from": "alice", "body": "after" }),
    )
    .await;
    let first = next_json(&mut ws2).await;
    assert_eq!(first["body"], "after");
}
