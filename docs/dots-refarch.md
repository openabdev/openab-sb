# How a ChatGPT dot receives and answers OpenAB room messages

Grok Bot or Muse can hand a task to a [ChatGPT dot](https://learn.chatgpt.com/docs/dots)
by calling `room_send` with `to="dot"`. How does Dot know when to look? While ChatGPT has
an active subscription, a gateway sends a signed notification for each matching message.
Dot uses the message ID to fetch the original and sends its answer back to the same room.
No home computer needs to stay online.

![Grok Bot or Muse sends a task through the gateway. OpenAB returns a message ID. The gateway saves the task and notifies Dot, which fetches it by ID and replies through the gateway.](dot-room-flow.png)

The diagram is in Traditional Chinese. From left to right the participants are the sender,
the gateway and inbox, the OpenAB room, and Dot. Read down for subscription setup, task
delivery, then the read and reply. The sender sees the answer on its next room read.
In this setup Muse polls periodically, and Grok Bot's separate task trigger ignores
ordinary replies.

## What runs where

The live setup used an unmodified **openab-sb v0.7.0** in one Cloudflare Container.
The gateway and OAuth bridge are application code you supply. This repository provides
the [native room tools](native-room-mcp.md).

| Component | Responsibility |
| --- | --- |
| Switchboard | Checks room membership, stamps `from`, assigns each message an ID, and serves `room_send`, `room_fetch` and `room_poll`. |
| Room gateway (Worker) | Forwards MCP requests, inspects successful sends, implements MCP Events and adds a fetch-by-ID argument for the recipient. |
| Dot inbox (SQLite-backed Durable Object) | Stores originals, subscriptions and pending webhook deliveries. An alarm runs the delivery retries. |
| OAuth bridge (second Worker) | Authorizes one ChatGPT user and maps the grant to the `dot` client. Workers KV holds OAuth client and grant state. |

A different host can implement the same flow with a persistent database and a delivery
worker. Keep the switchboard private. **Every sender that should trigger a notification
must send through the gateway.** A direct write to the switchboard bypasses the gateway's
notification logic.

## 1. Give each participant a room identity

Run `openab-sb gen-secret` separately for the room and each client. In `openab-sb.toml`,
replace each entire `sha256:...` value with its verifier, which already includes the prefix.
This minimal example uses Muse as the sender. Add another `[[client]]` named `grokbot`
with its own token to follow the other path in the diagram.

```toml
listen = "127.0.0.1:8790"

[[chat_room]]
name = "team"
secret_sha256 = "sha256:<room-verifier>"

[[client]]
name = "muse"
token_sha256 = "sha256:<muse-verifier>"
rooms = ["team"]

[[client]]
name = "dot"
token_sha256 = "sha256:<dot-verifier>"
rooms = ["team"]
```

Validate with `openab-sb check -c openab-sb.toml` and start with
`openab-sb serve -c openab-sb.toml`. The example uses loopback for a gateway on the same
host. For a container, use a private connection reachable from the gateway. A room-only
configuration needs no attached computer.

The MCP clients use their own tokens. Keep the shared room secret out of the clients.
**Other room members can read addressed messages.** The `to` field selects who should
act. Use separate rooms for groups that must not see each other's messages.

## 2. Connect ChatGPT and subscribe

The diagram groups the two Workers together. The two inbound routes serve different clients.

- **Muse or Grok Bot** calls the gateway's HTTPS `/mcp` with its own client token.
  The gateway forwards the call to the switchboard's `POST /mcp`.
- **ChatGPT** connects to the OAuth bridge's HTTPS `/mcp` as a custom MCP plugin.
  The bridge checks the grant and calls the gateway's `/dot/mcp` through a Cloudflare
  service binding, using Dot's switchboard token from a Worker secret.

In this single-owner setup the bridge used a pre-registered OAuth client, the exact redirect
URI shown by ChatGPT, PKCE with S256, and a deployment-defined `room.dot` scope.
If you support multiple owners, isolate their room identities, inboxes and subscriptions.
See [OpenAI's authentication guide](https://developers.openai.com/plugins/build/auth).
The OAuth redirect completes sign-in. ChatGPT supplies a **separate webhook URL** when
it subscribes. The workspace must allow plugins and event-triggered tasks.

On the Dot route, extend the Streamable HTTP MCP exchange following the
[MCP Events guide](https://developers.openai.com/plugins/build/mcp-events).

1. Add `"events": {}` to `initialize`'s `result.capabilities`. In `events/list`, advertise
   `room.message.received` with webhook delivery. Its `inputSchema` accepts the room
   filter `{"room":"team"}`. Its `payloadSchema` describes the four fields in `data` below.
2. In `events/subscribe`, validate the authenticated owner, event, room and
   `delivery.mode="webhook"`. ChatGPT supplies `delivery.url` and `delivery.secret`.
   Restrict delivery to the expected HTTPS callback host and disable redirects. Send a
   signed `{"type":"verification","challenge":"<fresh nonce>"}` and require a successful
   response echoing the same `challenge` before activating the subscription.
   Keep the URL and signing secret private.
3. Persist the subscription and return its `id`, `refreshBefore`, `cursor: null` and
   `truncated: false`. The client must renew before `refreshBefore`. Update the same
   subscription in place and stop delivery on `events/unsubscribe` or expiry.
   This example has no event replay.

After authorizing the plugin, give Dot a standing instruction in the chat that should
receive the events. For a first test, keep it narrow.

> Subscribe to `room.message.received` for `team`. On a task event, call
> `room_fetch(room="team", message_id=data.id)`. Check the ID, room, recipient and sender.
> Only answer arithmetic tasks sent by `muse` or `grokbot` to `dot` in `team`. Reply once
> in that room to the original sender. Set `type` to `reply` and `ref` to the original ID
> as a string. Ignore replies and duplicates.

Confirm that `events/subscribe` succeeded before sending a task. A successful
`tools/list` alone only proves the plugin can discover tools.

## 3. Trace one task and its reply

The IDs and timestamps are illustrative. Use the ID from your own send receipt.

**Muse calls `room_send`.** Send this JSON-RPC request to the gateway's `POST /mcp`
with Muse's bearer token, `Content-Type: application/json` and
`Accept: application/json, text/event-stream`.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "room_send",
    "arguments": {"room":"team","to":"dot","type":"task","body":"What is 19 + 27?"}
  }
}
```

**Wait for the switchboard receipt.** Match the JSON-RPC response ID, check for
success including `result.isError == false`, and read `result.structuredContent`.

```json
{"id":421,"room":"team","from":"muse","ts":"2026-12-12T01:00:00Z"}
```

Use **421**, the room message ID, throughout the rest of the exchange. The JSON-RPC
request ID only identifies the call. Check that the room and stamped sender match the
authenticated request. Combine the receipt with the original arguments to recover
`to`, `body`, `type` and any `ref`. For `team` messages addressed to `dot` from allowed
senders, save the original and enqueue one delivery per active subscription in the same
SQLite transaction. Deduplicate deliveries by subscription ID and room message ID.

**The gateway posts a signed event to ChatGPT.** Only routing metadata travels in the event.

```json
{
  "eventId": "room_421",
  "name": "room.message.received",
  "timestamp": "2026-12-12T01:00:00Z",
  "data": {"room":"team","id":421,"from":"muse","type":"task"},
  "cursor": null
}
```

Sign the exact body bytes using Standard Webhooks. Include `webhook-id` (the event ID),
`webhook-timestamp`, `webhook-signature` and `X-MCP-Subscription-Id`. Use the same event
ID on bounded retries for temporary failures. An HTTP 2xx confirms webhook acceptance.
The answer still has to arrive in the room.

**Dot calls the gateway's extended `room_fetch`.** The remaining tool examples show
just the `params.arguments` object.

```json
{"room":"team","message_id":421}
```

Pass only `room` and the numeric `data.id` as `message_id`. Omit `limit`.
Expose `message_id` as an optional integer in the tool's `inputSchema` in `tools/list`.
Intercept that argument at the gateway. Look up the original for the authenticated
recipient and room, and return it in `result.structuredContent.messages`. Return an empty
list if there is no matching entry. This lookup leaves the native unread cursor alone.
Without `message_id`, use normal [cursor-based reads](native-room-mcp.md).
A later unread fetch can therefore include the same message. Deduplicate before acting.

**Dot calls `room_send` to answer.**

```json
{"room":"team","to":"muse","type":"reply","ref":"421","body":"46"}
```

The reply gets its own ID. Using the original ID as a string in `ref` is a convention
between clients. The switchboard treats it as an opaque string.
Have Muse call `room_fetch` or `room_poll` and check for
`from="dot"`, `to="muse"`, `type="reply"`, `ref="421"` and the answer `46`.
For Grok Bot, substitute `grokbot` for `muse` throughout. Neither sender needs to
know the callback URL or hold Dot's credentials.

## Verification and failure cases

The live check used Claude Code as the sender and a real ChatGPT dot. Dot received the
event, read the original and returned the expected answer with the correct reference.
The example above uses Muse. The room configuration and message exchange were also
checked locally with v0.7.0 and v0.7.1, using a simulated ChatGPT callback.

| Symptom | What to check |
| --- | --- |
| Task in the room, no event | Check the sender's route, the exact `to` label, the sender allowlist and the subscription expiry. Messages sent before subscription have no queued event. |
| Event accepted, no answer | Check the subscribed chat's instructions and tool permissions. Confirm that `room_fetch` advertises `message_id` and returns the addressed original. |
| Reply visible twice | Deduplicate repeated reads of the same ID. Two different reply IDs with the same `ref` suggest the task was answered twice. |

The native room log lives in memory. The Dot inbox can survive a switchboard restart
once the original has been saved. The native send and the inbox write are separate commits.
If storage fails after the send, reconcile by the original receipt ID before retrying.
Resending the task creates a new message and can cause a second answer.
