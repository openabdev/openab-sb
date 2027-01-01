//! The MCP surface callers see, shared by every northbound adapter (HTTP for
//! Connect, the reverse attach toward openab-pty). One [`Caller`] has an optional
//! computer (whose tools are routed over the hub) and an optional room
//! allowlist (handled locally by the switchboard's built-in room node): the
//! switchboard answers the handshake itself, aggregates built-in tools
//! (`vm_status` and room tools) alongside the attached computer's filtered
//! tools, refuses disallowed calls, and forwards the rest.
//!
//! Only `initialize`, `ping`, `tools/list` and `tools/call` are served. Every
//! other method is refused here rather than forwarded: the switchboard is a
//! closed gateway for tools, not a generic MCP proxy.

use crate::audit::{audit_room, Audit};
use crate::chat::{self, ChatStore};
use crate::config::{Auth, Caller, Timeouts};
use crate::cursors::{CursorStore, RoomCursor};
use crate::hub::{rpc_error, CallError, Hub, MCP_PROTOCOL_VERSION};
use parking_lot::RwLock;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// Tool the switchboard answers itself, attached or not. Keeps its v1 name for
/// compatibility and gained a `computer` field.
pub const STATUS_TOOL: &str = "vm_status";
pub const ROOM_SEND_TOOL: &str = "room_send";
pub const ROOM_FETCH_TOOL: &str = "room_fetch";
pub const ROOM_POLL_TOOL: &str = "room_poll";
pub const ROOM_LIST_TOOL: &str = "room_list";
pub const ROOM_CREATE_TOOL: &str = "room_create";
pub const ROOM_UPDATE_TOOL: &str = "room_update";
pub const ROOM_DELETE_TOOL: &str = "room_delete";
pub const R2_PRESIGN_PUT_TOOL: &str = "r2_presign_put";
/// Server-side wait cap for `room_poll`, short enough to stay under typical
/// MCP client tool-call timeouts.
pub const MAX_ROOM_POLL_WAIT_SECS: u64 = 25;
pub const DEFAULT_ROOM_POLL_WAIT_SECS: u64 = 25;
/// Longest tool name accepted; names land in audit lines.
pub const MAX_TOOL_NAME_CHARS: usize = 128;

pub fn is_room_tool(name: &str) -> bool {
    matches!(
        name,
        ROOM_SEND_TOOL
            | ROOM_FETCH_TOOL
            | ROOM_POLL_TOOL
            | ROOM_LIST_TOOL
            | ROOM_CREATE_TOOL
            | ROOM_UPDATE_TOOL
            | ROOM_DELETE_TOOL
    )
}

#[derive(Clone)]
pub struct Mcp {
    pub hub: Arc<Hub>,
    pub chat: ChatStore,
    pub cursors: CursorStore,
    pub auth: Arc<RwLock<Auth>>,
    pub pty_rooms: Arc<RwLock<HashMap<String, BTreeSet<String>>>>,
    pub reload_tx: watch::Sender<u64>,
    pub timeouts: Timeouts,
    pub audit: Audit,
    pub session_clients: crate::session_clients::SessionClientStore,
    pub auth_mutation: Arc<parking_lot::Mutex<()>>,
    pub r2: Option<crate::r2::R2Service>,
}

enum MemberTicket {
    Open(chat::Ticket),
    Denied,
    Unavailable,
}

enum StepError {
    Denied,
    Message(String),
}

impl Mcp {
    /// Answer one JSON-RPC message for one caller on one computer. `None` = it
    /// was a notification.
    pub async fn handle(&self, who: &Caller, request: Value) -> Option<Value> {
        self.handle_with_defaults(who, request, None, None, None, None)
            .await
    }

    /// Answer one JSON-RPC message with an optional request-level default
    /// sender allowlist (from `?from=`) for `room_fetch` / `room_poll`.
    pub async fn handle_with_from(
        &self,
        who: &Caller,
        request: Value,
        default_from: Option<&[String]>,
    ) -> Option<Value> {
        self.handle_with_defaults(who, request, default_from, None, None, None)
            .await
    }

    /// Answer one JSON-RPC message with optional request-level default
    /// filters (from `?from=` and `?mention=`) for `room_fetch` / `room_poll`,
    /// plus optional audit metadata (`peer` and `request_id`).
    pub async fn handle_with_defaults(
        &self,
        who: &Caller,
        request: Value,
        default_from: Option<&[String]>,
        default_mention: Option<&[String]>,
        peer: Option<&str>,
        request_id: Option<&str>,
    ) -> Option<Value> {
        let Some(object) = request.as_object() else {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "expected one JSON-RPC object",
            ));
        };
        let id = object.get("id").cloned();
        let method = object.get("method").and_then(Value::as_str);
        let (Some(id), Some(method)) = (id, method) else {
            // A response a client sends us (it has `result`/`error`) is accepted
            // like a notification; nothing here ever asked it anything.
            let is_response = object.contains_key("result") || object.contains_key("error");
            return match (object.get("id"), method) {
                (Some(id), None) if !is_response => {
                    Some(rpc_error(id.clone(), -32600, "missing method"))
                }
                _ => None,
            };
        };
        let method = method.to_owned();
        match method.as_str() {
            "initialize" => Some(self.initialize(who, id, &request)),
            "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
            "tools/list" => Some(self.tools_list(who, id, request).await),
            "tools/call" => Some(
                self.tools_call(
                    who,
                    id,
                    request,
                    default_from,
                    default_mention,
                    peer,
                    request_id,
                )
                .await,
            ),
            _ => Some(rpc_error(
                id,
                -32601,
                "method not served by the switchboard",
            )),
        }
    }

    fn initialize(&self, who: &Caller, id: Value, request: &Value) -> Value {
        let offered = request
            .pointer("/params/protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(MCP_PROTOCOL_VERSION);
        let version = match offered {
            "2025-06-18" | "2025-03-26" => offered,
            _ => MCP_PROTOCOL_VERSION,
        };
        // Name the computer and/or rooms: a model holding two switchboard
        // servers has no other way to tell which machine or rooms it touches.
        let mut instructions = match &who.computer {
            Some(computer) if self.hub.is_ready(computer) => format!(
                "A remote computer is connected through OpenAB Switchboard as `{computer}`. Its tools \
                 are listed under tools/list alongside vm_status. Calls are relayed over the \
                 network: expect latency of a second or more, and never assume a timed-out \
                 call did not run."
            ),
            Some(computer) => format!(
                "The remote computer `{computer}` is not connected to OpenAB Switchboard right now. \
                 Only vm_status is available; call it, or tools/list again later."
            ),
            None => format!(
                "Connected to OpenAB Switchboard as `{}` (room-only access; no remote computer attached).",
                who.principal
            ),
        };
        if !who.rooms.is_empty() {
            let list: Vec<&str> = who.rooms.iter().map(String::as_str).collect();
            instructions.push_str(&format!(
                " Chat room tools (room_send, room_fetch, room_poll) are available for rooms: {}. \
                 Your sender identity (`from`) is stamped automatically as `{}`.",
                list.join(", "),
                who.principal
            ));
            if who.is_session {
                instructions.push_str(
                    " If `room` is omitted on a room tool call, your current room is used as the default.",
                );
            }
        }
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "openab-sb", "version": env!("CARGO_PKG_VERSION") },
                "instructions": instructions
            }
        })
    }

    fn status_tool(computer: &str) -> Value {
        json!({
            "name": STATUS_TOOL,
            "description": format!(
                "Whether the remote computer `{computer}` is connected to OpenAB Switchboard, \
                 since when, and what it reported about itself. Answered by the switchboard; \
                 works when the computer is offline."
            ),
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
        })
    }

    fn room_tools(rooms: &BTreeSet<String>, manage_rooms: bool, is_session: bool) -> Vec<Value> {
        if rooms.is_empty() && !manage_rooms {
            return Vec::new();
        }
        let room_list: Vec<&str> = rooms.iter().map(String::as_str).collect();
        let allowed = if room_list.is_empty() {
            "(runtime-created rooms)".to_owned()
        } else {
            room_list.join(", ")
        };
        let send_required = if is_session {
            json!(["body"])
        } else {
            json!(["room", "body"])
        };
        let read_required = if is_session {
            json!([])
        } else {
            json!(["room"])
        };
        let room_arg_desc = if is_session {
            "Room name (optional; defaults to the session client's current room)"
        } else {
            "Room name"
        };
        let default_note = if is_session {
            " If `room` is omitted, your current room is used as the default."
        } else {
            ""
        };
        let poll_switch_note = if is_session {
            " If your room scope changes while a poll is in flight, the poll is woken and \
             returns a denial error for the previous room rather than waiting for the timeout."
        } else {
            ""
        };
        let mut tools = vec![
            json!({
                "name": ROOM_SEND_TOOL,
                "description": format!(
                    "Post a message to a switchboard chat room. The sender (`from`) is stamped \
                     automatically from your authenticated identity.{default_note} Allowed rooms: {allowed}."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "room": { "type": "string", "description": room_arg_desc },
                        "body": { "type": "string", "description": "Message body" },
                        "to": { "type": "string", "description": "Optional addressee label" },
                        "type": { "type": "string", "description": "Optional message type label (default: message)" },
                        "ref": { "type": "string", "description": "Optional opaque correlation string echoed back on the message (conventionally the id of the message being replied to; not a URL)" }
                    },
                    "required": send_required,
                    "additionalProperties": false
                }
            }),
            json!({
                "name": ROOM_FETCH_TOOL,
                "description": format!(
                    "Fetch pending unread messages from a switchboard chat room without blocking. \
                     Own messages are filtered out and your server-side read cursor advances on \
                     delivery.{default_note} Allowed rooms: {allowed}."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "room": { "type": "string", "description": room_arg_desc },
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": chat::MAX_FETCH_LIMIT,
                            "description": "Maximum messages to return (default 100)"
                        },
                        "from": {
                            "oneOf": [
                                { "type": "string", "pattern": "\\S" },
                                {
                                    "type": "array",
                                    "items": { "type": "string", "pattern": "\\S" }
                                }
                            ],
                            "description": "Optional sender filter (single non-empty string or array of non-empty strings, OR, exact match on `from`; values are trimmed during normalization). Your read cursor still advances past filtered-out messages."
                        },
                        "mention": {
                            "oneOf": [
                                { "type": "string", "pattern": "^\\s*@?\\s*\\S" },
                                {
                                    "type": "array",
                                    "items": { "type": "string", "pattern": "^\\s*@?\\s*\\S" }
                                }
                            ],
                            "description": "Optional mention filter (single non-empty string or array of non-empty strings, OR, token-boundary `@<name>` match in body, stackable with `from`; values are trimmed and a single leading `@` is stripped during normalization). Your read cursor still advances past filtered-out messages."
                        }
                    },
                    "required": read_required,
                    "additionalProperties": false
                }
            }),
            json!({
                "name": ROOM_POLL_TOOL,
                "description": format!(
                    "Long-poll a switchboard chat room for new unread messages (wait capped at \
                     {MAX_ROOM_POLL_WAIT_SECS}s). Own messages are filtered out and your \
                     server-side read cursor advances on delivery.{default_note}{poll_switch_note} Allowed rooms: {allowed}."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "room": { "type": "string", "description": room_arg_desc },
                        "wait_secs": {
                            "type": "number",
                            "minimum": 0,
                            "maximum": MAX_ROOM_POLL_WAIT_SECS,
                            "description": format!("Seconds to wait for new messages (default {DEFAULT_ROOM_POLL_WAIT_SECS}, max {MAX_ROOM_POLL_WAIT_SECS})")
                        },
                        "from": {
                            "oneOf": [
                                { "type": "string", "pattern": "\\S" },
                                {
                                    "type": "array",
                                    "items": { "type": "string", "pattern": "\\S" }
                                }
                            ],
                            "description": "Optional sender filter (single non-empty string or array of non-empty strings, OR, exact match on `from`; values are trimmed during normalization). Poll wakes only when a matching message arrives; your read cursor still advances past filtered-out messages."
                        },
                        "mention": {
                            "oneOf": [
                                { "type": "string", "pattern": "^\\s*@?\\s*\\S" },
                                {
                                    "type": "array",
                                    "items": { "type": "string", "pattern": "^\\s*@?\\s*\\S" }
                                }
                            ],
                            "description": "Optional mention filter (single non-empty string or array of non-empty strings, OR, token-boundary `@<name>` match in body, stackable with `from`; values are trimmed and a single leading `@` is stripped during normalization). Poll wakes only when a matching message arrives; your read cursor still advances past filtered-out messages."
                        }
                    },
                    "required": read_required,
                    "additionalProperties": false
                }
            }),
        ];
        if manage_rooms {
            tools.push(json!({
                "name": ROOM_LIST_TOOL,
                "description": "List switchboard chat rooms visible to the caller.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_archived": { "type": "boolean", "description": "Include archived rooms (default false)" }
                    },
                    "additionalProperties": false
                }
            }));
            tools.push(json!({
                "name": ROOM_CREATE_TOOL,
                "description": "Create a new runtime-managed chat room (requires manage_rooms capability).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Lowercase room slug ([a-z0-9-]{1,64})" },
                        "title": { "type": "string", "description": "Optional room title" },
                        "description": { "type": "string", "description": "Optional room description" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            }));
            tools.push(json!({
                "name": ROOM_UPDATE_TOOL,
                "description": "Update a runtime-managed chat room's title, description, or archive state (requires manage_rooms and creator ownership).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Room name" },
                        "title": { "type": "string", "description": "Updated room title" },
                        "description": { "type": "string", "description": "Updated room description" },
                        "archived": { "type": "boolean", "description": "Archive (true) or unarchive (false) the room" }
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            }));
            tools.push(json!({
                "name": ROOM_DELETE_TOOL,
                "description": "Delete an archived runtime-managed chat room (requires manage_rooms, creator ownership, and exact confirm echo of room name).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Room name to delete" },
                        "confirm": { "type": "string", "description": "Must exactly echo the room name" }
                    },
                    "required": ["name", "confirm"],
                    "additionalProperties": false
                }
            }));
        }
        tools
    }

    fn r2_presign_put_tool(prefixes: &BTreeSet<String>, r2: &crate::r2::R2Service) -> Value {
        let cfg = r2.config();
        let allowed: Vec<&str> = prefixes.iter().map(String::as_str).collect();
        json!({
            "name": R2_PRESIGN_PUT_TOOL,
            "description": format!(
                "Issue a short-lived PUT-only presigned URL for uploading an object to the \
                 low-trust staging bucket `{}` under one of your allowed prefixes ({}). \
                 Object keys are generated server-side; `content_length` is required and signed. \
                 Never upload secrets, credentials, or PII.",
                cfg.bucket,
                allowed.join(", ")
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prefix": {
                        "type": "string",
                        "description": "Object key prefix (must end with `/` and match your allowlist)"
                    },
                    "filename": {
                        "type": "string",
                        "description": "Optional basename appended after the server-generated timestamp and random id"
                    },
                    "content_length": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": cfg.max_content_length_bytes,
                        "description": "Exact payload byte length (required and signed)"
                    },
                    "content_type": {
                        "type": "string",
                        "description": "Optional MIME Content-Type header (if provided, signed exactly)"
                    },
                    "ttl_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": cfg.max_ttl_secs,
                        "description": format!(
                            "Optional URL lifetime in seconds (default {}, max {}; values above max are rejected)",
                            cfg.default_ttl_secs, cfg.max_ttl_secs
                        )
                    }
                },
                "required": ["prefix", "content_length"],
                "additionalProperties": false
            }
        })
    }

    fn live_client_r2_prefixes(&self, who: &Caller) -> BTreeSet<String> {
        if who.is_session {
            return BTreeSet::new();
        }
        let Some(token) = &who.client_token else {
            return BTreeSet::new();
        };
        let now = crate::session_clients::current_unix_secs();
        let auth = self.auth.read();
        auth.clients
            .iter()
            .find(|client| {
                client.principal.name == who.principal
                    && !client.is_expired_at(now)
                    && !client.is_session_client()
                    && client.token.matches(token)
            })
            .map(|client| client.principal.r2_prefixes.clone())
            .unwrap_or_default()
    }

    async fn tools_list(&self, who: &Caller, id: Value, request: Value) -> Value {
        let live_r2_prefixes = self.live_client_r2_prefixes(who);
        let builtin_tools = |computer: Option<&str>| -> Vec<Value> {
            let mut list = Vec::new();
            if let Some(computer) = computer {
                list.push(Self::status_tool(computer));
            }
            let live_rooms = self
                .live_client_room_state(who)
                .map(|s| s.rooms)
                .unwrap_or_default();
            list.extend(Self::room_tools(
                &live_rooms,
                who.manage_rooms,
                who.is_session,
            ));
            if let Some(r2) = &self.r2 {
                if !who.is_session && !live_r2_prefixes.is_empty() {
                    list.push(Self::r2_presign_put_tool(&live_r2_prefixes, r2));
                }
            }
            list
        };
        let (Some(computer), Some(tools_allow)) = (&who.computer, &who.tools) else {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": builtin_tools(None) }
            });
        };
        let only_builtins = || {
            json!({
                "jsonrpc": "2.0",
                "id": id.clone(),
                "result": { "tools": builtin_tools(Some(computer)) }
            })
        };
        let forwarded = json!({
            "jsonrpc": "2.0",
            "method": "tools/list",
            "params": request.get("params").cloned().unwrap_or_else(|| json!({}))
        });
        let mut response = match self
            .hub
            .call(
                computer,
                &who.principal,
                who.max_inflight,
                forwarded,
                self.timeouts.control,
            )
            .await
        {
            Ok(response) => response,
            Err(CallError::NotAttached) => return only_builtins(),
            Err(error) => return rpc_error(id, error.rpc_code(), error.message()),
        };
        if let Some(error) = response.get("error") {
            // Not an error to the caller: an MCP client may drop a server whose
            // tools/list fails. `vm_status` (and rooms) stay callable.
            tracing::warn!(%error, computer = %computer,
                           "computer answered tools/list with an error");
            return only_builtins();
        }
        let Some(tools) = response
            .get_mut("result")
            .and_then(|r| r.get_mut("tools"))
            .and_then(Value::as_array_mut)
        else {
            return only_builtins();
        };
        tools.retain(|tool| {
            tool.get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| {
                    name != STATUS_TOOL
                        && name != R2_PRESIGN_PUT_TOOL
                        && !is_room_tool(name)
                        && tools_allow.allows(name)
                })
        });
        tools.extend(builtin_tools(Some(computer)));
        // Pagination stays the computer's business; the cursor passes through.
        if let Some(object) = response.as_object_mut() {
            object.insert("id".into(), id);
        }
        response
    }

    #[allow(clippy::too_many_arguments)]
    async fn tools_call(
        &self,
        who: &Caller,
        id: Value,
        request: Value,
        default_from: Option<&[String]>,
        default_mention: Option<&[String]>,
        peer: Option<&str>,
        request_id: Option<&str>,
    ) -> Value {
        let params = request.get("params");
        let Some(name) = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return rpc_error(id, -32602, "tools/call needs params.name");
        };
        if name.is_empty() || name.chars().count() > MAX_TOOL_NAME_CHARS {
            return rpc_error(id, -32602, "params.name must be 1-128 characters");
        }
        let arguments = params.and_then(|p| p.get("arguments"));
        if arguments.is_some_and(|a| !a.is_object()) {
            return rpc_error(id, -32602, "params.arguments must be an object");
        }

        if name == R2_PRESIGN_PUT_TOOL {
            return self.call_r2_presign_put(who, id, arguments, peer, request_id);
        }

        if is_room_tool(&name) {
            return self
                .call_room_tool(who, id, &name, arguments, default_from, default_mention)
                .await;
        }

        let Some(computer) = &who.computer else {
            return tool_result(
                id,
                format!(
                    "tool `{name}` is not allowed for `{}` (no computer configured)",
                    who.principal
                ),
                None,
                true,
            );
        };
        let Some(tools_allow) = &who.tools else {
            return tool_result(
                id,
                format!(
                    "tool `{name}` is not allowed for `{}` (no computer configured)",
                    who.principal
                ),
                None,
                true,
            );
        };

        let started = Instant::now();
        let audit_args = self.audit.args_for(arguments, who.audit_args);
        let record = |outcome: &str, code: Option<i64>, bytes: usize| {
            self.audit.event(
                "call",
                json!({
                    "principal": who.principal,
                    "computer": computer,
                    "tool": name,
                    "outcome": outcome,
                    "error_code": code,
                    "ms": started.elapsed().as_millis() as u64,
                    "response_bytes": bytes,
                    "args": audit_args.clone(),
                }),
            );
        };

        if name == STATUS_TOOL {
            let status = self
                .hub
                .status(computer, self.hub.shows_internals(who.wildcard));
            record("ok", None, 0);
            return tool_result(id, status.to_string(), Some(status), false);
        }

        if !tools_allow.allows(&name) {
            record("denied", None, 0);
            return tool_result(
                id,
                format!(
                    "tool `{name}` is not allowed for `{}` on `{computer}` by the switchboard's policy",
                    who.principal
                ),
                None,
                true,
            );
        }

        let forwarded = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": params.cloned().unwrap_or_else(|| json!({}))
        });
        match self
            .hub
            .call(
                computer,
                &who.principal,
                who.max_inflight,
                forwarded,
                self.timeouts.for_tool(&name),
            )
            .await
        {
            Ok(mut response) => {
                let bytes = response.to_string().len();
                let outcome = if response.get("error").is_some() {
                    "rpc_error"
                } else if response.pointer("/result/isError") == Some(&Value::Bool(true)) {
                    "tool_error"
                } else {
                    "ok"
                };
                let code = response.pointer("/error/code").and_then(Value::as_i64);
                record(outcome, code, bytes);
                if let Some(object) = response.as_object_mut() {
                    object.insert("id".into(), id);
                }
                response
            }
            // Offline is a tool result, not a protocol error, so an MCP client
            // keeps the server and the agent can read why.
            Err(CallError::NotAttached) => {
                record("not_attached", Some(CallError::NotAttached.rpc_code()), 0);
                tool_result(id, CallError::NotAttached.message().into(), None, true)
            }
            Err(error) => {
                let outcome = match error {
                    CallError::Timeout => "timeout",
                    CallError::TooManyInFlight => "overloaded",
                    _ => "disconnected",
                };
                record(outcome, Some(error.rpc_code()), 0);
                rpc_error(id, error.rpc_code(), error.message())
            }
        }
    }

    fn call_r2_presign_put(
        &self,
        who: &Caller,
        id: Value,
        arguments: Option<&Value>,
        peer: Option<&str>,
        request_id: Option<&str>,
    ) -> Value {
        let deny =
            |reason: &str, prefix: Option<&str>, content_length: Option<u64>, msg: String| {
                self.audit.event(
                    "r2_presign_denied",
                    json!({
                        "principal": who.principal,
                        "peer": peer,
                        "request_id": request_id,
                        "prefix": prefix,
                        "content_length": content_length,
                        "reason": reason,
                    }),
                );
                let formatted = if msg.starts_with("r2_presign_put refused:") {
                    msg
                } else {
                    format!("r2_presign_put refused: {reason}: {msg}")
                };
                tool_result(
                    id.clone(),
                    formatted,
                    Some(json!({ "error": reason })),
                    true,
                )
            };

        if who.is_session {
            return deny(
                "session_client_forbidden",
                None,
                None,
                format!(
                    "session-scoped caller `{}` is not allowed to use `{R2_PRESIGN_PUT_TOOL}`",
                    who.principal
                ),
            );
        }

        let Some(r2) = &self.r2 else {
            return deny(
                "r2_not_configured",
                None,
                None,
                format!("`{R2_PRESIGN_PUT_TOOL}` is not configured on this switchboard"),
            );
        };

        let allowed_prefixes = self.live_client_r2_prefixes(who);
        if allowed_prefixes.is_empty() {
            return deny(
                "no_r2_prefixes",
                None,
                None,
                format!(
                    "caller `{}` is not allowed to use `{R2_PRESIGN_PUT_TOOL}`",
                    who.principal
                ),
            );
        }

        let empty = Map::new();
        let args = arguments.and_then(Value::as_object).unwrap_or(&empty);
        for key in args.keys() {
            if !matches!(
                key.as_str(),
                "prefix" | "filename" | "content_length" | "content_type" | "ttl_secs"
            ) {
                return deny(
                    "unexpected_argument",
                    None,
                    None,
                    format!("unexpected argument `{key}`"),
                );
            }
        }

        let Some(prefix) = args.get("prefix").and_then(Value::as_str) else {
            return deny(
                "missing_prefix",
                None,
                None,
                "`prefix` is required and must be a string".to_owned(),
            );
        };

        let Some(content_length) = args.get("content_length").and_then(Value::as_u64) else {
            return deny(
                "missing_content_length",
                Some(prefix),
                None,
                "`content_length` is required and must be a positive integer".to_owned(),
            );
        };

        let filename = match args.get("filename") {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) => Some(s),
                None => {
                    return deny(
                        "invalid_filename",
                        Some(prefix),
                        Some(content_length),
                        "`filename` must be a string".to_owned(),
                    );
                }
            },
        };

        let content_type = match args.get("content_type") {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) => Some(s),
                None => {
                    return deny(
                        "invalid_content_type",
                        Some(prefix),
                        Some(content_length),
                        "`content_type` must be a string".to_owned(),
                    );
                }
            },
        };

        let ttl_secs = match args.get("ttl_secs") {
            None => None,
            Some(v) => match v.as_u64() {
                Some(n) => Some(n),
                None => {
                    return deny(
                        "invalid_ttl_secs",
                        Some(prefix),
                        Some(content_length),
                        "`ttl_secs` must be a positive integer".to_owned(),
                    );
                }
            },
        };

        match r2.presign_put(
            &who.principal,
            &allowed_prefixes,
            crate::r2::PresignPutRequest {
                prefix,
                filename,
                content_length,
                content_type,
                ttl_secs,
            },
        ) {
            Ok((response, key_fingerprint)) => {
                // Audit records issuance metadata ONLY — never the signed URL or signature.
                self.audit.event(
                    "r2_presign",
                    json!({
                        "principal": who.principal,
                        "peer": peer,
                        "request_id": request_id,
                        "bucket": response.bucket,
                        "prefix": prefix,
                        "key": response.key,
                        "content_length": response.content_length,
                        "content_type": response.content_type,
                        "ttl_secs": response.ttl_secs,
                        "expires_at": response.expires_at,
                        "key_fingerprint": key_fingerprint,
                    }),
                );
                let payload = serde_json::to_value(&response).unwrap_or_else(|_| json!({}));
                tool_result(id, payload.to_string(), Some(payload), false)
            }
            Err(err) => deny(
                &err.reason,
                Some(prefix),
                Some(content_length),
                format!("r2_presign_put refused: {}", err.reason),
            ),
        }
    }

    fn live_client_room_state(&self, who: &Caller) -> Option<LiveRoomState> {
        if let Some(token) = &who.client_token {
            let now = crate::session_clients::current_unix_secs();
            let auth = self.auth.read();
            return auth
                .clients
                .iter()
                .find(|client| {
                    client.principal.name == who.principal
                        && !client.is_expired_at(now)
                        && client.token.matches(token)
                })
                .map(|client| LiveRoomState {
                    rooms: client.principal.rooms.clone(),
                    manage_rooms: client.principal.manage_rooms,
                    session_room: client.session_room.clone(),
                    session_room_identity: client.session_room_identity.clone(),
                });
        }
        self.pty_rooms
            .read()
            .get(&who.principal)
            .map(|rooms| LiveRoomState {
                rooms: rooms.clone(),
                manage_rooms: false,
                session_room: None,
                session_room_identity: None,
            })
    }

    fn live_client_rooms(&self, who: &Caller) -> Option<(BTreeSet<String>, bool)> {
        self.live_client_room_state(who)
            .map(|s| (s.rooms, s.manage_rooms))
    }

    fn is_room_member(&self, who: &Caller, room: &str) -> bool {
        let Some(state) = self.live_client_room_state(who) else {
            return false;
        };
        if who.is_session {
            if !state.rooms.contains(room) {
                return false;
            }
            let live_id = self.chat.room_identity(room);
            if live_id.is_none() || live_id != state.session_room_identity {
                self.audit.auth_failure(
                    "chat_room_identity_mismatch",
                    json!({
                        "principal": who.principal,
                        "room": audit_room(room),
                    }),
                );
                return false;
            }
            return true;
        }
        state.rooms.contains(room) || self.chat.is_runtime_creator(room, &who.principal)
    }

    fn is_deleted_for_caller(&self, who: &Caller, room: &str) -> bool {
        self.chat.is_deleted(room)
            && (self.is_room_member(who, room)
                || (!who.is_session && self.chat.is_deleted_creator(room, &who.principal)))
    }

    fn open_member_for(&self, who: &Caller, room: &str) -> MemberTicket {
        if !self.is_room_member(who, room) {
            return MemberTicket::Denied;
        }
        match self.chat.open_member(room) {
            Some(ticket) => MemberTicket::Open(ticket),
            None => MemberTicket::Unavailable,
        }
    }

    fn post_as_member(
        &self,
        who: &Caller,
        room: &str,
        post: chat::Post,
    ) -> Result<chat::Message, MemberTicket> {
        if !self.is_room_member(who, room) {
            return Err(MemberTicket::Denied);
        }
        let ticket = self
            .chat
            .open_member(room)
            .ok_or(MemberTicket::Unavailable)?;
        self.chat
            .post(&ticket, post)
            .ok_or(MemberTicket::Unavailable)
    }

    fn deny_room(&self, who: &Caller, id: Value, room: &str, tool: &str) -> Value {
        self.audit.event(
            "room_denied",
            json!({
                "principal": who.principal,
                "room": audit_room(room),
                "tool": tool,
            }),
        );
        tool_result(
            id,
            format!(
                "caller `{}` is not a member of room `{room}`",
                who.principal
            ),
            None,
            true,
        )
    }

    async fn call_room_tool(
        &self,
        who: &Caller,
        id: Value,
        tool: &str,
        arguments: Option<&Value>,
        default_from: Option<&[String]>,
        default_mention: Option<&[String]>,
    ) -> Value {
        let empty = Map::new();
        let args = arguments.and_then(Value::as_object).unwrap_or(&empty);
        if tool == ROOM_LIST_TOOL {
            return self.call_room_list(who, id, args);
        }
        if tool == ROOM_CREATE_TOOL {
            return self.call_room_create(who, id, args);
        }
        if tool == ROOM_UPDATE_TOOL {
            return self.call_room_update(who, id, args);
        }
        if tool == ROOM_DELETE_TOOL {
            return self.call_room_delete(who, id, args);
        }
        let resolved_room = match args.get("room") {
            Some(v) => match v.as_str() {
                Some(r) => r.to_owned(),
                None => return rpc_error(id, -32602, "`room` must be a string"),
            },
            None => match self
                .live_client_room_state(who)
                .and_then(|s| s.session_room)
            {
                Some(r) => r,
                None => return rpc_error(id, -32602, "`room` must be a string"),
            },
        };
        let room = resolved_room.as_str();
        if matches!(tool, ROOM_FETCH_TOOL | ROOM_POLL_TOOL) && self.is_deleted_for_caller(who, room)
        {
            return Self::room_deleted_result(id, room);
        }
        if !self.is_room_member(who, room) {
            return self.deny_room(who, id, room, tool);
        }

        match tool {
            ROOM_SEND_TOOL => self.call_room_send(who, id, room, args).await,
            ROOM_FETCH_TOOL => {
                self.call_room_fetch(who, id, room, args, default_from, default_mention)
                    .await
            }
            ROOM_POLL_TOOL => {
                self.call_room_poll(who, id, room, args, default_from, default_mention)
                    .await
            }
            _ => rpc_error(id, -32601, "unknown room tool"),
        }
    }

    fn room_deleted_result(id: Value, room: &str) -> Value {
        let payload = json!({
            "error": format!("room `{room}` has been deleted"),
            "code": "ROOM_DELETED",
            "reset": true,
            "deleted": true,
        });
        tool_result(
            id,
            payload["error"].as_str().unwrap().to_owned(),
            Some(payload),
            true,
        )
    }

    fn call_room_list(&self, who: &Caller, id: Value, args: &Map<String, Value>) -> Value {
        for key in args.keys() {
            if key != "include_archived" {
                return rpc_error(id, -32602, &format!("unexpected argument `{key}`"));
            }
        }
        let include_archived = match args.get("include_archived") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => return rpc_error(id, -32602, "`include_archived` must be a boolean"),
            },
        };
        let (allowlist, live_session_room_id) = self
            .live_client_room_state(who)
            .map(|s| (s.rooms, s.session_room_identity))
            .unwrap_or_default();
        let owner_name = if who.is_session {
            ""
        } else {
            who.principal.as_str()
        };
        let mut rooms = self
            .chat
            .list_rooms_for(owner_name, &allowlist, include_archived);
        if who.is_session {
            rooms.retain(|r| {
                let live_id = self.chat.room_identity(&r.name);
                live_id.is_some() && live_id == live_session_room_id
            });
        }
        let payload = json!({ "rooms": rooms });
        tool_result(id, payload.to_string(), Some(payload), false)
    }

    fn call_room_create(&self, who: &Caller, id: Value, args: &Map<String, Value>) -> Value {
        for key in args.keys() {
            if !matches!(key.as_str(), "name" | "title" | "description") {
                return rpc_error(id, -32602, &format!("unexpected argument `{key}`"));
            }
        }
        let manage_rooms = self
            .live_client_rooms(who)
            .is_some_and(|(_, can_manage)| can_manage);
        if !manage_rooms {
            self.audit.event(
                "room_create_denied",
                json!({
                    "principal": who.principal,
                    "reason": "missing_manage_rooms_capability",
                }),
            );
            let payload = json!({
                "error": format!("caller `{}` lacks `manage_rooms` capability", who.principal),
                "code": "FORBIDDEN",
            });
            return tool_result(
                id,
                payload["error"].as_str().unwrap().to_owned(),
                Some(payload),
                true,
            );
        }
        let Some(name) = args.get("name").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "`name` must be a string");
        };
        let title = match args.get("title") {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) => Some(s.to_owned()),
                None => return rpc_error(id, -32602, "`title` must be a string"),
            },
        };
        let description = match args.get("description") {
            None => None,
            Some(v) => match v.as_str() {
                Some(s) => Some(s.to_owned()),
                None => return rpc_error(id, -32602, "`description` must be a string"),
            },
        };
        match self
            .chat
            .create_runtime_room(name, &who.principal, title, description)
        {
            Ok(summary) => {
                self.audit.event(
                    "room_create",
                    json!({
                        "principal": who.principal,
                        "room": audit_room(&summary.name),
                        "config_managed": summary.config_managed,
                    }),
                );
                let payload = json!({ "room": summary });
                tool_result(id, payload.to_string(), Some(payload), false)
            }
            Err(chat::CreateRoomError::InvalidName(msg)) => rpc_error(id, -32602, msg),
            Err(chat::CreateRoomError::ConfigManaged) => {
                let payload = json!({
                    "error": format!("room `{name}` is managed by config and is read-only"),
                    "code": "ROOM_CONFIG_MANAGED",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            Err(chat::CreateRoomError::AlreadyExists) => {
                let payload = json!({
                    "error": format!("room `{name}` already exists"),
                    "code": "ROOM_ALREADY_EXISTS",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            Err(chat::CreateRoomError::Closed) => {
                tool_result(id, "switchboard is shutting down".to_owned(), None, true)
            }
        }
    }

    fn call_room_update(&self, who: &Caller, id: Value, args: &Map<String, Value>) -> Value {
        for key in args.keys() {
            if !matches!(key.as_str(), "name" | "title" | "description" | "archived") {
                return rpc_error(id, -32602, &format!("unexpected argument `{key}`"));
            }
        }
        let manage_rooms = self
            .live_client_rooms(who)
            .is_some_and(|(_, can_manage)| can_manage);
        let Some(name) = args.get("name").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "`name` must be a string");
        };
        if !manage_rooms {
            self.audit.event(
                "room_update_denied",
                json!({
                    "principal": who.principal,
                    "room": audit_room(name),
                    "reason": "missing_manage_rooms_capability",
                }),
            );
            let payload = json!({
                "error": format!("caller `{}` lacks `manage_rooms` capability", who.principal),
                "code": "FORBIDDEN",
            });
            return tool_result(
                id,
                payload["error"].as_str().unwrap().to_owned(),
                Some(payload),
                true,
            );
        }
        let opt_str = |key: &str| -> Result<Option<String>, Value> {
            match args.get(key) {
                None => Ok(None),
                Some(v) => v.as_str().map(|s| Some(s.to_owned())).ok_or_else(|| {
                    rpc_error(id.clone(), -32602, &format!("`{key}` must be a string"))
                }),
            }
        };
        let title = match opt_str("title") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let description = match opt_str("description") {
            Ok(v) => v,
            Err(e) => return e,
        };
        let archived = match args.get("archived") {
            None => None,
            Some(v) => match v.as_bool() {
                Some(b) => Some(b),
                None => return rpc_error(id, -32602, "`archived` must be a boolean"),
            },
        };
        match self
            .chat
            .update_runtime_room(name, &who.principal, title, description, archived)
        {
            Ok(summary) => {
                self.audit.event(
                    "room_update",
                    json!({
                        "principal": who.principal,
                        "room": audit_room(&summary.name),
                        "archived": summary.archived,
                    }),
                );
                let payload = json!({ "room": summary });
                tool_result(id, payload.to_string(), Some(payload), false)
            }
            Err(chat::UpdateRoomError::NotFound) => {
                let payload = json!({ "error": format!("room `{name}` not found"), "code": "ROOM_NOT_FOUND" });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            Err(chat::UpdateRoomError::ConfigManaged) => {
                let payload = json!({
                    "error": format!("room `{name}` is managed by config and is read-only"),
                    "code": "ROOM_CONFIG_MANAGED",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            Err(chat::UpdateRoomError::Forbidden) => {
                self.audit.event(
                    "room_update_denied",
                    json!({
                        "principal": who.principal,
                        "room": audit_room(name),
                        "reason": "not_room_creator",
                    }),
                );
                let payload = json!({
                    "error": format!("caller `{}` is not the creator of room `{name}`", who.principal),
                    "code": "FORBIDDEN",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            Err(chat::UpdateRoomError::Closed) => {
                tool_result(id, "switchboard is shutting down".to_owned(), None, true)
            }
        }
    }

    fn call_room_delete(&self, who: &Caller, id: Value, args: &Map<String, Value>) -> Value {
        for key in args.keys() {
            if !matches!(key.as_str(), "name" | "confirm") {
                return rpc_error(id, -32602, &format!("unexpected argument `{key}`"));
            }
        }
        let manage_rooms = self
            .live_client_rooms(who)
            .is_some_and(|(_, can_manage)| can_manage);
        let Some(name) = args.get("name").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "`name` must be a string");
        };
        if !manage_rooms {
            self.audit.event(
                "room_delete_denied",
                json!({
                    "principal": who.principal,
                    "room": audit_room(name),
                    "reason": "missing_manage_rooms_capability",
                }),
            );
            let payload = json!({
                "error": format!("caller `{}` lacks `manage_rooms` capability", who.principal),
                "code": "FORBIDDEN",
            });
            return tool_result(
                id,
                payload["error"].as_str().unwrap().to_owned(),
                Some(payload),
                true,
            );
        }
        let Some(confirm) = args.get("confirm").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "`confirm` must be a string");
        };
        let _auth_guard = self.auth_mutation.lock();
        if let Err(err) = self
            .chat
            .check_delete_runtime_room(name, confirm, &who.principal)
        {
            return self.delete_room_error_result(who, id, name, err);
        }
        let revoked_sessions = match self.session_clients.delete_for_room(name) {
            Ok(removed) => removed,
            Err(err) => {
                let payload = json!({
                    "error": format!("failed to revoke room session clients: {err}"),
                    "code": "INTERNAL_ERROR",
                });
                return tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                );
            }
        };
        match self.chat.delete_runtime_room(name, confirm, &who.principal) {
            Ok(()) => {
                crate::server::finish_room_session_revocation(
                    &self.auth,
                    &self.reload_tx,
                    &self.audit,
                    name,
                    revoked_sessions,
                );
                self.audit.event(
                    "room_delete",
                    json!({
                        "principal": who.principal,
                        "room": audit_room(name),
                    }),
                );
                let payload = json!({ "deleted": true, "room": name });
                tool_result(id, payload.to_string(), Some(payload), false)
            }
            Err(err) => {
                crate::server::finish_room_session_revocation(
                    &self.auth,
                    &self.reload_tx,
                    &self.audit,
                    name,
                    revoked_sessions,
                );
                self.delete_room_error_result(who, id, name, err)
            }
        }
    }

    fn delete_room_error_result(
        &self,
        who: &Caller,
        id: Value,
        name: &str,
        err: chat::DeleteRoomError,
    ) -> Value {
        match err {
            chat::DeleteRoomError::NotFound => {
                let payload = json!({ "error": format!("room `{name}` not found"), "code": "ROOM_NOT_FOUND" });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            chat::DeleteRoomError::ConfigManaged => {
                let payload = json!({
                    "error": format!("room `{name}` is managed by config and is read-only"),
                    "code": "ROOM_CONFIG_MANAGED",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            chat::DeleteRoomError::Forbidden => {
                self.audit.event(
                    "room_delete_denied",
                    json!({
                        "principal": who.principal,
                        "room": audit_room(name),
                        "reason": "not_room_creator",
                    }),
                );
                let payload = json!({
                    "error": format!("caller `{}` is not the creator of room `{name}`", who.principal),
                    "code": "FORBIDDEN",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            chat::DeleteRoomError::ConfirmationMismatch => {
                let payload = json!({
                    "error": format!("confirm must echo room name `{name}`"),
                    "code": "CONFIRMATION_MISMATCH",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            chat::DeleteRoomError::NotArchived => {
                let payload = json!({
                    "error": format!("room `{name}` must be archived before deletion"),
                    "code": "ROOM_NOT_ARCHIVED",
                });
                tool_result(
                    id,
                    payload["error"].as_str().unwrap().to_owned(),
                    Some(payload),
                    true,
                )
            }
            chat::DeleteRoomError::Closed => {
                tool_result(id, "switchboard is shutting down".to_owned(), None, true)
            }
        }
    }

    async fn call_room_send(
        &self,
        who: &Caller,
        id: Value,
        room: &str,
        args: &Map<String, Value>,
    ) -> Value {
        if args.contains_key("from") {
            return tool_result(
                id,
                "cannot set `from`: sender identity is stamped by the switchboard".into(),
                None,
                true,
            );
        }
        for key in args.keys() {
            if !matches!(key.as_str(), "room" | "body" | "to" | "type" | "ref") {
                return rpc_error(id, -32602, &format!("unexpected argument `{key}`"));
            }
        }
        let Some(body) = args.get("body").and_then(Value::as_str) else {
            return rpc_error(id, -32602, "`body` must be a string");
        };
        let opt_str = |key: &str| -> Result<Option<String>, Value> {
            match args.get(key) {
                None => Ok(None),
                Some(v) => v.as_str().map(|s| Some(s.to_owned())).ok_or_else(|| {
                    rpc_error(id.clone(), -32602, &format!("`{key}` must be a string"))
                }),
            }
        };
        let to = match opt_str("to") {
            Ok(v) => v,
            Err(err) => return err,
        };
        let kind = match opt_str("type") {
            Ok(v) => v,
            Err(err) => return err,
        };
        let reference = match opt_str("ref") {
            Ok(v) => v,
            Err(err) => return err,
        };

        let post = chat::Post {
            from: who.principal.clone(),
            to,
            kind: kind.unwrap_or_else(|| "message".to_owned()),
            reference,
            body: body.to_owned(),
        };
        if let Err(problem) = chat::validate(&post) {
            return tool_result(id, problem, None, true);
        }
        if self.chat.is_archived(room) {
            let payload = json!({
                "error": format!("room `{room}` is archived and read-only"),
                "code": "ROOM_ARCHIVED",
            });
            return tool_result(
                id,
                payload["error"].as_str().unwrap().to_owned(),
                Some(payload),
                true,
            );
        }
        let message = match self.post_as_member(who, room, post) {
            Ok(message) => message,
            Err(MemberTicket::Denied) => return self.deny_room(who, id, room, ROOM_SEND_TOOL),
            Err(MemberTicket::Unavailable | MemberTicket::Open(_)) => {
                return tool_result(id, format!("room `{room}` is unavailable"), None, true);
            }
        };
        self.audit.event(
            "chat_send",
            json!({ "room": room, "from": message.from, "id": message.id, "via": "mcp" }),
        );
        let payload = json!({
            "id": message.id,
            "room": room,
            "from": message.from,
            "ts": message.ts,
        });
        tool_result(id, payload.to_string(), Some(payload), false)
    }

    fn resolve_list_filter(
        args: &Map<String, Value>,
        key: &str,
        default_values: Option<&[String]>,
    ) -> Result<Option<Vec<String>>, String> {
        if args.contains_key(key) {
            Self::parse_list_arg(args, key)
        } else {
            Ok(default_values.map(<[String]>::to_vec))
        }
    }

    fn parse_list_arg(args: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, String> {
        let Some(raw) = args.get(key) else {
            return Ok(None);
        };
        let normalize = |s: &str| -> Result<String, String> {
            let trimmed = s.trim();
            let normalized = if key == "mention" {
                trimmed.strip_prefix('@').unwrap_or(trimmed).trim()
            } else {
                trimmed
            };
            if normalized.is_empty() {
                return Err(format!("`{key}` entries must be non-empty strings"));
            }
            Ok(normalized.to_owned())
        };
        match raw {
            Value::String(s) => Ok(Some(vec![normalize(s)?])),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let Some(s) = item.as_str() else {
                        return Err(format!(
                            "`{key}` must be a non-empty string or an array of non-empty strings"
                        ));
                    };
                    let normalized = normalize(s)?;
                    if !out.iter().any(|existing| existing == &normalized) {
                        out.push(normalized);
                    }
                }
                Ok(if out.is_empty() { None } else { Some(out) })
            }
            _ => Err(format!(
                "`{key}` must be a non-empty string or an array of non-empty strings"
            )),
        }
    }

    async fn call_room_fetch(
        &self,
        who: &Caller,
        id: Value,
        room: &str,
        args: &Map<String, Value>,
        default_from: Option<&[String]>,
        default_mention: Option<&[String]>,
    ) -> Value {
        for key in args.keys() {
            if !matches!(key.as_str(), "room" | "limit" | "from" | "mention") {
                return rpc_error(id, -32602, &format!("unexpected argument `{key}`"));
            }
        }
        let from_filter = match Self::resolve_list_filter(args, "from", default_from) {
            Ok(f) => f,
            Err(msg) => return rpc_error(id, -32602, &msg),
        };
        let mention_filter = match Self::resolve_list_filter(args, "mention", default_mention) {
            Ok(f) => f,
            Err(msg) => return rpc_error(id, -32602, &msg),
        };
        let limit = match args.get("limit") {
            None => chat::DEFAULT_FETCH_LIMIT,
            Some(v) => match v.as_u64() {
                Some(n) if n >= 1 => (n as usize).clamp(1, chat::MAX_FETCH_LIMIT),
                _ => return rpc_error(id, -32602, "`limit` must be a positive integer"),
            },
        };
        let ticket = match self.open_member_for(who, room) {
            MemberTicket::Open(ticket) => ticket,
            MemberTicket::Denied => {
                if self.is_deleted_for_caller(who, room) {
                    return Self::room_deleted_result(id, room);
                }
                return self.deny_room(who, id, room, ROOM_FETCH_TOOL);
            }
            MemberTicket::Unavailable => {
                if self.is_deleted_for_caller(who, room) {
                    return Self::room_deleted_result(id, room);
                }
                return tool_result(id, format!("room `{room}` is unavailable"), None, true);
            }
        };
        match self
            .fetch_unread_step(
                who,
                room,
                &ticket,
                limit,
                from_filter.as_deref(),
                mention_filter.as_deref(),
            )
            .await
        {
            Ok((messages, latest, epoch)) => {
                self.audit.event(
                    "room_fetch",
                    json!({
                        "principal": who.principal,
                        "room": room,
                        "count": messages.len(),
                        "latest": latest,
                    }),
                );
                let payload = json!({
                    "room": room,
                    "messages": messages,
                    "latest": latest,
                    "epoch": epoch,
                });
                tool_result(id, payload.to_string(), Some(payload), false)
            }
            Err(StepError::Denied) => {
                if self.is_deleted_for_caller(who, room) {
                    return Self::room_deleted_result(id, room);
                }
                self.deny_room(who, id, room, ROOM_FETCH_TOOL)
            }
            Err(StepError::Message(problem)) => tool_result(id, problem, None, true),
        }
    }

    /// Long-poll a room for unread messages.
    ///
    /// If a session client's room scope is changed via
    /// `PATCH /v1/session-clients/{client_name}` while this poll is in flight,
    /// `reload_tx` wakes the select loop, live membership verification fails
    /// for the previous room, and the poll returns a denial error rather than
    /// waiting for the timeout. A poll that already fetched unread messages
    /// before the switch completes may finish delivering them if the switch
    /// lands after the final membership check.
    async fn call_room_poll(
        &self,
        who: &Caller,
        id: Value,
        room: &str,
        args: &Map<String, Value>,
        default_from: Option<&[String]>,
        default_mention: Option<&[String]>,
    ) -> Value {
        for key in args.keys() {
            if !matches!(key.as_str(), "room" | "wait_secs" | "from" | "mention") {
                return rpc_error(id, -32602, &format!("unexpected argument `{key}`"));
            }
        }
        let from_filter = match Self::resolve_list_filter(args, "from", default_from) {
            Ok(f) => f,
            Err(msg) => return rpc_error(id, -32602, &msg),
        };
        let mention_filter = match Self::resolve_list_filter(args, "mention", default_mention) {
            Ok(f) => f,
            Err(msg) => return rpc_error(id, -32602, &msg),
        };
        let wait = match args.get("wait_secs") {
            None => Duration::from_secs(DEFAULT_ROOM_POLL_WAIT_SECS),
            Some(v) => match v.as_f64() {
                Some(secs) if secs.is_finite() => {
                    let clamped = secs.clamp(0.0, MAX_ROOM_POLL_WAIT_SECS as f64);
                    Duration::from_secs_f64(clamped)
                }
                _ => return rpc_error(id, -32602, "`wait_secs` must be a finite number"),
            },
        };

        let deadline = tokio::time::Instant::now() + wait;
        let mut reload_rx = self.reload_tx.subscribe();
        loop {
            // Mark any reload before checking live membership so a reload
            // landing between the check and `select!` wakes the wait at once.
            let _ = reload_rx.borrow_and_update();

            let ticket = match self.open_member_for(who, room) {
                MemberTicket::Open(ticket) => ticket,
                MemberTicket::Denied => {
                    if self.is_deleted_for_caller(who, room) {
                        return Self::room_deleted_result(id, room);
                    }
                    return self.deny_room(who, id, room, ROOM_POLL_TOOL);
                }
                MemberTicket::Unavailable => {
                    if self.is_deleted_for_caller(who, room) {
                        return Self::room_deleted_result(id, room);
                    }
                    return tool_result(id, format!("room `{room}` is unavailable"), None, true);
                }
            };
            // Subscribe before reading so a post landing during or right after
            // the fetch below marks `rx` as changed and wakes the next loop.
            let Some(mut rx) = self.chat.watch(&ticket) else {
                continue;
            };
            let _ = rx.borrow_and_update();

            let (messages, latest, epoch) = match self
                .fetch_unread_step(
                    who,
                    room,
                    &ticket,
                    chat::DEFAULT_FETCH_LIMIT,
                    from_filter.as_deref(),
                    mention_filter.as_deref(),
                )
                .await
            {
                Ok(result) => result,
                Err(StepError::Denied) => {
                    if self.is_deleted_for_caller(who, room) {
                        return Self::room_deleted_result(id, room);
                    }
                    return self.deny_room(who, id, room, ROOM_POLL_TOOL);
                }
                Err(StepError::Message(problem)) => return tool_result(id, problem, None, true),
            };

            if who.is_expired() || !self.is_room_member(who, room) {
                return self.deny_room(who, id, room, ROOM_POLL_TOOL);
            }

            if !messages.is_empty() || wait.is_zero() || tokio::time::Instant::now() >= deadline {
                self.audit.event(
                    "room_poll",
                    json!({
                        "principal": who.principal,
                        "room": room,
                        "count": messages.len(),
                        "latest": latest,
                    }),
                );
                let payload = json!({
                    "room": room,
                    "messages": messages,
                    "latest": latest,
                    "epoch": epoch,
                });
                return tool_result(id, payload.to_string(), Some(payload), false);
            }

            let _parked = self.chat.park();
            let session_deadline = crate::session_clients::next_expiry_wakeup(who.expires_at);
            tokio::select! {
                () = ticket.revoked() => {}
                _ = rx.changed() => {}
                _ = reload_rx.changed() => {}
                () = tokio::time::sleep_until(deadline) => {}
                () = sleep_until_optional(session_deadline) => {}
            }
        }
    }

    async fn fetch_unread_step(
        &self,
        who: &Caller,
        room: &str,
        ticket: &chat::Ticket,
        limit: usize,
        from_filter: Option<&[String]>,
        mention_filter: Option<&[String]>,
    ) -> Result<(Vec<Arc<chat::Message>>, u64, u64), StepError> {
        let lock = self.cursors.step_lock(&who.principal, room);
        let _guard = lock.lock().await;
        loop {
            if !self.is_room_member(who, room) {
                return Err(StepError::Denied);
            }
            let cursor = self.cursors.get(&who.principal, room);
            let Some(page) = self.chat.fetch(ticket, cursor.after, cursor.epoch, limit) else {
                return Err(StepError::Message(format!("room `{room}` is unavailable")));
            };
            let next_cursor = if let Some(last) = page.messages.last() {
                RoomCursor {
                    after: last.id,
                    epoch: Some(page.epoch),
                }
            } else if page.reset || cursor.epoch != Some(page.epoch) {
                RoomCursor {
                    after: 0,
                    epoch: Some(page.epoch),
                }
            } else {
                cursor
            };
            if next_cursor != cursor {
                if !self.is_room_member(who, room) {
                    return Err(StepError::Denied);
                }
                if let Err(error) = self.cursors.update(&who.principal, room, next_cursor) {
                    tracing::error!(
                        %error,
                        principal = %who.principal,
                        room,
                        "failed to persist room cursor"
                    );
                    return Err(StepError::Message(
                        "failed to persist room cursor".to_owned(),
                    ));
                }
            }
            if !self.is_room_member(who, room) {
                return Err(StepError::Denied);
            }
            let page_len = page.messages.len();
            let visible: Vec<Arc<chat::Message>> = page
                .messages
                .into_iter()
                .filter(|m| {
                    m.from != who.principal
                        && from_filter.is_none_or(|allow| allow.iter().any(|s| s == &m.from))
                        && mention_filter
                            .is_none_or(|mentions| chat::body_mentions_any(&m.body, mentions))
                })
                .collect();
            if !visible.is_empty() || page_len < limit {
                return Ok((visible, page.latest, page.epoch));
            }
        }
    }
}

struct LiveRoomState {
    rooms: BTreeSet<String>,
    manage_rooms: bool,
    session_room: Option<String>,
    session_room_identity: Option<crate::chat::RoomIdentity>,
}

fn tool_result(id: Value, text: String, structured: Option<Value>, is_error: bool) -> Value {
    let mut result = json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    });
    if let Some(structured) = structured {
        result["structuredContent"] = structured;
    }
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

async fn sleep_until_optional(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(d).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_from_filter_uses_default_when_arg_absent() {
        let args = Map::new();
        assert_eq!(Mcp::resolve_list_filter(&args, "from", None), Ok(None));

        let default = vec!["alice".to_owned(), "bob".to_owned()];
        assert_eq!(
            Mcp::resolve_list_filter(&args, "from", Some(&default)),
            Ok(Some(vec!["alice".to_owned(), "bob".to_owned()]))
        );
    }

    #[test]
    fn resolve_from_filter_arg_takes_precedence_over_default() {
        let default = vec!["alice".to_owned(), "bob".to_owned()];

        let mut override_args = Map::new();
        override_args.insert("from".into(), json!(["eve"]));
        assert_eq!(
            Mcp::resolve_list_filter(&override_args, "from", Some(&default)),
            Ok(Some(vec!["eve".to_owned()]))
        );

        // Explicit empty array clears the query default.
        let mut clear_args = Map::new();
        clear_args.insert("from".into(), json!([]));
        assert_eq!(
            Mcp::resolve_list_filter(&clear_args, "from", Some(&default)),
            Ok(None)
        );

        // Single string `from` is accepted as a 1-element filter and overrides default.
        let mut single_args = Map::new();
        single_args.insert("from".into(), json!("eve"));
        assert_eq!(
            Mcp::resolve_list_filter(&single_args, "from", Some(&default)),
            Ok(Some(vec!["eve".to_owned()]))
        );

        // Invalid `from` argument (non-string, empty string, null, or invalid array item) still
        // errors even when a query default is present.
        for bad in [
            json!(123),
            json!(true),
            json!(null),
            json!(""),
            json!("   "),
            json!([123]),
            json!([""]),
        ] {
            let mut bad_args = Map::new();
            bad_args.insert("from".into(), bad);
            assert!(Mcp::resolve_list_filter(&bad_args, "from", Some(&default)).is_err());
        }

        // Same precedence applies to `mention` (both string and array), and a single leading `@` is stripped.
        let mention_default = vec!["b5-agy".to_owned()];
        let mut mention_override = Map::new();
        mention_override.insert("mention".into(), json!(["@agy"]));
        assert_eq!(
            Mcp::resolve_list_filter(&mention_override, "mention", Some(&mention_default)),
            Ok(Some(vec!["agy".to_owned()]))
        );
        let mut mention_single = Map::new();
        mention_single.insert("mention".into(), json!("@agy"));
        assert_eq!(
            Mcp::resolve_list_filter(&mention_single, "mention", Some(&mention_default)),
            Ok(Some(vec!["agy".to_owned()]))
        );

        // Bare "@" becomes empty after stripping and is rejected (both string and array).
        for bad_mention in [json!(["@"]), json!("@")] {
            let mut bare_at = Map::new();
            bare_at.insert("mention".into(), bad_mention);
            assert!(Mcp::resolve_list_filter(&bare_at, "mention", None).is_err());
        }
    }
}
