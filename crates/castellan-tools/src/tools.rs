//! The Castellan tool set: one HTTP request per call, the API's own answer passed through.
//!
//! Nothing here reaches past the API. There is no dependency on `castellan-api` at all, not
//! even for tests — the checks drive the shipped binary as a process — so every rule the
//! control plane enforces (the approval gate, the lease guard, the exec cap, the error codes)
//! is the rule the agent sees. This layer adds four things and no more: a per-call
//! idempotency key, its own output bound, the HTTP status beside the API's body, and a code
//! for "the API did not answer".

use std::time::Duration;

use serde_json::{Map, Value, json};

/// Bound on one field or one body, in raw bytes, before the result is framed. The API's own
/// caps are the outer bound (`EXEC_CAP` and `BODY_CAP`, 32 KiB each); this one is the layer's
/// own. It is **not** a bound on the whole result: stdout and stderr each clip here, and JSON
/// escaping can double a string again — [`TOOL_RESULT_CAP`] is the total.
pub const TOOL_OUTPUT_CAP: usize = 16 * 1024;

/// Bound on the whole result text, after clipping and escaping. Past it the result becomes
/// `{"truncated": true, "body": "<clipped text>"}`: a different shape, flagged, rather than a
/// document that says nothing about how much was lost.
pub const TOOL_RESULT_CAP: usize = 32 * 1024;

/// One HTTP call, one deadline. Longer than the API's 30 s request deadline on purpose: its
/// 504 has to arrive as a 504 rather than being cancelled here.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(40);

/// Why a call did not get an answer. The agent needs to tell "the request never left" from
/// "the request left and the answer did not arrive", because the second one may have created
/// something.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// The connection was never established: the request was not sent.
    Connect,
    /// The deadline passed with the request or its answer in flight: for a mutating tool the
    /// outcome is unknown.
    Timeout,
    /// The request was sent and no complete answer came back: the connection broke or was reset
    /// after the request went out. For a mutating tool the outcome is **as unknown as a
    /// timeout** — the call may have been carried out. The name stays `body` on the wire; the
    /// meaning is "sent, no complete answer".
    Body,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Connect => "connect",
            Kind::Timeout => "timeout",
            Kind::Body => "body",
        }
    }
}

/// What the API said. A transport failure is its own answer, because "the API is not there" is
/// not something the API said.
pub enum Answer {
    /// 2xx: the body is the resource, untouched.
    Ok { status: u16, body: Vec<u8> },
    /// The API answered with one of its own codes. Passed through verbatim, never renamed.
    Refused { status: u16, body: Vec<u8> },
    /// Nothing answered.
    Unreachable { kind: Kind, detail: String },
}

/// The answer to one tool call: a result text with the status it came with, or a protocol
/// error for a call that cannot become a request at all (an unknown tool, a missing argument,
/// an id that is not an id). The API never sees the last kind, so it is a JSON-RPC `-32602`
/// rather than a tool result.
#[derive(Debug)]
pub enum Reply {
    Ok {
        text: String,
        status: u16,
    },
    /// The API refused. Its body is the text, verbatim, and the result is `isError: true`.
    Refused {
        text: String,
        status: u16,
    },
    /// Nothing answered.
    Unreachable {
        kind: Kind,
        detail: String,
    },
    /// A JSON-RPC `-32602` message.
    Protocol(String),
}

pub struct Api {
    http: reqwest::Client,
    base: String,
    token: String,
    /// The per-process idempotency prefix ([`idem_key`]).
    session: String,
}

impl Api {
    pub fn new(base: String, token: String, session: String) -> Self {
        Api::with_timeout(base, token, session, CALL_TIMEOUT)
    }

    pub fn with_timeout(base: String, token: String, session: String, timeout: Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            // The bearer token goes to the API and nowhere else. Three defaults are turned off
            // for that: a proxy from the environment (harnesses routinely export one, and the
            // token would reach it in cleartext), a redirect (a 3xx would carry the header
            // wherever it points), and keep-alive (the server's header deadline closes an idle
            // pooled connection, and hyper-util's legacy client then re-sends a request that
            // was never written — a second attempt under the "one request per call" claim).
            // A proxy is a deliberate future addition behind config, not an env default.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(0)
            .build()
            .unwrap_or_else(|e| {
                eprintln!("castellan-tools: HTTP client: {e}");
                std::process::exit(2);
            });
        Api {
            http,
            base,
            token,
            session,
        }
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        key: &str,
        body: Option<&Value>,
        raw: Option<&[u8]>,
    ) -> Answer {
        let mut request = self
            .http
            .request(method, format!("{}{}", self.base, path))
            // The token exists in this header and in this process's environment, nowhere else:
            // it is never logged, never put in a result, never in argv.
            .bearer_auth(&self.token)
            .header("idempotency-key", key);
        if let Some(value) = body {
            request = request.json(value);
        }
        if let Some(bytes) = raw {
            request = request.body(bytes.to_vec());
        }
        match request.send().await {
            Ok(response) => {
                let status = response.status().as_u16();
                // `bytes()` buffers the whole body first. That buffer is bounded by the server
                // (`BODY_CAP`, 32 KiB), not by this layer; the clip below runs afterwards.
                match response.bytes().await {
                    Ok(body) => {
                        let body = body.to_vec();
                        if (200..300).contains(&status) {
                            Answer::Ok { status, body }
                        } else {
                            Answer::Refused { status, body }
                        }
                    }
                    Err(e) => Answer::Unreachable {
                        kind: Kind::Body,
                        detail: e.to_string(),
                    },
                }
            }
            Err(e) => Answer::Unreachable {
                kind: if e.is_connect() {
                    Kind::Connect
                } else if e.is_timeout() {
                    Kind::Timeout
                } else {
                    Kind::Body
                },
                detail: e.to_string(),
            },
        }
    }
}

/// Every tool this server exposes. There is no approval tool: create and branch carry an
/// approval a human issued, and an agent token can never mint, widen or revoke one.
pub fn list() -> Value {
    json!({ "tools": [
        mutating("sandbox_create",
             "Create an ephemeral sandbox from an image. Consumes one human-issued approval.",
             json!({"type": "object", "properties": {
                 "image": {"type": "string"},
                 "approval": {"type": "string", "description": "the approval id this create spends"},
                 "ttl_seconds": {"type": "integer", "description": "lease TTL; at most the approval's ceiling"},
                 "resource_class": {"type": "string"}
             }, "required": ["image", "approval"]})),
        mutating("sandbox_exec",
             "Run one command in a sandbox and return bounded stdout, stderr, exit code and truncation flag.",
             json!({"type": "object", "properties": {
                 "sandbox": {"type": "string"},
                 "argv": {"type": "array", "items": {"type": "string"}},
                 "max_bytes": {"type": "integer", "description": "capture bound; the server clamps it"}
             }, "required": ["sandbox", "argv"]})),
        mutating("sandbox_put_file",
             "Write a file inside a sandbox. `content` is UTF-8, or base64 when encoding is base64.",
             json!({"type": "object", "properties": {
                 "sandbox": {"type": "string"},
                 "path": {"type": "string", "description": "absolute path inside the sandbox"},
                 "content": {"type": "string"},
                 "encoding": {"type": "string", "enum": ["utf8", "base64"]}
             }, "required": ["sandbox", "path", "content"]})),
        tool("sandbox_get_file",
             "Read a file from a sandbox. UTF-8 is returned as text, anything else as base64.",
             json!({"type": "object", "properties": {
                 "sandbox": {"type": "string"},
                 "path": {"type": "string"}
             }, "required": ["sandbox", "path"]})),
        mutating("sandbox_snapshot",
             "Capture a stopped snapshot of a sandbox and publish it.",
             json!({"type": "object", "properties": {
                 "sandbox": {"type": "string"},
                 "name": {"type": "string"}
             }, "required": ["sandbox", "name"]})),
        mutating("sandbox_branch",
             "Create a sandbox from a snapshot. A branch is a create: it consumes an approval.",
             json!({"type": "object", "properties": {
                 "snapshot": {"type": "string"},
                 "approval": {"type": "string"},
                 "ttl_seconds": {"type": "integer"},
                 "resource_class": {"type": "string"}
             }, "required": ["snapshot", "approval"]})),
        mutating("sandbox_start",
             "Start a stopped sandbox.",
             json!({"type": "object", "properties": {"sandbox": {"type": "string"}},
                    "required": ["sandbox"]})),
        tool("sandbox_status",
             "Show one sandbox, including its lifecycle state.",
             json!({"type": "object", "properties": {"sandbox": {"type": "string"}},
                    "required": ["sandbox"]})),
        mutating("sandbox_destroy",
             "Destroy a sandbox and end its lease. Published snapshots are kept.",
             json!({"type": "object", "properties": {"sandbox": {"type": "string"}},
                    "required": ["sandbox"]})),
        tool("token_list",
             "List the caller's tokens. An agent sees only its own; a human sees the tenant's.",
             json!({"type": "object", "properties": {"limit": {"type": "integer"}},
                    "required": []})),
    ]})
}

fn tool(name: &str, description: &str, schema: Value) -> Value {
    json!({ "name": name, "description": description, "inputSchema": schema })
}

/// A tool that changes something. The note matters: a call that timed out — or that failed
/// after the request was sent — may still have happened, and asking again can allocate a
/// second resource. It says so for both transport kinds, because `body` (a reset after the
/// request went out) is as unknown as `timeout`; a `connect` failure is not, and the text
/// names the kinds rather than claiming every failure is ambiguous.
fn mutating(name: &str, description: &str, schema: Value) -> Value {
    tool(
        name,
        &format!(
            "{description} If it times out or fails after the request was sent (`timeout` or \
             `body`), the outcome is unknown: the call may still have happened, so do not retry \
             blindly and read state first where the id is known. A create or branch whose reply \
             was lost cannot be found through this surface (there is no list tool) and ends with \
             its lease TTL."
        ),
        schema,
    )
}

/// One tool call: exactly one request. No retry — a create, snapshot or branch allocates a
/// durable resource, and a retry that could double-create is worse than a failed call. The
/// idempotency key replays a same-id resend inside one process; it does **not** make a
/// re-asked call (a new id) safe, so a call that failed after the request went out must not be
/// repeated blindly — and for create or branch, whose reply carries the new id, there is no
/// list route here to find out what happened: the resource is bounded by its lease TTL.
pub async fn call(api: &Api, name: &str, args: &Value, key: &str) -> Reply {
    let result = match name {
        "sandbox_create" => {
            api.call(
                reqwest::Method::POST,
                "/v1/sandboxes",
                key,
                Some(&create_body(args)),
                None,
            )
            .await
        }
        "sandbox_branch" => match path_id(args, "snapshot") {
            Ok(snapshot) => {
                api.call(
                    reqwest::Method::POST,
                    &format!("/v1/snapshots/{}/branches", segment(&snapshot)),
                    key,
                    Some(&create_body(args)),
                    None,
                )
                .await
            }
            Err(fail) => return fail,
        },
        "sandbox_exec" => match (path_id(args, "sandbox"), args.get("argv")) {
            (Ok(sandbox), Some(argv)) if argv.is_array() => {
                let mut body = Map::new();
                body.insert("argv".into(), argv.clone());
                if let Some(max) = args.get("max_bytes") {
                    body.insert("max_bytes".into(), max.clone());
                }
                let answer = api
                    .call(
                        reqwest::Method::POST,
                        &format!("/v1/sandboxes/{}/exec", segment(&sandbox)),
                        key,
                        Some(&Value::Object(body)),
                        None,
                    )
                    .await;
                return exec_text(answer);
            }
            (Ok(_), _) => return Reply::Protocol("`argv` must be an array of strings".into()),
            (Err(fail), _) => return fail,
        },
        "sandbox_put_file" => match path_id(args, "sandbox") {
            Ok(sandbox) => {
                let path = match needed(args, "path") {
                    Ok(path) => path,
                    Err(fail) => return fail,
                };
                let content = match needed(args, "content") {
                    Ok(content) => content,
                    Err(fail) => return fail,
                };
                let bytes = match args.get("encoding") {
                    None => content.into_bytes(),
                    Some(Value::String(e)) if e == "utf8" => content.into_bytes(),
                    Some(Value::String(e)) if e == "base64" => match decode_base64(&content) {
                        Some(bytes) => bytes,
                        None => return Reply::Protocol("`content` is not valid base64".into()),
                    },
                    // `hex`, `utf-16`, a typo: the schema says two values, so anything else is
                    // refused instead of being treated as UTF-8.
                    Some(_) => {
                        return Reply::Protocol("`encoding` must be `utf8` or `base64`".into());
                    }
                };
                api.call(
                    reqwest::Method::PUT,
                    &format!(
                        "/v1/sandboxes/{}/files?path={}",
                        segment(&sandbox),
                        query(&path)
                    ),
                    key,
                    None,
                    Some(&bytes),
                )
                .await
            }
            Err(fail) => return fail,
        },
        "sandbox_get_file" => match (path_id(args, "sandbox"), needed(args, "path")) {
            (Ok(sandbox), Ok(path)) => {
                let answer = api
                    .call(
                        reqwest::Method::GET,
                        &format!(
                            "/v1/sandboxes/{}/files?path={}",
                            segment(&sandbox),
                            query(&path)
                        ),
                        key,
                        None,
                        None,
                    )
                    .await;
                return file_text(answer, &path);
            }
            (Err(fail), _) | (_, Err(fail)) => return fail,
        },
        "sandbox_snapshot" => match (path_id(args, "sandbox"), needed(args, "name")) {
            (Ok(sandbox), Ok(name)) => {
                api.call(
                    reqwest::Method::POST,
                    &format!("/v1/sandboxes/{}/snapshots", segment(&sandbox)),
                    key,
                    Some(&json!({ "name": name })),
                    None,
                )
                .await
            }
            (Err(fail), _) | (_, Err(fail)) => return fail,
        },
        "sandbox_start" | "sandbox_status" | "sandbox_destroy" => match path_id(args, "sandbox") {
            Ok(sandbox) => {
                let (method, path) = match name {
                    "sandbox_start" => (
                        reqwest::Method::POST,
                        format!("/v1/sandboxes/{}/start", segment(&sandbox)),
                    ),
                    "sandbox_destroy" => (
                        reqwest::Method::DELETE,
                        format!("/v1/sandboxes/{}", segment(&sandbox)),
                    ),
                    _ => (
                        reqwest::Method::GET,
                        format!("/v1/sandboxes/{}", segment(&sandbox)),
                    ),
                };
                api.call(method, &path, key, None, None).await
            }
            Err(fail) => return fail,
        },
        "token_list" => {
            let path = match args.get("limit").and_then(Value::as_u64) {
                Some(limit) => format!("/v1/tokens?limit={limit}"),
                None => "/v1/tokens".to_string(),
            };
            api.call(reqwest::Method::GET, &path, key, None, None).await
        }
        // Including `approval_mint`: there is no such tool, so the call makes no request.
        _ => return Reply::Protocol(format!("unknown tool: {name}")),
    };
    answer(result)
}

/// The create and branch body. Only the keys the caller gave, because the API refuses an
/// unknown field rather than ignoring it.
fn create_body(args: &Value) -> Value {
    let mut body = Map::new();
    for field in ["image", "approval", "ttl_seconds", "resource_class"] {
        if let Some(value) = args.get(field) {
            body.insert(field.into(), value.clone());
        }
    }
    Value::Object(body)
}

fn needed(args: &Value, field: &str) -> Result<String, Reply> {
    args.get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| Reply::Protocol(format!("`{field}` is required")))
}

/// An id this surface is willing to put in a path. The rule is the character class, not the
/// prefix: ASCII letters, digits, `_` and `-`, at most 64 bytes. A `.` is refused along with
/// `/`, `%` and control characters, so no value can be a dot segment (`..`) or add one.
///
/// This is the strict half of N3; [`segment`] is the second half. Percent-encoding alone is not
/// enough: `url` normalises `..` and `%2e%2e` alike, so a value that is allowed to *be* a dot
/// segment walks out of the route no matter how it is escaped.
fn id(value: &str, field: &str) -> Result<String, Reply> {
    let shaped = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if shaped {
        Ok(value.to_string())
    } else {
        Err(Reply::Protocol(format!(
            "`{field}` is not a valid id: ASCII letters, digits, `_` and `-`, at most 64 bytes"
        )))
    }
}

fn path_id(args: &Value, field: &str) -> Result<String, Reply> {
    let value = needed(args, field)?;
    id(&value, field)
}

/// Percent-encode one **path segment**: only unreserved characters survive, so a value cannot
/// add a segment, change the query, or end the path early. Defence in depth behind [`id`],
/// which is what refuses a dot segment.
fn segment(value: &str) -> String {
    encode(value, false)
}

/// Percent-encode one **query value** (the `path=` argument). `/` and `.` are legitimate in a
/// path and are not special in a query, so they stay; `?`, `#`, `%` and `&` do not.
fn query(value: &str) -> String {
    encode(value, true)
}

fn encode(value: &str, keep_path_chars: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        let ordinary = byte.is_ascii_alphanumeric()
            || byte == b'-'
            || byte == b'_'
            || byte == b'~'
            || (keep_path_chars && (byte == b'.' || byte == b'/'));
        if ordinary {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// The answer to a call that is not an exec or a file read: the body is the resource, with the
/// status beside it.
fn answer(result: Answer) -> Reply {
    match result {
        Answer::Ok { status, body } => Reply::Ok {
            text: bounded(&body, TOOL_OUTPUT_CAP),
            status,
        },
        // Verbatim: the API's own code is the answer the agent has to act on. A refusal with
        // no body at all (a proxy or a crash, not the API) still names its status.
        Answer::Refused { status, body } => {
            let text = bounded(&body, TOOL_OUTPUT_CAP);
            if text.trim().is_empty() {
                Reply::Refused {
                    text: json!({ "error": "api_error", "status": status }).to_string(),
                    status,
                }
            } else {
                Reply::Refused { text, status }
            }
        }
        Answer::Unreachable { kind, detail } => Reply::Unreachable { kind, detail },
    }
}

/// Nothing answered. Its own code, because "the API is not there" is not something the API
/// said, and an empty success would hide a dead control plane from the agent.
pub fn unreachable_body(kind: Kind, detail: &str) -> String {
    json!({ "error": "api_unreachable", "kind": kind.name(), "detail": detail }).to_string()
}

/// Exec output is clipped per stream, so a 32 KiB capture becomes a still-parseable result with
/// `truncated: true` rather than a cut-off JSON document.
fn exec_text(answer: Answer) -> Reply {
    let (status, body) = match answer {
        Answer::Ok { status, body } => (status, body),
        Answer::Refused { status, body } => {
            return Reply::Refused {
                text: bounded(&body, TOOL_OUTPUT_CAP),
                status,
            };
        }
        Answer::Unreachable { kind, detail } => return Reply::Unreachable { kind, detail },
    };
    let Ok(Value::Object(mut out)) = serde_json::from_slice::<Value>(&body) else {
        return Reply::Ok {
            text: bounded(&body, TOOL_OUTPUT_CAP),
            status,
        };
    };
    let mut truncated = out
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    for stream in ["stdout", "stderr"] {
        if let Some(Value::String(text)) = out.get(stream).cloned() {
            let (clipped, cut) = clip(&text);
            truncated |= cut;
            out.insert(stream.into(), Value::String(clipped));
        }
    }
    out.insert("truncated".into(), Value::Bool(truncated));
    Reply::Ok {
        text: Value::Object(out).to_string(),
        status,
    }
}

/// A file read: text when it is UTF-8, base64 when it is not, because a tool result is text.
fn file_text(answer: Answer, path: &str) -> Reply {
    match answer {
        Answer::Ok {
            status,
            body: bytes,
        } => {
            let (encoding, content, truncated) = match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    let (clipped, cut) = clip(text);
                    ("utf8", clipped, cut)
                }
                Err(_) => {
                    let cut = bytes.len() > TOOL_OUTPUT_CAP;
                    let kept = &bytes[..bytes.len().min(TOOL_OUTPUT_CAP)];
                    ("base64", encode_base64(kept), cut)
                }
            };
            Reply::Ok {
                text: json!({"path": path, "bytes": bytes.len(), "encoding": encoding,
                       "truncated": truncated, "content": content})
                .to_string(),
                status,
            }
        }
        Answer::Refused { status, body } => Reply::Refused {
            text: bounded(&body, TOOL_OUTPUT_CAP),
            status,
        },
        Answer::Unreachable { kind, detail } => Reply::Unreachable { kind, detail },
    }
}

/// Clip to [`TOOL_OUTPUT_CAP`] characters without splitting one, reporting whether it clipped.
fn clip(text: &str) -> (String, bool) {
    if text.len() <= TOOL_OUTPUT_CAP {
        return (text.to_string(), false);
    }
    let mut cut = TOOL_OUTPUT_CAP;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    (text[..cut].to_string(), true)
}

/// The whole result text, capped at [`TOOL_RESULT_CAP`]. Per-field clipping does not bound the
/// sum, and JSON escaping can double a string, so the total is bounded separately.
pub fn cap_result(text: String) -> String {
    if text.len() <= TOOL_RESULT_CAP {
        return text;
    }
    bounded(text.as_bytes(), TOOL_RESULT_CAP)
}

/// Bound a body at `cap` bytes. A body that fits is passed through untouched (so an API error
/// body is verbatim); one that does not is marked, never silently shortened.
fn bounded(body: &[u8], cap: usize) -> String {
    let text = String::from_utf8_lossy(body);
    if text.len() <= cap {
        return text.into_owned();
    }
    truncated(&text, cap)
}

/// The flagged shape, built so that a capped result is never longer than the cap: the wrapper
/// and the JSON escaping are part of the budget (a wrapper added on top of a full cap would
/// itself be over it, and escaping can turn one byte into six).
fn truncated(text: &str, cap: usize) -> String {
    const HEAD: &str = "{\"truncated\":true,\"body\":\"";
    const TAIL: &str = "\"}";
    let budget = cap.saturating_sub(HEAD.len() + TAIL.len());
    let mut out = String::with_capacity(cap);
    out.push_str(HEAD);
    let mut used = 0;
    for ch in text.chars() {
        let width = match ch {
            '"' | '\\' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf8(),
        };
        if used + width > budget {
            break;
        }
        used += width;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push_str(TAIL);
    out
}

/// The idempotency key for one tool call: a per-process random prefix, then a hash of the
/// method, the canonical params, and the id's type *and* value.
///
/// The prefix is what makes two processes — or one restarted process — disagree about a key:
/// JSON-RPC ids restart at 0 in every session, so a key like `mcp-0` would replay an old
/// sandbox, or 409 a new one against an old payload. The hash is fixed-width, so a 400-byte id
/// cannot collide by truncation.
///
/// The id is hashed in its **serialized JSON form**, which is injective including its type:
/// `7` serialises to `7`, the string `"7"` to `"7"` (quotes included), `null` to `null`. So the
/// three pairs review 1 named — `null`/`0`, `7`/`"7"`, `"a b"`/`"a20b"` — cannot share a key,
/// and no separate type tag is needed to say so.
///
/// What it guarantees: a resend of one request, with the same id and the same arguments, inside
/// one process replays. What it does not: a **re-asked** call (a new id after a timeout) is a
/// new allocation, which is correct for create-type verbs — the agent must read state first.
pub fn idem_key(session: &str, method: &str, params: &Value, id: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(method.as_bytes());
    hasher.update([0]);
    // serde_json keeps object keys in a `BTreeMap`, so equal values serialise to equal bytes
    // (this is the canonical form the key relies on).
    hasher.update(params.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(id.to_string().as_bytes());
    let digest = hasher.finalize();
    let mut key = String::with_capacity(4 + session.len() + 1 + 32);
    key.push_str("mcp-");
    key.push_str(session);
    key.push('-');
    for byte in &digest[..16] {
        key.push_str(&format!("{byte:02x}"));
    }
    key
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let (a, b, c) = (
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        );
        let n = (a << 16) | (b << 8) | c;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let table = |c: u8| B64.iter().position(|&b| b == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for chunk in text.as_bytes().chunks(4) {
        if chunk.len() < 4 {
            return None;
        }
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        let digits = [
            table(chunk[0])?,
            table(chunk[1])?,
            if chunk[2] == b'=' {
                0
            } else {
                table(chunk[2])?
            },
            if chunk[3] == b'=' {
                0
            } else {
                table(chunk[3])?
            },
        ];
        let n = (digits[0] << 18) | (digits[1] << 12) | (digits[2] << 6) | digits[3];
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api() -> Api {
        Api::new(
            "http://127.0.0.1:1".into(),
            "cst.0.synthetic".into(),
            "0123456789abcdef0123456789abcdef".into(),
        )
    }

    #[test]
    fn base64_round_trips() {
        for case in [&b""[..], b"a", b"ab", b"abc", b"\x00\xff\x10hello"] {
            let encoded = encode_base64(case);
            assert_eq!(decode_base64(&encoded).as_deref(), Some(case), "{encoded}");
        }
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
        assert!(decode_base64("not base64!").is_none());
    }

    /// The key is the call's identity: same process, method, params and id give the same key;
    /// a different process, payload, method or id gives a different one.
    #[test]
    fn distinct_calls_never_share_a_key() {
        let params = json!({"name": "sandbox_create", "arguments": {"image": "i"}});
        let session = "0123456789abcdef0123456789abcdef";
        let key = |session: &str, id: &Value| idem_key(session, "tools/call", &params, id);
        assert_eq!(key(session, &json!(7)), key(session, &json!(7)));
        // The three collisions the old `mcp-<id>` key had.
        for (a, b) in [
            (json!(null), json!(0)),
            (json!(7), json!("7")),
            (json!("a b"), json!("a20b")),
        ] {
            assert_ne!(key(session, &a), key(session, &b), "{a} vs {b}");
        }
        // Another process (a restart) never reuses a key for the same call.
        assert_ne!(
            key(session, &json!(7)),
            key("fedcba9876543210fedcba9876543210", &json!(7))
        );
        // Different params, and different methods, are different calls.
        assert_ne!(
            key(session, &json!(7)),
            idem_key(session, "tools/call", &json!({"name": "x"}), &json!(7))
        );
        assert_ne!(
            key(session, &json!(7)),
            idem_key(session, "other", &params, &json!(7))
        );
        // At the API's 128-byte limit whatever the id is.
        assert!(key(session, &json!("x".repeat(400))).len() <= 128);
    }

    #[test]
    fn output_is_clipped_at_a_char_boundary() {
        let (text, cut) = clip(&"é".repeat(TOOL_OUTPUT_CAP));
        assert!(cut);
        assert!(text.len() <= TOOL_OUTPUT_CAP);
        assert!(std::str::from_utf8(text.as_bytes()).is_ok());
        let (whole, cut) = clip("short");
        assert_eq!((whole.as_str(), cut), ("short", false));
    }

    /// A path segment cannot create, end or escape a segment: `/`, `?`, `#`, `%` and even `.`
    /// are percent-encoded. A query value keeps a path's `/` and `.` and still escapes `?`/`#`.
    #[test]
    fn a_path_segment_cannot_reshape_the_request() {
        assert_eq!(segment("sb-1/../tokens"), "sb-1%2F%2E%2E%2Ftokens");
        assert_eq!(segment("a?b#c"), "a%3Fb%23c");
        assert_eq!(segment("a%2E%2E"), "a%252E%252E");
        assert!(!segment("x/../y").contains('/'));
        assert!(!segment("x/../y").contains('.'));
        assert_eq!(query("/w/a.txt"), "/w/a.txt");
        assert_eq!(query("a?b#c"), "a%3Fb%23c");
    }

    /// The strict half: an id that is not one is refused before any request is built.
    #[test]
    fn an_id_that_could_walk_the_route_is_refused() {
        for bad in [
            "../tokens/0000000000000001",
            "..",
            "sb-1/../x",
            "%2e%2e",
            "sb 1",
            "sb-1\n",
            "",
            &"a".repeat(65),
        ] {
            assert!(id(bad, "sandbox").is_err(), "{bad:?} was accepted");
        }
        assert_eq!(
            id("sb-0123456789abcdef", "sandbox").unwrap(),
            "sb-0123456789abcdef"
        );
        assert_eq!(id("snap-abc_DEF-1", "snapshot").unwrap(), "snap-abc_DEF-1");
    }

    /// Every mutating tool's description names both transport kinds that leave the outcome
    /// unknown, and no read-only tool claims an ambiguity it cannot have (R2-7).
    #[test]
    fn only_mutating_tools_say_the_outcome_is_unknown() {
        let listed = list();
        let description = |name: &str| {
            listed["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .and_then(|tool| tool["description"].as_str())
                .unwrap_or_else(|| panic!("{name} is not listed"))
                .to_string()
        };
        for name in [
            "sandbox_create",
            "sandbox_exec",
            "sandbox_put_file",
            "sandbox_snapshot",
            "sandbox_branch",
            "sandbox_start",
            "sandbox_destroy",
        ] {
            let text = description(name);
            assert!(text.contains("outcome is unknown"), "{name}: {text}");
            assert!(text.contains("`timeout` or `body`"), "{name}: {text}");
        }
        for name in ["sandbox_get_file", "sandbox_status", "token_list"] {
            let text = description(name);
            assert!(!text.contains("outcome is unknown"), "{name}: {text}");
        }
    }

    #[test]
    fn the_unknown_tool_is_a_protocol_error() {
        let outcome = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(call(&api(), "approval_mint", &json!({}), "mcp-1"));
        assert!(matches!(outcome, Reply::Protocol(m) if m.contains("unknown tool")));
    }

    /// `encoding` has two values. Anything else is refused instead of being read as UTF-8.
    #[test]
    fn an_unknown_encoding_is_refused() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for encoding in [json!("hex"), json!("utf-16"), json!("BASE64"), json!(7)] {
            let outcome = runtime.block_on(call(
                &api(),
                "sandbox_put_file",
                &json!({"sandbox": "sb-1", "path": "/a", "content": "hi", "encoding": encoding}),
                "mcp-1",
            ));
            assert!(
                matches!(outcome, Reply::Protocol(ref m) if m.contains("encoding")),
                "{encoding}"
            );
        }
    }

    /// A held-open API does not hold the call past its deadline, and the answer says which
    /// kind of failure it was: a timeout may have left a create behind.
    #[tokio::test]
    async fn a_held_open_api_ends_the_call_at_its_deadline() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Read the request and never answer it.
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let api = Api::with_timeout(
            format!("http://{addr}"),
            "cst.0.synthetic".into(),
            "0123456789abcdef".into(),
            Duration::from_millis(250),
        );
        let started = std::time::Instant::now();
        let outcome = call(&api, "sandbox_status", &json!({"sandbox": "sb-1"}), "k").await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let described = match &outcome {
            Reply::Unreachable { kind, detail } => format!("{} {detail}", kind.name()),
            _ => "not a transport failure".to_string(),
        };
        assert!(
            matches!(
                outcome,
                Reply::Unreachable {
                    kind: Kind::Timeout,
                    ..
                }
            ),
            "wrong answer: {described}"
        );
    }

    /// The whole result text is capped, not just each field: the wrapper and the escaping are
    /// part of the budget, so a capped result is never longer than the cap.
    #[test]
    fn the_result_text_is_capped_as_a_whole() {
        for body in [
            "x".repeat(TOOL_RESULT_CAP + 1),
            // Every control byte becomes `\u00XX` in JSON: six bytes for one.
            "\u{1}".repeat(TOOL_RESULT_CAP + 1),
            "\"".repeat(TOOL_RESULT_CAP + 1),
        ] {
            let capped = cap_result(body.clone());
            assert!(
                capped.len() <= TOOL_RESULT_CAP,
                "{} bytes for a {}-byte body",
                capped.len(),
                body.len()
            );
            let value: Value = serde_json::from_str(&capped).expect("the capped shape is JSON");
            assert_eq!(value["truncated"], true);
        }
        assert_eq!(cap_result("short".to_string()), "short");
    }
}
