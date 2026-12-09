//! The Castellan tool set: one HTTP request per call, the API's own answer passed through.
//!
//! Nothing here reaches past the API. The crate depends on `castellan-api` for tests only, so
//! every rule the control plane enforces — the approval gate, the lease guard, the exec cap,
//! the error codes — is the rule the agent sees. This layer adds three things and no more: a
//! per-call idempotency key, its own output bound, and a code for "the API did not answer".

use std::time::Duration;

use serde_json::{Map, Value, json};

/// Bound on any tool result this layer hands back. The API's own caps are the outer bound
/// (`EXEC_CAP` and `BODY_CAP`, 32 KiB each); this one is the layer's own, so a tool can never
/// buffer past it even if the server's cap were raised.
pub const TOOL_OUTPUT_CAP: usize = 16 * 1024;

/// One HTTP call, one deadline. Longer than the API's 30 s request deadline on purpose: its
/// 504 has to arrive as a 504 rather than being cancelled here.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(40);

/// What the API said. A transport failure is its own answer, because "the API is not there" is
/// not something the API said.
pub enum Answer {
    /// 2xx: the body is the resource, untouched.
    Ok(Vec<u8>),
    /// The API answered with one of its own codes. Passed through verbatim, never renamed.
    Refused { status: u16, body: Vec<u8> },
    /// Nothing answered.
    Unreachable(String),
}

/// The answer to one tool call: a result text (success or refusal), or a protocol error for a
/// call that cannot become a request at all (an unknown tool, a missing argument). The API never
/// sees the last kind, so it is a JSON-RPC `-32602` rather than a tool result.
pub enum Reply {
    Ok(String),
    /// The API refused. Its body is the text, verbatim, and the result is `isError: true`.
    Refused(String),
    /// A JSON-RPC `-32602` message.
    Protocol(String),
}

pub struct Api {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Api {
    pub fn new(base: String, token: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(CALL_TIMEOUT)
            .build()
            .expect("the HTTP client builder accepts this configuration");
        Api { http, base, token }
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
                match response.bytes().await {
                    Ok(body) if (200..300).contains(&status) => Answer::Ok(body.to_vec()),
                    Ok(body) => Answer::Refused {
                        status,
                        body: body.to_vec(),
                    },
                    Err(e) => Answer::Unreachable(e.to_string()),
                }
            }
            Err(e) => Answer::Unreachable(e.to_string()),
        }
    }
}

/// Every tool this server exposes. There is no approval tool: create and branch carry an
/// approval a human issued, and an agent token can never mint, widen or revoke one.
pub fn list() -> Value {
    json!({ "tools": [
        tool("sandbox_create",
             "Create an ephemeral sandbox from an image. Consumes one human-issued approval.",
             json!({"type": "object", "properties": {
                 "image": {"type": "string"},
                 "approval": {"type": "string", "description": "the approval id this create spends"},
                 "ttl_seconds": {"type": "integer", "description": "lease TTL; at most the approval's ceiling"},
                 "resource_class": {"type": "string"}
             }, "required": ["image", "approval"]})),
        tool("sandbox_exec",
             "Run one command in a sandbox and return bounded stdout, stderr, exit code and truncation flag.",
             json!({"type": "object", "properties": {
                 "sandbox": {"type": "string"},
                 "argv": {"type": "array", "items": {"type": "string"}},
                 "max_bytes": {"type": "integer", "description": "capture bound; the server clamps it"}
             }, "required": ["sandbox", "argv"]})),
        tool("sandbox_put_file",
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
        tool("sandbox_snapshot",
             "Capture a stopped snapshot of a sandbox and publish it.",
             json!({"type": "object", "properties": {
                 "sandbox": {"type": "string"},
                 "name": {"type": "string"}
             }, "required": ["sandbox", "name"]})),
        tool("sandbox_branch",
             "Create a sandbox from a snapshot. A branch is a create: it consumes an approval.",
             json!({"type": "object", "properties": {
                 "snapshot": {"type": "string"},
                 "approval": {"type": "string"},
                 "ttl_seconds": {"type": "integer"},
                 "resource_class": {"type": "string"}
             }, "required": ["snapshot", "approval"]})),
        tool("sandbox_start",
             "Start a stopped sandbox.",
             json!({"type": "object", "properties": {"sandbox": {"type": "string"}},
                    "required": ["sandbox"]})),
        tool("sandbox_status",
             "Show one sandbox, including its lifecycle state.",
             json!({"type": "object", "properties": {"sandbox": {"type": "string"}},
                    "required": ["sandbox"]})),
        tool("sandbox_destroy",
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

/// One tool call: exactly one request. No retry — a create, snapshot or branch allocates a
/// durable resource, and a retry that could double-create is worse than a failed call. The
/// idempotency key carries the replay guarantee instead.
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
        "sandbox_branch" => match needed(args, "snapshot") {
            Ok(snapshot) => {
                api.call(
                    reqwest::Method::POST,
                    &format!("/v1/snapshots/{}/branches", query(&snapshot)),
                    key,
                    Some(&create_body(args)),
                    None,
                )
                .await
            }
            Err(fail) => return fail,
        },
        "sandbox_exec" => match (needed(args, "sandbox"), args.get("argv")) {
            (Ok(sandbox), Some(argv)) if argv.is_array() => {
                let mut body = Map::new();
                body.insert("argv".into(), argv.clone());
                if let Some(max) = args.get("max_bytes") {
                    body.insert("max_bytes".into(), max.clone());
                }
                let answer = api
                    .call(
                        reqwest::Method::POST,
                        &format!("/v1/sandboxes/{}/exec", query(&sandbox)),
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
        "sandbox_put_file" => match needed(args, "sandbox") {
            Ok(sandbox) => {
                let path = match needed(args, "path") {
                    Ok(path) => path,
                    Err(fail) => return fail,
                };
                let content = match needed(args, "content") {
                    Ok(content) => content,
                    Err(fail) => return fail,
                };
                let bytes = match args.get("encoding").and_then(Value::as_str) {
                    Some("base64") => match decode_base64(&content) {
                        Some(bytes) => bytes,
                        None => return Reply::Protocol("`content` is not valid base64".into()),
                    },
                    _ => content.into_bytes(),
                };
                api.call(
                    reqwest::Method::PUT,
                    &format!(
                        "/v1/sandboxes/{}/files?path={}",
                        query(&sandbox),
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
        "sandbox_get_file" => match (needed(args, "sandbox"), needed(args, "path")) {
            (Ok(sandbox), Ok(path)) => {
                let answer = api
                    .call(
                        reqwest::Method::GET,
                        &format!(
                            "/v1/sandboxes/{}/files?path={}",
                            query(&sandbox),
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
        "sandbox_snapshot" => match (needed(args, "sandbox"), needed(args, "name")) {
            (Ok(sandbox), Ok(name)) => {
                api.call(
                    reqwest::Method::POST,
                    &format!("/v1/sandboxes/{}/snapshots", query(&sandbox)),
                    key,
                    Some(&json!({ "name": name })),
                    None,
                )
                .await
            }
            (Err(fail), _) | (_, Err(fail)) => return fail,
        },
        "sandbox_start" | "sandbox_status" | "sandbox_destroy" => match needed(args, "sandbox") {
            Ok(sandbox) => {
                let (method, path) = match name {
                    "sandbox_start" => (
                        reqwest::Method::POST,
                        format!("/v1/sandboxes/{}/start", query(&sandbox)),
                    ),
                    "sandbox_destroy" => (
                        reqwest::Method::DELETE,
                        format!("/v1/sandboxes/{}", query(&sandbox)),
                    ),
                    _ => (
                        reqwest::Method::GET,
                        format!("/v1/sandboxes/{}", query(&sandbox)),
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
    match result {
        Answer::Ok(body) => Reply::Ok(bounded(&body)),
        // Verbatim: the API's own code is the answer the agent has to act on. A refusal with
        // no body at all (a proxy or a crash, not the API) still names its status.
        Answer::Refused { status, body } => {
            let text = bounded(&body);
            if text.trim().is_empty() {
                Reply::Refused(json!({ "error": "api_error", "status": status }).to_string())
            } else {
                Reply::Refused(text)
            }
        }
        Answer::Unreachable(detail) => unreachable(detail),
    }
}

/// Nothing answered. Its own code, because "the API is not there" is not something the API
/// said, and an empty success would hide a dead control plane from the agent.
fn unreachable(detail: String) -> Reply {
    Reply::Refused(json!({ "error": "api_unreachable", "detail": detail }).to_string())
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

/// Percent-encode one path segment or query value. Ids and sandbox paths are ASCII in practice;
/// this exists so a `?` or `#` in a path cannot reshape the request.
fn query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Exec output is clipped per stream, so a 32 KiB capture becomes a still-parseable result with
/// `truncated: true` rather than a cut-off JSON document.
fn exec_text(answer: Answer) -> Reply {
    let (body, was_error) = match answer {
        Answer::Ok(body) => (body, false),
        Answer::Refused { body, .. } => (body, true),
        Answer::Unreachable(detail) => return unreachable(detail),
    };
    if was_error {
        return Reply::Refused(bounded(&body));
    }
    let Ok(Value::Object(mut out)) = serde_json::from_slice::<Value>(&body) else {
        return Reply::Ok(bounded(&body));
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
    Reply::Ok(Value::Object(out).to_string())
}

/// A file read: text when it is UTF-8, base64 when it is not, because a tool result is text.
fn file_text(answer: Answer, path: &str) -> Reply {
    match answer {
        Answer::Ok(bytes) => {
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
            Reply::Ok(
                json!({"path": path, "bytes": bytes.len(), "encoding": encoding,
                       "truncated": truncated, "content": content})
                .to_string(),
            )
        }
        Answer::Refused { body, .. } => Reply::Refused(bounded(&body)),
        Answer::Unreachable(detail) => unreachable(detail),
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

/// The whole-body bound: a body that fits is passed through untouched (so an API error body is
/// verbatim); one that does not is marked, never silently shortened.
fn bounded(body: &[u8]) -> String {
    if body.len() <= TOOL_OUTPUT_CAP {
        return String::from_utf8_lossy(body).into_owned();
    }
    let mut cut = TOOL_OUTPUT_CAP;
    while cut > 0 && (body[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    json!({ "truncated": true, "body": String::from_utf8_lossy(&body[..cut]) }).to_string()
}

/// The idempotency key for one JSON-RPC call: the same id replays, a new id is a new request.
pub fn idem_key(id: &Value) -> String {
    let raw = match id {
        Value::String(text) => text.clone(),
        Value::Null => "0".to_string(),
        other => other.to_string(),
    };
    let mut key = String::from("mcp-");
    for byte in raw.bytes() {
        if byte.is_ascii_graphic() {
            key.push(byte as char);
        } else {
            key.push_str(&format!("{byte:02x}"));
        }
    }
    // The API's rule: printable ASCII, at most 128 bytes.
    while key.len() > 128 {
        key.pop();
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

    #[test]
    fn base64_round_trips() {
        for case in [&b""[..], b"a", b"ab", b"abc", b"\x00\xff\x10hello"] {
            let encoded = encode_base64(case);
            assert_eq!(decode_base64(&encoded).as_deref(), Some(case), "{encoded}");
        }
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");
        assert!(decode_base64("not base64!").is_none());
    }

    /// The key is the call's identity: same id, same key; a different id is a different request.
    #[test]
    fn an_idempotency_key_follows_the_call_id() {
        assert_eq!(idem_key(&json!(7)), "mcp-7");
        assert_eq!(idem_key(&json!(7)), idem_key(&json!(7)));
        assert_ne!(idem_key(&json!(7)), idem_key(&json!(8)));
        assert_eq!(idem_key(&json!("a b")), "mcp-a20b");
        assert!(idem_key(&json!("x".repeat(400))).len() <= 128);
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

    #[test]
    fn a_query_value_cannot_reshape_the_request() {
        assert_eq!(query("/w/a.txt"), "/w/a.txt");
        assert_eq!(query("a?b#c"), "a%3Fb%23c");
    }

    #[tokio::test]
    async fn the_unknown_tool_is_a_protocol_error() {
        let api = Api::new("http://127.0.0.1:1".into(), "cst.0.synthetic".into());
        let outcome = call(&api, "approval_mint", &json!({}), "mcp-1").await;
        assert!(matches!(outcome, Reply::Protocol(m) if m.contains("unknown tool")));
    }
}
