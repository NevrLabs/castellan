//! Castellan agent tool surface (A6, offline half): an MCP stdio server over the HTTP API.
//!
//! Newline-delimited JSON-RPC on stdin/stdout. Every tool call is one HTTP request to
//! `CASTELLAN_API_URL` with the token from `CASTELLAN_TOKEN` — the token is never in argv and
//! never in a reply. A line that is not a request (bad JSON, not UTF-8, too long) fails that
//! one request; the server keeps serving. Only end of input, or a broken stdin, ends the
//! session; SIGTERM ends it too, with exit code 0, aborting a call that is in flight.
//!
//! The live half of A6 (an agent editing and testing a real repository in a real sandbox on an
//! enrolled host) is not built here and is not claimed here.

mod tools;

use std::io::Write;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::signal::unix::{SignalKind, signal};

/// The MCP revision this server speaks. `initialize` answers with this one and no other: a
/// client that named an older revision is told what this server actually implements.
const PROTOCOL: &str = "2025-06-18";

/// The longest request line accepted. The largest legitimate call is a 32 KiB API body
/// base64-wrapped in JSON (about 44 KiB), so 64 KiB is headroom. Past it the rest of the line
/// is discarded and that one request gets `-32600`: a client that never sends a newline must
/// not grow this process without bound.
pub const MAX_LINE: usize = 64 * 1024;

/// One frame off stdin, bytes rather than text: a line has to be able to *fail* to be UTF-8
/// without ending the session.
enum Frame {
    Line(Vec<u8>),
    /// Longer than [`MAX_LINE`], discarded up to and including its newline.
    Overlong,
    Eof,
}

fn main() {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("castellan-tools: runtime: {e}");
            std::process::exit(2);
        }
    };
    let code = runtime.block_on(run());
    // `exit` while the runtime is still alive: tokio's stdin reader is a blocking-pool thread
    // sitting in a read, and dropping the runtime waits for it, so a SIGTERM would hang here
    // for ever. Every reply is flushed as it is written, so nothing is lost.
    std::process::exit(code);
}

async fn run() -> i32 {
    // A credential in argv is visible to every process on the host.
    if std::env::args_os().len() > 1 {
        eprintln!("castellan-tools: takes no arguments; set CASTELLAN_TOKEN and CASTELLAN_API_URL");
        return 2;
    }
    let token = match std::env::var("CASTELLAN_TOKEN") {
        // A token read from a file keeps its trailing newline; `bearer_auth` would then build a
        // header hyper rejects, and every call would fail as if the API were down.
        Ok(token) if usable_token(&token) => token,
        Ok(_) => {
            eprintln!("castellan-tools: CASTELLAN_TOKEN must be printable ASCII with no spaces");
            return 2;
        }
        Err(_) => {
            eprintln!("castellan-tools: CASTELLAN_TOKEN required");
            return 2;
        }
    };
    let base =
        std::env::var("CASTELLAN_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".to_string());
    let base = base.trim_end_matches('/').to_string();
    if !loopback_base(&base) {
        eprintln!("castellan-tools: CASTELLAN_API_URL must be http:// on a loopback address");
        return 2;
    }
    // The per-process half of the idempotency key. Ids restart at 0 in every session and after
    // every restart; a key without this would make one session replay another's sandbox (or
    // 409 it). No randomness is reproducible here, so it comes from the OS.
    let session = match session_nonce() {
        Ok(session) => session,
        Err(e) => {
            eprintln!("castellan-tools: /dev/urandom: {e}");
            return 2;
        }
    };
    let api = tools::Api::new(base, token, session);

    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(e) => {
            eprintln!("castellan-tools: SIGTERM handler: {e}");
            return 2;
        }
    };
    let mut input = BufReader::new(tokio::io::stdin());
    loop {
        let frame = tokio::select! {
            _ = terminate.recv() => return 0,
            frame = next_frame(&mut input) => match frame {
                Ok(frame) => frame,
                // The stream itself broke. Not a malformed line: nothing can be read again, so
                // the session is over and it ended badly — say so with the exit code.
                Err(e) => {
                    eprintln!("castellan-tools: stdin: {e}");
                    return 1;
                }
            },
        };
        let reply = match frame {
            Frame::Eof => return 0,
            // Not a JSON-RPC request any more, but the connection is fine: one refusal, and the
            // next line is read normally.
            Frame::Overlong => invalid(-32600, "request line too long"),
            Frame::Line(bytes) => match std::str::from_utf8(&bytes) {
                Err(_) => invalid(-32700, "parse error: not UTF-8"),
                Ok(line) => {
                    // SIGTERM while a call is in flight aborts that call and exits 0: the
                    // deadline on the call is the 40 s HTTP timeout, which is too long to make
                    // an operator wait for a shutdown.
                    let answer = tokio::select! {
                        _ = terminate.recv() => return 0,
                        answer = handle(&api, line) => answer,
                    };
                    match answer {
                        Some(reply) => reply,
                        // A notification: nothing to answer, so nothing is written.
                        None => continue,
                    }
                }
            },
        };
        let mut out = std::io::stdout();
        if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
            // The client closed its end; there is nobody to answer.
            return 0;
        }
    }
}

/// Read up to one newline, bounded. Bytes, not `Lines`: `Lines::next_line` returns a read error
/// for a line that is not UTF-8, and a read error used to end the whole session.
async fn next_frame(input: &mut BufReader<tokio::io::Stdin>) -> std::io::Result<Frame> {
    let mut line = Vec::new();
    let mut overlong = false;
    loop {
        let chunk = input.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if overlong {
                Frame::Overlong
            } else if line.is_empty() {
                Frame::Eof
            } else {
                // A last line with no newline is still a line.
                Frame::Line(line)
            });
        }
        let (take, newline) = match chunk.iter().position(|byte| *byte == b'\n') {
            Some(index) => (index + 1, true),
            None => (chunk.len(), false),
        };
        if !overlong {
            if line.len() + take > MAX_LINE {
                overlong = true;
                line = Vec::new();
            } else {
                line.extend_from_slice(&chunk[..take]);
            }
        }
        input.consume(take);
        if newline {
            return Ok(if overlong {
                Frame::Overlong
            } else {
                Frame::Line(line)
            });
        }
    }
}

/// A token that can be a header value: printable ASCII, no whitespace, not empty.
fn usable_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// The base URL must be `http://` on loopback. This build has no TLS backend, so `https://`
/// cannot work, and a plaintext bearer token must not leave the host: the server it talks to
/// refuses a non-loopback bind for the same reason. A proxy is a deliberate future addition
/// behind config, not something an environment variable can turn on.
fn loopback_base(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

/// 128 random bits of session prefix, hex. Read from the OS rather than `RandomState`: this is
/// the value two processes must never share.
fn session_nonce() -> std::io::Result<String> {
    use std::io::Read;
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// One line in, at most one line out. `None` is a notification: it has no id and no reply.
async fn handle(api: &tools::Api, line: &str) -> Option<String> {
    let message: Value = match serde_json::from_str(line) {
        Ok(message) => message,
        // A parse error fails this request only. The server keeps serving: one bad line must
        // not end a session.
        Err(_) => return Some(invalid(-32700, "parse error")),
    };
    // A batch, a bare scalar or `null` is not a request this server can answer, and answering
    // it with silence leaves a client waiting on an id for ever.
    if !message.is_object() {
        return Some(invalid(-32600, "invalid request: not an object"));
    }
    let id = match message.get("id").cloned() {
        // No id means a notification: it gets no reply.
        None => return None,
        // `null` is reserved for "id unknown" in an error and is not a usable key.
        Some(Value::Null) => return Some(invalid(-32600, "invalid request: null id")),
        Some(id) => id,
    };
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return Some(error(id, -32600, "invalid request: method is not a string"));
    };
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let answer = match method {
        "initialize" => Ok(initialize()),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools::list()),
        "tools/call" => call_tool(api, &params, method, &id).await,
        _ => Err((-32601_i64, format!("method not found: {method}"))),
    };
    Some(match answer {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string(),
        Err((code, message)) => error(id, code, &message),
    })
}

/// The server speaks one revision, so that is the one it answers with: echoing whatever the
/// client sent would claim an implementation it does not have.
fn initialize() -> Value {
    json!({
        "protocolVersion": PROTOCOL,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "castellan-tools", "version": env!("CARGO_PKG_VERSION") }
    })
}

async fn call_tool(
    api: &tools::Api,
    params: &Value,
    method: &str,
    id: &Value,
) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602_i64, "params.name is required".to_string()))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let key = tools::idem_key(api.session(), method, params, id);
    // A refusal keeps the API's own body as the result text and says `isError`: the agent can
    // read `approval_required` and act on it, and no code is renamed on the way through. The
    // HTTP status rides beside the text in `_meta`, because the body alone cannot say whether a
    // 409 is retryable.
    match tools::call(api, name, &arguments, &key).await {
        tools::Reply::Ok { text, status } => Ok(json!({
            "content": [{ "type": "text", "text": tools::cap_result(text) }],
            "isError": false,
            "_meta": { "status": status },
        })),
        tools::Reply::Refused { text, status } => Ok(json!({
            "content": [{ "type": "text", "text": tools::cap_result(text) }],
            "isError": true,
            "_meta": { "status": status },
        })),
        tools::Reply::Unreachable { kind, detail } => {
            let body = tools::unreachable_body(kind, &detail);
            Ok(json!({
                "content": [{ "type": "text", "text": body }],
                "isError": true,
                "_meta": { "kind": kind.name() },
            }))
        }
        tools::Reply::Protocol(message) => Err((-32602, message)),
    }
}

fn error(id: Value, code: i64, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }).to_string()
}

/// An error with no id to echo, for a line that could not be read as a request at all.
fn invalid(code: i64, message: &str) -> String {
    error(Value::Null, code, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_notification_is_never_answered() {
        assert!(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(handle(
                    &tools::Api::new(
                        "http://127.0.0.1:1".into(),
                        "cst.0.synthetic".into(),
                        "s".into()
                    ),
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
                ))
                .is_none()
        );
    }

    /// A line that is not JSON fails that request with -32700 and the server keeps going: the
    /// next call is answered from the same state.
    #[test]
    fn a_malformed_line_is_one_failed_request() {
        let api = tools::Api::new(
            "http://127.0.0.1:1".into(),
            "cst.0.synthetic".into(),
            "s".into(),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let bad = runtime.block_on(handle(&api, "not json")).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&bad).unwrap()["error"]["code"],
            -32700
        );
        let ping = runtime
            .block_on(handle(&api, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&ping).unwrap()["result"],
            json!({})
        );
    }

    #[test]
    fn the_base_url_must_be_loopback_http() {
        for ok in [
            "http://127.0.0.1:8787",
            "http://127.0.0.1:1",
            "http://[::1]:8787",
            "http://localhost:8787",
        ] {
            assert!(loopback_base(ok), "{ok}");
        }
        for refused in [
            "https://127.0.0.1:8787",
            "http://10.0.0.5:8787",
            "http://example.test",
            "http://169.254.169.254",
            "127.0.0.1:8787",
        ] {
            assert!(!loopback_base(refused), "{refused}");
        }
    }

    #[test]
    fn a_token_must_be_a_header_value() {
        assert!(usable_token("cst.0.abc"));
        assert!(!usable_token(""));
        assert!(!usable_token("cst.0.abc\n"), "a trailing newline is not");
        assert!(!usable_token("cst.0.a b"), "a space is not");
        assert!(!usable_token("cst.0.ab\u{7f}"), "a control byte is not");
    }

    /// `initialize` answers the one revision it speaks, not the client's claim.
    #[test]
    fn initialize_answers_only_the_supported_revision() {
        let answer = initialize();
        assert_eq!(answer["protocolVersion"], PROTOCOL);
        assert_ne!(answer["protocolVersion"], "1999-01-01");
    }
}
