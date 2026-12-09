//! Castellan agent tool surface (A6, offline half): an MCP stdio server over the HTTP API.
//!
//! Newline-delimited JSON-RPC on stdin/stdout. Every tool call is one HTTP request to
//! `CASTELLAN_API_URL` with the token from `CASTELLAN_TOKEN` — the token is never in argv and
//! never in a reply. A malformed line is an error for that request; the server keeps serving.
//! SIGTERM ends the loop with exit code 0.
//!
//! The live half of A6 (an agent editing and testing a real repository in a real sandbox on an
//! enrolled host) is not built here and is not claimed here.

mod tools;

use std::io::Write;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

/// The MCP revision this server answers with when the client names none.
const PROTOCOL: &str = "2025-06-18";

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
        Ok(token) if !token.is_empty() => token,
        _ => {
            eprintln!("castellan-tools: CASTELLAN_TOKEN required");
            return 2;
        }
    };
    let base =
        std::env::var("CASTELLAN_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8787".to_string());
    let api = tools::Api::new(base.trim_end_matches('/').to_string(), token);

    let mut terminate =
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(terminate) => terminate,
            Err(e) => {
                eprintln!("castellan-tools: SIGTERM handler: {e}");
                return 2;
            }
        };
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        let line = tokio::select! {
            _ = terminate.recv() => return 0,
            line = lines.next_line() => match line {
                Ok(Some(line)) => line,
                // EOF or a read error ends the session: nothing left to answer.
                _ => return 0,
            },
        };
        let Some(reply) = handle(&api, &line).await else {
            continue;
        };
        let mut out = std::io::stdout();
        if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
            // The client closed its end; there is nobody to answer.
            return 0;
        }
    }
}

/// One line in, at most one line out. `None` is a notification: it has no id and no reply.
async fn handle(api: &tools::Api, line: &str) -> Option<String> {
    let message: Value = match serde_json::from_str(line) {
        Ok(message) => message,
        // A parse error fails this request only. The server keeps serving: one bad line must
        // not end a session.
        Err(_) => return Some(error(Value::Null, -32700, "parse error")),
    };
    let id = message.get("id").cloned();
    let method = message.get("method").and_then(Value::as_str)?;
    // No id means a notification: it gets no reply.
    let id = id?;
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let answer = match method {
        "initialize" => Ok(initialize(&params)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(tools::list()),
        "tools/call" => call_tool(api, &params, &id).await,
        _ => Err((-32601_i64, format!("method not found: {method}"))),
    };
    Some(match answer {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string(),
        Err((code, message)) => error(id, code, &message),
    })
}

fn initialize(params: &Value) -> Value {
    let version = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(PROTOCOL);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "castellan-tools", "version": env!("CARGO_PKG_VERSION") }
    })
}

async fn call_tool(api: &tools::Api, params: &Value, id: &Value) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602_i64, "params.name is required".to_string()))?;
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let key = tools::idem_key(id);
    // A refusal keeps the API's own body as the result text and says `isError`: the agent can
    // read `approval_required` and act on it, and no code is renamed on the way through.
    match tools::call(api, name, &arguments, &key).await {
        tools::Reply::Ok(text) => Ok(json!({
            "content": [{ "type": "text", "text": text }], "isError": false,
        })),
        tools::Reply::Refused(text) => Ok(json!({
            "content": [{ "type": "text", "text": text }], "isError": true,
        })),
        tools::Reply::Protocol(message) => Err((-32602, message)),
    }
}

fn error(id: Value, code: i64, message: &str) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }).to_string()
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
                    &tools::Api::new("http://127.0.0.1:1".into(), "cst.0.synthetic".into()),
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
                ))
                .is_none()
        );
    }

    /// A line that is not JSON fails that request with -32700 and the server keeps going: the
    /// next call is answered from the same state.
    #[test]
    fn a_malformed_line_is_one_failed_request() {
        let api = tools::Api::new("http://127.0.0.1:1".into(), "cst.0.synthetic".into());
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
}
