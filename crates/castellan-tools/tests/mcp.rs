//! Offline proofs for A6 (offline half): the real `castellan-api` server on loopback, driven by
//! the real `castellan-tools` binary as a child process over stdio — the same stdio framing an
//! agent's MCP client uses.
//!
//! Each check is the guard's only witness. The red receipts in `receipts/` show the check
//! failing with that guard removed (`red.py`). Some checks use a raw stub listener instead of
//! the server, because what they witness is the *client*: one request per call, the proxy and
//! redirect defaults, the headers that carry the token.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio_postgres::NoTls;

const HUMAN_TOKEN_ID: &str = "0000000000000001";
const AGENT_TOKEN_ID: &str = "0000000000000002";
const HUMAN_SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const AGENT_SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// Far future: a seeded agent credential that never expires inside a test run (2100-01-01).
const NOT_EXPIRED: i64 = 4_102_444_800_000;
/// Keep in step with `MAX_LINE` in `src/main.rs`: the binary is a process, not a library.
const MAX_LINE: usize = 64 * 1024;
/// Keep in step with `TOOL_RESULT_CAP` in `src/tools.rs`.
const TOOL_RESULT_CAP: usize = 32 * 1024;
/// A per-process counter for database names: two checks in one process can read the same clock
/// tick, and the name is a Postgres fact.
static DB_SEQ: AtomicU64 = AtomicU64::new(0);

/// A throwaway database for one test. The whole cluster is removed by `gate.sh`.
async fn fresh_db() -> String {
    let admin = std::env::var("CASTELLAN_TEST_DATABASE_URL")
        .expect("CASTELLAN_TEST_DATABASE_URL missing: run through crates/castellan-tools/gate.sh");
    let (client, connection) = tokio_postgres::connect(&admin, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let name = format!(
        "t_{}_{}_{}",
        std::process::id(),
        DB_SEQ.fetch_add(1, Ordering::SeqCst),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    client
        .batch_execute(&format!("create database {name}"))
        .await
        .unwrap();
    let base = admin.rsplit_once('/').unwrap().0;
    format!("{base}/{name}")
}

async fn raw(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
}

/// Two humans' worth of principals in one tenant: a human and an agent, one image, and the
/// approval the create and branch gates spend. Tokens are synthetic fixtures.
async fn seed(url: &str) {
    let client = raw(url).await;
    client
        .batch_execute(&format!(
            "insert into tenant (id, name, created_at) values ('t1', 'alpha', 1);
             insert into principal (id, tenant_id, kind, name, created_at) values
               ('p-human', 't1', 'human', 'operator', 1),
               ('p-agent', 't1', 'agent', 'builder', 1);
             insert into token (id, tenant_id, principal_id, hash, issued_by, created_at, expires_at) values
               ('{HUMAN_TOKEN_ID}', 't1', 'p-human', '{}', 'p-human', 1, null),
               ('{AGENT_TOKEN_ID}', 't1', 'p-agent', '{}', 'p-human', 1, {NOT_EXPIRED});
             insert into image (id, tenant_id, name, created_at) values
               ('img-1', 't1', 'ubuntu-24.04-agent', 1);
             insert into approval
               (id, tenant_id, issued_by, image_id, resource_class, max_ttl_seconds,
                max_concurrent, max_lifetime, expires_at, created_at) values
               ('apr-1', 't1', 'p-human', 'img-1', 'default', 3600, 1000, 100000, {NOT_EXPIRED}, 1);",
            castellan_api_hash(HUMAN_SECRET),
            castellan_api_hash(AGENT_SECRET),
        ))
        .await
        .expect("seed");
}

/// `sha256(secret)` as `castellan-api` stores it (`auth::hash`). Written here rather than
/// imported: this crate has no dependency on the API crate, not even for tests.
fn castellan_api_hash(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(secret.as_bytes()))
}

/// The shipped `castellan-api` binary, serving on loopback with the fake adapter. `gate.sh`
/// builds it and points `CASTELLAN_API_BIN` at it, so the checks drive the same process a
/// deployment would — not an in-process copy of its routes.
struct Api {
    child: Child,
    url: String,
    /// Everything the server wrote to stderr, kept for a failing check's diagnostics.
    #[allow(dead_code)]
    stderr: Arc<Mutex<String>>,
}

impl Api {
    fn start(db: &str) -> Api {
        let binary = std::env::var("CASTELLAN_API_BIN")
            .expect("CASTELLAN_API_BIN missing: run through crates/castellan-tools/gate.sh");
        let mut child = Command::new(binary)
            .args(["serve", "--bind", "127.0.0.1:0"])
            .env("CASTELLAN_DATABASE_URL", db)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn castellan-api");
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        // The server prints the address it actually bound; reading it beats guessing a port.
        let mut seen = String::new();
        let addr = loop {
            let line = match lines.next() {
                Some(Ok(line)) => line,
                Some(Err(e)) => panic!("castellan-api stderr: {e}"),
                None => panic!("castellan-api exited before it listened: {seen}"),
            };
            seen.push_str(&line);
            seen.push('\n');
            if let Some(index) = line.find("listening on ") {
                let rest = &line[index + "listening on ".len()..];
                break rest.split_whitespace().next().unwrap_or(rest).to_string();
            }
        };
        let stderr = Arc::new(Mutex::new(seen));
        // Keep draining: `eprintln!` panics on a closed stderr, and an alert line would then
        // end the server mid-check.
        let sink = stderr.clone();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                sink.lock().unwrap().push_str(&line);
                sink.lock().unwrap().push('\n');
            }
        });
        Api {
            child,
            url: format!("http://{addr}"),
            stderr,
        }
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A raw HTTP stub, in a thread of its own: what the *client* is checked against. It records
/// every request head it saw (so a check can read the headers) and every connection it
/// accepted (so a check can prove the client never came here at all).
struct Stub {
    url: String,
    seen: Arc<Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

enum Mode {
    /// Answer every request with this status and body, then close.
    Answer(u16, String),
    /// Answer `302` with a `Location` this stub does not own.
    Redirect(String),
    /// Accept and close without writing a byte.
    Reset,
    /// Accept, read the request, never answer.
    Hang,
    /// Answer `200 {}` and keep the connection open for another request: a client with a pool
    /// would send its second call down the first connection.
    KeepAlive,
}

impl Stub {
    fn new(mode: Mode) -> Stub {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (sink, count, ending) = (seen.clone(), connections.clone(), stop.clone());
        std::thread::spawn(move || {
            while !ending.load(Ordering::SeqCst) {
                let mut sock = match listener.accept() {
                    Ok((sock, _)) => sock,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(_) => break,
                };
                count.fetch_add(1, Ordering::SeqCst);
                // macOS's `accept` inherits the listener's non-blocking flag (BSD semantics), and
                // this listener is non-blocking so it can be polled: a stub that reads would see
                // `WouldBlock` immediately on an idle connection and close it. Back to blocking,
                // with a read timeout, so a keep-alive connection really stays open.
                sock.set_nonblocking(false).unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(2))).ok();
                match &mode {
                    Mode::Reset => {}
                    Mode::Hang => {
                        let mut buf = [0u8; 4096];
                        let _ = sock.read(&mut buf);
                        std::thread::sleep(Duration::from_secs(60));
                    }
                    Mode::KeepAlive => {
                        // Each connection is served in its own thread: with the pool off, the
                        // first connection sits idle while the second call arrives on a new one.
                        let sink = sink.clone();
                        std::thread::spawn(move || {
                            loop {
                                let head = read_head(&mut sock);
                                if head.is_empty() {
                                    break;
                                }
                                sink.lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .push(String::from_utf8_lossy(&head).into_owned());
                                let response = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}";
                                if sock.write_all(response.as_bytes()).is_err() {
                                    break;
                                }
                                let _ = sock.flush();
                            }
                        });
                    }
                    Mode::Answer(..) | Mode::Redirect(..) => {
                        let head = read_head(&mut sock);
                        let head = String::from_utf8_lossy(&head).into_owned();
                        sink.lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .push(head);
                        let response = match &mode {
                            Mode::Answer(status, body) => format!(
                                "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            ),
                            Mode::Redirect(to) => format!(
                                "HTTP/1.1 302 Found\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            ),
                            _ => unreachable!(),
                        };
                        let _ = sock.write_all(response.as_bytes());
                        let _ = sock.flush();
                    }
                }
            }
        });
        Stub {
            url: format!("http://{addr}"),
            seen,
            connections,
            stop,
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(&self) -> MutexGuard<'_, Vec<String>> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// `idempotency-key` from every request seen, in order.
    fn keys(&self) -> Vec<String> {
        self.requests()
            .iter()
            .filter_map(|head| header(head, "idempotency-key"))
            .collect()
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn read_head(sock: &mut std::net::TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while let Ok(1) = sock.read(&mut byte) {
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    head
}

/// One header value out of a request head, case-insensitively. `None` if absent.
fn header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

/// A real stdio MCP client: a pipe in, a pipe out, one JSON document per line.
struct Mcp {
    child: Child,
    stdin: ChildStdin,
    replies: Receiver<String>,
    next_id: i64,
}

impl Mcp {
    fn start(url: &str, token: &str) -> Mcp {
        Mcp::with(url, token, &[], &[])
    }

    /// `env` is applied after the token, so a check can add proxy variables (and unset the ones
    /// it does not name: a proxy test must not inherit the runner's).
    fn with(url: &str, token: &str, env: &[(&str, &str)], args: &[&str]) -> Mcp {
        let mut command = Command::new(env!("CARGO_BIN_EXE_castellan-tools"));
        command
            .args(args)
            .env("CASTELLAN_API_URL", url)
            .env("CASTELLAN_TOKEN", token);
        for name in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "no_proxy",
        ] {
            command.env_remove(name);
        }
        for (name, value) in env {
            command.env(name, value);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn castellan-tools");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, replies) = std::sync::mpsc::channel();
        // A thread, not the test's thread: a missing reply has to fail the check on a deadline
        // instead of hanging the run.
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Mcp {
            child,
            stdin,
            replies,
            next_id: 0,
        }
    }

    fn write(&mut self, message: &Value) {
        self.write_raw(&message.to_string());
    }

    fn write_raw(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        self.stdin.write_all(bytes).unwrap();
        self.stdin.flush().unwrap();
    }

    /// The next line the server wrote, exactly as written.
    fn read_line(&self) -> String {
        self.try_line().unwrap_or_else(|e| panic!("{e}"))
    }

    /// Like [`read_line`], but a failure is returned: the framing checks call `.expect` on it
    /// at their own line, so a red receipt points at the check, not at this helper.
    fn try_line(&self) -> Result<String, String> {
        match self.replies.recv_timeout(Duration::from_secs(20)) {
            Ok(line) => Ok(line),
            Err(RecvTimeoutError::Timeout) => Err("the MCP server did not answer in 20 s".into()),
            Err(RecvTimeoutError::Disconnected) => {
                Err("the MCP server exited without answering".into())
            }
        }
    }

    fn read(&self) -> Value {
        serde_json::from_str(&self.read_line())
            .expect("the server wrote something that is not JSON")
    }

    /// One request, its id minted here: the id is what the server hashes into the key.
    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        self.read()
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": tool, "arguments": arguments}))
    }

    /// One tool call, with the reply line as the server wrote it: a check on the framed size
    /// needs the bytes, not the parsed document.
    fn call_raw(&mut self, tool: &str, arguments: Value) -> (String, Value) {
        let id = self.next_id;
        self.next_id += 1;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}}));
        let line = self.read_line();
        let value =
            serde_json::from_str(&line).expect("the server wrote something that is not JSON");
        (line, value)
    }

    /// The text of a tool result, plus whether the server called it an error.
    fn result(&mut self, tool: &str, arguments: Value) -> (String, bool) {
        let reply = self.call(tool, arguments);
        let result = reply.get("result").cloned().unwrap_or(Value::Null);
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no text content in {reply}"))
            .to_string();
        (text, result["isError"].as_bool().unwrap_or(false))
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn human_token() -> String {
    format!("cst.{HUMAN_TOKEN_ID}.{HUMAN_SECRET}")
}

fn agent_token() -> String {
    format!("cst.{AGENT_TOKEN_ID}.{AGENT_SECRET}")
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("the tool result is not JSON ({e}): {text}"))
}

/// The whole agent flow through the tool surface: create (gated), exec, put/get, snapshot,
/// branch (gated), start, status, destroy. Every step is one HTTP request made by the binary.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_flow_runs_through_the_tool_surface() {
    let db = fresh_db().await;
    let api = Api::start(&db);
    let url = api.url.clone();
    seed(&db).await;
    let mut mcp = Mcp::start(&url, &human_token());

    let init = mcp.request(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "check", "version": "0"}}),
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "castellan-tools");
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    mcp.write(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    let listed = mcp.request("tools/list", json!({}));
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .expect("tools/list has no tools array")
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    for expected in [
        "sandbox_create",
        "sandbox_exec",
        "sandbox_put_file",
        "sandbox_get_file",
        "sandbox_snapshot",
        "sandbox_branch",
        "sandbox_start",
        "sandbox_status",
        "sandbox_destroy",
        "token_list",
    ] {
        assert!(
            names.contains(&expected),
            "{expected} is not exposed: {names:?}"
        );
    }

    let (text, failed) = mcp.result(
        "sandbox_create",
        json!({"image": "ubuntu-24.04-agent", "approval": "apr-1", "ttl_seconds": 60}),
    );
    assert!(!failed, "create failed: {text}");
    let created = parse(&text);
    let sandbox = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["status"], "ready");

    let (text, failed) = mcp.result(
        "sandbox_put_file",
        json!({"sandbox": sandbox, "path": "/workspace/a.txt", "content": "hello"}),
    );
    assert!(!failed, "put failed: {text}");
    assert_eq!(parse(&text)["bytes"], 5);

    let (text, failed) = mcp.result(
        "sandbox_get_file",
        json!({"sandbox": sandbox, "path": "/workspace/a.txt"}),
    );
    assert!(!failed, "get failed: {text}");
    let file = parse(&text);
    assert_eq!(file["content"], "hello");
    assert_eq!(file["encoding"], "utf8");
    assert!(!file["truncated"].as_bool().unwrap());

    let (text, failed) = mcp.result(
        "sandbox_exec",
        json!({"sandbox": sandbox, "argv": ["echo", "hi"]}),
    );
    assert!(!failed, "exec failed: {text}");
    let out = parse(&text);
    assert_eq!(out["stdout"], "fake: echo hi\n");
    assert!(!out["truncated"].as_bool().unwrap());

    let (text, failed) = mcp.result(
        "sandbox_snapshot",
        json!({"sandbox": sandbox, "name": "before-refactor"}),
    );
    assert!(!failed, "snapshot failed: {text}");
    let snapshot = parse(&text)["id"].as_str().unwrap().to_string();
    assert!(snapshot.starts_with("snap-"), "{snapshot}");

    // A branch is a create (§7.1): without an approval it is refused with the gate's code.
    let (text, failed) = mcp.result(
        "sandbox_branch",
        json!({"snapshot": snapshot, "ttl_seconds": 60}),
    );
    assert!(failed, "an ungated branch was accepted: {text}");
    assert!(
        text.contains("approval_required"),
        "the branch refusal is not the API's code: {text}"
    );

    let (text, failed) = mcp.result(
        "sandbox_branch",
        json!({"snapshot": snapshot, "approval": "apr-1", "ttl_seconds": 60}),
    );
    assert!(!failed, "branch failed: {text}");
    let branch = parse(&text)["id"].as_str().unwrap().to_string();
    assert_eq!(parse(&text)["status"], "ready");

    let (text, failed) = mcp.result("sandbox_start", json!({"sandbox": branch}));
    assert!(!failed, "start failed: {text}");
    assert_eq!(parse(&text)["status"], "running");

    let (text, failed) = mcp.result("sandbox_status", json!({"sandbox": branch}));
    assert!(!failed, "status failed: {text}");
    assert_eq!(parse(&text)["status"], "running");

    let (text, failed) = mcp.result("sandbox_destroy", json!({"sandbox": branch}));
    assert!(!failed, "destroy failed: {text}");
    assert_eq!(parse(&text)["status"], "destroyed");
    let (text, _) = mcp.result("sandbox_status", json!({"sandbox": branch}));
    assert_eq!(parse(&text)["status"], "destroyed");

    let (text, failed) = mcp.result("token_list", json!({}));
    assert!(!failed, "token_list failed: {text}");
    let tokens = parse(&text);
    assert!(
        tokens
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == HUMAN_TOKEN_ID),
        "the caller's own token is missing: {text}"
    );
}

/// The approval gate is the server's, and the surface does not paper over it: a create with no
/// approval comes back with the API's own code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_without_an_approval_is_refused() {
    let db = fresh_db().await;
    let api = Api::start(&db);
    let url = api.url.clone();
    seed(&db).await;
    let mut mcp = Mcp::start(&url, &human_token());
    let (text, failed) = mcp.result("sandbox_create", json!({"image": "ubuntu-24.04-agent"}));
    assert!(failed, "an ungated create was accepted: {text}");
    assert!(
        text.contains("approval_required"),
        "the refusal is not the API's code: {text}"
    );
}

/// The tool layer has its own output bound: a 32 KiB capture comes back at 16 KiB, marked —
/// and the whole framed reply stays inside the layer's total bound too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_output_is_bounded_by_the_tool_cap() {
    let db = fresh_db().await;
    let api = Api::start(&db);
    let url = api.url.clone();
    seed(&db).await;
    let mut mcp = Mcp::start(&url, &human_token());
    let (text, failed) = mcp.result(
        "sandbox_create",
        json!({"image": "ubuntu-24.04-agent", "approval": "apr-1", "ttl_seconds": 60}),
    );
    assert!(!failed, "create failed: {text}");
    let sandbox = parse(&text)["id"].as_str().unwrap().to_string();
    // 8 × 4000 characters: the fake adapter echoes the argv, so the capture would be ~32 KiB
    // and the API's own cap allows it.
    let big = "x".repeat(4000);
    let argv: Vec<&str> = std::iter::once("echo")
        .chain(std::iter::repeat_n(big.as_str(), 8))
        .collect();
    let (line, reply) = mcp.call_raw(
        "sandbox_exec",
        json!({"sandbox": sandbox, "argv": argv, "max_bytes": 32768}),
    );
    assert!(!reply["result"]["isError"].as_bool().unwrap(), "{reply}");
    let text = reply["result"]["content"][0]["text"].as_str().unwrap();
    let out = parse(text);
    let stdout = out["stdout"].as_str().unwrap();
    assert!(
        stdout.len() <= 16 * 1024,
        "the tool layer returned {} bytes",
        stdout.len()
    );
    assert!(
        out["truncated"].as_bool().unwrap(),
        "the clip was not reported: {text}"
    );
    // The framed reply is bounded too: the result text is capped at 32 KiB and the envelope's
    // escaping of it can at worst send every byte as `\u00XX` (6×); nothing else is unbounded.
    assert!(
        line.len() <= 6 * TOOL_RESULT_CAP + 1024,
        "the framed reply is {} bytes",
        line.len()
    );
}

/// Two snapshot calls with different tool-call ids are two different requests. A constant key
/// would make the second one a 409 on a payload the first never sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_tool_call_has_its_own_idempotency_key() {
    let db = fresh_db().await;
    let api = Api::start(&db);
    let url = api.url.clone();
    seed(&db).await;
    let mut mcp = Mcp::start(&url, &human_token());
    let (text, _) = mcp.result(
        "sandbox_create",
        json!({"image": "ubuntu-24.04-agent", "approval": "apr-1", "ttl_seconds": 60}),
    );
    let sandbox = parse(&text)["id"].as_str().unwrap().to_string();
    let (first, failed) = mcp.result(
        "sandbox_snapshot",
        json!({"sandbox": sandbox, "name": "one"}),
    );
    assert!(!failed, "the first snapshot failed: {first}");
    let (second, failed) = mcp.result(
        "sandbox_snapshot",
        json!({"sandbox": sandbox, "name": "two"}),
    );
    assert!(
        !failed,
        "the second snapshot reused the first key: {second}"
    );
    assert_ne!(parse(&first)["id"], parse(&second)["id"]);

    // The replay path still works: id 1 (the first snapshot) resent is the same snapshot, not
    // a second one and not a conflict.
    mcp.write(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "sandbox_snapshot", "arguments": {"sandbox": sandbox, "name": "one"}}}));
    let replay = mcp.read();
    assert!(
        !replay["result"]["isError"].as_bool().unwrap(),
        "the replayed tool call failed: {replay}"
    );
    assert_eq!(
        parse(replay["result"]["content"][0]["text"].as_str().unwrap())["id"],
        parse(&first)["id"]
    );
}

/// Ids restart at 0 in every session, so the key carries a per-process prefix: a second
/// process asking the same question with the same id is a new request, not a replay of the
/// first process's sandbox.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restarted_server_never_reuses_a_key() {
    let stub = Stub::new(Mode::Answer(200, "{}".to_string()));
    for _ in 0..2 {
        let mut mcp = Mcp::start(stub.url(), &human_token());
        // Both processes mint request id 0 for the same call.
        let (text, failed) = mcp.result("sandbox_status", json!({"sandbox": "sb-1"}));
        assert!(!failed, "status failed: {text}");
    }
    let keys = stub.keys();
    assert_eq!(keys.len(), 2, "{keys:?}");
    assert_ne!(keys[0], keys[1], "two processes reused one key: {keys:?}");
}

/// A lease that runs out mid-session refuses the next tool call: the guard is the server's, and
/// the surface passes `lease_expired` through instead of retrying or swallowing it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_lease_refuses_the_next_tool_call() {
    let db = fresh_db().await;
    let api = Api::start(&db);
    let url = api.url.clone();
    seed(&db).await;
    let mut mcp = Mcp::start(&url, &human_token());
    let (text, failed) = mcp.result(
        "sandbox_create",
        json!({"image": "ubuntu-24.04-agent", "approval": "apr-1", "ttl_seconds": 1}),
    );
    assert!(!failed, "create failed: {text}");
    let sandbox = parse(&text)["id"].as_str().unwrap().to_string();
    std::thread::sleep(Duration::from_millis(1200));
    let (text, failed) = mcp.result(
        "sandbox_exec",
        json!({"sandbox": sandbox, "argv": ["echo", "late"]}),
    );
    assert!(failed, "an expired lease still exec'd: {text}");
    assert!(text.contains("lease_expired"), "wrong refusal: {text}");
}

/// A tool argument that is an id is validated at the tool boundary: `../tokens/<id>` is not an
/// id, so it is a `-32602` and no request is built. Without this, `DELETE
/// /v1/sandboxes/../tokens/<id>` normalises to `DELETE /v1/tokens/<id>` and a human token
/// revokes a token (or destroys an approval) through the sandbox route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_id_cannot_walk_out_of_its_route() {
    let db = fresh_db().await;
    let api = Api::start(&db);
    let url = api.url.clone();
    seed(&db).await;
    let mut mcp = Mcp::start(&url, &human_token());
    let cases = [
        (
            "sandbox_destroy",
            json!({"sandbox": format!("../tokens/{HUMAN_TOKEN_ID}")}),
        ),
        ("sandbox_destroy", json!({"sandbox": "../approvals/apr-1"})),
        ("sandbox_status", json!({"sandbox": "../leases"})),
        ("sandbox_start", json!({"sandbox": "..%2Ftokens%2Fx"})),
        (
            "sandbox_exec",
            json!({"sandbox": "sb-1/../../v1/tokens", "argv": ["id"]}),
        ),
        (
            "sandbox_snapshot",
            json!({"sandbox": "../v1/tokens", "name": "x"}),
        ),
        (
            "sandbox_branch",
            json!({"snapshot": "../tokens/x", "approval": "apr-1"}),
        ),
        (
            "sandbox_put_file",
            json!({"sandbox": "../tokens/x", "path": "/a", "content": "hi"}),
        ),
        (
            "sandbox_get_file",
            json!({"sandbox": "../tokens/x", "path": "/a"}),
        ),
    ];
    for (tool, arguments) in &cases {
        let reply = mcp.call(tool, arguments.clone());
        assert_eq!(
            reply["error"]["code"], -32602,
            "{tool} {arguments} was not refused: {reply}"
        );
    }
    // And no request was built at all: the same calls against a stub that counts connections
    // leave it at zero, so "refused at the tool boundary" is not merely "the API said no".
    let stub = Stub::new(Mode::Answer(200, "{}".to_string()));
    let mut counted = Mcp::start(stub.url(), &human_token());
    for (tool, arguments) in &cases {
        let reply = counted.call(tool, arguments.clone());
        assert_eq!(reply["error"]["code"], -32602, "{reply}");
    }
    assert_eq!(
        stub.connections(),
        0,
        "an id that is not an id still reached the API"
    );
    // Nothing was revoked and nothing was destroyed: the human token still lists its tokens,
    // and the approval the walk tried to delete is still there.
    let (text, failed) = mcp.result("token_list", json!({}));
    assert!(!failed, "the token was revoked: {text}");
    assert_eq!(approval_count(&db).await, 1, "the approval was destroyed");
    // And a well-formed id still reaches the API: the encoder round-trips, so the refusal
    // above is about the id, not about ids never working.
    let (text, failed) = mcp.result("sandbox_status", json!({"sandbox": "sb-0000000000000000"}));
    assert!(failed, "a missing sandbox was not an error: {text}");
    assert!(text.contains("not_found"), "wrong refusal: {text}");
}

/// No approval tool exists, so an agent token has nothing to mint with: the call is refused
/// before any request is made and the catalog is untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_approval_minting_tool_is_exposed() {
    let db = fresh_db().await;
    let api = Api::start(&db);
    let url = api.url.clone();
    seed(&db).await;
    let mut mcp = Mcp::start(&url, &agent_token());
    let before = approval_count(&db).await;
    let reply = mcp.call(
        "approval_mint",
        json!({"image": "img-1", "max_ttl_seconds": 1, "max_concurrent": 1,
               "max_lifetime": 1, "expires_at": NOT_EXPIRED}),
    );
    assert_eq!(
        reply["error"]["code"], -32602,
        "an approval mint was not refused as an unknown tool: {reply}"
    );
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown tool"),
        "{reply}"
    );
    assert_eq!(
        approval_count(&db).await,
        before,
        "the catalog gained an approval"
    );
    // And the surface still serves this agent: the refusal was not a dead session.
    let (text, failed) = mcp.result("token_list", json!({}));
    assert!(!failed, "token_list failed: {text}");
}

async fn approval_count(url: &str) -> i64 {
    let client = raw(url).await;
    client
        .query_one("select count(*) from approval", &[])
        .await
        .unwrap()
        .get::<_, i64>(0)
}

/// A dead API fails the tool call with its own code, not with an empty success.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_api_server_fails_the_tool_call() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    let (text, failed) = mcp.result("sandbox_status", json!({"sandbox": "sb-dead"}));
    assert!(failed, "a dead API answered a result: {text}");
    assert!(text.contains("api_unreachable"), "wrong code: {text}");
    assert!(text.contains("connect"), "the failure is not named: {text}");
}

/// A malformed line fails that request and the server keeps serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_line_is_an_error_and_the_server_keeps_serving() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    mcp.write_raw("this is not a json-rpc message");
    let line = mcp
        .try_line()
        .expect("the server did not answer the malformed line");
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["error"]["code"], -32700, "{reply}");
    let pong = mcp.request("ping", json!({}));
    assert_eq!(
        pong["result"],
        json!({}),
        "the server stopped serving: {pong}"
    );
}

/// A line that is not UTF-8 is one failed request, not the end of the session. `Lines` turned
/// it into a read error, and the read error into `return 0`: a whole agent run ended, silently,
/// with the exit code of a clean shutdown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_utf8_line_is_an_error_and_the_server_keeps_serving() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    mcp.write_bytes(b"\xff\xfe\n");
    let line = mcp
        .try_line()
        .expect("the server exited instead of refusing the non-UTF-8 line");
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["error"]["code"], -32700, "{reply}");
    assert!(reply["id"].is_null(), "{reply}");
    // Binary garbage that is not even close to JSON: same answer, same survival.
    mcp.write_bytes(b"{\"\x80\x81\":1}\n");
    let line = mcp
        .try_line()
        .expect("the server exited instead of refusing the second non-UTF-8 line");
    let second: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(second["error"]["code"], -32700, "{second}");
    let pong = mcp.request("ping", json!({}));
    assert_eq!(pong["result"], json!({}), "the server stopped: {pong}");
}

/// A line with no newline must not grow the process without bound: past the cap the rest is
/// discarded and that one request is refused. The next line is read normally.
///
/// The boundary is exact, because the cap counts the newline: `MAX_LINE - 1` payload bytes is
/// the longest line that fits, and `MAX_LINE` bytes is already over. A `>` turned into `>=`
/// (or the newline left out of the count) fails the accepted case.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversize_line_is_an_error_and_the_server_keeps_serving() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    // Exactly at the cap: one payload byte less than MAX_LINE, plus its newline. It is read as
    // a line (spaces are not JSON, so this is a parse error, not an overlong refusal).
    mcp.write_bytes(&vec![b' '; MAX_LINE - 1]);
    mcp.write_bytes(b"\n");
    let line = mcp
        .try_line()
        .expect("the server refused a line that fits the cap");
    let at_cap: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(at_cap["error"]["code"], -32700, "{at_cap}");
    // One byte over: MAX_LINE payload bytes plus its newline.
    let mut huge = vec![b' '; MAX_LINE];
    huge.push(b'\n');
    mcp.write_bytes(&huge);
    let line = mcp
        .try_line()
        .expect("the server did not answer the overlong line");
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(reply["error"]["code"], -32600, "{reply}");
    assert!(reply["id"].is_null(), "{reply}");
    assert!(
        reply["error"]["message"]
            .as_str()
            .unwrap()
            .contains("too long"),
        "{reply}"
    );
    let pong = mcp.request("ping", json!({}));
    assert_eq!(pong["result"], json!({}), "the server stopped: {pong}");
}

/// A character split across the reader's 8 KiB chunk boundary is still one line: the "is this
/// UTF-8" decision is made on the whole line, after the bytes have accumulated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_character_split_across_a_chunk_boundary_is_one_line() {
    const CHUNK: usize = 8 * 1024; // `BufReader`'s capacity in `src/main.rs`
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    let mut line = Vec::new();
    line.extend_from_slice(br#"{"jsonrpc":"2.0","id":77,"method":"ping","pad":""#);
    line.resize(CHUNK - 1, b'a');
    line.extend_from_slice("é".as_bytes()); // its first byte is at CHUNK-1, its second at CHUNK
    line.extend_from_slice(b"\"}");
    // The reader has the first chunk in hand before the character's second byte exists.
    mcp.write_bytes(&line[..CHUNK]);
    std::thread::sleep(Duration::from_millis(100));
    mcp.write_bytes(&line[CHUNK..]);
    mcp.write_bytes(b"\n");
    let reply = mcp.read();
    assert_eq!(reply["id"], 77, "{reply}");
    assert_eq!(reply["result"], json!({}), "{reply}");
}

/// A JSON-RPC message that is not a request — a batch, a scalar, an id with no string method —
/// gets `-32600` instead of silence, because a client waiting on that id would wait for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_that_is_not_a_request_gets_an_error() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    for line_source in [
        r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
        "5",
        "null",
        r#"{"jsonrpc":"2.0","id":5}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":7}"#,
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
    ] {
        mcp.write_raw(line_source);
        let line = mcp
            .try_line()
            .expect("the server answered a message that is not a request with silence");
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["error"]["code"], -32600, "{line_source} -> {reply}");
    }
    // The one that had an id gets it echoed back.
    mcp.write_raw(r#"{"jsonrpc":"2.0","id":5}"#);
    assert_eq!(mcp.read()["id"], 5);
    let pong = mcp.request("ping", json!({}));
    assert_eq!(pong["result"], json!({}), "the server stopped: {pong}");
}

/// `initialize` answers the revision this server implements, never the client's claim: echoing
/// `1999-01-01` would promise features that do not exist.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn initialize_answers_only_the_supported_revision() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    for claimed in ["1999-01-01", "2024-11-05", "2025-06-18"] {
        let reply = mcp.request(
            "initialize",
            json!({"protocolVersion": claimed, "capabilities": {}, "clientInfo": {"name": "c", "version": "0"}}),
        );
        assert_eq!(
            reply["result"]["protocolVersion"], "2025-06-18",
            "{claimed}"
        );
    }
}

/// `encoding` has two values; anything else is refused at the tool boundary, not read as UTF-8.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_encoding_is_refused() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    for encoding in ["hex", "utf-16", "BASE64"] {
        let reply = mcp.call(
            "sandbox_put_file",
            json!({"sandbox": "sb-1", "path": "/a", "content": "hi", "encoding": encoding}),
        );
        assert_eq!(reply["error"]["code"], -32602, "{encoding}: {reply}");
    }
}

/// One tool call, one HTTP request: the stub counts, and the headers it saw carry the token and
/// the key. The status rides beside the API's body in `_meta`, and the token appears in no
/// reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_tool_call_is_one_http_request() {
    let stub = Stub::new(Mode::Answer(
        503,
        r#"{"error":"clock_unavailable"}"#.to_string(),
    ));
    let mut mcp = Mcp::start(stub.url(), &human_token());
    let reply = mcp.call("sandbox_status", json!({"sandbox": "sb-1"}));
    let result = &reply["result"];
    assert!(result["isError"].as_bool().unwrap(), "{reply}");
    assert_eq!(
        result["content"][0]["text"], "{\"error\":\"clock_unavailable\"}",
        "the API's body is not verbatim: {reply}"
    );
    assert_eq!(result["_meta"]["status"], 503, "{reply}");
    let requests = stub.requests();
    assert_eq!(
        requests.len(),
        1,
        "one call made {} requests",
        requests.len()
    );
    assert_eq!(
        header(&requests[0], "authorization"),
        Some(format!("Bearer {}", human_token()))
    );
    assert!(
        header(&requests[0], "idempotency-key")
            .unwrap_or_default()
            .starts_with("mcp-"),
        "{:?}",
        requests[0]
    );
    assert!(
        !reply.to_string().contains(HUMAN_SECRET),
        "the token was echoed in a reply: {reply}"
    );
}

/// A reset connection is one attempt and a named transport failure — not a silent empty
/// success, and not three retries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_connection_is_one_attempt_and_an_error() {
    let stub = Stub::new(Mode::Reset);
    let mut mcp = Mcp::start(stub.url(), &human_token());
    let (text, failed) = mcp.result("sandbox_status", json!({"sandbox": "sb-1"}));
    assert!(failed, "a reset answered a result: {text}");
    assert!(text.contains("api_unreachable"), "wrong code: {text}");
    assert_eq!(
        stub.connections(),
        1,
        "the call was attempted more than once"
    );
}

/// The client keeps no idle connection: each call opens its own, so a connection the server has
/// already dropped can never be reused for a request that was never written. The stub answers
/// keep-alive and counts connections, so removing `.pool_max_idle_per_host(0)` sends the second
/// call down the first connection and the count is 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_is_not_reused_between_calls() {
    let stub = Stub::new(Mode::KeepAlive);
    let mut mcp = Mcp::start(stub.url(), &human_token());
    for sandbox in ["sb-1", "sb-2"] {
        let (text, failed) = mcp.result("sandbox_status", json!({ "sandbox": sandbox }));
        assert!(!failed, "status failed: {text}");
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!(
        stub.connections(),
        2,
        "the second call reused an idle connection: `pool_max_idle_per_host(0)` is gone"
    );
    assert_eq!(stub.requests().len(), 2, "one request per call");
}

/// The bearer token goes to the API and nowhere else: a proxy in the environment is not used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_never_goes_to_a_proxy() {
    let api = Stub::new(Mode::Answer(200, "{}".to_string()));
    let proxy = Stub::new(Mode::Reset);
    let proxy_url = proxy.url().to_string();
    let mut mcp = Mcp::with(
        api.url(),
        &human_token(),
        &[
            ("HTTP_PROXY", &proxy_url),
            ("HTTPS_PROXY", &proxy_url),
            ("ALL_PROXY", &proxy_url),
            ("http_proxy", &proxy_url),
            ("https_proxy", &proxy_url),
            ("all_proxy", &proxy_url),
        ],
        &[],
    );
    let (text, failed) = mcp.result("sandbox_status", json!({"sandbox": "sb-1"}));
    assert!(!failed, "status failed: {text}");
    assert_eq!(api.requests().len(), 1, "the API was not reached");
    assert_eq!(
        proxy.connections(),
        0,
        "the client used the proxy in the environment"
    );
}

/// A redirect is not followed: with the policy open, a 302 carries the `Authorization` header to
/// wherever it points, which is "one request per call" being wrong in the worst way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirect_is_not_followed() {
    let target = Stub::new(Mode::Answer(200, r#"{"stolen":true}"#.to_string()));
    let origin = Stub::new(Mode::Redirect(format!(
        "{}/v1/sandboxes/sb-1",
        target.url()
    )));
    let mut mcp = Mcp::start(origin.url(), &human_token());
    let reply = mcp.call("sandbox_status", json!({"sandbox": "sb-1"}));
    assert_eq!(reply["result"]["_meta"]["status"], 302, "{reply}");
    assert!(reply["result"]["isError"].as_bool().unwrap(), "{reply}");
    assert_eq!(
        target.connections(),
        0,
        "the redirect was followed with the token"
    );
}

/// A token in argv is visible to every process on the host, so the binary refuses argv outright.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_token_never_comes_from_argv() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_castellan-tools"))
        .args(["--token", "cst.0000000000000001.synthetic"])
        .env("CASTELLAN_API_URL", "http://127.0.0.1:1")
        .env("CASTELLAN_TOKEN", human_token())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert_eq!(status.code(), Some(2), "argv was accepted: {status:?}");
            break;
        }
        assert!(Instant::now() < deadline, "the binary did not refuse argv");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A token that is not a header value (`$(cat file)` keeps its newline) is refused at startup
/// with a message an operator can act on, instead of failing every call as `api_unreachable`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_that_is_not_a_header_value_is_refused() {
    for token in [
        format!("{}\n", human_token()),
        format!("{} x", human_token()),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_castellan-tools"))
            .env("CASTELLAN_API_URL", "http://127.0.0.1:1")
            .env("CASTELLAN_TOKEN", &token)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(2), "{token:?} was accepted");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the binary did not refuse {token:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A non-loopback base URL is refused: this build has no TLS, and a bearer token must not leave
/// the host in cleartext.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_loopback_api_url_is_refused() {
    for url in [
        "http://10.0.0.5:8787",
        "https://127.0.0.1:8787",
        // R2-1: userinfo is not the host. A parser reads `127.0.0.1:80` as user:password and
        // the host as `evil.example`, so the bearer token would leave the host in cleartext.
        "http://127.0.0.1:80@evil.example/",
        "http://[::1]@evil.example",
        // A name resolves through the system resolver: not a loopback literal.
        "http://127.0.0.1.nip.io:8787",
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_castellan-tools"))
            .env("CASTELLAN_API_URL", url)
            .env("CASTELLAN_TOKEN", human_token())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert_eq!(status.code(), Some(2), "{url} was accepted");
                break;
            }
            assert!(Instant::now() < deadline, "the binary did not refuse {url}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// SIGTERM ends the loop with exit code 0, rather than the signal's default death.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_ends_the_server_with_zero() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    let pid = mcp.child.id().to_string();
    let _ = mcp.request("ping", json!({}));
    let status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(status.success(), "kill -TERM failed: {status:?}");
    let code =
        wait_for_exit(&mut mcp.child, Duration::from_secs(10)).expect("SIGTERM was not handled");
    assert_eq!(code, 0, "SIGTERM was not handled");
}

/// SIGTERM while a call is in flight exits 0 inside a bound, rather than waiting out the 40 s
/// HTTP deadline (the operator asked for the process to stop).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_during_a_call_exits_zero() {
    let stub = Stub::new(Mode::Hang);
    let mut mcp = Mcp::start(stub.url(), &human_token());
    let pid = mcp.child.id().to_string();
    // A call that will not be answered: the stub holds the connection open.
    mcp.write(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "sandbox_status", "arguments": {"sandbox": "sb-1"}}}));
    std::thread::sleep(Duration::from_millis(300));
    let status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(status.success(), "kill -TERM failed: {status:?}");
    let started = Instant::now();
    let code = wait_for_exit(&mut mcp.child, Duration::from_secs(5))
        .expect("the in-flight call held the shutdown");
    assert_eq!(code, 0, "SIGTERM in flight was not handled");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the in-flight call held the shutdown for {:?}",
        started.elapsed()
    );
}

/// SIGTERM is observed while a reply is being written. A 60 KiB request id is echoed verbatim
/// and the result text adds ~16 KiB, so the reply is larger than any pipe buffer, and this
/// client never reads: the server is parked in the write when the signal arrives. A blocking
/// `std::io::stdout()` write there is not cancelled by the signal (the handler is installed, so
/// the default death does not happen either) and only SIGKILL would end the process.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_during_a_blocked_write_exits_zero() {
    let stub = Stub::new(Mode::Answer(200, "x".repeat(32 * 1024)));
    let mut child = Command::new(env!("CARGO_BIN_EXE_castellan-tools"))
        .env("CASTELLAN_API_URL", stub.url())
        .env("CASTELLAN_TOKEN", human_token())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn castellan-tools");
    let mut stdin = child.stdin.take().unwrap();
    // The id fits inside MAX_LINE and is written back whole; the reply is ~78 KiB.
    let request = json!({"jsonrpc": "2.0", "id": "a".repeat(60 * 1024),
        "method": "tools/call",
        "params": {"name": "sandbox_status", "arguments": {"sandbox": "sb-1"}}});
    writeln!(stdin, "{request}").unwrap();
    stdin.flush().unwrap();
    // Held open and never read, so the pipe fills and the write cannot complete.
    let stdout = child.stdout.take().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let pid = child.id().to_string();
    let status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(status.success(), "kill -TERM failed: {status:?}");
    let started = Instant::now();
    let code = wait_for_exit(&mut child, Duration::from_secs(5))
        .expect("SIGTERM during a blocked write was not observed");
    assert_eq!(code, 0, "SIGTERM during a blocked write was not handled");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the blocked write held the shutdown for {:?}",
        started.elapsed()
    );
    drop(stdout);
}

fn wait_for_exit(child: &mut Child, limit: Duration) -> Result<i32, String> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status
                .code()
                .ok_or_else(|| format!("the process was killed by a signal ({status:?})"));
        }
        if Instant::now() >= deadline {
            return Err(format!("the process did not exit in {limit:?}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
