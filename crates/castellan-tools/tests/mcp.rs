//! Offline proofs for A6 (offline half): the real `castellan-api` server on loopback, driven by
//! the real `castellan-tools` binary as a child process over stdio — the same stdio framing an
//! agent's MCP client uses.
//!
//! Each check is the guard's only witness. The red receipts in `receipts/` show the check
//! failing with that guard removed (`red.py`).

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio_postgres::NoTls;

const HUMAN_TOKEN_ID: &str = "0000000000000001";
const AGENT_TOKEN_ID: &str = "0000000000000002";
const HUMAN_SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const AGENT_SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// Far future: a seeded agent credential that never expires inside a test run (2100-01-01).
const NOT_EXPIRED: i64 = 4_102_444_800_000;

/// A throwaway database for one test. The whole cluster is removed by `gate.sh`.
async fn fresh_db() -> String {
    let admin = std::env::var("CASTELLAN_TEST_DATABASE_URL")
        .expect("CASTELLAN_TEST_DATABASE_URL missing: run through crates/castellan-tools/gate.sh");
    let (client, connection) = tokio_postgres::connect(&admin, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let name = format!(
        "t_{}_{}",
        std::process::id(),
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
    stderr: Arc<std::sync::Mutex<String>>,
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
        let stderr = Arc::new(std::sync::Mutex::new(seen));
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

/// A real stdio MCP client: a pipe in, a pipe out, one JSON document per line.
struct Mcp {
    child: Child,
    stdin: ChildStdin,
    replies: Receiver<String>,
    next_id: i64,
}

impl Mcp {
    fn start(url: &str, token: &str) -> Mcp {
        Mcp::with_args(url, token, &[])
    }

    fn with_args(url: &str, token: &str, args: &[&str]) -> Mcp {
        let mut child = Command::new(env!("CARGO_BIN_EXE_castellan-tools"))
            .args(args)
            .env("CASTELLAN_API_URL", url)
            .env("CASTELLAN_TOKEN", token)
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

    fn read(&self) -> Value {
        let line = match self.replies.recv_timeout(Duration::from_secs(20)) {
            Ok(line) => line,
            Err(RecvTimeoutError::Timeout) => panic!("the MCP server did not answer in 20 s"),
            Err(RecvTimeoutError::Disconnected) => {
                panic!("the MCP server exited without answering")
            }
        };
        serde_json::from_str(&line).expect("the server wrote something that is not JSON")
    }

    /// One request, its id minted here: the id is what the server turns into the idempotency key.
    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        self.read()
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": tool, "arguments": arguments}))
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

/// The tool layer has its own output bound: a 32 KiB capture comes back at 16 KiB, marked.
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
    let (text, failed) = mcp.result(
        "sandbox_exec",
        json!({"sandbox": sandbox, "argv": argv, "max_bytes": 32768}),
    );
    assert!(!failed, "exec failed: {text}");
    let out = parse(&text);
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
}

/// A malformed line fails that request and the server keeps serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_line_is_an_error_and_the_server_keeps_serving() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    mcp.write_raw("this is not a json-rpc message");
    let reply = mcp.read();
    assert_eq!(reply["error"]["code"], -32700, "{reply}");
    let pong = mcp.request("ping", json!({}));
    assert_eq!(
        pong["result"],
        json!({}),
        "the server stopped serving: {pong}"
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

/// SIGTERM ends the loop with exit code 0, rather than the signal's default death.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_ends_the_server_with_zero() {
    let mut mcp = Mcp::start("http://127.0.0.1:1", &human_token());
    let pid = mcp.child.id().to_string();
    let _ = mcp.request("ping", json!({}));
    let status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(status.success(), "kill -TERM failed: {status:?}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = mcp.child.try_wait().unwrap() {
            assert_eq!(
                status.code(),
                Some(0),
                "SIGTERM was not handled: {status:?}"
            );
            break;
        }
        assert!(Instant::now() < deadline, "the server ignored SIGTERM");
        std::thread::sleep(Duration::from_millis(20));
    }
}
