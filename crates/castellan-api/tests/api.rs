//! Offline proofs for slice A4a against a throwaway Postgres (`gate.sh` provides it).
//!
//! Every security guard has a check that fails when the guard is removed: the wrong secret
//! for a known token id, agent-over-human revocation, the agent's own token list, a
//! cross-tenant revoke and every cross-tenant resource route, an idempotency key reused on a
//! second target or by another principal, a failing adapter on snapshot and destroy, a
//! multi-byte exec truncation, the deadline on a hung adapter, list bounds, and mint rules.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use castellan_api::adapter::{Adapter, FakeAdapter};
use castellan_api::catalog::{Db, Reserve, SCHEMA_VERSION};
use castellan_api::http::{AppState, RouterConfig, router, router_with, router_with_config};
use castellan_api::{Error, Status};
use serde_json::{Value, json};
use tokio_postgres::NoTls;
use tower::ServiceExt;

const HUMAN_SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const AGENT_SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER_SECRET: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const HUMAN2_SECRET: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
/// Far future: a seeded agent credential that never expires inside a test run (2100-01-01).
const NOT_EXPIRED: i64 = 4_102_444_800_000;

const HUMAN_TOKEN: &str = "0000000000000001";
const AGENT_TOKEN: &str = "0000000000000002";
const OTHER_TOKEN: &str = "0000000000000003";
const HUMAN2_TOKEN: &str = "0000000000000006";

struct Fixture {
    human: String,
    human2: String,
    agent: String,
    other: String,
}

/// A throwaway database for one test. The whole cluster is removed by `gate.sh`.
async fn fresh_db() -> String {
    let admin = std::env::var("CASTELLAN_TEST_DATABASE_URL")
        .expect("CASTELLAN_TEST_DATABASE_URL missing: run through crates/castellan-api/gate.sh");
    let (client, connection) = tokio_postgres::connect(&admin, NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let name = format!("t_{}", castellan_api::random_hex(6));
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

fn token(id: &str, secret: &str) -> String {
    format!("cst.{id}.{secret}")
}

/// Two tenants; tenant one has two humans and an agent, each with a token.
async fn seed(url: &str) -> Fixture {
    let client = raw(url).await;
    let (h, a, o, h2) = (
        token(HUMAN_TOKEN, HUMAN_SECRET),
        token(AGENT_TOKEN, AGENT_SECRET),
        token(OTHER_TOKEN, OTHER_SECRET),
        token(HUMAN2_TOKEN, HUMAN2_SECRET),
    );
    client
        .batch_execute(&format!(
            "insert into tenant (id, name, created_at) values ('t1', 'alpha', 1), ('t2', 'beta', 1);
             insert into principal (id, tenant_id, kind, name, created_at) values
               ('p-human', 't1', 'human', 'operator', 1),
               ('p-human2', 't1', 'human', 'second-operator', 1),
               ('p-agent', 't1', 'agent', 'builder', 1),
               ('p-other', 't2', 'human', 'other', 1);
             insert into token (id, tenant_id, principal_id, hash, issued_by, created_at, expires_at) values
               ('{HUMAN_TOKEN}', 't1', 'p-human', '{}', 'p-human', 1, null),
               ('{AGENT_TOKEN}', 't1', 'p-agent', '{}', 'p-human', 1, {NOT_EXPIRED}),
               ('{OTHER_TOKEN}', 't2', 'p-other', '{}', 'p-other', 1, null),
               ('{HUMAN2_TOKEN}', 't1', 'p-human2', '{}', 'p-human', 1, null);
             insert into image (id, tenant_id, name, created_at) values
               ('img-1', 't1', 'ubuntu-24.04-agent', 1),
               ('img-2', 't2', 'ubuntu-24.04-agent', 1),
               ('img-3', 't1', 'debian-12', 1);
             insert into approval
               (id, tenant_id, issued_by, image_id, resource_class, max_ttl_seconds,
                max_concurrent, max_lifetime, expires_at, created_at) values
               ('apr-1',      't1', 'p-human', 'img-1', 'default', 3600, 1000, 100000, {NOT_EXPIRED}, 1),
               ('apr-debian', 't1', 'p-human', 'img-3', 'default', 3600, 1000, 100000, {NOT_EXPIRED}, 1),
               ('apr-expired','t1', 'p-human', 'img-1', 'default', 3600, 1000, 100000, 1, 1),
               ('apr-one',    't1', 'p-human', 'img-1', 'default', 3600, 1, 1, {NOT_EXPIRED}, 1),
               ('apr-agent',  't1', 'p-agent', 'img-1', 'default', 3600, 1000, 100000, {NOT_EXPIRED}, 1),
               ('apr-gpu',    't1', 'p-human', 'img-1', 'gpu', 3600, 1000, 100000, {NOT_EXPIRED}, 1),
               ('apr-t2',     't2', 'p-other', 'img-2', 'default', 3600, 1000, 100000, {NOT_EXPIRED}, 1),
               ('apr-life',   't1', 'p-human', 'img-1', 'default', 3600, 5, 1, {NOT_EXPIRED}, 1),
               ('apr-conc',   't1', 'p-human', 'img-1', 'default', 3600, 1, 5, {NOT_EXPIRED}, 1),
               ('apr-mix',    't1', 'p-human', 'img-1', 'default', 3600, 1, 2, {NOT_EXPIRED}, 1);",
            castellan_api::auth::hash(HUMAN_SECRET),
            castellan_api::auth::hash(AGENT_SECRET),
            castellan_api::auth::hash(OTHER_SECRET),
            castellan_api::auth::hash(HUMAN2_SECRET),
        ))
        .await
        .expect("seed");
    Fixture {
        human: h,
        human2: h2,
        agent: a,
        other: o,
    }
}

async fn app_with(url: &str, adapter: Arc<dyn Adapter>) -> (Router, Db) {
    let db = Db::open(url).await.unwrap();
    let cfg = RouterConfig {
        allow_persistent: true,
        ..Default::default()
    };
    (router_with_config(db.clone(), adapter, cfg), db)
}

async fn app(url: &str) -> (Router, Db) {
    app_with(url, Arc::new(FakeAdapter::new())).await
}

fn request(
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
    idem: Option<&str>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(key) = idem {
        builder = builder.header("idempotency-key", key);
    }
    match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            builder.body(Body::from(value.to_string())).unwrap()
        }
        None => builder.body(Body::empty()).unwrap(),
    }
}

async fn send_full(app: &Router, request: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).into_owned() }));
    (status, headers, body)
}

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, body) = send_full(app, request).await;
    (status, body)
}

async fn create(app: &Router, token: &str, key: &str) -> (StatusCode, Value) {
    send(
        app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(token),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "ttl_seconds": 60,
                "approval": "apr-1"
            })),
            Some(key),
        ),
    )
    .await
}

async fn snapshot_of(
    app: &Router,
    token: &str,
    sandbox: &str,
    name: &str,
    key: &str,
) -> (StatusCode, Value) {
    send(
        app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/snapshots"),
            Some(token),
            Some(json!({ "name": name })),
            Some(key),
        ),
    )
    .await
}

fn id(body: &Value) -> String {
    body["id"].as_str().expect("id").to_string()
}

/// A create with the fields the gate cares about, so a check names only what it varies.
async fn create_with(
    app: &Router,
    token: &str,
    key: &str,
    approval: Option<&str>,
    ttl: Option<i64>,
    class: &str,
) -> (StatusCode, Value) {
    let mut body = json!({ "image": "ubuntu-24.04-agent", "resource_class": class });
    if let Some(approval) = approval {
        body["approval"] = json!(approval);
    }
    if let Some(ttl) = ttl {
        body["ttl_seconds"] = json!(ttl);
    }
    send(
        app,
        request("POST", "/v1/sandboxes", Some(token), Some(body), Some(key)),
    )
    .await
}

/// `POST /v1/snapshots/{id}/branches` with a literal body: a branch is a create, so the
/// checks vary its approval, TTL and class the same way.
async fn branch_of(
    app: &Router,
    token: &str,
    snapshot: &str,
    body: Value,
    key: &str,
) -> (StatusCode, Value) {
    send(
        app,
        request(
            "POST",
            &format!("/v1/snapshots/{snapshot}/branches"),
            Some(token),
            Some(body),
            Some(key),
        ),
    )
    .await
}

/// One lease column for a sandbox, read straight from the catalog.
async fn lease_field(client: &tokio_postgres::Client, sandbox: &str, column: &str) -> Option<i64> {
    client
        .query_opt(
            &format!("select {column} from lease where sandbox_id = $1 and released_at is null"),
            &[&sandbox],
        )
        .await
        .unwrap()
        .map(|row| row.get(0))
}

async fn status_of(app: &Router, token: &str, sandbox: &str) -> String {
    let (status, body) = send(
        app,
        request(
            "GET",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(token),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["status"].as_str().expect("status").to_string()
}

/// The stored status, without going through a route that may itself be the thing under test.
async fn stored_status(client: &tokio_postgres::Client, id: &str) -> String {
    client
        .query_one("select status from sandbox where id = $1", &[&id])
        .await
        .unwrap()
        .get(0)
}

/// `POST /v1/sandboxes/{id}/start`.
async fn start_sandbox(app: &Router, token: &str, sandbox: &str) -> (StatusCode, Value) {
    send(
        app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/start"),
            Some(token),
            None,
            None,
        ),
    )
    .await
}

async fn exec_ok(app: &Router, token: &str, sandbox: &str) -> (StatusCode, Value) {
    send(
        app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(token),
            Some(json!({ "argv": ["true"] })),
            None,
        ),
    )
    .await
}

/// One `select count(*) ...` against the throwaway catalog.
async fn count(client: &tokio_postgres::Client, sql: &str) -> i64 {
    client.query_one(sql, &[]).await.unwrap().get(0)
}

/// Wait until the handler's claim is queued behind the test's row lock. `pg_blocking_pids`
/// is the fact, not the last query text: a blocked claim proves the handler already read the
/// row, so committing the test's uncommitted change lands between its read and its claim.
/// The mutation that removes a compare-and-set never queues, and this fails.
async fn wait_for_claim_blocked(client: &tokio_postgres::Client) {
    let me: i32 = client
        .query_one("select pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let blocked: i64 = client
            .query_one(
                "select count(*) from pg_stat_activity a
                 where a.datname = current_database() and $1 = any(pg_blocking_pids(a.pid))",
                &[&me],
            )
            .await
            .unwrap()
            .get(0);
        if blocked > 0 {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let rows: Vec<String> = client
                .query(
                    "select a.pid::text || ' ' || coalesce(a.state,'?') || ' ' ||
                            coalesce(a.wait_event_type,'-') || ':' || coalesce(a.wait_event,'-') ||
                            ' running ' || left(coalesce(a.query,''), 60)
                     from pg_stat_activity a
                     where a.datname = current_database() and a.pid <> pg_backend_pid()",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|r| r.get::<_, String>(0))
                .collect();
            panic!("the handler's claim never queued behind the row lock; {rows:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Wait until at least `n` backends of this database are queued behind this connection's
/// transaction. The fact, not the statement text: tokio-postgres caches its prepared
/// statements, so `pg_stat_activity.query` is not a reliable name for the blocked statement.
async fn wait_for_blocked_count(client: &tokio_postgres::Client, n: i64) {
    let me: i32 = client
        .query_one("select pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let blocked: i64 = client
            .query_one(
                "select count(*) from pg_stat_activity a
                 where a.datname = current_database() and a.pid <> $1
                   and a.wait_event_type = 'Lock'",
                &[&me],
            )
            .await
            .unwrap()
            .get(0);
        if blocked >= n {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let rows: Vec<String> = client
                .query(
                    "select coalesce(a.state,'?') || ' ' || coalesce(a.wait_event_type,'-') ||
                            ':' || coalesce(a.wait_event,'-') || ' on ' ||
                            left(coalesce(a.query,''), 80)
                     from pg_stat_activity a
                     where a.datname = current_database() and a.pid <> pg_backend_pid()",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|r| r.get::<_, String>(0))
                .collect();
            panic!("only {blocked} backend(s) queued behind the row lock; {rows:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---------------------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn missing_duplicate_malformed_unknown_expired_and_revoked_credentials_refuse() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, body) = send(&app, request("GET", "/v1/sandboxes", None, None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "bearer_required");

    // Two Authorization headers: ambiguous, refuse rather than pick one.
    let two = Request::builder()
        .uri("/v1/sandboxes")
        .header("authorization", format!("Bearer {}", fx.human))
        .header("authorization", format!("Bearer {}", fx.agent))
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&app, two).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "ambiguous_credential");

    let bad_scheme = Request::builder()
        .uri("/v1/sandboxes")
        .header("authorization", format!("Token {}", fx.human))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, bad_scheme).await.0, StatusCode::UNAUTHORIZED);

    let unknown = token("00000000000000ff", HUMAN_SECRET);
    assert_eq!(
        send(
            &app,
            request("GET", "/v1/sandboxes", Some(&unknown), None, None)
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );

    // Expired and revoked tokens, seeded directly so the clock is unambiguous.
    let client = raw(&url).await;
    client
        .batch_execute(&format!(
            "insert into token (id, tenant_id, principal_id, hash, issued_by, created_at, expires_at) values
               ('0000000000000004', 't1', 'p-human', '{}', 'p-human', 1, 1);
             insert into token (id, tenant_id, principal_id, hash, issued_by, created_at, revoked_at) values
               ('0000000000000005', 't1', 'p-human', '{}', 'p-human', 1, 2);",
            castellan_api::auth::hash(HUMAN_SECRET),
            castellan_api::auth::hash(HUMAN_SECRET),
        ))
        .await
        .unwrap();
    for (id, code) in [
        ("0000000000000004", "expired"),
        ("0000000000000005", "revoked"),
    ] {
        let (status, body) = send(
            &app,
            request(
                "GET",
                "/v1/sandboxes",
                Some(&token(id, HUMAN_SECRET)),
                None,
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], code);
    }
}

/// The secret is compared before the token's state, so a wrong secret is always the same
/// refusal and never discloses whether the id exists, is revoked or is expired.
#[tokio::test]
async fn a_wrong_secret_for_a_known_token_id_is_refused_without_disclosing_state() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let _ = seed(&url).await;

    for id in [HUMAN_TOKEN, AGENT_TOKEN] {
        let (status, body) = send(
            &app,
            request(
                "GET",
                "/v1/sandboxes",
                Some(&token(id, OTHER_SECRET)),
                None,
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "known id {id}");
        assert_eq!(body["error"], "invalid_credential", "known id {id}");
    }

    // A revoked id with a wrong secret must look exactly like any other wrong secret.
    let (status, body) = send(
        &app,
        request(
            "GET",
            "/v1/sandboxes",
            Some(&token("00000000000000ff", OTHER_SECRET)),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_credential");

    // N9: an expired and a revoked id with a wrong secret look exactly like any other wrong
    // secret. Seeded directly so their state is unambiguous.
    let client = raw(&url).await;
    client
        .batch_execute(&format!(
            "insert into token (id, tenant_id, principal_id, hash, issued_by, created_at, expires_at) values
               ('0000000000000004', 't1', 'p-human', '{}', 'p-human', 1, 1);
             insert into token (id, tenant_id, principal_id, hash, issued_by, created_at, revoked_at) values
               ('0000000000000005', 't1', 'p-human', '{}', 'p-human', 1, 2);",
            castellan_api::auth::hash(HUMAN_SECRET),
            castellan_api::auth::hash(HUMAN_SECRET),
        ))
        .await
        .unwrap();
    for id in ["0000000000000004", "0000000000000005"] {
        let (status, body) = send(
            &app,
            request(
                "GET",
                "/v1/sandboxes",
                Some(&token(id, OTHER_SECRET)),
                None,
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{id}");
        assert_eq!(
            body["error"], "invalid_credential",
            "{id}: the state leaked through a wrong secret"
        );
    }
}

#[tokio::test]
async fn token_issue_use_and_revoke() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, headers, body) = send_full(
        &app,
        request(
            "POST",
            "/v1/tokens",
            Some(&fx.human),
            Some(json!({ "principal_id": "p-agent", "expires_at": castellan_api::now_ms() + 3_600_000 })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    let minted = body["token"]
        .as_str()
        .expect("plaintext token once")
        .to_string();
    let minted_id = body["id"].as_str().expect("id").to_string();
    assert!(minted.starts_with("cst."));

    let (status, _) = send(
        &app,
        request("GET", "/v1/sandboxes", Some(&minted), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Listing never returns the secret or the hash.
    let (status, list) = send(
        &app,
        request("GET", "/v1/tokens", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = list.to_string();
    assert!(!text.contains(&minted));
    assert!(!text.contains(castellan_api::auth::hash(HUMAN_SECRET).as_str()));

    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/tokens/{minted_id}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(
        &app,
        request("GET", "/v1/sandboxes", Some(&minted), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "revoked");

    // Revoke is idempotent.
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/tokens/{minted_id}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// B1: an agent may revoke only the credential it authenticated with. Otherwise one agent
/// can revoke every human token in its tenant and keep its own, which inverts the
/// human-over-agent control this slice exists to establish.
#[tokio::test]
async fn an_agent_cannot_revoke_a_human_token_but_a_human_can() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, body) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/tokens/{HUMAN_TOKEN}"),
            Some(&fx.agent),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "{body}: an agent revoked a human token"
    );
    // The human credential still works, so nothing was revoked behind a 404.
    assert_eq!(
        send(
            &app,
            request("GET", "/v1/sandboxes", Some(&fx.human), None, None)
        )
        .await
        .0,
        StatusCode::OK
    );

    // The agent may revoke itself.
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/tokens/{AGENT_TOKEN}"),
            Some(&fx.agent),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(
        &app,
        request("GET", "/v1/sandboxes", Some(&fx.agent), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "revoked");

    // A human may revoke any token in its tenant.
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/tokens/{HUMAN2_TOKEN}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(
        &app,
        request("GET", "/v1/sandboxes", Some(&fx.human2), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "revoked");
}

/// B1: an agent sees only the token it holds; a human sees the tenant's tokens.
#[tokio::test]
async fn an_agent_lists_only_its_own_token() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, list) = send(
        &app,
        request("GET", "/v1/tokens", Some(&fx.agent), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{list}");
    assert_eq!(rows[0]["id"], AGENT_TOKEN);

    let (status, list) = send(
        &app,
        request("GET", "/v1/tokens", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&HUMAN_TOKEN) && ids.contains(&AGENT_TOKEN),
        "{list}"
    );

    // The other tenant sees only its own.
    let (_, list) = send(
        &app,
        request("GET", "/v1/tokens", Some(&fx.other), None, None),
    )
    .await;
    let ids: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![OTHER_TOKEN]);
}

/// B1: a revoke aimed at another tenant is a 404 and revokes nothing.
#[tokio::test]
async fn a_cross_tenant_revoke_is_not_found() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, body) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/tokens/{OTHER_TOKEN}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "not_found");
    assert_eq!(
        send(
            &app,
            request("GET", "/v1/sandboxes", Some(&fx.other), None, None)
        )
        .await
        .0,
        StatusCode::OK,
        "the other tenant's token was revoked across the boundary"
    );
}

#[tokio::test]
async fn mint_refuses_impersonation_and_an_agent_without_an_expiry() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    // An agent token must expire, inside the server's ceiling; the caller is refused, not
    // silently given one forever.
    let soon = castellan_api::now_ms() + 3_600_000;
    for expires in [json!(null), json!(1), json!(soon + 31 * 24 * 3_600_000)] {
        let (status, body) = send(
            &app,
            request(
                "POST",
                "/v1/tokens",
                Some(&fx.human),
                Some(json!({ "principal_id": "p-agent", "expires_at": expires })),
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{expires}: {body}");
    }

    // A human may not mint for another human: that is impersonation with no record.
    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/tokens",
            Some(&fx.human),
            Some(json!({ "principal_id": "p-human2" })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "cannot_mint_for_another_human");

    // Its own credential, and an agent credential with a sane expiry, are fine.
    for body in [
        json!({ "principal_id": "p-human" }),
        json!({ "principal_id": "p-agent", "expires_at": soon }),
    ] {
        let (status, _) = send(
            &app,
            request("POST", "/v1/tokens", Some(&fx.human), Some(body), None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let client = raw(&url).await;
    let issued: i64 = client
        .query_one(
            "select count(*) from token where issued_by = 'p-human' and principal_id = 'p-agent'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        issued, 2,
        "every mint records its issuer: the seed's and the new one"
    );
}

// ---------------------------------------------------------------------------------------
// Tenant scoping
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn wrong_tenant_read_exec_and_delete_are_refused_as_not_found() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, created) = create(&app, &fx.human, "k-create").await;
    assert_eq!(status, StatusCode::CREATED);
    let sandbox = id(&created);

    // A real file, so the cross-tenant read below would succeed without the tenant check.
    let (status, _) = send(
        &app,
        request(
            "PUT",
            &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = send(
        &app,
        request(
            "GET",
            &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
            Some(&fx.other),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    // The owner does see it: the probe above was not passing on a missing file.
    let response = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
            Some(&fx.human),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    for probe in [
        request(
            "GET",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.other),
            None,
            None,
        ),
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.other),
            Some(json!({ "argv": ["cat", "/etc/shadow"] })),
            None,
        ),
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.other),
            None,
            None,
        ),
    ] {
        let (status, body) = send(&app, probe).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "not_found");
    }
    // The other tenant's list is empty: no cross-tenant leak in aggregates either.
    let (_, list) = send(
        &app,
        request("GET", "/v1/sandboxes", Some(&fx.other), None, None),
    )
    .await;
    assert_eq!(list.as_array().unwrap().len(), 0);

    // The owner still sees and can use it.
    let (status, _) = send(
        &app,
        request(
            "GET",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["echo", "hi"] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(out["exit_code"], 0);
    assert!(out["stdout"].as_str().unwrap().contains("echo hi"));

    let client = raw(&url).await;
    let count: i64 = client
        .query_one(
            "select count(*) from sandbox where status <> 'destroyed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1);
}

/// §9: cross-tenant snapshots, branches, file writes and lease reads are refused.
#[tokio::test]
async fn cross_tenant_snapshot_branch_file_and_lease_are_refused() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s1", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snapshot = id(&snap);

    // The file write is the probe with no database constraint behind it: without the
    // tenant predicate the other tenant really writes into this sandbox. A second sandbox
    // is used because the first one is stopped by the snapshot below.
    let (_, other_sandbox) = create(&app, &fx.human, "k-2").await;
    let probe_id = id(&other_sandbox);
    let (status, body) = send(
        &app,
        request(
            "PUT",
            &format!("/v1/sandboxes/{probe_id}/files?path=/w/evil"),
            Some(&fx.other),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "{body}: cross-tenant file write"
    );

    let (status, body) = snapshot_of(&app, &fx.other, &sandbox, "s2", "k-snap-2").await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "{body}: cross-tenant snapshot"
    );

    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/snapshots/{snapshot}/branches"),
            Some(&fx.other),
            Some(json!({ "approval": "apr-1" })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    let (status, leases) = send(
        &app,
        request("GET", "/v1/leases", Some(&fx.other), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(leases.as_array().unwrap().len(), 0);

    // A lease that really exists: each create wrote one, the owner sees them and the other
    // tenant does not.
    for (token, want) in [(&fx.human, 2), (&fx.other, 0)] {
        let (status, leases) =
            send(&app, request("GET", "/v1/leases", Some(token), None, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(leases.as_array().unwrap().len(), want, "{leases}");
    }

    // Nothing was written across the boundary.
    let client = raw(&url).await;
    let snapshots: i64 = client
        .query_one("select count(*) from snapshot", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(snapshots, 1);
}

// ---------------------------------------------------------------------------------------
// Idempotency
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn duplicate_create_returns_the_same_sandbox_and_a_changed_payload_is_refused() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, first) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::CREATED);
    // A replay answers 200 with the same resource: nothing was created this time.
    let (status, again) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(id(&first), id(&again));

    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({ "image": "debian-12" })),
            Some("k-1"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "idempotency_conflict");

    let client = raw(&url).await;
    let count: i64 = client
        .query_one("select count(*) from sandbox", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 1);
}

/// M1: the key is scoped to the operation, the path id and the caller. A key already spent
/// on sandbox A must not replay A's snapshot when it is sent to sandbox B.
#[tokio::test]
async fn a_reused_key_on_a_second_target_is_a_conflict() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (_, a) = create(&app, &fx.human, "k-a").await;
    let (_, b) = create(&app, &fx.human, "k-b").await;
    let (ia, ib) = (id(&a), id(&b));

    let (status, snap_a) = snapshot_of(&app, &fx.human, &ia, "same-name", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap_a}");
    // Same key, same body, a different sandbox: a conflict, not A's snapshot.
    let (status, body) = snapshot_of(&app, &fx.human, &ib, "same-name", "k-snap").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "{body}: B replayed A's snapshot"
    );
    assert_eq!(body["error"], "idempotency_conflict");

    let client = raw(&url).await;
    let snapshots: i64 = client
        .query_one("select count(*) from snapshot", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        snapshots, 1,
        "B was never captured, so nothing may be recorded for it"
    );

    // Branch is the same story: every branch body has the same fingerprint, so only the
    // snapshot in the operation separates two branches.
    let (_, snap_b) = snapshot_of(&app, &fx.human, &ib, "b", "k-snap-b").await;
    let (status, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/snapshots/{}/branches", id(&snap_a)),
            Some(&fx.human),
            Some(json!({ "approval": "apr-1" })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/snapshots/{}/branches", id(&snap_b)),
            Some(&fx.human),
            Some(json!({ "approval": "apr-1" })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "{body}: a second branch replayed the first"
    );

    let branches: i64 = client
        .query_one("select count(*) from branch", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(branches, 1);
}

/// M1: one caller's key never replays another caller's resource.
#[tokio::test]
async fn the_same_key_from_another_principal_creates_its_own_resource() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, mine) = create(&app, &fx.human, "shared-key").await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, theirs) = create(&app, &fx.agent, "shared-key").await;
    assert_eq!(status, StatusCode::CREATED, "{theirs}");
    assert_ne!(
        id(&mine),
        id(&theirs),
        "another principal replayed my sandbox"
    );

    let (_, created) = send(
        &app,
        request(
            "GET",
            &format!("/v1/sandboxes/{}", id(&theirs)),
            Some(&fx.agent),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(created["kind"], "ephemeral");
}

#[tokio::test]
async fn an_idempotency_key_is_required_and_validated() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let body = Some(json!({ "image": "ubuntu-24.04-agent" }));
    let long = "k".repeat(129);
    for key in [None, Some(""), Some("has space"), Some(long.as_str())] {
        let (status, out) = send(
            &app,
            request("POST", "/v1/sandboxes", Some(&fx.human), body.clone(), key),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key:?}: {out}");
    }

    // A control character cannot be sent as a header at all, so the client refuses it
    // before it builds the request (see the CLI check below).
}

/// m9: a replay answers the stored resource whatever its state is now, and an attempt that
/// failed does not spend its key.
#[tokio::test]
async fn a_replay_answers_the_stored_snapshot_and_a_failed_create_frees_its_key() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // The key already produced this snapshot: the retry is a 200 with it, not a 409 about
    // a sandbox that no longer exists.
    let (status, again) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(id(&again), id(&snap));

    // A failed create leaves the key free, so the retry attempts again instead of handing
    // back a `failed` row.
    let url2 = fresh_db().await;
    let (broken, _) = app_with(&url2, Arc::new(FakeAdapter::new().failing(&["create"]))).await;
    let fx2 = seed(&url2).await;
    let (status, _) = create(&broken, &fx2.human, "k-fail").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let client = raw(&url2).await;
    let keys: i64 = client
        .query_one("select count(*) from idempotency where key = 'k-fail'", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(keys, 0, "a failed create spent its key");
}

// ---------------------------------------------------------------------------------------
// Snapshot, branch, destroy: backend and catalog stay together
// ---------------------------------------------------------------------------------------

/// M2: a failed capture publishes nothing, frees the key and leaves the state machine.
#[tokio::test]
async fn a_failed_snapshot_publishes_nothing_and_restores_the_status() {
    let url = fresh_db().await;
    let (app, _) = app_with(&url, Arc::new(FakeAdapter::new().failing(&["snapshot"]))).await;
    let fx = seed(&url).await;

    let (status, created) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let sandbox = id(&created);

    let (status, body) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "snapshot_failed_sandbox_stopped");

    // The sandbox left `snapshotting` by the concept's failure edge, not by staying there.
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");

    let client = raw(&url).await;
    let snapshots: i64 = client
        .query_one("select count(*) from snapshot", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(snapshots, 0, "a failed capture left a visible snapshot");
    let keys: i64 = client
        .query_one(
            "select count(*) from idempotency where operation like '%/snapshots'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(keys, 0, "the failed attempt spent its key");
}

/// M2: §5.4 — an on-demand snapshot of a running sandbox stops it, then restarts it.
#[tokio::test]
async fn a_snapshot_of_a_running_sandbox_returns_it_to_running() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["true"] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "running");

    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "running");
}

/// M3: destroy is backend first, so a refused destroy leaves a row that can be retried.
#[tokio::test]
async fn a_failed_destroy_leaves_a_retryable_row() {
    let url = fresh_db().await;
    let (app, _) = app_with(&url, Arc::new(FakeAdapter::new().failing(&["destroy"]))).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    // The catalog still says the guest is alive, so a retry reaches the adapter again
    // instead of answering 200 over a live guest.
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "ready");
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the retry short-circuited"
    );
}

/// N11: startup reconciles what a dead process left — a `creating` row, a `snapshotting`
/// row, and a `pending` snapshot with the idempotency key that named it — and `Db::open`
/// alone does not, because `bootstrap` opens the same catalog beside a live control plane.
#[tokio::test]
async fn startup_reconciles_interrupted_work() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-stale', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1, 'apr-1'),
                    ('sb-snap', 't1', 'img-1', 'ephemeral', 'snapshotting', 'p-human', 2, 2, 'apr-1');
             insert into snapshot (id, tenant_id, sandbox_id, name, state, consistency, created_by, created_at)
             values ('sn-pending', 't1', 'sb-snap', 'n', 'pending', 'stopped', 'p-human', 2);
             insert into idempotency
               (tenant_id, principal_id, key, operation, fingerprint, resource_id, created_at)
             values ('t1', 'p-human', 'k-pending', 'POST /v1/sandboxes/sb-snap/snapshots',
                     'f', 'sn-pending', 2),
                    ('t1', 'p-human', 'k-create', 'POST /v1/sandboxes',
                     'f', 'sb-stale', 1)",
        )
        .await
        .unwrap();

    // Opening the catalog is not starting the control plane: nothing is reconciled yet.
    Db::open(&url).await.unwrap();
    assert_eq!(stored_status(&client, "sb-stale").await, "creating");
    assert_eq!(stored_status(&client, "sb-snap").await, "snapshotting");

    Db::open(&url)
        .await
        .unwrap()
        .reconcile_startup()
        .await
        .unwrap();

    assert_eq!(stored_status(&client, "sb-stale").await, "failed");
    // The local copy is kept and the state is one a user can leave (§3 failure edge).
    assert_eq!(stored_status(&client, "sb-snap").await, "stopped");
    let snapshots: i64 = client
        .query_one("select count(*) from snapshot", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(snapshots, 0, "a pending snapshot survived a restart");
    let keys: i64 = client
        .query_one(
            "select count(*) from idempotency where key = 'k-pending'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        keys, 0,
        "the key that named the lost capture is still spent"
    );
    // P6: the key of the create that died is freed too, or every retry with it replays the
    // `failed` row instead of attempting again.
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-create'"
        )
        .await,
        0,
        "the key of a create reconciled to `failed` is still spent"
    );
}

/// P5: the reconcile is wired into `serve`, not only exposed as a function. A control plane
/// that starts with an interrupted capture settles it before any request can see it; removing
/// the call in `serve` leaves the row `snapshotting` and this check turns red.
#[tokio::test]
async fn serve_reconciles_before_it_answers() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-serve', 't1', 'img-1', 'ephemeral', 'snapshotting', 'p-human', 1, 1, 'apr-1')",
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(castellan_api::http::serve(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
    ));
    // Raced against a deadline, not slept on: the effect is the observation.
    tokio::time::timeout(Duration::from_secs(10), async {
        while stored_status(&client, "sb-serve").await != "stopped" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("serve did not reconcile an interrupted capture before serving");
    server.abort();
}

/// M5: the fake honours snapshot contents, so a branch works after its parent is destroyed
/// (§3: destroy keeps snapshots).
#[tokio::test]
async fn a_snapshot_can_be_branched_after_its_sandbox_is_destroyed() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = send(
        &app,
        request(
            "PUT",
            &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");

    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, branched) = send(
        &app,
        request(
            "POST",
            &format!("/v1/snapshots/{}/branches", id(&snap)),
            Some(&fx.human),
            Some(json!({ "approval": "apr-1" })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{branched}");
    let branch = id(&branched);
    // The branch carries the snapshot's content, not a live clone of the parent.
    let response = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v1/sandboxes/{branch}/files?path=/w/a"),
            Some(&fx.human),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// M4: a cap inside a multi-byte character is a truncation, never a panic, and never takes
/// the adapter (or any other tenant) down with it.
#[tokio::test]
async fn a_multi_byte_argv_with_a_small_cap_does_not_break_the_adapter() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    for cap in [1, 7, 8] {
        let (status, out) = send(
            &app,
            request(
                "POST",
                &format!("/v1/sandboxes/{sandbox}/exec"),
                Some(&fx.human),
                Some(json!({ "argv": ["é".repeat(8)], "max_bytes": cap })),
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "cap {cap}: {out}");
        assert_eq!(out["truncated"], true, "cap {cap}");
        // Bytes were cut at the cap; decoding can add at most one replacement character.
        let stdout = out["stdout"].as_str().unwrap();
        assert!(
            stdout.len() <= cap + 3,
            "cap {cap}: {} bytes for {stdout:?}",
            stdout.len()
        );
    }
    // The tenant that sent it can still use the API afterwards.
    let (status, _) = send(
        &app,
        request("GET", "/v1/sandboxes", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// M5: a hung adapter call answers 504 and does not stop the server serving.
#[tokio::test]
async fn a_hung_adapter_answers_a_deadline_and_the_server_keeps_serving() {
    let url = fresh_db().await;
    let (setup, _) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&setup, &fx.human, "k-1").await;
    let sandbox = id(&created);

    let db = Db::open(&url).await.unwrap();
    let slow = router_with(
        db,
        Arc::new(FakeAdapter::new().slow(Duration::from_millis(400))),
        Duration::from_millis(50),
    );
    let (status, body) = send(
        &slow,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["true"] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["error"], "deadline_exceeded");

    // The blocking call is on a blocking thread: the runtime still answers.
    let (status, body) = send(&slow, request("GET", "/health", None, None, None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

// ---------------------------------------------------------------------------------------
// Bounds, refusals and the CLI
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn lists_are_bounded_and_page_by_cursor() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let fx = seed(&url).await;

    let client = raw(&url).await;
    // 251 of each list, so the cap has something to cut on all three.
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             select 'sb-' || lpad(n::text, 8, '0'), 't1', 'img-1', 'ephemeral', 'destroyed', 'p-human', n, n, 'apr-1'
             from generate_series(1, 251) as n;
             insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, released_at, created_at, resource_class)
             select 'l-' || lpad(n::text, 8, '0'), 't1', 'sb-' || lpad(n::text, 8, '0'), n, 2, 1, n, 'default'
             from generate_series(1, 251) as n;
             insert into token (id, tenant_id, principal_id, hash, issued_by, created_at)
             select 'tk-' || lpad(n::text, 7, '0'), 't1', 'p-human', repeat('ab', 32), 'p-human', n
             from generate_series(1, 251) as n",
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let app = router(db, Arc::new(FakeAdapter::new()));

    // The cap holds on every list, not only on sandboxes, and every item carries the
    // position a client pages from (a lease without `created_at` could not be paged past).
    for path in [
        "/v1/sandboxes?limit=1000",
        "/v1/leases?limit=1000",
        "/v1/tokens?limit=1000",
    ] {
        let (status, page) = send(&app, request("GET", path, Some(&fx.human), None, None)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let rows = page.as_array().unwrap();
        assert_eq!(
            rows.len(),
            castellan_api::LIST_CAP as usize,
            "{path}: a list exceeded the cap"
        );
        assert!(
            rows[0]["created_at"].is_i64(),
            "{path}: no position to page from"
        );
    }

    let (status, page) = send(
        &app,
        request("GET", "/v1/sandboxes?limit=2", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let first = page.as_array().unwrap();
    assert_eq!(first.len(), 2);
    // Newest first: the default page is what an operator wants, not the oldest rows.
    assert_eq!(first[0]["id"], "sb-00000251");
    assert_eq!(first[1]["id"], "sb-00000250");
    let last = &first[1];
    let cursor = format!(
        "{}:{}",
        last["created_at"].as_i64().unwrap(),
        last["id"].as_str().unwrap()
    );
    let (status, page) = send(
        &app,
        request(
            "GET",
            &format!("/v1/sandboxes?limit=2&after={cursor}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let second = page.as_array().unwrap();
    assert_eq!(second.len(), 2);
    // Exact ids: "differs from the previous page's last id" is also true when the cursor is
    // ignored and page two is page one again.
    assert_eq!(second[0]["id"], "sb-00000249", "the cursor did not advance");
    assert_eq!(second[1]["id"], "sb-00000248");

    // The lease list pages from its own item, which is what N8 was missing.
    let (_, leases) = send(
        &app,
        request("GET", "/v1/leases?limit=2", Some(&fx.human), None, None),
    )
    .await;
    let lease = &leases.as_array().unwrap()[1];
    assert_eq!(lease["id"], "l-00000250");
    let cursor = format!(
        "{}:{}",
        lease["created_at"].as_i64().unwrap(),
        lease["id"].as_str().unwrap()
    );
    let (status, page) = send(
        &app,
        request(
            "GET",
            &format!("/v1/leases?limit=2&after={cursor}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page.as_array().unwrap()[0]["id"], "l-00000249");

    // The token list pages from its own cursor too, not only sandboxes and leases.
    let (_, tokens) = send(
        &app,
        request("GET", "/v1/tokens?limit=2", Some(&fx.human), None, None),
    )
    .await;
    let token_row = &tokens.as_array().unwrap()[1];
    assert_eq!(token_row["id"], "tk-0000250");
    let cursor = format!(
        "{}:{}",
        token_row["created_at"].as_i64().unwrap(),
        token_row["id"].as_str().unwrap()
    );
    let (status, page) = send(
        &app,
        request(
            "GET",
            &format!("/v1/tokens?limit=2&after={cursor}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        page.as_array().unwrap()[0]["id"],
        "tk-0000249",
        "the token cursor did not advance"
    );

    // A malformed cursor is refused, not ignored.
    let (status, _) = send(
        &app,
        request(
            "GET",
            "/v1/sandboxes?after=nope",
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn persistent_create_is_refused_until_a7() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let app = router(db, Arc::new(FakeAdapter::new()));
    let fx = seed(&url).await;
    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({ "image": "ubuntu-24.04-agent", "kind": "persistent" })),
            Some("k-persist"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "persistent_requires_a7");
    let client = raw(&url).await;
    let count: i64 = client
        .query_one("select count(*) from sandbox", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
}

/// A4b: a create's TTL is bounded by its approval, and a misspelt field is an error rather
/// than a silently defaulted one. A branch is a create: its own TTL is bounded by its own
/// approval the same way, and written to its own lease.
#[tokio::test]
async fn ttl_is_bounded_by_the_approval_and_unknown_fields_are_refused() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    // Above the approval's ceiling: refused, never clamped to fit.
    let (status, out) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "ttl_seconds": 3601,
                "approval": "apr-1"
            })),
            Some("k-ttl"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(out["error"], "approval_ttl_exceeded");

    // A misspelt field is refused.
    let (status, out) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "knd": "ephemeral",
                "approval": "apr-1"
            })),
            Some("k-typo"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");

    // A valid TTL is accepted and written to the lease.
    let (status, out) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "ttl_seconds": 30,
                "approval": "apr-1"
            })),
            Some("k-ok"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
    let client = raw(&url).await;
    let ttl: i64 = client
        .query_one(
            "select expires_at - created_at from lease where sandbox_id = $1",
            &[&id(&out)],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(ttl, 30_000, "the lease TTL is not the requested TTL");

    // A branch is a create: its own TTL is bounded the same way and written to its lease.
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let (_, snap) = snapshot_of(&app, &fx.human, &id(&created), "s", "k-snap").await;
    let (status, out) = branch_of(
        &app,
        &fx.human,
        &id(&snap),
        json!({ "approval": "apr-1", "ttl_seconds": 3601 }),
        "k-br-ttl",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(out["error"], "approval_ttl_exceeded");
}

#[tokio::test]
async fn agent_cannot_mint_or_widen_an_approval() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    for (method, path) in [
        ("POST", "/v1/approvals".to_string()),
        ("PATCH", "/v1/approvals/APR-1".to_string()),
    ] {
        let (status, body) = send(
            &app,
            request(method, &path, Some(&fx.agent), Some(json!({})), None),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(body["error"], "agent_cannot_approve");
    }

    // An agent cannot mint a credential either: that is privilege escalation.
    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/tokens",
            Some(&fx.agent),
            Some(json!({ "principal_id": "p-human" })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "agent_cannot_mint_token");

    // A human mints a real approval; a PATCH widens it, never narrows it.
    let expires = castellan_api::now_ms() + 3_600_000;
    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/approvals",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "max_ttl_seconds": 60,
                "max_concurrent": 2,
                "max_lifetime": 3,
                "expires_at": expires
            })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body["id"].as_str().unwrap().starts_with("apr-"));
    let id = body["id"].as_str().unwrap().to_string();

    let (status, body) = send(
        &app,
        request(
            "PATCH",
            &format!("/v1/approvals/{id}"),
            Some(&fx.human),
            Some(json!({
                "max_ttl_seconds": 120,
                "max_concurrent": 4,
                "max_lifetime": 5,
                "expires_at": expires + 3_600_000
            })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["max_concurrent"], 4);
    assert_eq!(body["max_ttl_seconds"], 120);

    let client = raw(&url).await;
    let count: i64 = client
        .query_one("select count(*) from approval", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        count, 11,
        "the human mint did not write exactly one approval"
    );
}

/// The agent half of the approval rule, with the row count: an agent cannot mint, widen or
/// revoke, and nothing is written either way. The PATCH is well formed and names a real
/// approval, so it is the route's refusal that is measured, not a parse error.
#[tokio::test]
async fn an_agent_writes_no_approval_row() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let widen = json!({
        "max_ttl_seconds": 999,
        "max_concurrent": 999,
        "max_lifetime": 999,
        "expires_at": NOT_EXPIRED,
    });
    for (method, path, body) in [
        (
            "POST",
            "/v1/approvals",
            json!({ "principal_id": "p-human" }),
        ),
        ("PATCH", "/v1/approvals/apr-1", widen.clone()),
        ("DELETE", "/v1/approvals/apr-1", json!({})),
        ("POST", "/v1/tokens", json!({ "principal_id": "p-human" })),
    ] {
        let (status, out) = send(
            &app,
            request(method, path, Some(&fx.agent), Some(body), Some("k")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {out}");
    }
    // An agent's create is refused at the gate like anyone else's without a grant: approvals
    // are not bound to a principal (concept §7.1), so the refusal is the gate's, not a 403.
    let (status, out) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.agent),
            Some(json!({ "image": "ubuntu-24.04-agent" })),
            Some("k-agent"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
    assert_eq!(out["error"], "approval_required");
    let client = raw(&url).await;
    let count: i64 = client
        .query_one("select count(*) from approval", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 10, "an agent wrote an approval row");
    // And the ceilings an agent tried to raise are untouched.
    let row = client
        .query_one(
            "select max_ttl_seconds, max_concurrent, max_lifetime, revoked_at,
                    widened_by from approval where id = 'apr-1'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 3600);
    assert_eq!(row.get::<_, i32>(1), 1000);
    assert_eq!(row.get::<_, i32>(2), 100000);
    assert!(row.get::<_, Option<i64>>(3).is_none());
    assert!(row.get::<_, Option<String>>(4).is_none());
}

#[tokio::test]
async fn oversized_body_and_unknown_routes_are_errors() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let huge = format!("{{\"image\":\"{}\"}}", "x".repeat(40 * 1024));
    let oversized = Request::builder()
        .method("POST")
        .uri("/v1/sandboxes")
        .header("authorization", format!("Bearer {}", fx.human))
        .header("idempotency-key", "k-big")
        .header("content-type", "application/json")
        .body(Body::from(huge))
        .unwrap();
    let response = app.clone().oneshot(oversized).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let (status, body) = send(
        &app,
        request("GET", "/v1/nope", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "unknown_route");
}

/// m6: a dead catalog is not a healthy process.
#[tokio::test]
async fn health_reports_a_dead_catalog() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let (status, _) = send(&app, request("GET", "/health", None, None, None)).await;
    assert_eq!(status, StatusCode::OK);

    let client = raw(&url).await;
    client
        .execute(
            "select pg_terminate_backend(pid) from pg_stat_activity
             where datname = current_database() and pid <> pg_backend_pid()",
            &[],
        )
        .await
        .unwrap();
    let (status, body) = send(&app, request("GET", "/health", None, None, None)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

#[tokio::test]
async fn a_foreign_or_unknown_schema_version_is_refused_and_never_reset() {
    let url = fresh_db().await;
    Db::open(&url).await.unwrap();
    let client = raw(&url).await;
    client
        .execute(
            "update castellan_schema set version = $1",
            &[&(SCHEMA_VERSION + 1)],
        )
        .await
        .unwrap();
    match Db::open(&url).await {
        Err(Error::Schema(_)) => {}
        Err(other) => panic!("expected schema refusal, got {other:?}"),
        Ok(_) => panic!("expected schema refusal, got a database"),
    }
    // The stamp is untouched by the refusal: no reset, no upgrade.
    let version: i32 = client
        .query_one("select version from castellan_schema", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(version, SCHEMA_VERSION + 1);

    // The same version with a different column set is refused: the stamp alone is not
    // evidence that this build can read the catalog.
    let altered = fresh_db().await;
    Db::open(&altered).await.unwrap();
    let client = raw(&altered).await;
    client
        .batch_execute("alter table sandbox add column extra text")
        .await
        .unwrap();
    match Db::open(&altered).await {
        Err(Error::Schema(_)) => {}
        Err(other) => panic!("expected a column-set refusal, got {other:?}"),
        Ok(_) => panic!("a stamped catalog with the wrong columns was accepted"),
    }

    // A database that already holds tables but no stamp is foreign, not empty.
    let foreign = fresh_db().await;
    let client = raw(&foreign).await;
    client
        .batch_execute("create table sandbox (id text)")
        .await
        .unwrap();
    match Db::open(&foreign).await {
        Err(Error::Schema(_)) => {}
        Err(other) => panic!("expected foreign-catalog refusal, got {other:?}"),
        Ok(_) => panic!("expected foreign-catalog refusal, got a database"),
    }
    let tables: i64 = client
        .query_one(
            "select count(*) from pg_tables where schemaname = 'public' and tablename = 'sandbox'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(tables, 1);
}

/// M7: the first tenant, human and token come from `bootstrap`, not hand-written SQL, and
/// the minted credential works end to end.
#[tokio::test]
async fn bootstrap_writes_the_first_tenant_and_its_token_works() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let (tenant_id, principal_id, token_id, token) =
        db.bootstrap("acme", "operator").await.unwrap();
    assert!(tenant_id.starts_with("tn-") && principal_id.starts_with("pr-"));
    assert_eq!(token_id.len(), 16);
    assert!(token.starts_with("cst."));

    let app = router(db.clone(), Arc::new(FakeAdapter::new()));
    let client = raw(&url).await;
    client
        .batch_execute(&format!(
            "insert into image (id, tenant_id, name, created_at)
             values ('img-b', '{tenant_id}', 'ubuntu-24.04-agent', 1)"
        ))
        .await
        .unwrap();

    // The minted token authenticates, and the row records who issued it (itself).
    let (status, list) = send(&app, request("GET", "/v1/tokens", Some(&token), None, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["issued_by"], principal_id);

    // A create needs an approval; bootstrap writes none, so the test writes one for the
    // tenant it just created (A4b's gate is not bypassed by being the first tenant).
    client
        .batch_execute(&format!(
            "insert into approval
               (id, tenant_id, issued_by, image_id, resource_class, max_ttl_seconds,
                max_concurrent, max_lifetime, expires_at, created_at)
             values ('apr-b', '{tenant_id}', '{principal_id}', 'img-b', 'default', 3600, 10, 10, {NOT_EXPIRED}, 1)"
        ))
        .await
        .unwrap();

    let (status, _) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&token),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "ttl_seconds": 60,
                "approval": "apr-b"
            })),
            Some("bootstrap-1"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn catalog_has_every_table_the_slice_names() {
    let url = fresh_db().await;
    Db::open(&url).await.unwrap();
    let client = raw(&url).await;
    let rows = client
        .query(
            "select tablename from pg_tables where schemaname = 'public' order by tablename",
            &[],
        )
        .await
        .unwrap();
    let have: Vec<String> = rows.iter().map(|r| r.get(0)).collect();
    for want in [
        "approval",
        "branch",
        "castellan_schema",
        "idempotency",
        "image",
        "job",
        "lease",
        "principal",
        "sandbox",
        "snapshot",
        "tenant",
        "token",
    ] {
        assert!(
            have.iter().any(|t| t == want),
            "missing table {want}: {have:?}"
        );
    }
}

#[tokio::test]
async fn one_active_lease_per_sandbox() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;

    // A sandbox inserted directly: a create already writes its own lease, so the check
    // starts from a row with none and proves the partial unique index independently.
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-lease', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 1, 1, 'apr-1')",
        )
        .await
        .unwrap();
    let sandbox = "sb-lease".to_string();
    client
        .batch_execute(&format!(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('l1', 't1', '{sandbox}', 1, 2, 1, 'default')"
        ))
        .await
        .unwrap();
    let second = client
        .execute(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('l2', 't1', $1, 2, 3, 1, 'default')",
            &[&sandbox],
        )
        .await;
    match &second {
        Err(e) => assert_eq!(
            e.code(),
            Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION),
            "the second active lease must fail on the unique index, not on anything else"
        ),
        Ok(_) => panic!("a second active lease was accepted"),
    }

    client
        .execute("update lease set released_at = 9 where id = 'l1'", &[])
        .await
        .unwrap();
    client
        .execute(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('l3', 't1', $1, 3, 4, 1, 'default')",
            &[&sandbox],
        )
        .await
        .expect("a released lease frees the slot");
}

#[test]
fn lifecycle_edges_are_exactly_the_concept_state_diagram() {
    use Status::*;
    let expected = vec![
        (Creating, Ready),
        (Creating, Failed),
        (Creating, Destroyed),
        (Failed, Destroyed),
        (Ready, Running),
        (Ready, Stopped),
        (Ready, Snapshotting),
        (Ready, Destroyed),
        (Running, Stopped),
        (Running, Snapshotting),
        (Running, Destroyed),
        (Stopped, Running),
        (Stopped, Snapshotting),
        (Stopped, Destroyed),
        (Snapshotting, Running),
        (Snapshotting, Stopped),
        (Snapshotting, Parked),
        (Snapshotting, Destroyed),
        (Parked, Creating),
        (Parked, Destroyed),
    ];
    let have: Vec<(Status, Status)> = castellan_api::EDGES.to_vec();
    assert_eq!(have, expected);
    for (from, to) in &have {
        assert_ne!(from, to, "no self-edge");
        // An edge exists in exactly the direction the concept draws it.
        assert_eq!(
            castellan_api::can_transition(*to, *from),
            expected.contains(&(*to, *from)),
            "reverse edge {to:?}->{from:?}"
        );
    }
    // And the states a route may drive come only from this table: every state that is not
    // `destroyed` refuses the `destroyed` edge the other way round.
    for state in [
        Creating,
        Ready,
        Running,
        Stopped,
        Snapshotting,
        Parked,
        Failed,
        Destroyed,
    ] {
        for target in [
            Creating,
            Ready,
            Running,
            Stopped,
            Snapshotting,
            Parked,
            Failed,
            Destroyed,
        ] {
            assert_eq!(
                castellan_api::can_transition(state, target),
                expected.contains(&(state, target)),
                "{state:?}->{target:?}"
            );
        }
    }
}

/// An illegal transition is refused by the route, not only by the table.
#[tokio::test]
async fn an_illegal_transition_is_refused_by_the_route() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Destroyed is terminal: no exec, no snapshot.
    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["true"] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "sandbox_not_ready");
    let (status, _) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn cli_creates_execs_and_shows_a_sandbox_over_real_http() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(castellan_api::http::serve(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
    ));
    let base = format!("http://{addr}");
    let argv = |line: &str| -> Vec<String> { line.split_whitespace().map(String::from).collect() };

    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv("sandbox create ubuntu-24.04-agent --approval apr-1 --ttl 60 --key cli-1"),
    )
    .await
    .unwrap();
    assert_eq!(status, 201);
    let created: Value = serde_json::from_str(&body).unwrap();
    let sandbox = id(&created);
    assert_eq!(created["status"], "ready");

    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv(&format!("sandbox exec {sandbox} -- echo hi")),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body.contains("echo hi"));

    let (status, body) =
        castellan_api::cli::run(&base, &fx.human, &argv(&format!("sandbox show {sandbox}")))
            .await
            .unwrap();
    assert_eq!(status, 200);
    let shown: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(shown["id"], sandbox);

    // A refused verb exits non-zero through the status, not through string matching.
    // The other tenant's credential cannot see this sandbox at all.
    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.other,
        &argv(&format!("sandbox destroy {sandbox}")),
    )
    .await
    .unwrap();
    assert_eq!(status, 404);
    assert!(body.contains("not_found"));
}

/// M6: a refused `get` returns its status and writes nothing, instead of exiting 0 with the
/// error body in the output file.
#[tokio::test]
async fn a_refused_cli_get_exits_non_zero_and_writes_nothing() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(castellan_api::http::serve(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
    ));
    let base = format!("http://{addr}");
    let argv = |line: &str| -> Vec<String> { line.split_whitespace().map(String::from).collect() };

    let (_, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv("sandbox create ubuntu-24.04-agent --approval apr-1 --ttl 60 --key cli-1"),
    )
    .await
    .unwrap();
    let sandbox = id(&serde_json::from_str::<Value>(&body).unwrap());

    let out = std::env::temp_dir().join(format!("castellan-out-{}", castellan_api::random_hex(4)));
    let _ = std::fs::remove_file(&out);
    let (status, text) = castellan_api::cli::run(
        &base,
        &fx.other,
        &argv(&format!(
            "sandbox get {sandbox} /w/a --out {}",
            out.display()
        )),
    )
    .await
    .unwrap();
    assert_eq!(status, 404, "{text}");
    assert!(
        !out.exists(),
        "a refused read wrote the error body to the output file"
    );

    // The real status is returned on success too.
    let (status, _) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv(&format!("sandbox get {sandbox} /w/missing")),
    )
    .await
    .unwrap();
    assert_eq!(status, 404);

    // A key that could end the header early is refused by the client, not sent.
    let args: Vec<String> = vec![
        "sandbox".into(),
        "create".into(),
        "ubuntu-24.04-agent".into(),
        "--key".into(),
        "bad\nkey".into(),
    ];
    match castellan_api::cli::run(&base, &fx.human, &args).await {
        Err(Error::BadRequest("idempotency_key_invalid")) => {}
        other => panic!("a control character in the key must be refused: {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Fix round 2: fence, snapshot ordering, the start route, and the route-level guards
// ---------------------------------------------------------------------------------------

/// N1/P2: a guest the fence refused and the destroy cannot remove is still running. The
/// caller is told so by name, not with a plain `adapter_failure`, and the row stays `failed`
/// so DELETE retries the backend instead of short-circuiting on `destroyed`.
#[tokio::test]
async fn an_unfenced_guest_that_cannot_be_destroyed_is_reported_as_still_running() {
    let url = fresh_db().await;
    // The modes chain: `unfenced` alone could never reach a failed destroy.
    let fake = Arc::new(
        FakeAdapter::new()
            .unfenced(&["create"])
            .failing(&["destroy"]),
    );
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;

    let (status, body) = create(&app, &fx.human, "k-fence").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(
        body["error"], "fence_failed_guest_running",
        "the caller was not told that the guest may still be running"
    );

    let client = raw(&url).await;
    let row = client
        .query_one("select id, status from sandbox", &[])
        .await
        .unwrap();
    let sandbox: String = row.get(0);
    assert_eq!(row.get::<_, String>(1), "failed");
    assert!(
        fake.exists(&sandbox),
        "a guest whose destroy failed disappeared from the backend"
    );
    assert!(fake.is_running(&sandbox));
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-fence'"
        )
        .await,
        0,
        "the failed attempt spent its key"
    );

    // Retryable: the DELETE reaches the adapter again, which fails again; the row is never
    // waved through as `destroyed` over a live guest.
    let destroys = |fake: &FakeAdapter| {
        fake.calls()
            .iter()
            .filter(|c| c.starts_with("destroy:"))
            .count()
    };
    assert_eq!(destroys(fake.as_ref()), 1);
    let (status, body) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(destroys(fake.as_ref()), 2, "the retry short-circuited");
    assert_eq!(stored_status(&client, &sandbox).await, "failed");
}

/// N1: `fence_ok: false` means the guest booted and could not be attested. §9 says a failed
/// fence stops the isolate, so the handler destroys it before the row is called failed — and
/// the row is still `failed`, which a DELETE can retry.
#[tokio::test]
async fn a_failed_fence_destroys_the_guest_and_leaves_a_retryable_row() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().unfenced(&["create"]));
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;

    let (status, body) = create(&app, &fx.human, "k-fence").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");

    let client = raw(&url).await;
    let row = client
        .query_one("select id, status from sandbox", &[])
        .await
        .unwrap();
    let sandbox: String = row.get(0);
    assert_eq!(row.get::<_, String>(1), "failed");
    assert!(
        !fake.exists(&sandbox),
        "a guest whose fence failed is still running"
    );
    assert!(!fake.is_running(&sandbox));
    let keys: i64 = client
        .query_one(
            "select count(*) from idempotency where key = 'k-fence'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(keys, 0, "the failed attempt spent its key");

    // Retryable: `failed` has a `-> destroyed` edge, and there is nothing left to kill.
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stored_status(&client, &sandbox).await, "destroyed");

    // The branch path is the same rule: §9's branch quarantine failed, so the guest dies.
    let url2 = fresh_db().await;
    let fake2 = Arc::new(FakeAdapter::new().unfenced(&["branch"]));
    let (app2, _) = app_with(&url2, fake2.clone()).await;
    let fx2 = seed(&url2).await;
    let (_, created) = create(&app2, &fx2.human, "k-1").await;
    let (status, snap) = snapshot_of(&app2, &fx2.human, &id(&created), "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let (status, body) = send(
        &app2,
        request(
            "POST",
            &format!("/v1/snapshots/{}/branches", id(&snap)),
            Some(&fx2.human),
            Some(json!({ "approval": "apr-1" })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let client2 = raw(&url2).await;
    let row = client2
        .query_one("select id from sandbox where status = 'failed'", &[])
        .await
        .unwrap();
    let branch: String = row.get(0);
    assert!(
        !fake2.exists(&branch),
        "an unfenced branch is still running"
    );
    let keys: i64 = client2
        .query_one("select count(*) from idempotency where key = 'k-br'", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(keys, 0, "the failed branch spent its key");
}

/// N2: §5.4 — a snapshot of a running isolate stops it, captures it and starts it again, in
/// that order, and the row reports the state the backend is really in.
#[tokio::test]
async fn a_snapshot_stops_captures_and_starts_in_that_order() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["true"] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(fake.is_running(&sandbox));

    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    assert_eq!(
        fake.calls()
            .iter()
            .filter(|c| c.ends_with(&sandbox))
            .cloned()
            .collect::<Vec<_>>(),
        vec![
            format!("create:{sandbox}"),
            format!("exec:{sandbox}"),
            format!("stop:{sandbox}"),
            format!("snapshot:{sandbox}"),
            format!("start:{sandbox}"),
        ],
        "the capture did not stop the guest first and start it after"
    );
    assert!(fake.is_running(&sandbox));
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "running");
}

/// P1: a created sandbox is a booted guest, so `ready` is captured only after a `stop` too —
/// and it ends `stopped`, because only a `running` row is restarted.
#[tokio::test]
async fn a_snapshot_of_a_ready_sandbox_stops_the_booted_guest_first() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "ready");
    assert!(fake.is_running(&sandbox), "a created guest is booted");

    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    assert_eq!(
        fake.calls()
            .iter()
            .filter(|c| c.ends_with(&sandbox))
            .cloned()
            .collect::<Vec<_>>(),
        vec![
            format!("create:{sandbox}"),
            format!("stop:{sandbox}"),
            format!("snapshot:{sandbox}"),
        ],
        "a booted `ready` guest was captured without a stop, or restarted"
    );
    assert!(!fake.is_running(&sandbox));
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");
}

/// N2: a failed restart must not leave the row claiming `running`. The generation is
/// committed, the guest is stopped, and the row says `stopped` — a retry replays it.
#[tokio::test]
async fn a_failed_restart_leaves_the_row_stopped() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().failing(&["start"]));
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["true"] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "snapshot_committed_restart_failed");
    assert_eq!(
        status_of(&app, &fx.human, &sandbox).await,
        "stopped",
        "the row claims a guest the backend did not start"
    );
    assert!(!fake.is_running(&sandbox));

    // The generation is committed, so the retry is the stored snapshot, not a second capture.
    let (status, again) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::OK, "{again}");
}

/// N3: `stopped` had no way out; `POST /start` is that way (§3 `Stopped -> Running`), and a
/// destroyed sandbox still refuses it.
#[tokio::test]
async fn a_stopped_sandbox_can_be_started_again() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");

    // A stopped sandbox has no live process: exec is refused until it is started.
    let exec = |app: &Router| {
        let sandbox = sandbox.clone();
        let app = app.clone();
        let fx = fx.human.clone();
        async move {
            send(
                &app,
                request(
                    "POST",
                    &format!("/v1/sandboxes/{sandbox}/exec"),
                    Some(&fx),
                    Some(json!({ "argv": ["true"] })),
                    None,
                ),
            )
            .await
        }
    };
    assert_eq!(exec(&app).await.0, StatusCode::CONFLICT);

    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/start"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "running");
    assert!(fake.is_running(&sandbox));
    assert_eq!(exec(&app).await.0, StatusCode::OK);

    // Destroyed is terminal, and a start is not a way around it.
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/start"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

/// P3(b): a stop that fails leaves the guest booted, so the row must not stay
/// `snapshotting` (where every route refuses) and the attempt must spend neither the pending
/// row nor the key. From `running` and from `ready`, because both are booted guests.
#[tokio::test]
async fn a_failed_stop_leaves_the_booted_guest_and_the_row_alone() {
    for from_running in [true, false] {
        let url = fresh_db().await;
        let fake = Arc::new(FakeAdapter::new().failing(&["stop"]));
        let (app, _) = app_with(&url, fake.clone()).await;
        let fx = seed(&url).await;
        let (_, created) = create(&app, &fx.human, "k-1").await;
        let sandbox = id(&created);
        if from_running {
            assert_eq!(exec_ok(&app, &fx.human, &sandbox).await.0, StatusCode::OK);
        }
        assert!(fake.is_running(&sandbox));

        let (status, body) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["error"], "snapshot_failed_sandbox_running");
        // `snapshotting -> ready` is not a lifecycle edge; a booted guest is `running`.
        assert_eq!(
            status_of(&app, &fx.human, &sandbox).await,
            "running",
            "a failed stop left the row in an unreachable state"
        );
        assert!(fake.is_running(&sandbox), "the guest is still booted");

        let client = raw(&url).await;
        assert_eq!(
            count(&client, "select count(*) from snapshot").await,
            0,
            "a failed stop published or kept a snapshot row"
        );
        assert_eq!(
            count(
                &client,
                "select count(*) from idempotency where key = 'k-snap'"
            )
            .await,
            0,
            "a failed stop spent its key"
        );
    }
}

/// P3(c): a failed capture from `running` follows §3's failure edge — the guest is left
/// stopped, the row says `stopped`, nothing is published and the key is free.
#[tokio::test]
async fn a_failed_capture_from_a_running_sandbox_leaves_it_stopped() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().failing(&["snapshot"]));
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    assert_eq!(exec_ok(&app, &fx.human, &sandbox).await.0, StatusCode::OK);
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "running");

    let (status, body) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "snapshot_failed_sandbox_stopped");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");
    assert!(!fake.is_running(&sandbox));

    let client = raw(&url).await;
    assert_eq!(count(&client, "select count(*) from snapshot").await, 0);
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-snap'"
        )
        .await,
        0,
        "the failed capture spent its key"
    );
}

/// P1/P4: `ready` names a booted guest, so the start route moves only the catalog — and it
/// is tenant-scoped (404, never 403) and open to an agent, like exec and destroy.
#[tokio::test]
async fn a_ready_sandbox_start_moves_the_row_without_starting_a_booted_guest() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    assert!(fake.is_running(&sandbox));

    let (status, body) = start_sandbox(&app, &fx.other, &sandbox).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}: cross-tenant start");

    let (status, body) = start_sandbox(&app, &fx.agent, &sandbox).await;
    assert_eq!(status, StatusCode::OK, "{body}: an agent may start");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "running");
    assert!(
        fake.calls().iter().all(|c| !c.starts_with("start:")),
        "the start route started a guest that was already booted: {:?}",
        fake.calls()
    );
    assert!(fake.is_running(&sandbox));

    // Idempotent from `running`: still no second start.
    let (status, _) = start_sandbox(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::OK);
    assert!(fake.calls().iter().all(|c| !c.starts_with("start:")));
}

/// N5/N6: a create that outlives the request deadline finishes in its spawned task, and a
/// failing one frees its key there: a dropped request future never spends it on a failed row.
#[tokio::test]
async fn a_create_past_the_deadline_finishes_in_its_spawned_task() {
    let url = fresh_db().await;
    // The catalog first: `seed` writes rows into the schema `Db::open` creates.
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let slow = router_with(
        db,
        Arc::new(FakeAdapter::new().slow(Duration::from_millis(300))),
        Duration::from_millis(50),
    );

    let (status, body) = create(&slow, &fx.human, "k-slow").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");

    // The task outlives the request. Give it the fake's delay plus room, then read the row.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let client = raw(&url).await;
    let row = client
        .query_one("select id, status from sandbox", &[])
        .await
        .unwrap();
    let sandbox: String = row.get(0);
    assert_eq!(
        row.get::<_, String>(1),
        "ready",
        "the spawned create did not finish after the request was dropped"
    );
    // The key produced a real resource: the retry is a replay, not a second sandbox.
    let (status, again) = create(&slow, &fx.human, "k-slow").await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(id(&again), sandbox);
    let rows: i64 = client
        .query_one("select count(*) from sandbox", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rows, 1);

    // And the failing case: the row is `failed` and the key is free, even though the only
    // waiter was dropped at the deadline.
    let url2 = fresh_db().await;
    let db2 = Db::open(&url2).await.unwrap();
    let fx2 = seed(&url2).await;
    let broken = router_with(
        db2,
        Arc::new(
            FakeAdapter::new()
                .failing(&["create"])
                .slow(Duration::from_millis(300)),
        ),
        Duration::from_millis(50),
    );
    let (status, _) = create(&broken, &fx2.human, "k-slow-fail").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(600)).await;
    let client2 = raw(&url2).await;
    let row = client2
        .query_one("select status from sandbox", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "failed");
    let keys: i64 = client2
        .query_one(
            "select count(*) from idempotency where key = 'k-slow-fail'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(keys, 0, "a failed create past the deadline kept its key");
}

/// N7: the adapter's own deadline is a 504 with its own code, never a 501.
#[tokio::test]
async fn an_adapter_deadline_is_a_504() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().timing_out(&["exec"]));
    let (app, _) = app_with(&url, fake).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{}/exec", id(&created)),
            Some(&fx.human),
            Some(json!({ "argv": ["true"] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["error"], "exec_deadline");
}

/// N4/N10: the lifecycle table is enforced by the catalog, and entering a state two requests
/// can race for is a compare-and-set.
#[tokio::test]
async fn status_transitions_are_cas_and_the_table_is_enforced() {
    let url = fresh_db().await;
    let (app, db) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    assert!(
        db.set_status_from("t1", &sandbox, Status::Ready, Status::Running)
            .await
            .unwrap(),
        "the first request to claim the transition lost it"
    );
    assert!(
        !db.set_status_from("t1", &sandbox, Status::Ready, Status::Running)
            .await
            .unwrap(),
        "two requests both entered `running` from `ready`"
    );
    // The edge table is enforced by the catalog, not only by a route guard.
    assert!(matches!(
        db.set_status("t1", &sandbox, Status::Creating).await,
        Err(Error::Conflict("invalid_transition"))
    ));
}

/// P4/P5: the capture's claim is the handler's compare-and-set, not the status it read. A
/// test-only trigger moves the row between the request's read and the task's claim — the gap
/// a route cannot otherwise reach — so the claim is lost (`sandbox_busy`) and nothing is
/// captured or spent. Delete the claim and the capture succeeds, so this check goes red.
#[tokio::test]
async fn a_snapshot_that_loses_the_claim_captures_nothing() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    // The reserve inserts the pending row after the handler read `ready`; the trigger moves
    // the sandbox to `running` in the same transaction, so the claim from `ready` is lost.
    let client = raw(&url).await;
    client
        .batch_execute(
            "create function move_on_snapshot() returns trigger language plpgsql as $$
             begin
               update sandbox set status = 'running' where id = new.sandbox_id;
               return new;
             end $$;
             create trigger move_on_snapshot before insert on snapshot
               for each row execute function move_on_snapshot();",
        )
        .await
        .unwrap();

    let (status, body) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "sandbox_busy");
    assert!(
        fake.calls()
            .iter()
            .all(|c| !c.starts_with("stop:") && !c.starts_with("snapshot:")),
        "a lost claim still touched the backend: {:?}",
        fake.calls()
    );
    assert_eq!(
        count(&client, "select count(*) from snapshot").await,
        0,
        "a lost claim left a pending snapshot behind"
    );
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-snap'"
        )
        .await,
        0,
        "a lost claim kept its key"
    );
    assert_eq!(stored_status(&client, &sandbox).await, "running");
}

/// P4/P5: the first exec's compare-and-set is what keeps an exec from racing a snapshot claim.
/// With the row changed after the read, the exec must be refused instead of running on a
/// sandbox another request has claimed.
#[tokio::test]
async fn a_first_exec_that_loses_the_claim_does_not_exec() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    let client = raw(&url).await;
    client.batch_execute("begin").await.unwrap();
    client
        .execute(
            "update sandbox set status = 'stopped' where id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();

    let task = {
        let (app, token, sandbox) = (app.clone(), fx.human.clone(), sandbox.clone());
        tokio::spawn(async move { exec_ok(&app, &token, &sandbox).await })
    };
    wait_for_claim_blocked(&client).await;
    client.batch_execute("commit").await.unwrap();

    let (status, body) = task.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "sandbox_not_ready");
    assert!(
        fake.calls().iter().all(|c| !c.starts_with("exec:")),
        "a lost first-exec claim still exec'd: {:?}",
        fake.calls()
    );
    assert_eq!(stored_status(&client, &sandbox).await, "stopped");
}

/// P4: the start route claims `stopped -> running` before it calls the backend. A row that
/// moved after the read loses the claim (`sandbox_busy`) and the guest is never started —
/// the 409 is the route's, not a status check that a race can slip past.
#[tokio::test]
async fn a_start_that_loses_the_claim_does_not_call_the_backend() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");

    let client = raw(&url).await;
    client.batch_execute("begin").await.unwrap();
    client
        .execute(
            "update sandbox set status = 'ready' where id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();

    let task = {
        let (app, token, sandbox) = (app.clone(), fx.human.clone(), sandbox.clone());
        tokio::spawn(async move { start_sandbox(&app, &token, &sandbox).await })
    };
    wait_for_claim_blocked(&client).await;
    client.batch_execute("commit").await.unwrap();

    let (status, body) = task.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "sandbox_busy");
    assert!(
        fake.calls().iter().all(|c| !c.starts_with("start:")),
        "a lost start claim still started the guest: {:?}",
        fake.calls()
    );
    assert_eq!(stored_status(&client, &sandbox).await, "ready");
}

/// N10: the route-level guards, each with something that fails if it is deleted.
#[tokio::test]
async fn the_route_guards_are_exercised() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    // argv bounds, at the route.
    for argv in [json!([]), json!(vec!["a"; 65])] {
        let (status, body) = send(
            &app,
            request(
                "POST",
                &format!("/v1/sandboxes/{sandbox}/exec"),
                Some(&fx.human),
                Some(json!({ "argv": argv })),
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // Path validation, at the route and on both verbs.
    for method in ["PUT", "GET"] {
        let (status, body) = send(
            &app,
            request(
                method,
                &format!("/v1/sandboxes/{sandbox}/files?path=relative"),
                Some(&fx.human),
                None,
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method}: {body}");
    }

    // The status guard on write *and* read: a stopped sandbox has no live filesystem.
    let (status, _) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED);
    for method in ["PUT", "GET"] {
        let (status, body) = send(
            &app,
            request(
                method,
                &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
                Some(&fx.human),
                None,
                None,
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{method} on a stopped sandbox: {body}"
        );
    }

    // Minting is confined to the caller's tenant: another tenant's principal is not found,
    // not a grant.
    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/tokens",
            Some(&fx.human),
            Some(json!({ "principal_id": "p-other" })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

/// N10: the composite keys are a database fact. A child row naming another tenant's parent is
/// refused by Postgres, not by a handler that might forget.
#[tokio::test]
async fn a_cross_tenant_child_row_is_refused_by_the_key() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    let client = raw(&url).await;
    for sql in [
        format!(
            "insert into snapshot (id, tenant_id, sandbox_id, name, state, consistency, created_by, created_at)
             values ('sn-x', 't2', '{sandbox}', 'n', 'committed', 'stopped', 'p-other', 1)"
        ),
        format!(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('l-x', 't2', '{sandbox}', 1, 2, 1, 'default')"
        ),
        "insert into token (id, tenant_id, principal_id, hash, issued_by, created_at)
         values ('tk-x', 't2', 'p-human', 'aa', 'p-other', 1)"
            .to_string(),
    ] {
        match client.execute(&sql, &[]).await {
            Err(e) => assert_eq!(
                e.code(),
                Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION),
                "{sql}"
            ),
            Ok(_) => panic!("a cross-tenant child row was accepted: {sql}"),
        }
    }
}

/// N15: a second `bootstrap` on one tenant name adds a human instead of a second tenant, so a
/// lost last credential has a way back that is not hand-written SQL.
#[tokio::test]
async fn bootstrap_twice_reuses_the_tenant() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let (tenant, first, _, token_one) = db.bootstrap("acme", "operator").await.unwrap();
    let (again, second, _, token_two) = db.bootstrap("acme", "operator-2").await.unwrap();
    assert_eq!(tenant, again, "bootstrap created a second tenant");
    assert_ne!(first, second);

    let client = raw(&url).await;
    let tenants: i64 = client
        .query_one("select count(*) from tenant", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(tenants, 1);

    // Both credentials authenticate: the recovery token is a real credential.
    let app = router(db, Arc::new(FakeAdapter::new()));
    for token in [token_one, token_two] {
        let (status, body) = send(
            &app,
            request("GET", "/v1/sandboxes", Some(&token), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

// ---------------------------------------------------------------------------------------
// Slice A4b: approvals, leases, TTL, restart replay, and the review-4 guards
// ---------------------------------------------------------------------------------------

/// A4b: a create without a usable approval is refused, and each refusal has its own code so
/// a caller can tell "no grant" from "the grant does not cover this image/class".
#[tokio::test]
async fn a_create_without_a_usable_approval_is_refused() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let probe = |token: &str, body: Value, key: &str| {
        request("POST", "/v1/sandboxes", Some(token), Some(body), Some(key))
    };
    let cases = [
        (
            "k-none",
            json!({ "image": "ubuntu-24.04-agent", "ttl_seconds": 60 }),
            StatusCode::BAD_REQUEST,
            "approval_required",
        ),
        (
            "k-unknown",
            json!({ "image": "ubuntu-24.04-agent", "ttl_seconds": 60, "approval": "apr-nope" }),
            StatusCode::FORBIDDEN,
            "approval_invalid",
        ),
        (
            "k-expired",
            json!({ "image": "ubuntu-24.04-agent", "ttl_seconds": 60, "approval": "apr-expired" }),
            StatusCode::FORBIDDEN,
            "approval_expired",
        ),
        (
            "k-image",
            json!({ "image": "debian-12", "ttl_seconds": 60, "approval": "apr-1" }),
            StatusCode::FORBIDDEN,
            "approval_wrong_image",
        ),
        (
            "k-class",
            json!({ "image": "ubuntu-24.04-agent", "ttl_seconds": 60, "approval": "apr-1",
                    "resource_class": "gpu" }),
            StatusCode::FORBIDDEN,
            "approval_wrong_resource_class",
        ),
        (
            "k-agent-issued",
            json!({ "image": "ubuntu-24.04-agent", "ttl_seconds": 60, "approval": "apr-agent" }),
            StatusCode::FORBIDDEN,
            "approval_not_human",
        ),
    ];
    for (key, body, want_status, want_code) in cases {
        let (status, out) = send(&app, probe(&fx.human, body, key)).await;
        assert_eq!(status, want_status, "{key}: {out}");
        assert_eq!(out["error"], want_code, "{key}");
    }

    let client = raw(&url).await;
    assert_eq!(count(&client, "select count(*) from sandbox").await, 0);
}

/// A4b: the approval row is locked before the counts are read, so two concurrent creates
/// consume exactly one unit of a 1/1 approval and only one sandbox row exists.
#[tokio::test]
async fn a_concurrent_create_race_consumes_exactly_one_approval() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let body = json!({
        "image": "ubuntu-24.04-agent",
        "ttl_seconds": 10,
        "approval": "apr-one"
    });
    let spawn = |key: &'static str| {
        let (app, token, body) = (app.clone(), fx.human.clone(), body.clone());
        tokio::spawn(async move {
            send(
                &app,
                request("POST", "/v1/sandboxes", Some(&token), Some(body), Some(key)),
            )
            .await
        })
    };
    let (a, b) = (spawn("k-race-a"), spawn("k-race-b"));
    let (ra, rb) = tokio::join!(a, b);
    let (sa, _) = ra.unwrap();
    let (sb, body_b) = rb.unwrap();
    let mut statuses = [sa, sb];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "the race did not consume exactly one approval (b: {body_b})"
    );

    let client = raw(&url).await;
    assert_eq!(
        count(
            &client,
            "select count(*) from sandbox where approval_id = 'apr-one'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &client,
            "select count(*) from lease where released_at is null"
        )
        .await,
        1
    );
}

/// A4b: an expired lease is revoked first (`revoked_at`) and only then destroyed; a failed
/// destroy leaves it revoked but unreleased so the next pass retries, and it is reported.
#[tokio::test]
async fn an_expired_lease_revokes_then_destroys() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (status, created) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let sandbox = id(&created);
    let client = raw(&url).await;
    client
        .execute(
            "update lease set expires_at = 1 where sandbox_id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();

    let report = castellan_api::http::sweep_leases(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(report.seen, 1);
    assert_eq!(report.destroyed, 1);
    assert!(report.failed.is_empty());
    assert!(
        fake.calls()
            .iter()
            .any(|c| c == &format!("destroy:{sandbox}"))
    );
    assert!(!fake.exists(&sandbox));
    let row = client
        .query_one(
            "select released_at, revoked_at from lease where sandbox_id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();
    assert!(
        row.get::<_, Option<i64>>(0).is_some(),
        "the lease was not ended"
    );
    assert!(
        row.get::<_, Option<i64>>(1).is_some(),
        "the lease was not revoked"
    );
    assert_eq!(stored_status(&client, &sandbox).await, "destroyed");

    // A destroy that fails: revoked, not released, sandbox not destroyed, and reported.
    let url2 = fresh_db().await;
    let fake2 = Arc::new(FakeAdapter::new().failing(&["destroy"]));
    let (app2, db2) = app_with(&url2, fake2.clone()).await;
    let fx2 = seed(&url2).await;
    let (_, created2) = create(&app2, &fx2.human, "k-2").await;
    let sandbox2 = id(&created2);
    let client2 = raw(&url2).await;
    client2
        .execute(
            "update lease set expires_at = 1 where sandbox_id = $1",
            &[&sandbox2],
        )
        .await
        .unwrap();
    let report = castellan_api::http::sweep_leases(&db2, fake2.clone())
        .await
        .unwrap();
    assert_eq!(report.failed, vec![sandbox2.clone()]);
    let row = client2
        .query_one(
            "select released_at, revoked_at from lease where sandbox_id = $1",
            &[&sandbox2],
        )
        .await
        .unwrap();
    assert!(
        row.get::<_, Option<i64>>(0).is_none(),
        "a failed destroy looked released"
    );
    assert!(
        row.get::<_, Option<i64>>(1).is_some(),
        "the lease was not revoked before the destroy"
    );
    assert_eq!(stored_status(&client2, &sandbox2).await, "ready");
    assert!(fake2.exists(&sandbox2));
}

/// A4b restart replay: a create that died after booting its guest is marked `failed`, its
/// lease is released, and the sweep destroys the guest by exact id — no leaked microVM.
#[tokio::test]
async fn restart_mid_create_reconciles_without_leaking_a_guest() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (_app, db) = app_with(&url, fake.clone()).await;
    let _ = seed(&url).await;

    fake.create(&castellan_api::adapter::CreateSpec {
        tenant: "t1".into(),
        sandbox_id: "sb-leak".into(),
        image: "ubuntu-24.04-agent".into(),
        kind: "ephemeral".into(),
        resource_class: "default".into(),
    })
    .unwrap();
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-leak', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1, 'apr-1');
             insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-leak', 't1', 'sb-leak', 1, 9999999999999, 1, 'default');
             insert into idempotency
               (tenant_id, principal_id, key, operation, fingerprint, resource_id, created_at)
             values ('t1', 'p-human', 'k-leak', 'POST /v1/sandboxes', 'f', 'sb-leak', 1)",
        )
        .await
        .unwrap();

    db.reconcile_startup().await.unwrap();
    assert_eq!(stored_status(&client, "sb-leak").await, "failed");
    let released: Option<i64> = client
        .query_one("select released_at from lease where id = 'ls-leak'", &[])
        .await
        .unwrap()
        .get(0);
    assert!(released.is_some(), "the dead create kept an active lease");
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-leak'"
        )
        .await,
        0
    );

    let report = castellan_api::http::sweep_failed(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(report.destroyed, 1);
    assert!(fake.calls().iter().any(|c| c == "destroy:sb-leak"));
    assert!(
        !fake.exists("sb-leak"),
        "the leaked guest survived the restart"
    );
    assert_eq!(stored_status(&client, "sb-leak").await, "destroyed");
}

/// A4b: `serve` replays expiries and the P2 sweep before it answers, so a restart does not
/// leave either a leaked guest or an expired lease behind.
#[tokio::test]
async fn serve_sweeps_expiries_and_failed_rows_before_it_answers() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let _ = app_with(&url, fake.clone()).await;
    let _ = seed(&url).await;
    for id in ["sb-failed-guest", "sb-expired"] {
        fake.create(&castellan_api::adapter::CreateSpec {
            tenant: "t1".into(),
            sandbox_id: id.into(),
            image: "ubuntu-24.04-agent".into(),
            kind: "ephemeral".into(),
            resource_class: "default".into(),
        })
        .unwrap();
    }
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-failed-guest', 't1', 'img-1', 'ephemeral', 'failed', 'p-human', 1, 1, 'apr-1'),
                    ('sb-expired', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 2, 2, 'apr-1');
             insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-expired', 't1', 'sb-expired', 1, 1, 1, 'default')",
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(castellan_api::http::serve(listener, db, fake.clone()));
    tokio::time::timeout(Duration::from_secs(10), async {
        // The row closes after its guest is destroyed, so wait for the last step.
        for id in ["sb-failed-guest", "sb-expired"] {
            while stored_status(&client, id).await != "destroyed" {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    })
    .await
    .expect("serve did not sweep before answering");
    assert!(!fake.exists("sb-failed-guest"));
    assert!(!fake.exists("sb-expired"));
    server.abort();
}

// R6: the store-level `image_publication_approved` refusal is gone. It had no caller and
// answered true for every unexpired human approval that named the image — exactly the create
// approvals agents are handed — so it was not a publication gate and could not stand in for
// A2's publish route. Publication approval (a route, a grant that names the publication, the
// refusal of an agent principal) is A2's, and A4b does not claim that proof item
// (ADR 0008 decision 14).

/// Q1: the start route claims, calls the backend and undoes in a spawned task. A failed
/// start leaves the row `stopped` and the guest stopped, and a second start reaches the
/// adapter again (the undo ran; a `running` row would answer 200 with no backend call).
#[tokio::test]
async fn a_failed_start_undoes_the_claim_and_a_second_start_reaches_the_backend() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().failing(&["start"]));
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");

    let starts = || {
        fake.calls()
            .iter()
            .filter(|c| c.starts_with("start:"))
            .count()
    };
    let (status, body) = start_sandbox(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");
    assert!(!fake.is_running(&sandbox));
    assert_eq!(starts(), 1);

    let (status, body) = start_sandbox(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(
        starts(),
        2,
        "the row stayed `running`, so the retry short-circuited"
    );
}

/// Q4(c): a snapshot of a destroyed row is refused with its own code and leaves neither a
/// pending row nor a spent key — the status guard, not the edge table's error, does it.
#[tokio::test]
async fn a_snapshot_of_a_destroyed_row_cleans_up_its_claim() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sandbox}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "sandbox_not_ready");
    let client = raw(&url).await;
    assert_eq!(count(&client, "select count(*) from snapshot").await, 0);
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-snap'"
        )
        .await,
        0
    );
}

/// N1(i): a `snapshotting` row with a **live** lease is the case the status guard decides by
/// itself. The destroyed row above is refused by the lease as well, so it cannot isolate the
/// status guard; here the lease passes and only the status refuses.
#[tokio::test]
async fn a_snapshot_of_a_snapshotting_row_is_refused_and_spends_nothing() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-snapping', 't1', 'img-1', 'ephemeral', 'snapshotting', 'p-human', 1, 1, 'apr-1');
             insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-snapping', 't1', 'sb-snapping', 1, 9999999999999, 1, 'default')",
        )
        .await
        .unwrap();

    let (status, body) = snapshot_of(&app, &fx.human, "sb-snapping", "s2", "k-snap2").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "sandbox_not_ready");
    assert_eq!(
        count(&client, "select count(*) from snapshot").await,
        0,
        "a refused capture of a `snapshotting` row stored a pending row"
    );
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-snap2'"
        )
        .await,
        0,
        "a refused capture of a `snapshotting` row spent its key"
    );
}

/// Q4(e): a snapshot of a `stopped` row is captured without a second stop and ends `stopped`.
#[tokio::test]
async fn a_snapshot_of_a_stopped_row_does_not_stop_it_again() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (status, _) = snapshot_of(&app, &fx.human, &sandbox, "s1", "k-s1").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");

    let (status, snap) = snapshot_of(&app, &fx.human, &sandbox, "s2", "k-s2").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");
    let calls = fake.calls();
    assert_eq!(
        calls.iter().filter(|c| c.starts_with("stop:")).count(),
        1,
        "a stopped row was stopped again: {calls:?}"
    );
    assert_eq!(
        calls.iter().filter(|c| c.starts_with("snapshot:")).count(),
        2
    );
}

/// Q2/Q4(b): a commit failure publishes nothing and leaves the sandbox stopped with its own
/// code. The trigger makes the catalog refuse the commit that follows a successful capture.
#[tokio::test]
async fn a_commit_failure_leaves_the_sandbox_stopped_and_publishes_nothing() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let client = raw(&url).await;
    client
        .batch_execute(
            "create function refuse_commit() returns trigger language plpgsql as $$
             begin
               raise exception 'commit refused';
             end $$;
             create trigger refuse_commit before update on snapshot
               for each row execute function refuse_commit();",
        )
        .await
        .unwrap();

    let (status, body) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "snapshot_not_published");
    assert_eq!(status_of(&app, &fx.human, &sandbox).await, "stopped");
    assert!(!fake.is_running(&sandbox));
    assert_eq!(count(&client, "select count(*) from snapshot").await, 0);
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-snap'"
        )
        .await,
        0
    );
}

/// Q4(h): when the catalog refuses a guest the create booted, the task destroys it rather
/// than leaving an unowned process. The trigger refuses the `ready` write.
#[tokio::test]
async fn a_guest_the_catalog_refuses_is_destroyed() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "create function refuse_ready() returns trigger language plpgsql as $$
             begin
               if new.status = 'ready' then raise exception 'ready refused'; end if;
               return new;
             end $$;
             create trigger refuse_ready before update on sandbox
               for each row execute function refuse_ready();",
        )
        .await
        .unwrap();

    let (status, body) = create(&app, &fx.human, "k-create").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let failed_id: String = client
        .query_one("select id from sandbox where status = 'failed'", &[])
        .await
        .unwrap()
        .get(0);
    assert!(!fake.exists(&failed_id), "the booted guest was left behind");

    // The branch copy of the same rule, with the parent prepared before the trigger.
    let url2 = fresh_db().await;
    let fake2 = Arc::new(FakeAdapter::new());
    let (app2, _) = app_with(&url2, fake2.clone()).await;
    let fx2 = seed(&url2).await;
    let (_, parent) = create(&app2, &fx2.human, "k-parent").await;
    let (_, snap) = snapshot_of(&app2, &fx2.human, &id(&parent), "s", "k-snap").await;
    let client2 = raw(&url2).await;
    client2
        .batch_execute(
            "create function refuse_ready() returns trigger language plpgsql as $$
             begin
               if new.status = 'ready' then raise exception 'ready refused'; end if;
               return new;
             end $$;
             create trigger refuse_ready before update on sandbox
               for each row execute function refuse_ready();",
        )
        .await
        .unwrap();
    let (status, body) = send(
        &app2,
        request(
            "POST",
            &format!("/v1/snapshots/{}/branches", id(&snap)),
            Some(&fx2.human),
            Some(json!({ "approval": "apr-1" })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let branch: String = client2
        .query_one("select id from sandbox where status = 'failed'", &[])
        .await
        .unwrap()
        .get(0);
    assert!(!fake2.exists(&branch), "the booted branch was left behind");
}

/// Q4(d): the branch copy of `fence_failed_guest_running`. An unfenced branch whose destroy
/// also fails is still running, and the caller is told so by name.
#[tokio::test]
async fn an_unfenced_branch_that_cannot_be_destroyed_is_reported() {
    let url = fresh_db().await;
    let fake = Arc::new(
        FakeAdapter::new()
            .unfenced(&["branch"])
            .failing(&["destroy"]),
    );
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, parent) = create(&app, &fx.human, "k-parent").await;
    let (_, snap) = snapshot_of(&app, &fx.human, &id(&parent), "s", "k-snap").await;
    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/snapshots/{}/branches", id(&snap)),
            Some(&fx.human),
            Some(json!({ "approval": "apr-1" })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "fence_failed_guest_running");
    let client = raw(&url).await;
    let branch: String = client
        .query_one("select id from sandbox where status = 'failed'", &[])
        .await
        .unwrap()
        .get(0);
    assert!(fake.exists(&branch) && fake.is_running(&branch));
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-br'"
        )
        .await,
        0
    );
}

/// Q4(f): a snapshot and a branch that outlive a 50 ms deadline finish in their spawned task,
/// and the same key then replays the committed result instead of leaking a pending row.
#[tokio::test]
async fn a_snapshot_and_a_branch_past_the_deadline_finish_and_replay() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let slow = router_with(
        db,
        Arc::new(FakeAdapter::new().slow(Duration::from_millis(250))),
        Duration::from_millis(100),
    );

    let (status, _) = create(&slow, &fx.human, "k-create").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let client = raw(&url).await;
    let sandbox: String = client
        .query_one("select id from sandbox where status = 'ready'", &[])
        .await
        .unwrap()
        .get(0);

    let (status, _) = snapshot_of(&slow, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (status, snap) = snapshot_of(&slow, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::OK, "{snap}");
    let snapshot = id(&snap);

    let branch = |key: &'static str| {
        send(
            &slow,
            request(
                "POST",
                &format!("/v1/snapshots/{snapshot}/branches"),
                Some(&fx.human),
                Some(json!({ "approval": "apr-1" })),
                Some(key),
            ),
        )
    };
    let (status, _) = branch("k-br").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let (status, again) = branch("k-br").await;
    assert_eq!(status, StatusCode::OK, "the branch replay failed: {again}");
    assert_eq!(
        stored_status(&client, &id(&again)).await,
        "ready",
        "the branch task was dropped at the deadline"
    );
}

/// Q4(g): `serve` reconciles before it answers. With the row lock held the reconcile blocks,
/// so `/health` on a queued connection is not answered until the lock is released.
#[tokio::test]
async fn health_waits_for_the_startup_reconcile() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-block', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1, 'apr-1')",
        )
        .await
        .unwrap();
    client.batch_execute("begin").await.unwrap();
    client
        .query(
            "select 1 from sandbox where id = 'sb-block' for update",
            &[],
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(castellan_api::http::serve(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
    ));
    wait_for_claim_blocked(&client).await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let early = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
    assert!(
        early.is_err(),
        "health was answered while the reconcile was still blocked"
    );

    client.batch_execute("commit").await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("health never answered after the reconcile")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("200 OK"), "{text}");
    server.abort();
}

/// N10/Q4: the caller's byte cap is clamped before it reaches the adapter, and a 4097-byte
/// argument is a 400 rather than an adapter call.
#[tokio::test]
async fn the_exec_cap_and_argument_length_are_observed() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);

    let long = "a".repeat(4097);
    let (status, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": [long] })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, out) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sandbox}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["true"], "max_bytes": 999_999 })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let given = fake.limits();
    assert_eq!(given.len(), 1);
    assert!(
        given[0] <= castellan_api::EXEC_CAP,
        "the adapter was given an unclamped cap: {}",
        given[0]
    );
}

/// N10/Q4: each tenant predicate is proved directly against the catalog, so splitting the
/// red case cannot hide one behind another.
#[tokio::test]
async fn cross_tenant_lookups_are_tenant_scoped() {
    let url = fresh_db().await;
    let (app, db) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let (_, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;

    assert!(db.sandbox("t2", &sandbox).await.unwrap().is_none());
    assert!(db.snapshot("t2", &id(&snap)).await.unwrap().is_none());
    assert!(db.leases("t2", 10, None).await.unwrap().is_empty());
    // Positive controls: the owner still reads all three.
    assert!(db.sandbox("t1", &sandbox).await.unwrap().is_some());
    assert!(db.snapshot("t1", &id(&snap)).await.unwrap().is_some());
    assert_eq!(db.leases("t1", 10, None).await.unwrap().len(), 1);
}

// ---------------------------------------------------------------------------------------
// Fix round 1: the branch gate, the lease guard, the periodic pass, and the unguarded
// branches review 1 named
// ---------------------------------------------------------------------------------------

/// R1: a branch is a create. No approval, no branch; the refusals are the create gate's own
/// codes, and a usable grant is recorded on the branch's row and on a lease of its own.
#[tokio::test]
async fn a_branch_consumes_an_approval_and_takes_a_lease() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let (_, snap) = snapshot_of(&app, &fx.human, &id(&created), "s", "k-snap").await;
    let snapshot = id(&snap);
    let client = raw(&url).await;

    // No approval: refused before anything is stored, and the key is not spent.
    let (status, out) = branch_of(&app, &fx.human, &snapshot, json!({}), "k-br-none").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
    assert_eq!(out["error"], "approval_required");
    assert_eq!(count(&client, "select count(*) from branch").await, 0);
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-br-none'"
        )
        .await,
        0
    );

    // The create gate's refusals, one case each: a branch cannot spend a grant that does not
    // name its image, its class, its tenant or a human issuer.
    for (key, body, code) in [
        (
            "k-br-image",
            json!({ "approval": "apr-debian" }),
            "approval_wrong_image",
        ),
        (
            "k-br-class",
            json!({ "approval": "apr-1", "resource_class": "gpu" }),
            "approval_wrong_resource_class",
        ),
        (
            "k-br-exp",
            json!({ "approval": "apr-expired" }),
            "approval_expired",
        ),
        (
            "k-br-agent",
            json!({ "approval": "apr-agent" }),
            "approval_not_human",
        ),
        (
            "k-br-nope",
            json!({ "approval": "apr-nope" }),
            "approval_invalid",
        ),
    ] {
        let (status, out) = branch_of(&app, &fx.human, &snapshot, body, key).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{key}: {out}");
        assert_eq!(out["error"], code, "{key}");
    }
    assert_eq!(count(&client, "select count(*) from branch").await, 0);
    assert_eq!(
        count(&client, "select count(*) from sandbox").await,
        1,
        "a refused branch stored a sandbox"
    );

    // A usable approval: the branch records the approval it consumed and gets its own lease,
    // with the TTL the branch asked for.
    let (status, made) = branch_of(
        &app,
        &fx.human,
        &snapshot,
        json!({ "approval": "apr-1", "ttl_seconds": 90 }),
        "k-br",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let branch = id(&made);
    let row = client
        .query_one("select approval_id from sandbox where id = $1", &[&branch])
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, String>(0),
        "apr-1",
        "the branch stored no approval"
    );
    let created_at = lease_field(&client, &branch, "created_at").await.unwrap();
    let expires_at = lease_field(&client, &branch, "expires_at").await.unwrap();
    assert_eq!(
        expires_at - created_at,
        90_000,
        "the branch lease has no TTL"
    );
    assert_eq!(count(&client, "select count(*) from branch").await, 1);
}

/// R1: a branch counts against the approval's concurrent and lifetime counts — and loses the
/// concurrent race exactly as a create does, so a 1/1 grant funds one branch and never two.
#[tokio::test]
async fn a_branch_counts_against_both_approval_counts_and_races() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let (_, snap) = snapshot_of(&app, &fx.human, &id(&created), "s", "k-snap").await;
    let snapshot = id(&snap);
    let body = json!({ "approval": "apr-one" });

    let spawn = |key: &'static str| {
        let (app, token, body, snapshot) = (
            app.clone(),
            fx.human.clone(),
            body.clone(),
            snapshot.clone(),
        );
        tokio::spawn(async move { branch_of(&app, &token, &snapshot, body, key).await })
    };
    let (a, b) = (spawn("k-race-a"), spawn("k-race-b"));
    let (ra, rb) = tokio::join!(a, b);
    let (sa, _) = ra.unwrap();
    let (sb, body_b) = rb.unwrap();
    let mut statuses = [sa, sb];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "the branch race did not consume exactly one approval (b: {body_b})"
    );

    let client = raw(&url).await;
    assert_eq!(
        count(
            &client,
            "select count(*) from sandbox where approval_id = 'apr-one'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &client,
            "select count(*) from lease where released_at is null"
        )
        .await,
        2,
        "each live sandbox owns exactly one lease"
    );

    // And the lifetime count alone: a destroy frees the concurrent unit, never the lifetime
    // one, so a second branch off the same 1/1 grant is refused.
    let winner: String = client
        .query_one("select id from sandbox where approval_id = 'apr-one'", &[])
        .await
        .unwrap()
        .get(0);
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{winner}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) = branch_of(&app, &fx.human, &snapshot, body, "k-br-3").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a spent lifetime unit admitted another branch: {out}"
    );
    assert_eq!(out["error"], "approval_exhausted");
}

/// R2: an expired lease withdraws access at once, without a sweep and without a restart.
/// Every guest-facing route refuses; nothing reaches the backend; a refused capture leaves
/// neither a pending row nor a spent key.
#[tokio::test]
async fn an_expired_lease_withdraws_access_without_a_sweep() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let client = raw(&url).await;
    client
        .execute(
            "update lease set expires_at = 1 where sandbox_id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();
    let before = fake.calls().len();

    let (status, out) = exec_ok(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["error"], "lease_expired");
    let (status, out) = send(
        &app,
        request(
            "PUT",
            &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["error"], "lease_expired");
    let (status, out) = send(
        &app,
        request(
            "GET",
            &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    let (status, out) = start_sandbox(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    let (status, out) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["error"], "lease_expired");

    assert_eq!(
        fake.calls().len(),
        before,
        "a refused route still called the backend"
    );
    assert_eq!(count(&client, "select count(*) from snapshot").await, 0);
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-snap'"
        )
        .await,
        0,
        "a refused capture spent its key"
    );
    // The guard withdraws access; it does not rewrite the lifecycle.
    assert_eq!(stored_status(&client, &sandbox).await, "ready");

    // The same guard on the states the route table reaches another way: a first exec has
    // already moved a row to `running`, and a capture leaves one `stopped`. The `ready` row
    // above cannot isolate the guard for those, so each state is driven here (N1(k)).
    let (status, made) = create(&app, &fx.human, "k-run").await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let running = id(&made);
    let (status, out) = exec_ok(&app, &fx.human, &running).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (status, made) = create(&app, &fx.human, "k-stop").await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let stopped = id(&made);
    let (status, out) = snapshot_of(&app, &fx.human, &stopped, "s2", "k-snap2").await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
    assert_eq!(stored_status(&client, &stopped).await, "stopped");

    client
        .execute(
            "update lease set expires_at = 1 where sandbox_id = any($1)",
            &[&vec![running.clone(), stopped.clone()]],
        )
        .await
        .unwrap();
    let before = fake.calls().len();
    let (status, out) = exec_ok(&app, &fx.human, &running).await;
    assert_eq!(status, StatusCode::CONFLICT, "exec from running: {out}");
    assert_eq!(out["error"], "lease_expired");
    let (status, out) = start_sandbox(&app, &fx.human, &stopped).await;
    assert_eq!(status, StatusCode::CONFLICT, "start from stopped: {out}");
    assert_eq!(out["error"], "lease_expired");
    let (status, out) = snapshot_of(&app, &fx.human, &stopped, "s3", "k-snap3").await;
    assert_eq!(status, StatusCode::CONFLICT, "snapshot from stopped: {out}");
    assert_eq!(out["error"], "lease_expired");
    assert_eq!(
        fake.calls().len(),
        before,
        "a refused route still called the backend"
    );
}

/// R2: a revocation withdraws access at once, not at the next sweep. A failed destroy leaves
/// the lease revoked and unreleased, which `/v1/leases` shows — one writer, one reader.
#[tokio::test]
async fn a_revoked_lease_withdraws_access_and_is_visible() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().failing(&["destroy"]));
    let (app, db) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let client = raw(&url).await;
    client
        .execute(
            "update lease set expires_at = 1 where sandbox_id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();
    let report = castellan_api::http::sweep_leases(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(report.failed, vec![sandbox.clone()]);
    assert!(fake.exists(&sandbox), "the injected failure destroyed it");

    // The sweep revoked the lease and could not destroy the guest: the route refuses anyway.
    let (status, out) = exec_ok(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["error"], "lease_expired");

    let (status, list) = send(
        &app,
        request("GET", "/v1/leases", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let lease = &list.as_array().unwrap()[0];
    assert!(
        lease["revoked_at"].as_i64().is_some(),
        "revoked_at is invisible through the API: {lease}"
    );
    assert!(
        lease["released_at"].is_null(),
        "a failed destroy looked released: {lease}"
    );
}

/// N1(a): revocation alone withdraws access. The sweep is the only writer of `revoked_at`, so
/// the one fixture where that clause decides by itself is a revoked lease that has **not**
/// expired — delete the clause and the guard calls this lease live.
#[tokio::test]
async fn a_revoked_lease_is_refused_before_it_expires() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let sandbox = id(&created);
    let client = raw(&url).await;
    client
        .execute(
            "update lease set revoked_at = 5 where sandbox_id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();
    let expires_at = lease_field(&client, &sandbox, "expires_at").await.unwrap();
    assert!(
        expires_at > castellan_api::now_ms(),
        "the fixture must be revoked-only, not expired"
    );
    let before = fake.calls().len();

    let (status, out) = exec_ok(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["error"], "lease_expired");
    assert_eq!(
        fake.calls().len(),
        before,
        "a revoked lease reached the backend"
    );
}

/// R2: expiry is not a restart event. `serve` re-runs both sweeps on its period, so a lease
/// that runs out while the process is up is revoked and its guest destroyed with no restart.
/// The clock is injected, so the check moves time instead of waiting for it.
#[tokio::test]
async fn a_lease_that_expires_while_serving_is_revoked_and_destroyed() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let start = 1_800_000_000_000i64;
    let clock = Arc::new(AtomicI64::new(start));
    let db = Db::open_with_clock(&url, {
        let clock = clock.clone();
        Arc::new(move || Ok(clock.load(Ordering::SeqCst)))
    })
    .await
    .unwrap();
    let app = router(db.clone(), fake.clone());
    let fx = seed(&url).await;

    let (status, created) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let sandbox = id(&created);
    assert!(fake.exists(&sandbox));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(castellan_api::http::serve_with(
        listener,
        db.clone(),
        fake.clone(),
        Duration::from_millis(50),
        castellan_api::http::HEADER_READ_TIMEOUT,
        castellan_api::http::MAX_CONNECTIONS,
    ));
    // Let the server start and run a few ticks with the lease still live.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(fake.exists(&sandbox), "the live guest was swept early");

    // 61 s later the 60 s lease is past its expiry: the next tick revokes and destroys.
    clock.store(start + 61_000, Ordering::SeqCst);
    let client = raw(&url).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        // The row closes after its guest is destroyed, so wait for the last step.
        while stored_status(&client, &sandbox).await != "destroyed" {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the periodic pass never destroyed the expired guest");
    assert!(!fake.exists(&sandbox));

    let row = client
        .query_one(
            "select released_at, revoked_at from lease where sandbox_id = $1",
            &[&sandbox],
        )
        .await
        .unwrap();
    assert!(row.get::<_, Option<i64>>(1).is_some(), "not revoked");
    assert!(row.get::<_, Option<i64>>(0).is_some(), "not released");
    server.abort();
}

/// N4: a sweep pass that hits a broken backend does not end expiry or the server. The fake
/// panics inside `destroy`, which the pass reports as one failed id; the next tick runs again
/// and the listener keeps answering.
#[tokio::test]
async fn a_panicking_adapter_does_not_stop_the_sweep_loop() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().panicking(&["destroy"]));
    let _ = app_with(&url, fake.clone()).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-panic', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 1, 1, 'apr-1');
             insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-panic', 't1', 'sb-panic', 1, 1, 1, 'default')",
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(castellan_api::http::serve_with(
        listener,
        db,
        fake.clone(),
        Duration::from_millis(50),
        castellan_api::http::HEADER_READ_TIMEOUT,
        castellan_api::http::MAX_CONNECTIONS,
    ));
    // Two attempts on the same row: the first pass panicked, and expiry kept running.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let attempts = fake
                .calls()
                .iter()
                .filter(|c| c.as_str() == "destroy:sb-panic")
                .count();
            if attempts >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the sweep loop stopped after a panicking adapter call");

    // The process still serves: a panicking backend call is a failed id, not a dead server.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("the server stopped answering after a panicking adapter call")
        .unwrap();
    let text = String::from_utf8_lossy(&rest);
    assert!(text.contains("200"), "{text}");

    // And nothing was closed on the strength of a call that never returned: the row is still
    // `ready` and the lease is still unreleased, so the next pass retries it.
    assert_eq!(stored_status(&client, "sb-panic").await, "ready");
    let released: Option<i64> = client
        .query_one(
            "select released_at from lease where sandbox_id = 'sb-panic'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(released.is_none(), "a panicking destroy released the lease");
    server.abort();
}

/// N4: one hung backend call is bounded. Without the deadline the pass waits for the adapter
/// and every later pass waits with it.
#[tokio::test]
async fn a_hung_sweep_call_is_bounded() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().slow(Duration::from_secs(3)));
    let (_app, db) = app_with(&url, fake.clone()).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-hung', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 1, 1, 'apr-1'),
                    ('sb-hung-failed', 't1', 'img-1', 'ephemeral', 'failed', 'p-human', 2, 2, 'apr-1');
             insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-hung', 't1', 'sb-hung', 1, 1, 1, 'default')",
        )
        .await
        .unwrap();
    let adapter: Arc<dyn Adapter> = fake.clone();

    let started = tokio::time::Instant::now();
    let report =
        castellan_api::http::sweep_leases_with(&db, adapter.clone(), Duration::from_millis(100))
            .await
            .unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "a hung destroy was not bounded: {:?}",
        started.elapsed()
    );
    assert_eq!(report.failed, vec!["sb-hung".to_string()]);

    // The whole pass is bounded too, and the `failed` row behind it is still attempted.
    let started = tokio::time::Instant::now();
    let out = castellan_api::http::sweep_once_with(&db, &adapter, Duration::from_millis(100)).await;
    assert!(out.is_ok(), "{out:?}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the pass was not bounded: {:?}",
        started.elapsed()
    );
    assert!(
        fake.calls().iter().any(|c| c == "destroy:sb-hung-failed"),
        "the failed row was skipped: {:?}",
        fake.calls()
    );
}

/// R3: the claim, the start and the undo run in the spawned task, so a start that outlives
/// the request deadline still leaves the row `stopped`. Awaiting the start in the request
/// future would drop the undo with the future and leave `running` over a stopped guest.
#[tokio::test]
async fn a_start_past_the_deadline_still_undoes_its_claim() {
    let url = fresh_db().await;
    let fake = Arc::new(
        FakeAdapter::new()
            .failing(&["start"])
            .slow(Duration::from_millis(250)),
    );
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let app = router_with(db, fake.clone(), Duration::from_millis(100));

    let (status, _) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(700)).await;
    let client = raw(&url).await;
    let sandbox: String = client
        .query_one("select id from sandbox where status = 'ready'", &[])
        .await
        .unwrap()
        .get(0);

    let (status, _) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(stored_status(&client, &sandbox).await, "stopped");

    let (status, _) = start_sandbox(&app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        stored_status(&client, &sandbox).await,
        "stopped",
        "the claim outlived the request future"
    );
    assert!(!fake.is_running(&sandbox));
}

/// R4(a): the lifetime count and the concurrent count are two guards, not one. A grant with
/// room for many concurrent sandboxes but one lifetime unit funds exactly one; a grant with
/// one concurrent unit and many lifetime units admits one live sandbox at a time.
#[tokio::test]
async fn an_approval_counts_lifetime_and_concurrent_separately() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    // Lifetime alone: destroy frees the concurrent unit, never the lifetime one.
    let (status, one) =
        create_with(&app, &fx.human, "k-l1", Some("apr-life"), None, "default").await;
    assert_eq!(status, StatusCode::CREATED, "{one}");
    let first = id(&one);
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{first}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) =
        create_with(&app, &fx.human, "k-l2", Some("apr-life"), None, "default").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a spent lifetime unit admitted another create: {out}"
    );

    // Concurrent alone: the second live create is refused; the destroy admits the next one.
    let (status, c1) =
        create_with(&app, &fx.human, "k-c1", Some("apr-conc"), None, "default").await;
    assert_eq!(status, StatusCode::CREATED, "{c1}");
    let (status, out) =
        create_with(&app, &fx.human, "k-c2", Some("apr-conc"), None, "default").await;
    assert_eq!(status, StatusCode::CONFLICT, "{out}");
    assert_eq!(out["error"], "approval_exhausted");
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{}", id(&c1)),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) =
        create_with(&app, &fx.human, "k-c3", Some("apr-conc"), None, "default").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a freed concurrent unit did not admit the next create: {out}"
    );

    // A failed create spends a lifetime unit and frees its concurrent one (1 concurrent,
    // 2 lifetime: one failure plus one success, and a third is refused).
    let (failing, _) = app_with(&url, Arc::new(FakeAdapter::new().failing(&["create"]))).await;
    let (status, out) = create_with(
        &failing,
        &fx.human,
        "k-m1",
        Some("apr-mix"),
        None,
        "default",
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{out}");
    let (status, out) =
        create_with(&app, &fx.human, "k-m2", Some("apr-mix"), None, "default").await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a failed create kept its concurrent unit: {out}"
    );
    let third = id(&out);
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{third}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) =
        create_with(&app, &fx.human, "k-m3", Some("apr-mix"), None, "default").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a failed attempt did not spend a lifetime unit: {out}"
    );
}

/// R4(b): the approval's tenant is a predicate and the sandbox's approval is a composite key.
/// Another tenant's approval is not "wrong image", it is invisible; and a row naming it
/// cannot be stored even by a writer that skipped the gate. `approval_id` is not null, so an
/// ungated sandbox cannot exist at all.
#[tokio::test]
async fn a_cross_tenant_approval_is_invisible_and_ungated_rows_cannot_be_stored() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, out) = create_with(&app, &fx.human, "k-x", Some("apr-t2"), None, "default").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(
        out["error"], "approval_invalid",
        "the gate read another tenant's approval row"
    );

    let client = raw(&url).await;
    let err = client
        .execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-x', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 1, 1, 'apr-t2')",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        Some(&tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION),
        "a sandbox named another tenant's approval"
    );

    let err = client
        .execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ('sb-y', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 1, 1)",
            &[],
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        Some(&tokio_postgres::error::SqlState::NOT_NULL_VIOLATION),
        "an ungated sandbox row was accepted"
    );
    assert_eq!(count(&client, "select count(*) from sandbox").await, 0);
}

/// R4(c): a widen is tenant-scoped and never narrows, and it records who raised the ceiling.
#[tokio::test]
async fn a_widen_is_tenant_scoped_never_narrows_and_records_who() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let client = raw(&url).await;

    // Another tenant's human names this tenant's approval: 404, and the row is untouched.
    let (status, out) = send(
        &app,
        request(
            "PATCH",
            "/v1/approvals/apr-1",
            Some(&fx.other),
            Some(json!({
                "max_ttl_seconds": 9999,
                "max_concurrent": 9999,
                "max_lifetime": 999999,
                "expires_at": NOT_EXPIRED + 1
            })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{out}");
    let row = client
        .query_one(
            "select max_ttl_seconds, max_lifetime from approval where id = 'apr-1'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 3600, "another tenant widened the row");
    assert_eq!(row.get::<_, i32>(1), 100000);
    let widened_by: Option<String> = client
        .query_one("select widened_by from approval where id = 'apr-1'", &[])
        .await
        .unwrap()
        .get(0);
    assert!(
        widened_by.is_none(),
        "another tenant's widen was recorded: {widened_by:?}"
    );

    // Lower values are accepted and change nothing: a PATCH grants more, never less.
    let (status, body) = send(
        &app,
        request(
            "PATCH",
            "/v1/approvals/apr-1",
            Some(&fx.human),
            Some(json!({
                "max_ttl_seconds": 1,
                "max_concurrent": 1,
                "max_lifetime": 1,
                "expires_at": 2
            })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["max_ttl_seconds"], 3600);
    assert_eq!(body["max_concurrent"], 1000);
    assert_eq!(body["max_lifetime"], 100000);
    assert_eq!(body["expires_at"], NOT_EXPIRED);

    // Higher values land, with the human who raised them on the row.
    let (status, body) = send(
        &app,
        request(
            "PATCH",
            "/v1/approvals/apr-1",
            Some(&fx.human2),
            Some(json!({
                "max_ttl_seconds": 7200,
                "max_concurrent": 1000,
                "max_lifetime": 100000,
                "expires_at": NOT_EXPIRED
            })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["max_ttl_seconds"], 7200);
    assert_eq!(
        body["widened_by"], "p-human2",
        "the widen recorded no name: {body}"
    );
    assert!(body["widened_at"].as_i64().unwrap() > 0);
    assert_eq!(body["issued_by"], "p-human");
}

/// R4(d): the gate locks the approval row before it counts, so two reserves on two
/// connections cannot both read "nothing consumed". Both are held behind a third
/// transaction's row lock and released together: with `for update` one wins and the other
/// counts the winner's row; without it both count zero and a 1/1 grant is spent twice.
#[tokio::test]
async fn two_reservations_cannot_double_spend_an_approval() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let (a, b) = (Db::open(&url).await.unwrap(), Db::open(&url).await.unwrap());
    let client = raw(&url).await;
    client.batch_execute("begin").await.unwrap();
    client
        .query(
            "select 1 from approval where id = 'apr-one' for update",
            &[],
        )
        .await
        .unwrap();

    let reserve = |db: Db, key: &'static str, id: &'static str| {
        tokio::spawn(async move {
            db.reserve_sandbox(
                "t1",
                "p-human",
                key,
                "POST /v1/sandboxes",
                "f",
                id,
                "img-1",
                "ephemeral",
                Some("apr-one"),
                "default",
                Some(10),
            )
            .await
        })
    };
    let (one, two) = (reserve(a, "k-a", "sb-a"), reserve(b, "k-b", "sb-b"));
    wait_for_blocked_count(&client, 2).await;
    client.batch_execute("commit").await.unwrap();
    let (r1, r2) = (one.await.unwrap(), two.await.unwrap());
    let created = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, Ok(Reserve::New)))
        .count();
    assert_eq!(created, 1, "a 1/1 approval was spent twice: {r1:?} {r2:?}");
    assert_eq!(
        count(
            &client,
            "select count(*) from sandbox where approval_id = 'apr-one'"
        )
        .await,
        1
    );
}

/// R4(e): `invalid_ttl` and the mint/widen limits are codes with checks, not dead branches.
#[tokio::test]
async fn invalid_ttls_and_approval_limits_are_named() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    for (key, ttl) in [("k-t0", 0i64), ("k-tneg", -5)] {
        let (status, out) =
            create_with(&app, &fx.human, key, Some("apr-1"), Some(ttl), "default").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}: {out}");
        assert_eq!(out["error"], "invalid_ttl", "{key}");
    }

    for (body, code) in [
        (
            json!({ "image": "ubuntu-24.04-agent", "max_ttl_seconds": 0,
                    "max_concurrent": 1, "max_lifetime": 1, "expires_at": NOT_EXPIRED }),
            "invalid_approval_limits",
        ),
        (
            json!({ "image": "ubuntu-24.04-agent", "max_ttl_seconds": 60,
                    "max_concurrent": 0, "max_lifetime": 1, "expires_at": NOT_EXPIRED }),
            "invalid_approval_limits",
        ),
        (
            json!({ "image": "ubuntu-24.04-agent", "max_ttl_seconds": 60,
                    "max_concurrent": 1, "max_lifetime": 0, "expires_at": NOT_EXPIRED }),
            "invalid_approval_limits",
        ),
        (
            json!({ "image": "ubuntu-24.04-agent",
                    "max_ttl_seconds": castellan_api::APPROVAL_MAX_TTL_SECONDS + 1,
                    "max_concurrent": 1, "max_lifetime": 1, "expires_at": NOT_EXPIRED }),
            "approval_ttl_too_large",
        ),
        (
            json!({ "image": "ubuntu-24.04-agent", "max_ttl_seconds": 60,
                    "max_concurrent": 1, "max_lifetime": 1, "expires_at": 1 }),
            "expiry_in_the_past",
        ),
    ] {
        let (status, out) = send(
            &app,
            request("POST", "/v1/approvals", Some(&fx.human), Some(body), None),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
        assert_eq!(out["error"], code, "{out}");
    }

    let (status, out) = send(
        &app,
        request(
            "PATCH",
            "/v1/approvals/apr-1",
            Some(&fx.human),
            Some(json!({
                "max_ttl_seconds": 0,
                "max_concurrent": 1,
                "max_lifetime": 1,
                "expires_at": NOT_EXPIRED
            })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
    assert_eq!(out["error"], "invalid_approval_limits");
}

/// R4(g): the failed-row sweep reports a destroy it could not perform and leaves the row
/// `failed`; a `failed` row with no guest left is closed and its keys are freed.
#[tokio::test]
async fn the_failed_row_sweep_retries_a_failure_and_closes_a_clean_row() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().failing(&["destroy"]));
    let (_app, db) = app_with(&url, fake.clone()).await;
    let _ = seed(&url).await;
    fake.create(&castellan_api::adapter::CreateSpec {
        tenant: "t1".into(),
        sandbox_id: "sb-f1".into(),
        image: "ubuntu-24.04-agent".into(),
        kind: "ephemeral".into(),
        resource_class: "default".into(),
    })
    .unwrap();
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-f1', 't1', 'img-1', 'ephemeral', 'failed', 'p-human', 1, 1, 'apr-1');
             insert into idempotency
               (tenant_id, principal_id, key, operation, fingerprint, resource_id, created_at)
             values ('t1', 'p-human', 'k-f1', 'POST /v1/sandboxes', 'f', 'sb-f1', 1)",
        )
        .await
        .unwrap();

    let report = castellan_api::http::sweep_failed(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(report.failed, vec!["sb-f1".to_string()]);
    assert_eq!(stored_status(&client, "sb-f1").await, "failed");
    assert!(fake.exists("sb-f1"));
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-f1'"
        )
        .await,
        1,
        "a row that was not closed lost its key"
    );

    // No guest to kill: `NotFound` is success, the row closes and the key goes with it.
    let url2 = fresh_db().await;
    let fake2 = Arc::new(FakeAdapter::new());
    let (_app2, db2) = app_with(&url2, fake2.clone()).await;
    let _ = seed(&url2).await;
    let client2 = raw(&url2).await;
    client2
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-f2', 't1', 'img-1', 'ephemeral', 'failed', 'p-human', 1, 1, 'apr-1');
             insert into idempotency
               (tenant_id, principal_id, key, operation, fingerprint, resource_id, created_at)
             values ('t1', 'p-human', 'k-f2', 'POST /v1/sandboxes', 'f', 'sb-f2', 1)",
        )
        .await
        .unwrap();
    let report = castellan_api::http::sweep_failed(&db2, fake2.clone())
        .await
        .unwrap();
    assert_eq!(report.destroyed, 1);
    assert_eq!(stored_status(&client2, "sb-f2").await, "destroyed");
    assert_eq!(
        count(
            &client2,
            "select count(*) from idempotency where key = 'k-f2'"
        )
        .await,
        0,
        "a closed row kept the key that named it"
    );
}

/// R4(h): both lease-release paths. A failed create releases its lease (the row is `failed`),
/// and a manual destroy ends the active lease.
#[tokio::test]
async fn a_failed_create_and_a_destroy_release_the_lease() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().failing(&["create"]));
    let (failing, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let client = raw(&url).await;

    let (status, out) = create(&failing, &fx.human, "k-fail").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{out}");
    let released: Option<i64> = client
        .query_one(
            "select released_at from lease
             where sandbox_id = (select id from sandbox where status = 'failed')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        released.is_some(),
        "a failed create kept an active lease on a sandbox that never booted"
    );

    // A working backend on the same catalog: the fake that failed `create` would fail this
    // one too, and the check is about the lease, not the adapter.
    let (working, _) = app(&url).await;
    let (status, made) = create_with(
        &working,
        &fx.human,
        "k-ok",
        Some("apr-1"),
        Some(60),
        "default",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let destroyed = id(&made);
    assert!(
        lease_field(&client, &destroyed, "expires_at")
            .await
            .is_some(),
        "the create wrote no lease"
    );
    let (status, _) = send(
        &working,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{destroyed}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        lease_field(&client, &destroyed, "expires_at").await,
        None,
        "a destroyed sandbox kept an active lease"
    );
}

/// R5/N1(d): a reconcile that fails must refuse to serve. That `Err` arm is what a reconcile
/// spawned "beside accept" loses: the process would start over a catalog it could not settle.
#[tokio::test]
async fn a_failed_reconcile_refuses_to_serve() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    // One `creating` row, so the reconcile's own update fires the trigger.
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-stuck', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1, 'apr-1');
             create function castellan_boom() returns trigger as $$
               begin raise exception 'injected reconcile failure'; end $$ language plpgsql;
             create trigger castellan_boom before update on sandbox
               for each row execute function castellan_boom()",
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let started = tokio::time::timeout(
        Duration::from_secs(5),
        castellan_api::http::serve_with(
            listener,
            db,
            Arc::new(FakeAdapter::new()),
            Duration::from_secs(30),
            castellan_api::http::HEADER_READ_TIMEOUT,
            castellan_api::http::MAX_CONNECTIONS,
        ),
    )
    .await;
    assert!(
        matches!(started, Ok(Err(_))),
        "serve started over a catalog it could not reconcile: {started:?}"
    );
}

/// R4(k): a request is not answered while the catalog is wedged. The catalog is one connection
/// behind a mutex, so nothing is answered while another transaction holds it — this pins that,
/// and it is why the reconcile's accept-order is not the observation that can tell "before
/// accept" from "beside accept": the startup **sweep** check is
/// (`the_listener_accepts_nothing_until_the_startup_sweep_finishes`, N1(c)).
#[tokio::test]
async fn a_request_is_not_answered_while_the_catalog_is_wedged() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-block', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1, 'apr-1')",
        )
        .await
        .unwrap();
    client.batch_execute("begin").await.unwrap();
    client
        .query(
            "select 1 from sandbox where id = 'sb-block' for update",
            &[],
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(castellan_api::http::serve_with(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
        Duration::from_secs(5),
        castellan_api::http::HEADER_READ_TIMEOUT,
        castellan_api::http::MAX_CONNECTIONS,
    ));
    wait_for_claim_blocked(&client).await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /v1/nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let early = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
    assert!(
        early.is_err(),
        "the unknown route was answered while the reconcile was still blocked"
    );

    client.batch_execute("commit").await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("the unknown route never answered after the reconcile")
        .unwrap();
    let text = String::from_utf8_lossy(&rest);
    assert!(text.contains("404"), "{text}");
    assert!(text.contains("unknown_route"), "{text}");
    server.abort();
}

/// N1(c): the **startup sweep** runs before the listener answers, and the reconcile being
/// inline does not prove it. This holds an expired lease's row, so the sweep blocks on it,
/// and probes an unknown route: nothing is answered until the sweep finishes.
#[tokio::test]
async fn the_listener_accepts_nothing_until_the_startup_sweep_finishes() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-sweep', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 1, 1, 'apr-1');
             insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-sweep', 't1', 'sb-sweep', 1, 1, 1, 'default')",
        )
        .await
        .unwrap();
    client.batch_execute("begin").await.unwrap();
    client
        .query("select 1 from lease where id = 'ls-sweep' for update", &[])
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(castellan_api::http::serve_with(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
        Duration::from_secs(5),
        castellan_api::http::HEADER_READ_TIMEOUT,
        castellan_api::http::MAX_CONNECTIONS,
    ));
    wait_for_claim_blocked(&client).await;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /v1/nope HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let early = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
    assert!(
        early.is_err(),
        "the unknown route was answered while the startup sweep was still blocked"
    );

    client.batch_execute("commit").await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
        .await
        .expect("the unknown route never answered after the sweep")
        .unwrap();
    let text = String::from_utf8_lossy(&rest);
    assert!(text.contains("404"), "{text}");
    server.abort();
}

/// R4(l): a refused gate rolls its key back with its row, so a corrected retry is a new
/// attempt instead of a replay of nothing.
#[tokio::test]
async fn a_refused_gate_spends_no_key() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let client = raw(&url).await;

    let (status, out) = create_with(
        &app,
        &fx.human,
        "k-roll",
        Some("apr-1"),
        Some(7200),
        "default",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(out["error"], "approval_ttl_exceeded");
    assert_eq!(count(&client, "select count(*) from sandbox").await, 0);
    assert_eq!(
        count(
            &client,
            "select count(*) from idempotency where key = 'k-roll'"
        )
        .await,
        0,
        "a refused gate spent its key"
    );
}

/// R7: an approval can be withdrawn. A revoked grant is refused at use, and the record says
/// it was withdrawn; a widen cannot revive it.
#[tokio::test]
async fn a_revoked_approval_is_refused_at_use() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let client = raw(&url).await;

    let (status, out) = send(
        &app,
        request("DELETE", "/v1/approvals/apr-1", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["revoked"], true);

    let (status, out) =
        create_with(&app, &fx.human, "k-rev", Some("apr-1"), Some(30), "default").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(out["error"], "approval_revoked");
    assert_eq!(count(&client, "select count(*) from sandbox").await, 0);

    // Idempotent, and a widen does not clear the withdrawal.
    let (status, out) = send(
        &app,
        request("DELETE", "/v1/approvals/apr-1", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let (status, _) = send(
        &app,
        request(
            "PATCH",
            "/v1/approvals/apr-1",
            Some(&fx.human),
            Some(json!({
                "max_ttl_seconds": 3600,
                "max_concurrent": 1000,
                "max_lifetime": 100000,
                "expires_at": NOT_EXPIRED
            })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, out) = create_with(
        &app,
        &fx.human,
        "k-rev2",
        Some("apr-1"),
        Some(30),
        "default",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(out["error"], "approval_revoked");

    // Cross-tenant is a 404 **and writes nothing**: the probe runs against a grant this test
    // has not revoked yet, and the row is then spent, so an update that slipped through the
    // tenant predicate would show up as a refusal here (N1(e)).
    let (status, _) = send(
        &app,
        request(
            "DELETE",
            "/v1/approvals/apr-debian",
            Some(&fx.other),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let revoked: Option<i64> = client
        .query_one(
            "select revoked_at from approval where id = 'apr-debian'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        revoked.is_none(),
        "another tenant withdrew this tenant's approval"
    );
    let (status, out) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "debian-12",
                "ttl_seconds": 30,
                "approval": "apr-debian"
            })),
            Some("k-other-tenant"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{out}");
}

/// R8: a clock that cannot be read refuses. The gate takes no lease, the guest routes take no
/// action, and the sweep does not treat every lease as live.
#[tokio::test]
async fn a_dead_clock_refuses_instead_of_never_expiring() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let fx = seed(&url).await;
    let dead = Db::open_with_clock(
        &url,
        Arc::new(|| Err(Error::Clock("system clock is before the unix epoch".into()))),
    )
    .await
    .unwrap();
    let fake = Arc::new(FakeAdapter::new());
    let dead_app = router(dead.clone(), fake.clone());
    let client = raw(&url).await;

    let (status, out) = create_with(
        &dead_app,
        &fx.human,
        "k-clock",
        Some("apr-1"),
        Some(30),
        "default",
    )
    .await;
    // A broken clock is not a broken catalog: 503 with its own code, so an operator can tell
    // them apart (N6).
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "dead create: {out}"
    );
    assert_eq!(out["error"], "clock_unavailable");
    assert_eq!(count(&client, "select count(*) from sandbox").await, 0);
    assert_eq!(count(&client, "select count(*) from lease").await, 0);

    // The sweep refuses rather than reading time 0.
    assert!(
        castellan_api::http::sweep_leases(&dead, fake.clone())
            .await
            .is_err(),
        "the sweep ran on a dead clock"
    );

    // And a live sandbox is not usable through a dead clock: the guard fails closed too. The
    // live app shares the one fake, so a snapshot taken here exists in the backend the dead
    // app will ask (a second fake would answer 404 and the probe would prove nothing).
    let (live, _) = app_with(&url, fake.clone()).await;
    let (status, made) = create_with(
        &live,
        &fx.human,
        "k-live",
        Some("apr-1"),
        Some(600),
        "default",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let sandbox = id(&made);
    let (status, out) = exec_ok(&dead_app, &fx.human, &sandbox).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "dead exec: {out}");
    assert_eq!(out["error"], "clock_unavailable");
    assert!(!fake.calls().iter().any(|c| c.starts_with("exec:")));

    // The clock is in `/health`, and a healthy catalog still says so.
    let (status, out) = send(&live, request("GET", "/health", None, None, None)).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(out["status"], "ok");
    let (status, out) = send(&dead_app, request("GET", "/health", None, None, None)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{out}");
    assert_eq!(out["status"], "clock_unavailable");

    // A capture and a branch read the clock inside their own reserve: a dead clock refuses
    // both instead of storing a row whose lease would never expire (N1(j)).
    let (status, out) = snapshot_of(&dead_app, &fx.human, &sandbox, "s", "k-dead-snap").await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "dead snapshot: {out}"
    );
    assert_eq!(out["error"], "clock_unavailable");
    assert_eq!(count(&client, "select count(*) from snapshot").await, 0);
    let (status, snap) = snapshot_of(&live, &fx.human, &sandbox, "s", "k-live-snap").await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    // The branch probe below is about the clock, not a missing row: the generation is
    // committed and visible to the dead catalog before it asks.
    assert_eq!(
        count(
            &client,
            "select count(*) from snapshot where state = 'committed'"
        )
        .await,
        1
    );
    let (status, out) = branch_of(
        &dead_app,
        &fx.human,
        &id(&snap),
        json!({ "approval": "apr-1" }),
        "k-dead-br",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "dead branch: {out}"
    );
    assert_eq!(out["error"], "clock_unavailable");
    assert_eq!(
        count(&client, "select count(*) from sandbox").await,
        1,
        "a dead clock stored a sandbox"
    );
}

/// N1(d): a catalog that cannot be swept at startup is not a catalog to serve from. Without
/// the abort, `serve` answers for ever with expiry switched off and says nothing happened.
#[tokio::test]
async fn serve_refuses_a_dead_clock() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let dead = Db::open_with_clock(
        &url,
        Arc::new(|| Err(Error::Clock("injected dead clock".into()))),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    // A started serve never returns, so the refusal has to arrive inside a bound.
    let started = tokio::time::timeout(
        Duration::from_secs(5),
        castellan_api::http::serve_with(
            listener,
            dead,
            Arc::new(FakeAdapter::new()),
            Duration::from_secs(30),
            castellan_api::http::HEADER_READ_TIMEOUT,
            castellan_api::http::MAX_CONNECTIONS,
        ),
    )
    .await;
    assert!(
        matches!(started, Ok(Err(_))),
        "serve started on a dead clock: {started:?}"
    );
}

/// R9: lease end never destroys a persistent isolate (§3), so the expiry sweep only looks at
/// ephemeral rows.
#[tokio::test]
async fn a_persistent_lease_is_not_swept() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (_app, db) = app_with(&url, fake.clone()).await;
    let _ = seed(&url).await;
    fake.create(&castellan_api::adapter::CreateSpec {
        tenant: "t1".into(),
        sandbox_id: "sb-persist".into(),
        image: "ubuntu-24.04-agent".into(),
        kind: "persistent".into(),
        resource_class: "default".into(),
    })
    .unwrap();
    let client = raw(&url).await;
    // A7 owns the persistent row's park path; the API refuses to create one, so it is written
    // directly here to prove the sweep's `kind` predicate.
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-persist', 't1', 'img-1', 'persistent', 'ready', 'p-human', 1, 1, 'apr-1');
             insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-persist', 't1', 'sb-persist', 1, 1, 1, 'default')",
        )
        .await
        .unwrap();

    let report = castellan_api::http::sweep_leases(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(report.seen, 0, "the sweep selected a persistent sandbox");
    assert!(fake.exists("sb-persist"));
    assert_eq!(stored_status(&client, "sb-persist").await, "ready");
}

/// R9: one control plane per catalog. The lock is a session advisory lock, so a second
/// `serve` refuses instead of failing the first one's in-flight creates.
#[tokio::test]
async fn a_second_control_plane_refuses_the_catalog() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let first = Db::open(&url).await.unwrap();
    assert!(
        first.try_instance_lock().await.unwrap(),
        "the first instance could not take the lock"
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = Db::open(&url).await.unwrap();
    // A refused start returns; a started one never does, so the refusal has to arrive inside
    // a bound instead of being awaited for ever.
    let refused = tokio::time::timeout(
        Duration::from_secs(5),
        castellan_api::http::serve_with(
            listener,
            second,
            Arc::new(FakeAdapter::new()),
            Duration::from_secs(30),
            castellan_api::http::HEADER_READ_TIMEOUT,
            castellan_api::http::MAX_CONNECTIONS,
        ),
    )
    .await;
    assert!(
        matches!(refused, Ok(Err(_))),
        "a second control plane started on one catalog"
    );
}

/// R9: a row the reconcile settles to `stopped` names a guest that may still be booted, so
/// `serve` issues the idempotent `stop` that makes the guest match the row.
#[tokio::test]
async fn a_reconciled_row_has_its_guest_stopped() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let _ = app_with(&url, fake.clone()).await;
    let _ = seed(&url).await;
    fake.create(&castellan_api::adapter::CreateSpec {
        tenant: "t1".into(),
        sandbox_id: "sb-snap".into(),
        image: "ubuntu-24.04-agent".into(),
        kind: "ephemeral".into(),
        resource_class: "default".into(),
    })
    .unwrap();
    assert!(fake.is_running("sb-snap"));
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ('sb-snap', 't1', 'img-1', 'ephemeral', 'snapshotting', 'p-human', 1, 1, 'apr-1');
             insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ('ls-snap', 't1', 'sb-snap', 1, 9999999999999, 1, 'default')",
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(castellan_api::http::serve_with(
        listener,
        db,
        fake.clone(),
        Duration::from_secs(30),
        castellan_api::http::HEADER_READ_TIMEOUT,
        castellan_api::http::MAX_CONNECTIONS,
    ));
    tokio::time::timeout(Duration::from_secs(10), async {
        while fake.is_running("sb-snap") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the reconciled row's guest was left booted");
    assert_eq!(stored_status(&client, "sb-snap").await, "stopped");
    server.abort();
}

/// R10: the approved resource class is on the lease and reaches the adapter, for a create and
/// for a branch. A class the approval did not gate is refused before either.
#[tokio::test]
async fn the_approved_class_is_stored_and_handed_to_the_adapter() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let client = raw(&url).await;

    let (status, made) =
        create_with(&app, &fx.human, "k-gpu", Some("apr-gpu"), Some(30), "gpu").await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let sandbox = id(&made);
    let class: String = client
        .query_one(
            "select resource_class from lease where sandbox_id = $1 and released_at is null",
            &[&sandbox],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(class, "gpu", "the lease does not carry the gated class");

    let (_, snap) = snapshot_of(&app, &fx.human, &sandbox, "s", "k-snap").await;
    // N1(h): the branch's class is the gated one, not the default the fixture happened to
    // use. A branch of a `gpu` create with a `gpu` approval must store and hand over `gpu`.
    let (status, br) = branch_of(
        &app,
        &fx.human,
        &id(&snap),
        json!({ "approval": "apr-gpu", "resource_class": "gpu" }),
        "k-br",
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{br}");
    let branch = id(&br);
    let class: String = client
        .query_one(
            "select resource_class from lease where sandbox_id = $1 and released_at is null",
            &[&branch],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(class, "gpu", "the branch lease does not carry its class");
    assert_eq!(
        fake.classes(),
        vec!["gpu".to_string(), "gpu".to_string()],
        "the adapter did not receive the gated classes"
    );
}

/// R11: a version-1 catalog is refused with a clear error and its stamp left alone — the
/// fail-closed option migration 0001's rules leave — and a version-2 catalog that lost the
/// gate's structural half is refused too.
#[tokio::test]
async fn a_version_one_catalog_is_refused_and_left_alone() {
    let url = fresh_db().await;
    let client = raw(&url).await;
    let v1 = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/0001_catalog.sql"
    ))
    .unwrap();
    client.batch_execute(&v1).await.unwrap();
    match Db::open(&url).await {
        Err(Error::Schema(m)) => {
            assert!(m.contains("version 1"), "{m}");
            assert!(
                m.contains(&format!("this build expects {SCHEMA_VERSION}")),
                "the refusal is not the version refusal: {m}"
            );
        }
        Err(other) => panic!("expected a schema refusal, got {other:?}"),
        Ok(_) => panic!("a version-1 catalog was accepted"),
    }
    let version: i32 = client
        .query_one("select version from castellan_schema", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(version, 1, "the refusal rewrote the stamp");
    let columns: i64 = client
        .query_one(
            "select count(*) from information_schema.columns
             where table_schema = 'public' and table_name = 'sandbox' and column_name = 'approval_id'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(columns, 0, "the refusal migrated the catalog");

    let gapped = fresh_db().await;
    Db::open(&gapped).await.unwrap();
    let client = raw(&gapped).await;
    client
        .batch_execute("alter table sandbox alter column approval_id drop not null")
        .await
        .unwrap();
    match Db::open(&gapped).await {
        Err(Error::Schema(_)) => {}
        Err(other) => panic!("expected a shape refusal, got {other:?}"),
        Ok(_) => panic!("a version-2 catalog without the approval gate was accepted"),
    }
}

/// R12: `approval mint` answers the real contract. The verbs a human needs — mint, widen,
/// revoke — go through the routes instead of sending a body the handler can only refuse.
#[tokio::test]
async fn the_cli_answers_the_approval_contract() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(castellan_api::http::serve(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
    ));
    let base = format!("http://{addr}");
    let argv = |line: &str| -> Vec<String> { line.split_whitespace().map(String::from).collect() };
    let expires = castellan_api::now_ms() + 3_600_000;

    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv(&format!(
            "approval mint ubuntu-24.04-agent --max-ttl 60 --max-concurrent 2 --max-lifetime 3 --expires-at {expires}"
        )),
    )
    .await
    .unwrap();
    assert_eq!(status, 201, "{body}");
    let minted: Value = serde_json::from_str(&body).unwrap();
    let approval = id(&minted);
    assert_eq!(minted["max_ttl_seconds"], 60);

    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv(&format!(
            "approval widen {approval} --max-ttl 120 --max-concurrent 4 --max-lifetime 5 --expires-at {expires}"
        )),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let widened: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(widened["max_ttl_seconds"], 120);

    // The minted grant works end to end, then a revoke stops it.
    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv(&format!(
            "sandbox create ubuntu-24.04-agent --approval {approval} --ttl 30 --key cli-1"
        )),
    )
    .await
    .unwrap();
    assert_eq!(status, 201, "{body}");

    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv(&format!("approval revoke {approval}")),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let (status, body) = castellan_api::cli::run(
        &base,
        &fx.human,
        &argv(&format!(
            "sandbox create ubuntu-24.04-agent --approval {approval} --ttl 30 --key cli-2"
        )),
    )
    .await
    .unwrap();
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("approval_revoked"), "{body}");

    // A missing ceiling is a usage error, not a request the server must refuse.
    match castellan_api::cli::run(&base, &fx.human, &argv("approval mint ubuntu-24.04-agent")).await
    {
        Err(Error::BadRequest("approval flags required")) => {}
        other => panic!("a mint without ceilings must be a usage error: {other:?}"),
    }
}

/// N7: the schema loose ends are facts now. A ceiling must be positive, `widened_by` must name
/// a principal of the same tenant, and a constraint merely *named* `sandbox_approval_fk` is
/// not the gate's key.
#[tokio::test]
async fn the_catalog_carries_the_gate_keys_and_the_ceiling_checks() {
    let url = fresh_db().await;
    let _ = app(&url).await;
    let _ = seed(&url).await;
    let client = raw(&url).await;
    let sqlstate = |e: &tokio_postgres::Error| e.code().cloned();

    // A non-positive ceiling is not a grant: the routes refuse one, and so does the catalog.
    let err = client
        .batch_execute(
            "insert into approval
               (id, tenant_id, issued_by, image_id, resource_class, max_ttl_seconds,
                max_concurrent, max_lifetime, expires_at, created_at)
             values ('apr-zero', 't1', 'p-human', 'img-1', 'default', 3600, 0, 1, 9999999999999, 1)",
        )
        .await
        .unwrap_err();
    assert_eq!(
        sqlstate(&err),
        Some(tokio_postgres::error::SqlState::CHECK_VIOLATION),
        "{err}"
    );

    // `widened_by` is a principal of this tenant or nobody.
    let err = client
        .batch_execute("update approval set widened_by = 'p-other' where id = 'apr-1'")
        .await
        .unwrap_err();
    assert_eq!(
        sqlstate(&err),
        Some(tokio_postgres::error::SqlState::FOREIGN_KEY_VIOLATION),
        "{err}"
    );
    client
        .batch_execute("update approval set widened_by = 'p-human2' where id = 'apr-1'")
        .await
        .unwrap();

    for (key, source, target) in [
        ("sandbox_park_fk", "park_snapshot_id", "snapshot"),
        ("sandbox_resume_fk", "resume_approval_id", "approval"),
    ] {
        let url = fresh_db().await;
        Db::open(&url).await.unwrap();
        raw(&url)
            .await
            .batch_execute(&format!(
                "alter table sandbox drop constraint {key};
                 alter table sandbox add constraint {key}
                   foreign key ({source}) references {target} (id)"
            ))
            .await
            .unwrap();
        assert!(matches!(Db::open(&url).await, Err(Error::Schema(_))));
    }

    // A v2 catalog whose `sandbox_approval_fk` names the right tables but the wrong columns
    // is not this build's gate, so the shape check refuses it (it used to accept the name).
    let gapped = fresh_db().await;
    Db::open(&gapped).await.unwrap();
    let other = raw(&gapped).await;
    other
        .batch_execute(
            "alter table sandbox drop constraint sandbox_approval_fk;
             alter table sandbox add constraint sandbox_approval_fk
               foreign key (approval_id) references approval (id)",
        )
        .await
        .unwrap();
    match Db::open(&gapped).await {
        Err(Error::Schema(m)) => assert!(m.contains("sandbox_approval_fk"), "{m}"),
        Err(other) => panic!("expected a shape refusal, got {other:?}"),
        Ok(_) => panic!("a key named like the gate's passed the shape check"),
    }
}

/// N7: a resource class is a name, validated at mint, create and branch. It reached the
/// adapter as free text from a 32 KiB body before this.
#[tokio::test]
async fn a_resource_class_is_validated_at_mint_create_and_branch() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let expires = castellan_api::now_ms() + 3_600_000;
    let long = "x".repeat(129);
    let mut bad: Vec<&str> = vec!["", "two words", "line\nbreak"];
    bad.push(&long);

    for class in bad {
        let (status, out) = send(
            &app,
            request(
                "POST",
                "/v1/approvals",
                Some(&fx.human),
                Some(json!({
                    "image": "ubuntu-24.04-agent",
                    "resource_class": class,
                    "max_ttl_seconds": 60,
                    "max_concurrent": 1,
                    "max_lifetime": 1,
                    "expires_at": expires
                })),
                None,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "mint {class:?}: {out}");
        assert_eq!(out["error"], "invalid_resource_class", "{class:?}");

        let (status, out) = create_with(
            &app,
            &fx.human,
            "k-bad-class",
            Some("apr-1"),
            Some(30),
            class,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "create {class:?}: {out}");
        assert_eq!(out["error"], "invalid_resource_class", "{class:?}");
    }

    let (_, created) = create(&app, &fx.human, "k-1").await;
    let (_, snap) = snapshot_of(&app, &fx.human, &id(&created), "s", "k-snap").await;
    let (status, out) = branch_of(
        &app,
        &fx.human,
        &id(&snap),
        json!({ "approval": "apr-1", "resource_class": "gpu gpu" }),
        "k-br-bad",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "branch: {out}");
    assert_eq!(out["error"], "invalid_resource_class");
}

/// m7: the shipped listener uses the shipped limits. The unit checks drive `serve_http` with
/// their own small values, which witnesses the mechanism but not the wiring; this one goes
/// through `serve`, the entry `main` uses, so a `serve` that passed an hour and no cap fails it
/// (red cases `serve-with-cap-unbounded` and `serve-with-timeout-unbounded`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shipped_listener_uses_the_m7_limits() {
    use std::time::Instant;
    use tokio::io::AsyncReadExt;

    let url = fresh_db().await;
    // The schema exists only after a `Db::open`; seed into it, not into an empty database.
    let db = Db::open(&url).await.unwrap();
    seed(&url).await;
    let listener = castellan_api::http::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(castellan_api::http::serve(
        listener,
        db,
        Arc::new(FakeAdapter::new()),
    ));
    // `serve` reconciles and sweeps before it accepts; wait for the first accepted connection.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "serve never listened");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The readiness probe closed itself; give the loop a moment to free its permit.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Hold every permit with a socket that never sends a request.
    let mut held = Vec::new();
    for _ in 0..castellan_api::http::MAX_CONNECTIONS {
        held.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let created = Instant::now();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // One past the cap is closed at once instead of queued: the loop never waits for a slot.
    let mut extra = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "a connection past MAX_CONNECTIONS was served: {read:?}"
    );

    // And the header deadline in force is the shipped one: a socket that says nothing is closed
    // about ten seconds after it was accepted, not left to the test's patience.
    let read = tokio::time::timeout(Duration::from_secs(20), held[0].read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "a silent socket was kept past the header deadline: {read:?}"
    );
    assert!(
        created.elapsed() >= Duration::from_secs(8),
        "the header deadline is {:?}, not the shipped 10 s",
        created.elapsed()
    );
    server.abort();
}

// ---------------------------------------------------------------------------------------
// Slice A2: human-only image publication grant (schema v3, BUILD-MAP Publication grant N3)
// ---------------------------------------------------------------------------------------

/// Schema v3 refuses a v2 catalog without migrating or rewriting its stamp, and enforces
/// the structural check constraint preventing any snapshot-published image without an approval.
#[tokio::test]
async fn schema_v3_refuses_v2_and_enforces_publication_constraint() {
    let url = fresh_db().await;
    let client = raw(&url).await;
    let v1 = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/0001_catalog.sql"
    ))
    .unwrap();
    let v2 = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/0002_approvals_leases.sql"
    ))
    .unwrap();
    client.batch_execute(&format!("{v1}\n{v2}")).await.unwrap();
    match Db::open(&url).await {
        Err(Error::Schema(m)) => {
            assert!(m.contains("version 2"), "{m}");
            assert!(
                m.contains(&format!("this build expects {SCHEMA_VERSION}")),
                "{m}"
            );
        }
        Err(other) => panic!("expected schema v2 refusal, got {other:?}"),
        Ok(_) => panic!("a version-2 catalog was accepted by schema v3"),
    }
    let version: i32 = client
        .query_one("select version from castellan_schema", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(version, 2, "the refusal rewrote the v2 stamp");

    // Structural check constraint on v3: no snapshot-published image may lack an approval id.
    let v3_url = fresh_db().await;
    let (app, _) = app(&v3_url).await;
    let fx = seed(&v3_url).await;
    let (_, created) = create(&app, &fx.human, "k-c1").await;
    let (_, snap) = snapshot_of(&app, &fx.human, &id(&created), "s1", "k-s1").await;
    let snap_id = id(&snap);
    let c3 = raw(&v3_url).await;
    let err = c3
        .execute(
            "insert into image (id, tenant_id, name, created_at, source_snapshot_id)
             values ('img-ungated', 't1', 'sneaky-img', 1, $1)",
            &[&snap_id],
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code().cloned(),
        Some(tokio_postgres::error::SqlState::CHECK_VIOLATION),
        "{err}"
    );
}

/// BUILD-MAP Publication grant (A4b review 2 N3): publishing an image requires a recorded
/// human approval with retained-secrets acknowledgment; agent mint/revoke/delete is refused;
/// missing, unknown, cross-tenant, revoked, expired, wrong-snapshot, wrong-name, and already
/// consumed approvals are all refused; idempotent replay works; concurrent publish consumes
/// the grant exactly once; deleting an in-use image is refused while deleting an unused image
/// unpins cleanly.
#[tokio::test]
async fn image_publication_requires_human_approval_and_is_single_use() {
    let url = fresh_db().await;
    let (app, db) = app(&url).await;
    let fx = seed(&url).await;

    let (st, created) = create(&app, &fx.human, "k-create").await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let (st, snap) = snapshot_of(&app, &fx.human, &id(&created), "golden", "k-snap").await;
    assert_eq!(st, StatusCode::CREATED, "{snap}");
    let snap_id = id(&snap);

    let expires = castellan_api::now_ms() + 3_600_000;

    // 1. Agent cannot mint a publication approval.
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.agent),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-custom",
                "secrets_warning_acknowledged": true,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "agent_cannot_approve");

    // 2. Human without retained-secrets warning acknowledgment is refused.
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-custom",
                "secrets_warning_acknowledged": false,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "secrets_warning_required");

    // 3. Publish without approval is refused.
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-custom",
            })),
            Some("k-pub-no-apr"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "publication_approval_required");

    // 4. Cross-tenant human cannot mint approval for tenant-1's snapshot (404).
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.other),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-custom",
                "secrets_warning_acknowledged": true,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // 5. Human mints a grant, then revokes it -> publish with revoked grant is refused.
    let (st, rev_grant) = send(
        &app,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-revoked",
                "secrets_warning_acknowledged": true,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{rev_grant}");
    let rev_id = id(&rev_grant);

    // Agent cannot revoke it.
    let (st, body) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/approvals/publications/{rev_id}"),
            Some(&fx.agent),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    let (st, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/approvals/publications/{rev_id}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-revoked",
                "approval": rev_id,
            })),
            Some("k-pub-revoked"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "publication_approval_revoked");

    // 6. Human mints a real grant -> wrong image name & wrong snapshot refused.
    let (st, grant) = send(
        &app,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-custom",
                "secrets_warning_acknowledged": true,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{grant}");
    let grant_id = id(&grant);

    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "wrong-name",
                "approval": grant_id,
            })),
            Some("k-pub-wrong-name"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "publication_approval_wrong_image_name");

    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": "sn-nonexistent",
                "name": "ubuntu-24.04-custom",
                "approval": grant_id,
            })),
            Some("k-pub-wrong-snap"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "publication_approval_wrong_snapshot");

    // 7. Happy publish + idempotent replay + second publish with fresh key refused (consumed).
    let (st, published) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-custom",
                "approval": grant_id,
            })),
            Some("k-pub-ok"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{published}");
    let pub_img_id = id(&published);
    assert_eq!(published["name"], "ubuntu-24.04-custom");
    assert_eq!(published["source_snapshot_id"], snap_id);
    assert_eq!(published["publication_approval_id"], grant_id);

    // Replay with the same idempotency key returns 200 with the same image even though consumed.
    let (st, replayed) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-custom",
                "approval": grant_id,
            })),
            Some("k-pub-ok"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replayed}");
    assert_eq!(id(&replayed), pub_img_id);

    // Fresh key attempting to reuse the consumed grant is refused 409.
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-custom",
                "approval": grant_id,
            })),
            Some("k-pub-reuse"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "publication_approval_consumed");

    // 8. List images is tenant-scoped; agent cannot delete image; human can delete unreferenced
    // image (unpinning snapshot), and in-use image deletion is refused.
    let (st, list) = send(
        &app,
        request("GET", "/v1/images", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == pub_img_id)
    );
    let (st, other_list) = send(
        &app,
        request("GET", "/v1/images", Some(&fx.other), None, None),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{other_list}");
    assert!(
        !other_list
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == pub_img_id)
    );

    // Agent cannot delete an image.
    let (st, body) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/images/{pub_img_id}"),
            Some(&fx.agent),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Seed image is in use by sandbox + approval -> delete refused 409 image_in_use.
    let (st, body) = send(
        &app,
        request("DELETE", "/v1/images/img-1", Some(&fx.human), None, None),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "image_in_use");

    // Unreferenced published image deletes cleanly.
    let (st, body) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/images/{pub_img_id}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(db.image("t1", &pub_img_id).await.unwrap().is_none());

    // 9. Expired publication approval is refused.
    let clock_ms = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(castellan_api::now_ms()));
    let clk = clock_ms.clone();
    let db2 = Db::open_with_clock(
        &url,
        Arc::new(move || Ok(clk.load(std::sync::atomic::Ordering::SeqCst))),
    )
    .await
    .unwrap();
    let app2 = castellan_api::http::router(db2, Arc::new(FakeAdapter::new()));
    let exp = clock_ms.load(std::sync::atomic::Ordering::SeqCst) + 5_000;
    let (st, exp_grant) = send(
        &app2,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-exp",
                "secrets_warning_acknowledged": true,
                "expires_at": exp,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{exp_grant}");
    let exp_id = id(&exp_grant);
    clock_ms.fetch_add(10_000, std::sync::atomic::Ordering::SeqCst);
    let (st, body) = send(
        &app2,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-exp",
                "approval": exp_id,
            })),
            Some("k-pub-exp"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "publication_approval_expired");

    // 10. Cross-tenant publish, revoke, and delete are all refused; agent-issued DB row is
    // refused with `publication_approval_not_human`.
    let (st, xt_grant) = send(
        &app,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-xt",
                "secrets_warning_acknowledged": true,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{xt_grant}");
    let xt_id = id(&xt_grant);

    // Other tenant cannot revoke or use tenant-1's publication grant.
    let (st, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/approvals/publications/{xt_id}"),
            Some(&fx.other),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.other),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-xt",
                "approval": xt_id,
            })),
            Some("k-pub-xt"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "publication_approval_invalid");

    // Other tenant cannot delete tenant-1's image.
    let (st, _) = send(
        &app,
        request("DELETE", "/v1/images/img-1", Some(&fx.other), None, None),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Hand-inserted agent-issued publication approval row is refused at publish time.
    let raw_c = raw(&url).await;
    raw_c
        .execute(
            "insert into publication_approval
               (id, tenant_id, issued_by, snapshot_id, image_name,
                secrets_warning_acknowledged, expires_at, created_at)
             values ('pub-agent-row', 't1', 'p-agent', $1, 'ubuntu-24.04-agent-row', true, $2, 1)",
            &[&snap_id, &expires],
        )
        .await
        .unwrap();
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-agent-row",
                "approval": "pub-agent-row",
            })),
            Some("k-pub-agent-row"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "publication_approval_not_human");

    // 11. Two concurrent publish requests over TWO independent Postgres connections racing on
    // one grant contend on `for update of pa` and consume the grant exactly once (m10).
    let (st, race_grant) = send(
        &app,
        request(
            "POST",
            "/v1/approvals/publications",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "image_name": "ubuntu-24.04-race",
                "secrets_warning_acknowledged": true,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{race_grant}");
    let race_id = id(&race_grant);
    let app_conn_a =
        castellan_api::http::router(Db::open(&url).await.unwrap(), Arc::new(FakeAdapter::new()));
    let app_conn_b =
        castellan_api::http::router(Db::open(&url).await.unwrap(), Arc::new(FakeAdapter::new()));
    let r1 = send(
        &app_conn_a,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-race",
                "approval": race_id,
            })),
            Some("k-pub-race-1"),
        ),
    );
    let r2 = send(
        &app_conn_b,
        request(
            "POST",
            "/v1/images/publish",
            Some(&fx.human),
            Some(json!({
                "snapshot_id": snap_id,
                "name": "ubuntu-24.04-race",
                "approval": race_id,
            })),
            Some("k-pub-race-2"),
        ),
    );
    let ((s1, b1), (s2, b2)) = tokio::join!(r1, r2);
    let mut statuses = [s1, s2];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "race results: ({s1}, {b1}) vs ({s2}, {b2})"
    );
}

// ---------------------------------------------------------------------------------------
// Slice A3: snapshot consistency level (P7b, schema v4) and interim-catalog migration (M11)
// ---------------------------------------------------------------------------------------

/// BUILD-MAP P7b: schema v4 refuses v3 without migrating or rewriting its stamp, enforces
/// `snapshot_consistency_check`, and records adapter-reported `stopped` vs `crash` consistency
/// without allowing a non-quiesced capture to be upgraded.
#[tokio::test]
async fn schema_v4_refuses_v3_and_records_snapshot_consistency_levels() {
    let url = fresh_db().await;
    let client = raw(&url).await;
    let v1 = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/0001_catalog.sql"
    ))
    .unwrap();
    let v2 = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/0002_approvals_leases.sql"
    ))
    .unwrap();
    let v3 = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/migrations/0003_image_publication.sql"
    ))
    .unwrap();
    client
        .batch_execute(&format!("{v1}\n{v2}\n{v3}"))
        .await
        .unwrap();
    match Db::open(&url).await {
        Err(Error::Schema(m)) => {
            assert!(m.contains("version 3"), "{m}");
            assert!(m.contains(&format!("this build expects {SCHEMA_VERSION}")));
        }
        Err(other) => panic!("expected schema v3 refusal, got {other:?}"),
        Ok(_) => panic!("a version-3 catalog was accepted by schema v4"),
    }
    let version: i32 = client
        .query_one("select version from castellan_schema", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(version, 3, "refusal rewrote the v3 stamp");

    let v4 = include_str!("../migrations/0004_snapshot_consistency.sql");
    client.batch_execute(v4).await.unwrap();
    assert!(matches!(Db::open(&url).await, Err(Error::Schema(_))));
    let stamp = "select version::bigint from castellan_schema";
    assert_eq!(count(&client, stamp).await, 4);

    // Normal v1 capture records `stopped`.
    let ok_url = fresh_db().await;
    let (app_stopped, _) = app(&ok_url).await;
    let fx = seed(&ok_url).await;
    let (_, created) = create(&app_stopped, &fx.human, "k-c1").await;
    let (st, snap_stopped) =
        snapshot_of(&app_stopped, &fx.human, &id(&created), "s-stop", "k-s1").await;
    assert_eq!(st, StatusCode::CREATED, "{snap_stopped}");
    assert_eq!(snap_stopped["consistency"], "stopped");

    // Non-quiesced fallback capture reports `crash` and is stored verbatim as `crash`.
    let crash_url = fresh_db().await;
    let fake_crash = Arc::new(FakeAdapter::new().crashing_capture());
    let (app_crash, _) = app_with(&crash_url, fake_crash).await;
    let fx2 = seed(&crash_url).await;
    let (_, created2) = create(&app_crash, &fx2.human, "k-c2").await;
    let (st, snap_crash) =
        snapshot_of(&app_crash, &fx2.human, &id(&created2), "s-crash", "k-s2").await;
    assert_eq!(st, StatusCode::CREATED, "{snap_crash}");
    assert_eq!(snap_crash["consistency"], "crash");

    // Structural CHECK constraint refuses unknown consistency values.
    let raw_c = raw(&ok_url).await;
    let err = raw_c
        .execute(
            "insert into snapshot
               (id, tenant_id, sandbox_id, name, state, consistency, created_by, created_at)
             values ('sn-bad-lvl', 't1', $1, 'bad', 'committed', 'magic-quiesced', 'p-human', 1)",
            &[&id(&created)],
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code().cloned(),
        Some(tokio_postgres::error::SqlState::CHECK_VIOLATION),
        "{err}"
    );
}

/// BUILD-MAP M11: migration runs from a populated v2 interim file catalog into Postgres,
/// passes A4a/A4b tenant scoping, image/sandbox create, and snapshot branch checks, and any
/// failed migration (empty, unresolved orphans, corrupt JSON, duplicate tenant) rolls back
/// Postgres cleanly while leaving the interim file byte-for-byte intact.
#[tokio::test]
async fn m11_interim_catalog_migration_populated_and_failed_preserves_file() {
    use sha2::{Digest, Sha256};

    let sha = |p: &std::path::Path| -> String {
        let bytes = std::fs::read(p).unwrap();
        let digest = Sha256::digest(&bytes);
        digest.iter().map(|b| format!("{b:02x}")).collect()
    };

    let dir = std::env::temp_dir().join(format!("castellan-m11-{}", castellan_api::random_hex(6)));
    std::fs::create_dir_all(&dir).unwrap();

    // Build a realistic populated v2 interim catalog JSON matching crates/castellan-image.
    let populated = json!({
        "version": 2,
        "tenant_id": "tn-interim-a",
        "generations": {
            "gen-img-1": {
                "id": "gen-img-1",
                "consistency": "stopped",
                "root": { "snapshot_id": "a".repeat(64), "sha256": "b".repeat(64), "size": 2097152 },
                "platform": { "snapshot_id": "c".repeat(64), "sha256": "d".repeat(64), "size": 262144 },
                "created_at_ms": 1_700_000_000_000i64
            },
            "gen-snap-1": {
                "id": "gen-snap-1",
                "consistency": "stopped",
                "root": { "snapshot_id": "1".repeat(64), "sha256": "2".repeat(64), "size": 2097152 },
                "platform": { "snapshot_id": "3".repeat(64), "sha256": "4".repeat(64), "size": 262144 },
                "created_at_ms": 1_700_000_000_100i64
            },
            "gen-snap-2": {
                "id": "gen-snap-2",
                "consistency": "crash",
                "root": { "snapshot_id": "5".repeat(64), "sha256": "6".repeat(64), "size": 2097152 },
                "platform": { "snapshot_id": "7".repeat(64), "sha256": "8".repeat(64), "size": 262144 },
                "created_at_ms": 1_700_000_000_200i64
            }
        },
        "images": {
            "ubuntu-24.04-agent": {
                "name": "ubuntu-24.04-agent",
                "generation_id": "gen-img-1",
                "base_squashfs_sha256": "e".repeat(64),
                "kernel_sha256": "f".repeat(64),
                "operator_confirmation": "op-m11-confirm",
                "published_by": "pr-local-op",
                "published_at_ms": 1_700_000_000_000i64,
                "secrets_warning_acknowledged": true
            }
        },
        "snapshots": {
            "sn-mig-stopped": {
                "id": "sn-mig-stopped",
                "isolate_id": "iso-mig-1",
                "name": "checkpoint-1",
                "generation_id": "gen-snap-1",
                "parent_image_name": "ubuntu-24.04-agent",
                "consistency": "stopped",
                "created_by": "pr-local-op",
                "created_at_ms": 1_700_000_000_100i64
            },
            "sn-mig-crash": {
                "id": "sn-mig-crash",
                "isolate_id": "iso-mig-1",
                "name": "checkpoint-crash",
                "generation_id": "gen-snap-2",
                "parent_image_name": "ubuntu-24.04-agent",
                "consistency": "crash",
                "created_by": "pr-local-op",
                "created_at_ms": 1_700_000_000_200i64
            }
        },
        "branches": {
            "br-mig-1": {
                "id": "br-mig-1",
                "source_snapshot_id": "sn-mig-stopped",
                "isolate_id": "iso-mig-2",
                "machine_id_sha256": "9".repeat(64),
                "agent_id_sha256": "0".repeat(64),
                "mac": "02:aa:bb:cc:dd:ee",
                "created_at_ms": 1_700_000_000_300i64
            }
        },
        "orphans": []
    });

    // 1. Failed migrations: empty, unresolved orphans, corrupt JSON — interim files untouched.
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;

    let empty_path = dir.join("empty.json");
    std::fs::write(
        &empty_path,
        serde_json::to_vec(&json!({
            "version": 2,
            "tenant_id": "tn-empty",
            "generations": {},
            "images": {},
            "snapshots": {},
            "branches": {},
            "orphans": []
        }))
        .unwrap(),
    )
    .unwrap();
    let empty_sha_before = sha(&empty_path);
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &empty_path, "empty-co", "op").await,
        Err(Error::BadRequest("interim_catalog_empty"))
    ));
    assert_eq!(sha(&empty_path), empty_sha_before);

    let orphan_path = dir.join("orphan.json");
    let mut with_orphan = populated.clone();
    with_orphan["orphans"] = json!([{
        "snapshot_id": "a".repeat(64),
        "reason": "unreconciled",
        "recorded_at_ms": 1_700_000_000_000i64
    }]);
    std::fs::write(&orphan_path, serde_json::to_vec(&with_orphan).unwrap()).unwrap();
    let orphan_sha_before = sha(&orphan_path);
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &orphan_path, "orphan-co", "op").await,
        Err(Error::Conflict("interim_catalog_has_orphans"))
    ));
    assert_eq!(sha(&orphan_path), orphan_sha_before);

    let corrupt_path = dir.join("corrupt.json");
    std::fs::write(&corrupt_path, b"{not valid json").unwrap();
    let corrupt_sha_before = sha(&corrupt_path);
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &corrupt_path, "corrupt-co", "op")
            .await,
        Err(Error::BadRequest("interim_catalog_invalid"))
    ));
    assert_eq!(sha(&corrupt_path), corrupt_sha_before);

    // 1b. Negative controls across every `validate_interim` branch: v1 version, bad SHA-256,
    //     bad MAC (multicast), dangling branch source_snapshot_id, conflicting isolate parent.
    let mut bad_v1 = populated.clone();
    bad_v1["version"] = json!(1);
    let bad_v1_path = dir.join("bad-v1.json");
    std::fs::write(&bad_v1_path, serde_json::to_vec(&bad_v1).unwrap()).unwrap();
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &bad_v1_path, "v1-co", "op").await,
        Err(Error::BadRequest("interim_catalog_version_unsupported"))
    ));

    let mut bad_sha = populated.clone();
    bad_sha["images"]["ubuntu-24.04-agent"]["kernel_sha256"] = json!("not-a-sha256");
    let bad_sha_path = dir.join("bad-sha.json");
    std::fs::write(&bad_sha_path, serde_json::to_vec(&bad_sha).unwrap()).unwrap();
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &bad_sha_path, "sha-co", "op").await,
        Err(Error::BadRequest("interim_catalog_invalid"))
    ));

    let mut bad_mac = populated.clone();
    bad_mac["branches"]["br-mig-1"]["mac"] = json!("01:aa:bb:cc:dd:ee"); // multicast bit set
    let bad_mac_path = dir.join("bad-mac.json");
    std::fs::write(&bad_mac_path, serde_json::to_vec(&bad_mac).unwrap()).unwrap();
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &bad_mac_path, "mac-co", "op").await,
        Err(Error::BadRequest("interim_catalog_invalid"))
    ));

    let mut bad_ref = populated.clone();
    bad_ref["branches"]["br-mig-1"]["source_snapshot_id"] = json!("sn-does-not-exist");
    let bad_ref_path = dir.join("bad-ref.json");
    std::fs::write(&bad_ref_path, serde_json::to_vec(&bad_ref).unwrap()).unwrap();
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &bad_ref_path, "ref-co", "op").await,
        Err(Error::BadRequest("interim_catalog_invalid"))
    ));

    let mut bad_parent = populated.clone();
    bad_parent["images"]["other-img"] = populated["images"]["ubuntu-24.04-agent"].clone();
    bad_parent["images"]["other-img"]["name"] = json!("other-img");
    bad_parent["snapshots"]["sn-mig-crash"]["parent_image_name"] = json!("other-img");
    let bad_parent_path = dir.join("bad-parent.json");
    std::fs::write(&bad_parent_path, serde_json::to_vec(&bad_parent).unwrap()).unwrap();
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(&db, &bad_parent_path, "par-co", "op")
            .await,
        Err(Error::BadRequest("interim_catalog_invalid"))
    ));

    // Zero tenants created by the failed migrations.
    let raw_c = raw(&url).await;
    assert_eq!(count(&raw_c, "select count(*) from tenant").await, 0);

    // 2. Populated migration succeeds and leaves interim file byte-for-byte intact.
    let pop_path = dir.join("populated.json");
    std::fs::write(&pop_path, serde_json::to_vec_pretty(&populated).unwrap()).unwrap();
    let pop_sha_before = sha(&pop_path);

    let report = castellan_api::migrate::migrate_interim_catalog(
        &db,
        &pop_path,
        "migrated-tenant",
        "mig-human",
    )
    .await
    .unwrap();
    assert_eq!(report.tenant_id, "tn-interim-a");
    assert_eq!(report.images_migrated, 1);
    assert_eq!(report.snapshots_migrated, 2);
    assert_eq!(report.members_migrated, 4);
    assert_eq!(report.branches_migrated, 1);
    assert_eq!(
        sha(&pop_path),
        pop_sha_before,
        "migration modified the interim file"
    );

    // 2b. Verify zero dropped custody metadata (M2): image_provenance, snapshot_member (4 rows),
    //     branch (br-mig-1), and original snapshot creator principal name ('pr-local-op').
    let prov = raw_c
        .query_one(
            "select generation_id, root_repo_snapshot_id, root_sha256, root_size_bytes,
                    platform_repo_snapshot_id, platform_sha256, platform_size_bytes,
                    base_squashfs_sha256, kernel_sha256, operator_confirmation,
                    published_by_name, secrets_warning_acknowledged
             from image_provenance where tenant_id = 'tn-interim-a'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(prov.get::<_, String>(0), "gen-img-1");
    assert_eq!(prov.get::<_, String>(1), "a".repeat(64));
    assert_eq!(prov.get::<_, String>(2), "b".repeat(64));
    assert_eq!(prov.get::<_, i64>(3), 2_097_152);
    assert_eq!(prov.get::<_, String>(4), "c".repeat(64));
    assert_eq!(prov.get::<_, String>(5), "d".repeat(64));
    assert_eq!(prov.get::<_, i64>(6), 262_144);
    assert_eq!(prov.get::<_, String>(7), "e".repeat(64));
    assert_eq!(prov.get::<_, String>(8), "f".repeat(64));
    assert_eq!(prov.get::<_, String>(9), "op-m11-confirm");
    assert_eq!(prov.get::<_, String>(10), "pr-local-op");
    assert!(prov.get::<_, bool>(11));

    assert_eq!(
        count(
            &raw_c,
            "select count(*) from snapshot_member where tenant_id = 'tn-interim-a'"
        )
        .await,
        4
    );
    let root_m = raw_c
        .query_one(
            "select repo_snapshot_id, sha256, size_bytes from snapshot_member
             where tenant_id = 'tn-interim-a' and snapshot_id = 'sn-mig-stopped' and member_kind = 'root'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(root_m.get::<_, String>(0), "1".repeat(64));
    assert_eq!(root_m.get::<_, String>(1), "2".repeat(64));
    assert_eq!(root_m.get::<_, i64>(2), 2_097_152);

    let br_row = raw_c
        .query_one(
            "select snapshot_id, sandbox_id from branch
             where tenant_id = 'tn-interim-a' and id = 'br-mig-1'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(br_row.get::<_, String>(0), "sn-mig-stopped");
    assert_eq!(br_row.get::<_, String>(1), "iso-mig-2");

    let creator_name: String = raw_c
        .query_one(
            "select p.name from snapshot s join principal p
               on p.tenant_id = s.tenant_id and p.id = s.created_by
             where s.tenant_id = 'tn-interim-a' and s.id = 'sn-mig-stopped'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(creator_name, "pr-local-op");

    // 2c. True mid-transaction Postgres failure & rollback proof (M3):
    //     A brand-new tenant with a valid populated interim catalog whose snapshot id collides
    //     with the already-committed global PK `sn-mig-stopped` executes tenant/principal/token/
    //     image/image_provenance/approval/sandbox inserts FIRST, then fails on `insert into
    //     snapshot`. Postgres MUST roll back every earlier insert and leave the file intact.
    let mut colliding = populated.clone();
    colliding["tenant_id"] = json!("tn-midtx-fail");
    colliding["snapshots"]["sn-mig-stopped"]["isolate_id"] = json!("iso-midtx-1");
    colliding["snapshots"]["sn-mig-crash"]["isolate_id"] = json!("iso-midtx-1");
    colliding["branches"]["br-mig-1"]["isolate_id"] = json!("iso-midtx-2");
    let collide_path = dir.join("colliding-midtx.json");
    std::fs::write(
        &collide_path,
        serde_json::to_vec_pretty(&colliding).unwrap(),
    )
    .unwrap();
    let collide_sha_before = sha(&collide_path);

    let midtx_err = castellan_api::migrate::migrate_interim_catalog(
        &db,
        &collide_path,
        "midtx-fail-tenant",
        "midtx-human",
    )
    .await
    .unwrap_err();
    assert!(
        matches!(midtx_err, Error::Db(_)),
        "expected DB constraint failure mid-transaction, got {midtx_err:?}"
    );
    assert_eq!(
        sha(&collide_path),
        collide_sha_before,
        "mid-tx failed migration modified the interim file"
    );
    assert_eq!(
        count(
            &raw_c,
            "select count(*) from tenant where id = 'tn-midtx-fail'"
        )
        .await,
        0,
        "mid-tx rollback leaked tenant row"
    );
    assert_eq!(
        count(
            &raw_c,
            "select count(*) from principal where tenant_id = 'tn-midtx-fail'"
        )
        .await,
        0,
        "mid-tx rollback leaked principal rows"
    );
    assert_eq!(
        count(
            &raw_c,
            "select count(*) from image where tenant_id = 'tn-midtx-fail'"
        )
        .await,
        0,
        "mid-tx rollback leaked image rows"
    );
    assert_eq!(
        count(
            &raw_c,
            "select count(*) from image_provenance where tenant_id = 'tn-midtx-fail'"
        )
        .await,
        0,
        "mid-tx rollback leaked image_provenance rows"
    );
    assert_eq!(
        count(
            &raw_c,
            "select count(*) from sandbox where tenant_id = 'tn-midtx-fail'"
        )
        .await,
        0,
        "mid-tx rollback leaked sandbox rows"
    );

    // 2d. Holding the interim `<path>.lock` sidecar lock refuses concurrent migration.
    {
        let lock_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("populated.json.lock"))
            .unwrap();
        lock_file.try_lock().unwrap();
        assert!(matches!(
            castellan_api::migrate::migrate_interim_catalog(
                &db,
                &pop_path,
                "locked-tenant",
                "locked-human",
            )
            .await,
            Err(Error::Conflict("interim_catalog_locked"))
        ));
    }

    // 3. Re-running migration into the same tenant fails cleanly (Conflict) without touching
    //    either Postgres or the interim file.
    assert!(matches!(
        castellan_api::migrate::migrate_interim_catalog(
            &db,
            &pop_path,
            "migrated-tenant",
            "mig-human"
        )
        .await,
        Err(Error::Conflict("tenant_already_exists"))
    ));
    assert_eq!(sha(&pop_path), pop_sha_before);

    // 4. Verify migrated rows pass A4a/A4b tenant scoping, consistency checks, sandbox create,
    //    and snapshot branching.
    let s1 = db
        .snapshot("tn-interim-a", "sn-mig-stopped")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s1.consistency, castellan_api::Consistency::Stopped);
    let s2 = db
        .snapshot("tn-interim-a", "sn-mig-crash")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s2.consistency, castellan_api::Consistency::Crash);

    // Migrated human token sees the migrated image; a second tenant cannot.
    let (_, _, _, other_token) = db.bootstrap("other-co", "other-human").await.unwrap();
    let (st, imgs) = send(
        &app,
        request(
            "GET",
            "/v1/images",
            Some(&report.operator_token),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{imgs}");
    assert_eq!(imgs.as_array().unwrap().len(), 1);
    assert_eq!(imgs[0]["name"], "ubuntu-24.04-agent");

    let (st, other_imgs) = send(
        &app,
        request("GET", "/v1/images", Some(&other_token), None, None),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{other_imgs}");
    assert!(other_imgs.as_array().unwrap().is_empty());

    // The historical migration approval row is revoked and cannot fund a live create.
    let mig_apr: String = raw_c
        .query_one(
            "select id from approval where tenant_id = 'tn-interim-a'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let (st, body) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&report.operator_token),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": mig_apr,
            })),
            Some("k-mig-revoked-apr"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "approval_revoked");

    // Mint a real human approval on the migrated image -> create sandbox AND branch migrated snap.
    let expires = castellan_api::now_ms() + 3_600_000;
    let (st, live_apr) = send(
        &app,
        request(
            "POST",
            "/v1/approvals",
            Some(&report.operator_token),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "resource_class": "default",
                "max_ttl_seconds": 300,
                "max_concurrent": 3,
                "max_lifetime": 5,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{live_apr}");
    let live_apr_id = id(&live_apr);

    let (st, sb) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&report.operator_token),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": live_apr_id,
            })),
            Some("k-mig-create"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb}");

    // Seed fake backend with the migrated snapshot bytes so branch succeeds end-to-end.
    fake.seed_snapshot("sn-mig-stopped", std::collections::BTreeMap::new());
    let (st, br) = send(
        &app,
        request(
            "POST",
            "/v1/snapshots/sn-mig-stopped/branches",
            Some(&report.operator_token),
            Some(json!({
                "approval": live_apr_id,
            })),
            Some("k-mig-branch"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{br}");

    // Cross-tenant branch on the migrated snapshot is refused 404.
    let (st, _) = send(
        &app,
        request(
            "POST",
            "/v1/snapshots/sn-mig-stopped/branches",
            Some(&other_token),
            Some(json!({ "approval": live_apr_id })),
            Some("k-mig-xt-branch"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let _ = std::fs::remove_dir_all(&dir);
}

/// Slice A7 offline: persistent isolate park -> drop local -> resume restores files byte-identical,
/// starts fresh (`ready`, background process cleared), re-checks `max_concurrent` WITHOUT
/// consuming `max_lifetime`, and refuses resume on revoked/expired approval until a new human
/// approval is supplied (concept §3, §7.1, §8 row A7, ADR 0013).
#[tokio::test]
async fn a7_persistent_park_resume_byte_identical_rechecks_concurrent_without_consuming_lifetime() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _db) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;

    // Mint approval with max_concurrent = 1, max_lifetime = 1: a create consumes the sole
    // lifetime slot, proving resume MUST NOT consume max_lifetime!
    let expires = castellan_api::now_ms() + 3_600_000;
    let (st, apr1) = send(
        &app,
        request(
            "POST",
            "/v1/approvals",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "resource_class": "default",
                "max_ttl_seconds": 300,
                "max_concurrent": 1,
                "max_lifetime": 1,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{apr1}");
    let apr1_id = id(&apr1);

    // Ephemeral sandbox refuses park (`409 not_persistent`).
    let (st, eph) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "kind": "ephemeral",
                "approval": "apr-1",
            })),
            Some("k-eph-for-park"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{eph}");
    let eph_id = id(&eph);
    let (st, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{eph_id}/park"),
            Some(&fx.human),
            None,
            Some("k-park-eph"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "not_persistent");

    // Create persistent sandbox under apr1 (consumes lifetime 1/1).
    let (st, sb) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "kind": "persistent",
                "approval": apr1_id,
            })),
            Some("k-persist-create"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb}");
    let sb_id = id(&sb);

    // Write payload + exec (moves ready -> running).
    let put_req = Request::builder()
        .method("PUT")
        .uri(format!("/v1/sandboxes/{sb_id}/files?path=/w/state.bin"))
        .header("authorization", format!("Bearer {}", fx.human))
        .body(Body::from(&b"parked-payload-42"[..]))
        .unwrap();
    let (st, _) = send(&app, put_req).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["echo", "alive"] })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Park: stopped snapshot committed, local copy dropped, row becomes `parked`.
    let (st, parked) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/park"),
            Some(&fx.human),
            None,
            Some("k-park-1"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{parked}");
    assert_eq!(parked["status"], "parked");
    assert!(
        !fake.exists(&sb_id),
        "local copy must be dropped after park commit"
    );

    // Resume under apr1 (whose max_lifetime=1 is ALREADY consumed!): MUST succeed because
    // resume re-checks max_concurrent without consuming max_lifetime!
    let (st, resumed) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({})),
            Some("k-resume-1"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resumed}");
    assert_eq!(resumed["status"], "ready");
    assert!(fake.exists(&sb_id));

    // Idempotency replay of resume returns the actual DB status (`ready`) without re-branching.
    let (st, replayed) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({})),
            Some("k-resume-1"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, resumed);

    // Cross-tenant park & resume are refused with 404 (tenant isolation).
    let (st, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/park"),
            Some(&fx.other),
            None,
            Some("k-xtenant-park"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.other),
            Some(json!({})),
            Some("k-xtenant-resume"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Verify file survived park -> destroy local -> resume byte-identical, and exec succeeds.
    let get_resp = app
        .clone()
        .oneshot(request(
            "GET",
            &format!("/v1/sandboxes/{sb_id}/files?path=/w/state.bin"),
            Some(&fx.human),
            None,
            None,
        ))
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let got = to_bytes(get_resp.into_body(), 64 * 1024).await.unwrap();
    assert_eq!(&got[..], b"parked-payload-42");
    let (st, ex) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/exec"),
            Some(&fx.human),
            Some(json!({ "argv": ["uname"] })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ex}");

    // An older snapshot can have the later timestamp after a clock correction.
    let client = raw(&url).await;
    client
        .batch_execute("update snapshot set created_at = 9223372036854775807")
        .await
        .unwrap();
    let (st, second_park) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/park"),
            Some(&fx.human),
            None,
            Some("k-park-2"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let path = format!("/v1/sandboxes/{sb_id}/park");
    let old = request("POST", &path, Some(&fx.human), None, Some("k-park-1"));
    let stale_park = send(&app, old).await;
    assert_eq!(stale_park.0, StatusCode::CONFLICT, "old park replayed");
    let stale = resume(&app, &fx.human, &sb_id, "k-resume-1").await;
    assert_eq!(stale.0, StatusCode::CONFLICT, "stale resume");

    // Mint apr2 (`max_concurrent = 1, max_lifetime = 2`) BEFORE revoking apr1.
    let (st, apr2) = send(
        &app,
        request(
            "POST",
            "/v1/approvals",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "resource_class": "default",
                "max_ttl_seconds": 300,
                "max_concurrent": 1,
                "max_lifetime": 2,
                "expires_at": expires,
            })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{apr2}");
    let apr2_id = id(&apr2);

    // M8: switching approvals while original `apr1` is STILL ACTIVE must be refused with
    // `409 approval_still_active` so switching can never refund a live lifetime slot on `apr1`.
    let (st, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({ "approval": apr2_id })),
            Some("k-resume-active-override"),
        ),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "active approval override must be refused: {body}"
    );
    assert_eq!(body["error"], "approval_still_active");

    // Revoke apr1 -> resume with original approval is REFUSED (`403 approval_revoked`), and
    // attaching replacement `apr2` is now permitted (subject to `max_concurrent`).
    let (st, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/approvals/{apr1_id}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({})),
            Some("k-resume-revoked"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "approval_revoked");

    // Occupy apr2's concurrent slot with another sandbox -> resume under apr2 MUST fail with
    // `409 approval_exhausted`!
    let (st, occ) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": apr2_id,
            })),
            Some("k-occ"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{occ}");
    let occ_id = id(&occ);

    let (st, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({ "approval": apr2_id })),
            Some("k-resume-conc-full"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "approval_exhausted");

    // The replacement must match the original class.
    let (st, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({ "approval": "apr-gpu" })),
            Some("k-resume-wrong-class"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "approval_wrong_resource_class");

    // Destroy occupant -> concurrent slot frees -> resume under apr2 SUCCEEDS!
    let (st, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{occ_id}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({ "approval": apr2_id })),
            Some("k-resume-apr2-ok"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");
    let expected = &second_park["snapshot_id"];
    assert_eq!(&body["snapshot_id"], expected, "wrong park");
}

/// A7 failure & crash-recovery paths (B1, M2, M7):
/// 1. Crash mid-resume (`parked -> creating`) is returned to `parked` by `reconcile_startup()`,
///    NOT `failed`, with lease released and resume idempotency key freed so retry succeeds.
/// 2. Park failure on `stop` restores `running`; park failure on `snapshot` restores `stopped`.
/// 3. Unfenced `branch` during resume destroys the guest and rolls back to `parked`.
#[tokio::test]
async fn a7_park_and_resume_failures_and_crash_recovery() {
    // 1. B1: crash mid-resume -> `reconcile_startup()` returns row to `parked` and frees key.
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let app = castellan_api::http::router_with_config(
        db.clone(),
        fake.clone(),
        castellan_api::http::RouterConfig {
            deadline: Duration::from_secs(5),
            max_adapter_inflight: 16,
            allow_persistent: true,
        },
    );

    let (st, sb) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": "apr-1",
                "kind": "persistent",
            })),
            Some("k-b1-create"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb}");
    let sb_id = id(&sb);

    let (st, _) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/park"),
            Some(&fx.human),
            None,
            Some("k-b1-park"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Expire the creation grant, then widen it after replacement. No refund.
    let client = raw(&url).await;
    let expire = "update approval set expires_at = 1, max_lifetime = 1 where id = 'apr-1'";
    client.batch_execute(expire).await.unwrap();
    let (res, _, _, _) = db
        .reserve_resume(
            "t1",
            "p-human",
            "k-b1-resume",
            "resume",
            "fp-b1",
            &sb_id,
            Some("apr-one"),
            None,
            "ls-b1-crashed",
        )
        .await
        .unwrap();
    assert!(matches!(res, castellan_api::catalog::Reserve::New));
    assert_eq!(
        db.sandbox("t1", &sb_id).await.unwrap().unwrap().status,
        castellan_api::Status::Creating
    );

    // Startup reconciliation MUST restore `parked` (NOT `failed`), release lease, free key.
    // Also seed a half-booted guest to prove `sweep_orphan_guests` cleans it up (MINOR-6).
    fake.seed_running_guest("t1", &sb_id);
    db.reconcile_startup().await.unwrap();
    let row = db.sandbox("t1", &sb_id).await.unwrap().unwrap();
    assert_eq!(
        row.status,
        castellan_api::Status::Parked,
        "interrupted resume must recover to parked, not failed"
    );
    let client_b1 = raw(&url).await;
    let sql = "select resume_approval_id from sandbox where tenant_id = 't1' and id = $1";
    let grant = client_b1.query_one(sql, &[&sb_id]).await.unwrap();
    assert_eq!(grant.get::<_, String>(0), "apr-one");
    let released_at: Option<i64> = client_b1
        .query_one(
            "select released_at from lease where id = 'ls-b1-crashed'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        released_at.is_some(),
        "interrupted resume lease must be released by reconcile_startup"
    );
    let sweep_b1 = castellan_api::http::sweep_orphan_guests(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(sweep_b1.seen, 1);
    assert_eq!(sweep_b1.destroyed, 1);
    assert!(
        !fake.exists(&sb_id),
        "half-booted guest behind recovered parked row must be swept"
    );
    db.widen_approval("t1", "apr-1", "p-human", 3600, 1000, 1, NOT_EXPIRED)
        .await
        .unwrap();
    let refused = create(&app, &fx.human, "refunded").await;
    assert_eq!(refused.1["error"], "approval_exhausted", "grant refunded");
    // Retrying with the SAME idempotency key succeeds cleanly now!
    let (st, resumed) = send(
        &app,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb_id}/resume"),
            Some(&fx.human),
            Some(json!({})),
            Some("k-b1-resume"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resumed}");
    assert_eq!(resumed["status"], "ready");
    let grant = Some("apr-one");
    let create_again = || create_with(&app, &fx.human, "use", grant, None, "default");
    assert_eq!(create_again().await.0, StatusCode::CONFLICT);
    let path = format!("/v1/sandboxes/{sb_id}/park");
    let park = request("POST", &path, Some(&fx.human), None, Some("park-again"));
    assert_eq!(send(&app, park).await.0, StatusCode::OK);
    assert_eq!(create_again().await.0, StatusCode::CREATED);

    // 2. M2: park failure on `stop` restores `running`; park failure on `snapshot` restores `stopped`.
    let url2 = fresh_db().await;
    let fake_stop_fail = Arc::new(FakeAdapter::new().failing(&["stop"]));
    let db2 = Db::open(&url2).await.unwrap();
    let fx2 = seed(&url2).await;
    let app_stop = castellan_api::http::router_with_config(
        db2.clone(),
        fake_stop_fail,
        castellan_api::http::RouterConfig {
            deadline: Duration::from_secs(5),
            max_adapter_inflight: 16,
            allow_persistent: true,
        },
    );
    let (st, sb2) = send(
        &app_stop,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx2.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": "apr-1",
                "kind": "persistent",
            })),
            Some("k-m2-create"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb2}");
    let sb2_id = id(&sb2);
    // Move `ready -> running` via exec.
    let (st, _) = send(
        &app_stop,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb2_id}/exec"),
            Some(&fx2.human),
            Some(json!({ "argv": ["echo", "hi"] })),
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Park fails during `stop` -> status MUST stay `running` (NOT `stopped`).
    let (st, _) = send(
        &app_stop,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb2_id}/park"),
            Some(&fx2.human),
            None,
            Some("k-m2-stop-fail"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        db2.sandbox("t1", &sb2_id).await.unwrap().unwrap().status,
        castellan_api::Status::Running,
        "failed stop must preserve running"
    );

    // Park failure on `snapshot` (after `stop` succeeded) -> status becomes `stopped`, guest kept.
    let url3 = fresh_db().await;
    let fake_snap_fail = Arc::new(FakeAdapter::new().failing(&["snapshot"]));
    let db3 = Db::open(&url3).await.unwrap();
    let fx3 = seed(&url3).await;
    let app_snap = castellan_api::http::router_with_config(
        db3.clone(),
        fake_snap_fail.clone(),
        castellan_api::http::RouterConfig {
            deadline: Duration::from_secs(5),
            max_adapter_inflight: 16,
            allow_persistent: true,
        },
    );
    let (st, sb3) = send(
        &app_snap,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx3.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": "apr-1",
                "kind": "persistent",
            })),
            Some("k-m2-snap-create"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb3}");
    let sb3_id = id(&sb3);
    let (st, _) = send(
        &app_snap,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb3_id}/park"),
            Some(&fx3.human),
            None,
            Some("k-m2-snap-fail"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        db3.sandbox("t1", &sb3_id).await.unwrap().unwrap().status,
        castellan_api::Status::Stopped
    );
    assert!(fake_snap_fail.exists(&sb3_id));

    // 3. M7: unfenced `branch` during resume destroys the guest and rolls back to `parked`.
    let url4 = fresh_db().await;
    let fake_unfenced = Arc::new(FakeAdapter::new().unfenced(&["branch"]));
    let db4 = Db::open(&url4).await.unwrap();
    let fx4 = seed(&url4).await;
    let app_unf = castellan_api::http::router_with_config(
        db4.clone(),
        fake_unfenced.clone(),
        castellan_api::http::RouterConfig {
            deadline: Duration::from_secs(5),
            max_adapter_inflight: 16,
            allow_persistent: true,
        },
    );
    let (st, sb4) = send(
        &app_unf,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx4.human),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": "apr-1",
                "kind": "persistent",
            })),
            Some("k-unf-create"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb4}");
    let sb4_id = id(&sb4);
    let (st, _) = send(
        &app_unf,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb4_id}/park"),
            Some(&fx4.human),
            None,
            Some("k-unf-park"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    db4.revoke_approval("t1", "apr-1").await.unwrap();
    let (st, body) = send(
        &app_unf,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb4_id}/resume"),
            Some(&fx4.human),
            Some(json!({ "approval": "apr-one" })),
            Some("k-unf-resume"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "fence_attestation_failed");
    assert!(
        !fake_unfenced.exists(&sb4_id),
        "unfenced resumed guest must be destroyed fail-closed"
    );
    assert_eq!(
        db4.sandbox("t1", &sb4_id).await.unwrap().unwrap().status,
        castellan_api::Status::Parked
    );
    let client = raw(&url4).await;
    let sql = "select approval_id from sandbox where tenant_id = 't1' and id = $1";
    let attached: String = client.query_one(sql, &[&sb4_id]).await.unwrap().get(0);
    assert_eq!(attached, "apr-1");
    let charge = "select count(*) from sandbox where approval_id = 'apr-1'";
    assert_eq!(count(&client, charge).await, 1);
    assert_eq!(lease_field(&client, &sb4_id, "expires_at").await, None);
}

async fn persistent(app: &Router, token: &str) -> String {
    let (status, body) = send(
        app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(token),
            Some(json!({
                "image": "ubuntu-24.04-agent",
                "approval": "apr-1",
                "kind": "persistent",
            })),
            Some("create-persistent"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    id(&body)
}

async fn resume(app: &Router, token: &str, id: &str, key: &str) -> (StatusCode, Value) {
    let path = format!("/v1/sandboxes/{id}/resume");
    send(app, request("POST", &path, Some(token), None, Some(key))).await
}

async fn entered(signal: tokio::sync::oneshot::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(3), signal)
        .await
        .expect("adapter never entered")
        .unwrap();
}

#[tokio::test]
async fn a7_saturation_cannot_attach_a_replacement() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let token = seed(&url).await.human;
    let fake = Arc::new(FakeAdapter::new());
    let cfg = RouterConfig {
        max_adapter_inflight: 1,
        allow_persistent: true,
        ..Default::default()
    };
    let app = router_with_config(db.clone(), fake.clone(), cfg);
    let sb = persistent(&app, &token).await;
    let other = id(&create(&app, &token, "other").await.1);
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = request("POST", &path, Some(&token), None, Some("park"));
    assert_eq!(send(&app, park).await.0, StatusCode::OK);
    db.revoke_approval("t1", "apr-1").await.unwrap();
    let path = format!("/v1/sandboxes/{sb}/resume");
    let grant = json!({ "approval": "apr-one" });
    let token = token.as_str();
    let wake = || request("POST", &path, Some(token), Some(grant.clone()), Some("r"));
    let (ready, release) = fake.pause_next("exec");
    let (exec, refused) = tokio::join!(exec_ok(&app, token, &other), async {
        entered(ready).await;
        let result = send(&app, wake()).await;
        release.send(()).unwrap();
        result
    });
    assert_eq!(exec.0, StatusCode::OK);
    let client = raw(&url).await;
    let sql = "select count(*) from sandbox where resume_approval_id is not null";
    assert_eq!(count(&client, sql).await, 0, "grant moved on 503");
    assert_eq!(refused.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refused.1["error"], "adapter_saturated");
    assert_eq!(send(&app, wake()).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a7_committed_results_survive_late_rollback() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = || request("POST", &path, Some(&token), None, Some("park"));
    let parked = send(&app, park()).await;
    let snap = parked.1["snapshot_id"].as_str().unwrap();
    let _ = db.rollback_park("t1", &sb, snap, Status::Stopped).await;
    let retry = send(&app, park()).await;

    // Model a lost reply: publish the reserved lease independently. The worker
    // observes a failed publish even though the exact ready write has landed.
    let client = raw(&url).await;
    let (ready, release) = fake.pause_next("branch");
    let wake = || resume(&app, &token, &sb, "wake");
    let (failed, lease) = tokio::join!(wake(), async {
        entered(ready).await;
        let sql = "select id from lease where sandbox_id = $1 and released_at is null";
        let lease: String = client.query_one(sql, &[&sb]).await.unwrap().get(0);
        db.commit_resume("t1", &sb, &lease).await.unwrap();
        release.send(()).unwrap();
        lease
    });
    assert!(fake.is_running(&sb), "destroyed committed guest");
    assert_eq!(failed.1["error"], "resume_not_creating");
    let replay = wake().await;
    assert_eq!(replay.0, StatusCode::OK);
    assert_eq!(replay.1["lease_id"], lease);
    assert_eq!(replay.1["snapshot_id"], snap);
    assert_eq!(retry, parked, "lost park key");
}

#[tokio::test]
async fn a7_completed_replays_while_exec_holds_the_isolate() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let fx = seed(&url).await;
    let token = &fx.human;
    let sb = persistent(&app, token).await;
    let snapshot = || snapshot_of(&app, token, &sb, "saved", "snapshot");
    let (status, saved) = snapshot().await;
    assert_eq!(status, StatusCode::CREATED);
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = || request("POST", &path, Some(token), None, Some("park"));
    let parked = send(&app, park()).await;
    assert_eq!(parked.0, StatusCode::OK);
    let wake = || resume(&app, token, &sb, "wake");
    let resumed = wake().await;
    assert_eq!(resumed.0, StatusCode::OK);

    let (ready, release) = fake.pause_next("exec");
    let (exec, ()) = tokio::join!(exec_ok(&app, token, &sb), async {
        entered(ready).await;
        let before = fake.calls();
        let snap = snapshot().await;
        let replay = wake().await;
        let prior_park = send(&app, park()).await;
        let fresh = snapshot_of(&app, token, &sb, "new", "new").await;
        let changed = snapshot_of(&app, token, &sb, "other", "snapshot").await;
        let foreign = resume(&app, &fx.other, &sb, "wake").await;
        release.send(()).unwrap();
        assert_eq!(snap, (StatusCode::OK, saved), "snapshot replay blocked");
        assert_eq!(replay, resumed, "resume replay blocked");
        assert_eq!(prior_park.1["error"], "park_not_current");
        assert_eq!(fresh.1["error"], "isolate_busy");
        assert_eq!(changed.1["error"], "idempotency_conflict");
        assert_eq!(foreign.0, StatusCode::NOT_FOUND);
        assert_eq!(fake.calls(), before);
    });
    assert_eq!(exec.0, StatusCode::OK);
}

#[tokio::test]
async fn a7_saturation_refuses_park_and_start_before_any_write() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let token = seed(&url).await.human;
    let fake = Arc::new(FakeAdapter::new());
    let cfg = RouterConfig {
        max_adapter_inflight: 1,
        allow_persistent: true,
        ..Default::default()
    };
    let app = router_with_config(db, fake.clone(), cfg);
    let sb = persistent(&app, &token).await;
    let other = id(&create(&app, &token, "other").await.1);
    let cold = id(&create(&app, &token, "cold").await.1);
    let saved = snapshot_of(&app, &token, &cold, "s", "s").await;
    assert_eq!(saved.0, StatusCode::CREATED);
    assert_eq!(status_of(&app, &token, &cold).await, "stopped");
    // The catalog refuses the claim itself, so an undone claim cannot hide.
    let client = raw(&url).await;
    client
        .batch_execute(
            "create function refuse_claim() returns trigger language plpgsql as $$
             begin
               if old.status = 'stopped' and new.status = 'running' then
                 raise exception 'claimed';
               end if;
               return new;
             end $$;
             create trigger refuse_claim before update on sandbox
               for each row execute function refuse_claim();",
        )
        .await
        .unwrap();
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = || request("POST", &path, Some(&token), None, Some("park"));
    let (ready, release) = fake.pause_next("exec");
    let (exec, refused) = tokio::join!(exec_ok(&app, &token, &other), async {
        entered(ready).await;
        let before = fake.calls();
        let parked = send(&app, park()).await;
        let started = start_sandbox(&app, &token, &cold).await;
        let quiet = fake.calls() == before;
        release.send(()).unwrap();
        (parked, started, quiet)
    });
    let (parked, started, quiet) = refused;
    assert_eq!(exec.0, StatusCode::OK);
    let after = status_of(&app, &token, &sb).await;
    assert_eq!(after, "ready", "park ignored saturation");
    assert_eq!(parked.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(parked.1["error"], "adapter_saturated");
    let code = &started.1["error"];
    assert_eq!(code, "adapter_saturated", "start claimed first");
    assert_eq!(started.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(quiet, "a refused request reached the adapter");
    let pending = "select count(*) from snapshot where state = 'pending'";
    assert_eq!(count(&client, pending).await, 0);
    let keys = "select count(*) from idempotency where key = 'park'";
    assert_eq!(count(&client, keys).await, 0);
    assert!(lease_field(&client, &sb, "expires_at").await.is_some());

    let thaw = "drop trigger refuse_claim on sandbox";
    client.batch_execute(thaw).await.unwrap();
    assert_eq!(send(&app, park()).await.0, StatusCode::OK);
    let started = start_sandbox(&app, &token, &cold).await;
    assert_eq!(started.0, StatusCode::OK);
    assert!(fake.is_running(&cold));
}

#[tokio::test]
async fn a7_disabled_service_refuses_park_and_resume() {
    use castellan_api::http::router_and_gate_with_config;

    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let cfg = RouterConfig::default();
    let (disabled, gate) = router_and_gate_with_config(db, fake.clone(), cfg);
    let off = "persistent_requires_a7";
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = || request("POST", &path, Some(&token), None, Some("park"));

    // Held by this router's own gate, so `isolate_busy` would mean the refusal came too late.
    let held = gate.try_lock_isolate(&sb).unwrap();
    let before = fake.calls();
    let refused = send(&disabled, park()).await;
    assert_eq!(refused.1["error"], off, "disabled park");
    assert_eq!(refused.0, StatusCode::CONFLICT);
    drop(held);
    assert_eq!(send(&disabled, park()).await, refused);
    assert_eq!(fake.calls(), before);
    assert_eq!(send(&app, park()).await.0, StatusCode::OK);

    let held = gate.try_lock_isolate(&sb).unwrap();
    let before = fake.calls();
    let refused = resume(&disabled, &token, &sb, "wake").await;
    assert_eq!(refused.1["error"], off, "disabled resume");
    assert_eq!(refused.0, StatusCode::CONFLICT);
    drop(held);
    let again = resume(&disabled, &token, &sb, "wake").await;
    assert_eq!(again, refused);
    assert_eq!(fake.calls(), before);
    assert_eq!(resume(&app, &token, &sb, "wake").await.0, StatusCode::OK);
}

#[tokio::test]
async fn a7_pending_park_and_resume_are_not_replays() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = || request("POST", &path, Some(&token), None, Some("park"));
    let (ready, release) = fake.pause_next("snapshot");
    let (parked, early) = tokio::join!(send(&app, park()), async {
        entered(ready).await;
        let early = send(&app, park()).await;
        release.send(()).unwrap();
        early
    });
    assert_eq!(early.0, StatusCode::CONFLICT, "pending park replayed");
    assert_eq!(early.1["error"], "park_not_current");
    assert_eq!(parked.0, StatusCode::OK);
    assert_eq!(send(&app, park()).await, parked);

    let wake = || resume(&app, &token, &sb, "wake");
    let (ready, release) = fake.pause_next("branch");
    let (resumed, early) = tokio::join!(wake(), async {
        entered(ready).await;
        let early = wake().await;
        release.send(()).unwrap();
        early
    });
    assert_eq!(early.0, StatusCode::CONFLICT, "pending resume replayed");
    assert_eq!(early.1["error"], "resume_not_current");
    assert_eq!(resumed.0, StatusCode::OK);
    assert_eq!(wake().await, resumed);
}

#[tokio::test]
async fn a7_committed_snapshot_keeps_its_key_after_a_lost_reply() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = id(&create(&app, &token, "k").await.1);
    let client = raw(&url).await;
    // Model a lost reply: commit the reserved capture independently, so the worker's own
    // commit is refused although the row is published.
    let capture = || snapshot_of(&app, &token, &sb, "s", "s");
    let (ready, release) = fake.pause_next("snapshot");
    let (failed, snap) = tokio::join!(capture(), async {
        entered(ready).await;
        let sql = "select id from snapshot where state = 'pending'";
        let snap: String = client.query_one(sql, &[]).await.unwrap().get(0);
        let level = castellan_api::Consistency::Stopped;
        db.commit_snapshot("t1", &snap, level).await.unwrap();
        release.send(()).unwrap();
        snap
    });
    assert_eq!(failed.1["error"], "snapshot_not_published");
    let retry = capture().await;
    assert_eq!(retry.0, StatusCode::OK, "lost snapshot key");
    assert_eq!(retry.1["id"], snap);
    assert_eq!(count(&client, "select count(*) from snapshot").await, 1);
}

#[tokio::test]
async fn a7_delete_closes_the_row_and_its_lease_together() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let client = raw(&url).await;
    client
        .batch_execute(
            "create function refuse_release() returns trigger language plpgsql as $$
             begin
               raise exception 'release refused';
             end $$;
             create trigger refuse_release before update on lease
               for each row execute function refuse_release();",
        )
        .await
        .unwrap();
    let path = format!("/v1/sandboxes/{sb}");
    let delete = || request("DELETE", &path, Some(&token), None, None);
    let refused = send(&app, delete()).await;
    let after = status_of(&app, &token, &sb).await;
    assert_eq!(after, "ready", "row closed without its lease");
    assert_eq!(refused.0, StatusCode::INTERNAL_SERVER_ERROR);

    let thaw = "drop trigger refuse_release on lease";
    client.batch_execute(thaw).await.unwrap();
    assert_eq!(send(&app, delete()).await.0, StatusCode::OK);
    assert_eq!(status_of(&app, &token, &sb).await, "destroyed");
    assert_eq!(lease_field(&client, &sb, "expires_at").await, None);
}

#[tokio::test]
async fn a7_foreign_request_never_holds_the_isolate() {
    use castellan_api::http::router_and_gate_with_config;

    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let fake = Arc::new(FakeAdapter::new());
    let cfg = RouterConfig::default();
    let (app, gate) = router_and_gate_with_config(db, fake, cfg);
    let sb = id(&create(&app, &fx.human, "k").await.1);
    // Freeze the foreign request inside its ownership lookup.
    let client = raw(&url).await;
    let freeze = "begin; lock table sandbox in access exclusive mode";
    client.batch_execute(freeze).await.unwrap();
    let (foreign, free) = tokio::join!(exec_ok(&app, &fx.other, &sb), async {
        wait_for_claim_blocked(&client).await;
        let free = gate.try_lock_isolate(&sb).is_some();
        client.batch_execute("rollback").await.unwrap();
        free
    });
    assert!(free, "foreign request held the isolate");
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
}

/// Publish the attempt in flight and move it on, so the worker's own ready write is refused
/// although the row is live. This models a lost reply, not a dropped connection.
async fn publish_behind(db: &Db, client: &tokio_postgres::Client) -> String {
    let sql = "select id from sandbox where status = 'creating'";
    let id: String = client.query_one(sql, &[]).await.unwrap().get(0);
    for status in [Status::Ready, Status::Running] {
        db.set_status("t1", &id, status).await.unwrap();
    }
    id
}

#[tokio::test]
async fn a7_failed_publish_spares_a_live_guest() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let client = raw(&url).await;
    let parent = id(&create(&app, &token, "parent").await.1);
    let snap = id(&snapshot_of(&app, &token, &parent, "s", "s").await.1);

    let made = || create(&app, &token, "made");
    let (ready, release) = fake.pause_next("create");
    let (failed, live) = tokio::join!(made(), async {
        entered(ready).await;
        let live = publish_behind(&db, &client).await;
        release.send(()).unwrap();
        live
    });
    assert!(fake.is_running(&live), "destroyed live create");
    assert_eq!(failed.1["error"], "invalid_transition");
    assert!(lease_field(&client, &live, "expires_at").await.is_some());
    let retry = made().await;
    assert_eq!(retry.0, StatusCode::OK);
    assert_eq!(id(&retry.1), live);

    let grant = json!({ "approval": "apr-1" });
    let made = || branch_of(&app, &token, &snap, grant.clone(), "branched");
    let (ready, release) = fake.pause_next("branch");
    let (failed, live) = tokio::join!(made(), async {
        entered(ready).await;
        let live = publish_behind(&db, &client).await;
        release.send(()).unwrap();
        live
    });
    assert!(fake.is_running(&live), "destroyed live branch");
    assert_eq!(failed.1["error"], "invalid_transition");
    assert!(lease_field(&client, &live, "expires_at").await.is_some());
    let retry = made().await;
    assert_eq!(retry.0, StatusCode::OK);
    assert_eq!(id(&retry.1), live);
}

#[tokio::test]
async fn a7_expiry_during_create_leaves_no_guest() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let client = raw(&url).await;
    // The sweep finds nothing to destroy and closes the row; the guest boots after that.
    let (ready, release) = fake.pause_next("create");
    let (failed, closed) = tokio::join!(create(&app, &token, "k"), async {
        entered(ready).await;
        let expire = "update lease set expires_at = 1 where released_at is null";
        client.batch_execute(expire).await.unwrap();
        let report = castellan_api::http::sweep_leases(&db, fake.clone()).await;
        release.send(()).unwrap();
        report.unwrap().destroyed
    });
    assert_eq!(closed, 1);
    let sql = "select id from sandbox where status = 'destroyed'";
    let sb: String = client.query_one(sql, &[]).await.unwrap().get(0);
    assert!(!fake.exists(&sb), "guest outlived its closed row");
    assert_eq!(failed.1["error"], "invalid_transition");
}

#[tokio::test]
async fn a7_unsettled_create_keeps_its_guest_until_expiry() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let client = raw(&url).await;
    // Refuse the ready write, then the lease release: `failed` is already written by then, so
    // the row still reads `creating` only if the whole settlement rolled back.
    client
        .batch_execute(
            "create function refuse() returns trigger language plpgsql as $$
             begin
               raise exception 'refused';
             end $$;
             create trigger refuse_ready before update on sandbox
               for each row when (new.status = 'ready') execute function refuse();
             create trigger refuse_release before update on lease
               for each row execute function refuse();",
        )
        .await
        .unwrap();
    let failed = create(&app, &token, "k").await;
    assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR);
    let sql = "select id from sandbox";
    let sb: String = client.query_one(sql, &[]).await.unwrap().get(0);
    assert!(fake.is_running(&sb), "destroyed an unsettled guest");
    assert_eq!(stored_status(&client, &sb).await, "creating");
    assert!(lease_field(&client, &sb, "expires_at").await.is_some());
    let retry = create(&app, &token, "k").await;
    assert_eq!(retry.0, StatusCode::OK);
    assert_eq!(id(&retry.1), sb);

    client
        .batch_execute(
            "drop trigger refuse_ready on sandbox;
             drop trigger refuse_release on lease;
             update lease set expires_at = 1 where released_at is null;",
        )
        .await
        .unwrap();
    let report = castellan_api::http::sweep_leases(&db, fake.clone()).await;
    assert_eq!(report.unwrap().destroyed, 1);
    assert!(!fake.exists(&sb));
    assert_eq!(stored_status(&client, &sb).await, "destroyed");
}

const EXPIRE: &str = "update lease set expires_at = 1 where released_at is null";
const PASS: Duration = Duration::from_secs(5);

/// A router and the state behind it, so a sweep shares the router's gate and switch.
async fn app_and_state(url: &str, fake: &Arc<FakeAdapter>) -> (Router, AppState) {
    let db = Db::open(url).await.unwrap();
    let cfg = RouterConfig {
        allow_persistent: true,
        ..Default::default()
    };
    let state = AppState::new(db, fake.clone(), cfg);
    let app = castellan_api::http::router_with_state(state.clone(), cfg.deadline);
    (app, state)
}

#[tokio::test]
async fn a7_expiry_parks_a_persistent_guest() {
    use castellan_api::http::{sweep_once_with_gate, sweep_parks};

    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, state) = app_and_state(&url, &fake).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    fake.put("t1", &sb, "/w/a", b"kept").unwrap();
    assert_eq!(exec_ok(&app, &token, &sb).await.0, StatusCode::OK);
    let client = raw(&url).await;
    client.batch_execute(EXPIRE).await.unwrap();

    // The first capture fails: the local copy and the open lease stay for the next pass.
    let (_, release) = fake.pause_next("snapshot");
    drop(release);
    sweep_once_with_gate(&state, PASS).await.unwrap();
    let after = stored_status(&client, &sb).await;
    assert_eq!(after, "stopped", "expiry did not park");
    assert!(fake.exists(&sb));
    assert!(lease_field(&client, &sb, "revoked_at").await.is_some());
    assert_eq!(count(&client, "select count(*) from snapshot").await, 0);

    sweep_once_with_gate(&state, PASS).await.unwrap();
    assert_eq!(stored_status(&client, &sb).await, "parked");
    assert!(!fake.exists(&sb));
    assert_eq!(lease_field(&client, &sb, "expires_at").await, None);
    let owned = "select count(*) from snapshot where created_by = 'p-human'";
    assert_eq!(count(&client, owned).await, 1);
    assert_eq!(sweep_parks(&state, PASS).await.unwrap().seen, 0);

    let woken = resume(&app, &token, &sb, "wake").await;
    assert_eq!(woken.0, StatusCode::OK, "{}", woken.1);
    assert_eq!(fake.get("t1", &sb, "/w/a", 16).unwrap(), b"kept");
}

#[tokio::test]
async fn a7_expiry_spares_a_resumed_successor() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, state) = app_and_state(&url, &fake).await;
    let fx = seed(&url).await;
    let first = persistent(&app, &fx.human).await;
    let second = persistent(&app, &fx.human2).await;
    let client = raw(&url).await;
    client.batch_execute(EXPIRE).await.unwrap();
    let sql = "update lease set expires_at = 2 where sandbox_id = $1";
    client.execute(sql, &[&second]).await.unwrap();

    // Hold the pass on the first park. By then it has already listed the second lease.
    let (ready, release) = fake.pause_next("stop");
    let sweep = castellan_api::http::sweep_parks(&state, PASS);
    let (report, woken) = tokio::join!(sweep, async {
        entered(ready).await;
        let path = format!("/v1/sandboxes/{second}/park");
        let park = request("POST", &path, Some(&fx.human), None, Some("park"));
        let parked = send(&app, park).await;
        let woken = resume(&app, &fx.human, &second, "wake").await;
        release.send(()).unwrap();
        assert_eq!(parked.0, StatusCode::OK);
        woken
    });
    assert_eq!(woken.0, StatusCode::OK);
    let after = stored_status(&client, &second).await;
    assert_eq!(after, "ready", "parked a successor lease");
    assert!(fake.is_running(&second));
    assert!(report.unwrap().failed.is_empty());
    assert_eq!(stored_status(&client, &first).await, "parked");
}

#[tokio::test]
async fn a7_expiry_respects_the_isolate_lock_and_the_switch() {
    use castellan_api::http::sweep_parks;

    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, state) = app_and_state(&url, &fake).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let client = raw(&url).await;
    client.batch_execute(EXPIRE).await.unwrap();
    let before = fake.calls();

    let held = state.adapter_gate.try_lock_isolate(&sb).unwrap();
    let busy = sweep_parks(&state, PASS).await.unwrap();
    assert_eq!(fake.calls(), before, "expiry ignored the isolate lock");
    assert_eq!(busy.failed, [sb.as_str()]);
    drop(held);

    let cfg = RouterConfig::default();
    let disabled = AppState::new(state.db.clone(), fake.clone(), cfg);
    let refused = sweep_parks(&disabled, PASS).await.unwrap();
    assert_eq!(fake.calls(), before, "disabled service parked");
    assert_eq!(refused.failed, [sb.as_str()]);
    assert_eq!(stored_status(&client, &sb).await, "ready");

    // A brief hold, like a refused request's, delays the park but does not skip it.
    let held = state.adapter_gate.try_lock_isolate(&sb).unwrap();
    let (report, ()) = tokio::join!(sweep_parks(&state, PASS), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(held);
    });
    let missed = report.unwrap().failed;
    assert!(missed.is_empty(), "expiry gave up on a brief hold");
    assert_eq!(stored_status(&client, &sb).await, "parked");
}

#[tokio::test]
async fn a7_expiry_timeout_keeps_the_lock_until_the_park_ends() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, state) = app_and_state(&url, &fake).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let client = raw(&url).await;
    client.batch_execute(EXPIRE).await.unwrap();

    let (ready, release) = fake.pause_next("stop");
    let limit = Duration::from_millis(500);
    let sweep = castellan_api::http::sweep_parks(&state, limit);
    let (report, ()) = tokio::join!(sweep, entered(ready));
    assert_eq!(report.unwrap().failed, [sb.as_str()]);
    let gate = &state.adapter_gate;
    let blocked = gate.try_lock_isolate(&sb).is_none();
    release.send(()).unwrap();
    assert!(blocked, "late park lost its lock");
    tokio::time::timeout(Duration::from_secs(3), async {
        while gate.try_lock_isolate(&sb).is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(stored_status(&client, &sb).await, "parked");
    assert!(!fake.exists(&sb));
}

#[tokio::test]
async fn a7_expiry_settles_a_persistent_row_left_creating() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, state) = app_and_state(&url, &fake).await;
    let fx = seed(&url).await;
    let sb = persistent(&app, &fx.human).await;
    fake.put("t1", &sb, "/w/a", b"kept").unwrap();
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = request("POST", &path, Some(&fx.human), None, Some("park"));
    assert_eq!(send(&app, park).await.0, StatusCode::OK);

    // Refuse the ready write and the lease release, so neither attempt can settle itself.
    let client = raw(&url).await;
    client
        .batch_execute(
            "create function refuse() returns trigger language plpgsql as $$
             begin
               raise exception 'refused';
             end $$;
             create trigger refuse_ready before update on sandbox
               for each row when (new.status = 'ready') execute function refuse();
             create trigger refuse_release before update on lease
               for each row execute function refuse();",
        )
        .await
        .unwrap();
    let failed = resume(&app, &fx.human, &sb, "wake").await;
    assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR);
    let body = json!({
        "image": "ubuntu-24.04-agent",
        "approval": "apr-1",
        "kind": "persistent",
    });
    let token = Some(fx.human.as_str());
    let made = request("POST", "/v1/sandboxes", token, Some(body), Some("new"));
    let failed = send(&app, made).await;
    assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR);
    let sql = "select id from sandbox where id <> $1";
    let new: String = client.query_one(sql, &[&sb]).await.unwrap().get(0);
    for id in [&sb, &new] {
        assert_eq!(stored_status(&client, id).await, "creating");
        assert!(fake.is_running(id));
    }

    let thaw = "drop trigger refuse_ready on sandbox; drop trigger refuse_release on lease";
    client.batch_execute(thaw).await.unwrap();
    client.batch_execute(EXPIRE).await.unwrap();
    let pass = castellan_api::http::sweep_once_with_gate(&state, PASS);
    pass.await.unwrap();
    let after = stored_status(&client, &new).await;
    assert_eq!(after, "destroyed", "stuck create not settled");
    let after = stored_status(&client, &sb).await;
    assert_eq!(after, "parked", "expired resume lost its park");
    assert!(!fake.exists(&new));
    assert!(!fake.exists(&sb));

    // The same key works again, from the same park.
    let woken = resume(&app, &fx.human, &sb, "wake").await;
    assert_eq!(woken.0, StatusCode::OK, "{}", woken.1);
    assert_eq!(fake.get("t1", &sb, "/w/a", 16).unwrap(), b"kept");
}

#[derive(Clone, Copy, PartialEq)]
enum Cut {
    /// The server never sees the COMMIT, so nothing landed.
    Before,
    /// The server confirmed the COMMIT, but the reply never arrives.
    After,
}

type Switch = Arc<std::sync::Mutex<Option<Cut>>>;

/// One catalog connection through a relay that drops it around the next COMMIT once armed.
async fn relay(url: &str) -> (String, Switch) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (server, name) = url.rsplit_once('/').unwrap();
    let (user, addr) = server.rsplit_once('@').unwrap();
    let mut up = tokio::net::TcpStream::connect(addr).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let through = format!("{user}@127.0.0.1:{port}/{name}");
    let switch = Switch::default();
    let armed = switch.clone();
    let has_commit = |bytes: &[u8]| bytes.windows(7).any(|w| w == b"COMMIT\0");
    tokio::spawn(async move {
        let (mut down, _) = listener.accept().await.unwrap();
        let (mut ask, mut reply) = (vec![0; 65536], vec![0; 65536]);
        loop {
            tokio::select! {
                n = down.read(&mut ask) => {
                    let ask = &ask[..n.unwrap_or(0)];
                    if ask.is_empty() {
                        return;
                    }
                    let mut cut = None;
                    if has_commit(ask) {
                        cut = armed.lock().unwrap().take();
                    }
                    if cut == Some(Cut::Before) {
                        return;
                    }
                    up.write_all(ask).await.unwrap();
                    if cut == Some(Cut::After) {
                        // The command tag proves the commit landed. Swallow it and hang up.
                        let mut seen: Vec<u8> = Vec::new();
                        while !has_commit(&seen) {
                            let n = up.read(&mut reply).await.unwrap();
                            assert_ne!(n, 0, "no COMMIT tag");
                            seen.extend_from_slice(&reply[..n]);
                        }
                        return;
                    }
                }
                n = up.read(&mut reply) => {
                    let reply = &reply[..n.unwrap_or(0)];
                    if reply.is_empty() || down.write_all(reply).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    (through, switch)
}

/// Send one request and cut the connection around its publishing COMMIT, the first one after
/// the named adapter call.
async fn cut_after(
    op: &'static str,
    when: Cut,
    fake: &FakeAdapter,
    switch: &Switch,
    app: &Router,
    request: Request<Body>,
) {
    let (ready, release) = fake.pause_next(op);
    let (failed, ()) = tokio::join!(send(app, request), async {
        entered(ready).await;
        *switch.lock().unwrap() = Some(when);
        release.send(()).unwrap();
    });
    assert!(switch.lock().unwrap().is_none(), "never cut");
    assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR);
}

/// The reconcile, stop and sweep steps of `serve_with`, with persistence on and a backend that
/// outlived the old process.
async fn restart(url: &str, fake: &Arc<FakeAdapter>) -> Router {
    let (app, state) = app_and_state(url, fake).await;
    for (tenant, id) in state.db.reconcile_startup().await.unwrap() {
        // `serve` only logs a failed stop, so a missing guest must reach the caller's assertion.
        let _ = fake.stop(&tenant, &id);
    }
    let pass = castellan_api::http::sweep_once_with_gate(&state, PASS);
    pass.await.unwrap();
    app
}

#[tokio::test]
async fn a7_cut_connection_at_create_commit() {
    for when in [Cut::Before, Cut::After] {
        let url = fresh_db().await;
        let fake = Arc::new(FakeAdapter::new());
        let (through, switch) = relay(&url).await;
        let (app, _) = app_and_state(&through, &fake).await;
        let token = seed(&url).await.human;
        let body = json!({
            "image": "ubuntu-24.04-agent",
            "approval": "apr-1",
            "kind": "persistent",
        });
        let made = || {
            let body = Some(body.clone());
            request("POST", "/v1/sandboxes", Some(&token), body, Some("new"))
        };
        cut_after("create", when, &fake, &switch, &app, made()).await;
        let client = raw(&url).await;
        let sql = "select id from sandbox";
        let sb: String = client.query_one(sql, &[]).await.unwrap().get(0);

        let app = restart(&url, &fake).await;
        let retry = send(&app, made()).await;
        if when == Cut::After {
            assert!(fake.is_running(&sb), "destroyed a committed create");
            assert_eq!(stored_status(&client, &sb).await, "ready");
            assert_eq!(retry.0, StatusCode::OK);
            assert_eq!(id(&retry.1), sb);
        } else {
            assert!(!fake.exists(&sb));
            assert_eq!(stored_status(&client, &sb).await, "destroyed");
            assert_eq!(retry.0, StatusCode::CREATED);
            assert_ne!(id(&retry.1), sb);
        }
    }
}

#[tokio::test]
async fn a7_cut_connection_at_park_commit() {
    for when in [Cut::Before, Cut::After] {
        let url = fresh_db().await;
        let fake = Arc::new(FakeAdapter::new());
        let (through, switch) = relay(&url).await;
        let (app, _) = app_and_state(&through, &fake).await;
        let token = seed(&url).await.human;
        let sb = persistent(&app, &token).await;
        fake.put("t1", &sb, "/w/a", b"kept").unwrap();
        let path = format!("/v1/sandboxes/{sb}/park");
        let park = || request("POST", &path, Some(&token), None, Some("park"));
        cut_after("snapshot", when, &fake, &switch, &app, park()).await;

        let app = restart(&url, &fake).await;
        let local = fake.exists(&sb);
        if when == Cut::Before {
            assert!(local, "lost the only copy");
        } else {
            assert!(!local);
        }
        // The same key finishes the park, or replays it, and the bytes come back.
        let retry = send(&app, park()).await;
        assert_eq!(retry.0, StatusCode::OK, "{}", retry.1);
        let woken = resume(&app, &token, &sb, "wake").await;
        assert_eq!(woken.0, StatusCode::OK, "{}", woken.1);
        assert_eq!(fake.get("t1", &sb, "/w/a", 16).unwrap(), b"kept");
    }
}

#[tokio::test]
async fn a7_cut_connection_at_resume_commit() {
    for when in [Cut::Before, Cut::After] {
        let url = fresh_db().await;
        let fake = Arc::new(FakeAdapter::new());
        let (through, switch) = relay(&url).await;
        let (app, _) = app_and_state(&through, &fake).await;
        let token = seed(&url).await.human;
        let sb = persistent(&app, &token).await;
        fake.put("t1", &sb, "/w/a", b"kept").unwrap();
        let path = format!("/v1/sandboxes/{sb}/park");
        let park = request("POST", &path, Some(&token), None, Some("park"));
        assert_eq!(send(&app, park).await.0, StatusCode::OK);
        let path = format!("/v1/sandboxes/{sb}/resume");
        let wake = request("POST", &path, Some(&token), None, Some("wake"));
        cut_after("branch", when, &fake, &switch, &app, wake).await;

        let app = restart(&url, &fake).await;
        let running = fake.is_running(&sb);
        if when == Cut::After {
            assert!(running, "destroyed a committed resume");
        } else {
            assert!(!running);
        }
        let retry = resume(&app, &token, &sb, "wake").await;
        assert_eq!(retry.0, StatusCode::OK, "{}", retry.1);
        assert_eq!(fake.get("t1", &sb, "/w/a", 16).unwrap(), b"kept");
    }
}

#[tokio::test]
async fn a7_park_refuses_crash_consistency() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new().crashing_capture());
    let (app, _) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = request("POST", &path, Some(&token), None, Some("park"));
    let response = send(&app, park).await;
    assert_eq!(response.1["error"], "park_not_stopped", "weak capture");
    assert_eq!(status_of(&app, &token, &sb).await, "stopped");
    assert!(fake.exists(&sb));
    let client = raw(&url).await;
    assert_eq!(count(&client, "select count(*) from snapshot").await, 0);
    assert!(lease_field(&client, &sb, "expires_at").await.is_some());
}

#[tokio::test]
async fn a7_resume_checks_lease_at_publication() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, db) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = request("POST", &path, Some(&token), None, Some("park"));
    let (_, parked) = send(&app, park).await;
    let snap = parked["snapshot_id"].as_str().unwrap();
    let client = raw(&url).await;
    let (ready, release) = fake.pause_next("branch");
    let (result, ()) = tokio::join!(resume(&app, &token, &sb, "retry"), async {
        entered(ready).await;
        client
            .batch_execute("update lease set expires_at = 1 where released_at is null")
            .await
            .unwrap();
        release.send(()).unwrap();
    });
    assert_eq!(result.1["error"], "lease_expired", "expired resume");
    assert!(!fake.exists(&sb));
    assert_eq!(status_of(&app, &token, &sb).await, "parked");
    assert_eq!(resume(&app, &token, &sb, "retry").await.0, StatusCode::OK);
    let disabled = router(db, fake);
    let grant = json!({ "approval": "apr-1" });
    let branch = branch_of(&disabled, &token, snap, grant, "branch").await;
    let code = &branch.1["error"];
    assert_eq!(code, "persistent_requires_a7", "persistent branch");
}

#[tokio::test]
async fn a7_park_excludes_resume_until_destroy_returns() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let (app, _) = app_with(&url, fake.clone()).await;
    let token = seed(&url).await.human;
    let sb = persistent(&app, &token).await;
    let path = format!("/v1/sandboxes/{sb}/park");
    let (ready, release) = fake.pause_next("destroy");
    let park = request("POST", &path, Some(&token), None, Some("park"));
    let (parked, (busy, deleted)) = tokio::join!(send(&app, park), async {
        entered(ready).await;
        let retry = request("POST", &path, Some(&token), None, Some("park"));
        let replay = send(&app, retry).await;
        assert_eq!(replay.0, StatusCode::OK, "park replay blocked");
        assert_eq!(status_of(&app, &token, &sb).await, "parked");
        let response = resume(&app, &token, &sb, "retry").await;
        let path = format!("/v1/sandboxes/{sb}");
        let delete = request("DELETE", &path, Some(&token), None, None);
        let deleted = send(&app, delete).await;
        release.send(()).unwrap();
        (response, deleted)
    });
    assert_eq!(parked.0, StatusCode::OK);
    assert_eq!(busy.0, StatusCode::CONFLICT, "park must block resume");
    assert_eq!(deleted.0, StatusCode::CONFLICT, "DELETE bypassed lock");
    assert_eq!(deleted.1["error"], "isolate_busy");
    assert_eq!(busy.1["error"], "isolate_busy");
    assert!(!fake.calls().contains(&format!("branch:{sb}")));
    assert_eq!(resume(&app, &token, &sb, "retry").await.0, StatusCode::OK);
    assert!(fake.is_running(&sb));
}

#[tokio::test]
async fn a7_resume_concurrency_saturation_and_sweep_exclusion() {
    use castellan_api::http::{router_and_gate_with_config, sweep_orphan_guests_with_gate};

    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fx = seed(&url).await;
    let token = fx.human;
    let fake = Arc::new(FakeAdapter::new());
    let (app, gate) = router_and_gate_with_config(
        db.clone(),
        fake.clone(),
        RouterConfig {
            max_adapter_inflight: 1,
            allow_persistent: true,
            ..RouterConfig::default()
        },
    );
    let sb = persistent(&app, &token).await;
    let path = format!("/v1/sandboxes/{sb}/park");
    let park = request("POST", &path, Some(&token), None, Some("park"));
    let (_, parked) = send(&app, park).await;
    let snap = parked["snapshot_id"].as_str().unwrap();
    let (_, idle) = create(&app, &token, "idle").await;
    let idle = id(&idle);
    let (st, other) = create(&app, &token, "other").await;
    assert_eq!(st, StatusCode::CREATED);
    let other = id(&other);

    // Saturation must not reserve a lease or key. Retry with the same key below.
    let (ready, release) = fake.pause_next("exec");
    let (exec, saturated) = tokio::join!(exec_ok(&app, &token, &other), async {
        entered(ready).await;
        let response = resume(&app, &token, &sb, "retry").await;
        assert_eq!(create(&app, &token, "idle").await.0, StatusCode::OK);
        let grant = json!({ "approval": "apr-1" });
        let branch = branch_of(&app, &token, snap, grant, "branch").await;
        assert_eq!(branch.1["error"], "adapter_saturated");
        let create = create(&app, &token, "blocked").await;
        assert_eq!(create.1["error"], "adapter_saturated");
        let client = raw(&url).await;
        let rows = count(&client, "select count(*) from sandbox").await;
        assert_eq!(rows, 3, "saturation spent an approval");
        let refused = exec_ok(&app, &token, &idle).await;
        assert_eq!(refused.1["error"], "adapter_saturated");
        assert_eq!(status_of(&app, &token, &idle).await, "ready");
        let snap = snapshot_of(&app, &token, &idle, "s", "s").await;
        let after = status_of(&app, &token, &idle).await;
        assert_eq!(after, "ready", "snapshot advanced status");
        assert_eq!(snap.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(snap.1["error"], "adapter_saturated");
        let retry = request("POST", &path, Some(&token), None, Some("park"));
        assert_eq!(send(&app, retry).await.1, parked);
        let busy = snapshot_of(&app, &token, &other, "busy", "busy").await;
        assert_eq!(busy.1["error"], "isolate_busy");
        release.send(()).unwrap();
        response
    });
    assert_eq!(exec.0, StatusCode::OK);
    assert_eq!(saturated.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(saturated.1["error"], "adapter_saturated");
    assert_eq!(status_of(&app, &token, &sb).await, "parked");
    let client = raw(&url).await;
    assert_eq!(lease_field(&client, &sb, "expires_at").await, None);
    let keys = "select count(*) from idempotency where key = 'retry'";
    assert_eq!(count(&client, keys).await, 0);

    // Leftover behind a parked row, before reserve_resume has changed its status.
    fake.seed_running_guest("t1", &sb);
    let sweep = || sweep_orphan_guests_with_gate(&db, fake.clone(), &gate, Duration::from_secs(5));
    let held = gate.try_lock_isolate(&sb).unwrap();
    let hidden = resume(&app, &fx.other, &sb, "hidden").await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND, "foreign lock disclosed");
    let skipped = sweep().await.unwrap();
    assert_eq!(
        skipped.seen, 0,
        "sweep must skip an isolate held by AdapterGate (M3)"
    );
    assert_eq!(skipped.destroyed, 0);
    assert!(fake.exists(&sb));
    drop(held);

    // The first resume really entered branch; neither contender can replace or remove it.
    let (ready, release) = fake.pause_next("branch");
    let (resumed, busy) = tokio::join!(resume(&app, &token, &sb, "retry"), async {
        entered(ready).await;
        let second = resume(&app, &token, &sb, "second").await;
        let report = sweep().await.unwrap();
        release.send(()).unwrap();
        assert_eq!(report.destroyed, 0);
        assert!(report.failed.is_empty());
        second
    });
    assert_eq!(busy.0, StatusCode::CONFLICT);
    assert_eq!(busy.1["error"], "isolate_busy");
    assert_eq!(resumed.0, StatusCode::OK);
    assert_eq!(resumed.1["status"], "ready");
    assert_eq!(status_of(&app, &token, &sb).await, "ready");
    assert!(fake.is_running(&sb));

    let (ready, release) = fake.pause_next("exec");
    let (exec, retry) = tokio::join!(exec_ok(&app, &token, &other), async {
        entered(ready).await;
        let replay = resume(&app, &token, &sb, "retry").await;
        release.send(()).unwrap();
        replay
    });
    assert_eq!(exec.0, StatusCode::OK);
    assert_eq!(retry, resumed);
}

#[tokio::test]
async fn a7_sweep_timeout_keeps_lock_until_destroy_exits() {
    use castellan_api::http::{AdapterGate, sweep_orphan_guests_with_gate};

    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fake = Arc::new(FakeAdapter::new());
    fake.seed_running_guest("t1", "leftover");
    let gate = AdapterGate::new(1);
    let (ready, release) = fake.pause_next("destroy");
    let limit = Duration::from_millis(500);
    let sweep = sweep_orphan_guests_with_gate(&db, fake.clone(), &gate, limit);
    let (report, ()) = tokio::join!(sweep, entered(ready));
    assert_eq!(report.unwrap().failed, ["leftover"]);
    let blocked = gate.try_lock_isolate("leftover").is_none();
    release.send(()).unwrap();
    assert!(blocked, "late destroy must retain the isolate lock");
    tokio::time::timeout(Duration::from_secs(3), async {
        while gate.try_lock_isolate("leftover").is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!fake.exists("leftover"));
}

#[tokio::test]
async fn a7_inventory_disappearance_is_not_a_confirmed_destroy() {
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let fake = Arc::new(FakeAdapter::new());
    fake.seed_running_guest("t1", "gone");
    let (ready, release) = fake.pause_next("destroy");
    let sweep = castellan_api::http::sweep_orphan_guests(&db, fake.clone());
    let (report, ()) = tokio::join!(sweep, async {
        entered(ready).await;
        fake.destroy("t1", "gone").unwrap();
        release.send(()).unwrap();
    });
    let report = report.unwrap();
    assert_eq!(report.destroyed, 0, "NotFound is not a confirmed destroy");
    assert_eq!(report.failed, ["gone"]);
}

/// BUILD-MAP P7a: API-side adapter concurrency cap enforces BOTH:
/// - global concurrency ceiling (`503 adapter_saturated`) while allowing user `DELETE` to bypass
///   saturation so stuck/unwanted sandboxes can still be torn down;
/// - per-isolate serialization (`409 isolate_busy`) when two calls target the same sandbox;
/// - exact per-operation 504 codes (`create_deadline`, `snapshot_deadline`).
#[tokio::test]
async fn p7a_adapter_saturation_and_per_op_deadline_codes() {
    // Hold the first call inside the adapter, not in HTTP authentication or a query.
    let url = fresh_db().await;
    let db = Db::open(&url).await.unwrap();
    let token = seed(&url).await.human;
    let fake = Arc::new(FakeAdapter::new());
    let cfg = RouterConfig {
        max_adapter_inflight: 1,
        ..Default::default()
    };
    let app = router_with_config(db.clone(), fake.clone(), cfg);
    let first = id(&create(&app, &token, "first").await.1);
    let other = id(&create(&app, &token, "other").await.1);
    let third = id(&create(&app, &token, "third").await.1);
    let (ready, release) = fake.pause_next("exec");
    let (exec, ()) = tokio::join!(exec_ok(&app, &token, &first), async {
        entered(ready).await;
        let saturated = exec_ok(&app, &token, &other).await;
        assert_eq!(saturated.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(saturated.1["error"], "adapter_saturated");
        let path = format!("/v1/sandboxes/{third}");
        let delete = request("DELETE", &path, Some(&token), None, None);
        assert_eq!(send(&app, delete).await.0, StatusCode::OK);
        assert!(!fake.exists(&third));
        release.send(()).unwrap();
    });
    assert_eq!(exec.0, StatusCode::OK);

    // With spare global capacity only the same-ID lock can refuse this exec.
    let app = router(db, fake.clone());
    let (ready, release) = fake.pause_next("exec");
    let (exec, busy) = tokio::join!(exec_ok(&app, &token, &other), async {
        entered(ready).await;
        let response = exec_ok(&app, &token, &other).await;
        release.send(()).unwrap();
        response
    });
    assert_eq!(exec.0, StatusCode::OK);
    assert_eq!(busy.0, StatusCode::CONFLICT);
    assert_eq!(busy.1["error"], "isolate_busy");

    // 2. Per-operation DeadlineExceeded codes (create_deadline & snapshot_deadline).
    let url2 = fresh_db().await;
    let (app_to, _) = app_with(&url2, Arc::new(FakeAdapter::new().timing_out(&["create"]))).await;
    let fx2 = seed(&url2).await;
    let (st, body) = send(
        &app_to,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx2.human),
            Some(json!({ "image": "ubuntu-24.04-agent", "approval": "apr-1" })),
            Some("k-create-to"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["error"], "create_deadline");

    let url3 = fresh_db().await;
    let (app_sn, _) = app_with(
        &url3,
        Arc::new(FakeAdapter::new().timing_out(&["snapshot"])),
    )
    .await;
    let fx3 = seed(&url3).await;
    let (st, sb3) = send(
        &app_sn,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx3.human),
            Some(json!({ "image": "ubuntu-24.04-agent", "approval": "apr-1" })),
            Some("k-sn-sb"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb3}");
    let sb3_id = id(&sb3);
    let (st, body) = send(
        &app_sn,
        request(
            "POST",
            &format!("/v1/sandboxes/{sb3_id}/snapshots"),
            Some(&fx3.human),
            Some(json!({ "name": "slow-snap" })),
            Some("k-sn-to"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert_eq!(body["error"], "snapshot_deadline");
}

/// BUILD-MAP `Inventory for a destroyed row`: backend inventory discovers leaked guests behind
/// `destroyed` (or absent) catalog rows and destroys them by exact ID.
#[tokio::test]
async fn inventory_sweep_destroys_orphan_guests_behind_destroyed_rows() {
    let url = fresh_db().await;
    let fake = Arc::new(FakeAdapter::new());
    let db = Db::open(&url).await.unwrap();
    let (app, gate) = castellan_api::http::router_and_gate_with_config(
        db.clone(),
        fake.clone(),
        RouterConfig::default(),
    );
    let fx = seed(&url).await;

    let (st, sb) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({ "image": "ubuntu-24.04-agent", "approval": "apr-1" })),
            Some("k-inv-sb"),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sb}");
    let sb_id = id(&sb);

    // Destroy cleanly, then simulate a lost-destroy leaked guest behind the `destroyed` row plus
    // a completely unknown orphan guest.
    let (st, _) = send(
        &app,
        request(
            "DELETE",
            &format!("/v1/sandboxes/{sb_id}"),
            Some(&fx.human),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let held = gate.try_lock_isolate(&sb_id).unwrap();
    let before = fake.calls();
    let path = format!("/v1/sandboxes/{sb_id}");
    let retry = request("DELETE", &path, Some(&fx.human), None, None);
    let replay = send(&app, retry).await;
    assert_eq!(replay.0, StatusCode::OK, "destroyed replay blocked");
    assert_eq!(fake.calls(), before);
    drop(held);
    fake.seed_running_guest("t2", &sb_id);
    let before = fake.calls().len();
    let mismatch = castellan_api::http::sweep_orphan_guests(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(mismatch.destroyed, 0, "wrong owner is not a destroy");
    assert_eq!(mismatch.failed, [sb_id.as_str()]);
    assert_eq!(&fake.calls()[before..], ["inventory:*"]);
    assert!(fake.is_running(&sb_id));

    fake.seed_running_guest("t1", &sb_id);
    fake.seed_running_guest("t1", "sb-unknown-orphan");
    assert_eq!(fake.inventory().unwrap().len(), 2);

    // M4: wrong-tenant destroy must return NotFound and NOT delete the t1 guest.
    assert!(matches!(
        fake.destroy("t2", "sb-unknown-orphan"),
        Err(castellan_api::adapter::AdapterError::NotFound)
    ));
    assert!(fake.exists("sb-unknown-orphan"));

    // Sweep uses `entry.tenant` from `InventoryEntry` so both the destroyed-row orphan and the
    // absent-row orphan are destroyed cleanly under their real tenant scope.
    let report = castellan_api::http::sweep_orphan_guests(&db, fake.clone())
        .await
        .unwrap();
    assert_eq!(report.seen, 2);
    assert_eq!(report.destroyed, 2);
    assert!(report.failed.is_empty());
    assert!(fake.inventory().unwrap().is_empty());
}
