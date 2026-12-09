//! Offline proofs for slice A4a against a throwaway Postgres (`gate.sh` provides it).
//!
//! Every security guard has a check that fails when the guard is removed: the wrong secret
//! for a known token id, agent-over-human revocation, the agent's own token list, a
//! cross-tenant revoke and every cross-tenant resource route, an idempotency key reused on a
//! second target or by another principal, a failing adapter on snapshot and destroy, a
//! multi-byte exec truncation, the deadline on a hung adapter, list bounds, and mint rules.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use castellan_api::adapter::{Adapter, FakeAdapter};
use castellan_api::catalog::{Db, SCHEMA_VERSION};
use castellan_api::http::{router, router_with};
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
               ('apr-t2',     't2', 'p-other', 'img-2', 'default', 3600, 1000, 100000, {NOT_EXPIRED}, 1);",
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
    (router(db.clone(), adapter), db)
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
            Some(json!({})),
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
            Some(json!({})),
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
            Some(json!({})),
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
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ('sb-stale', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1),
                    ('sb-snap', 't1', 'img-1', 'ephemeral', 'snapshotting', 'p-human', 2, 2);
             insert into snapshot (id, tenant_id, sandbox_id, name, state, created_by, created_at)
             values ('sn-pending', 't1', 'sb-snap', 'n', 'pending', 'p-human', 2);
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
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ('sb-serve', 't1', 'img-1', 'ephemeral', 'snapshotting', 'p-human', 1, 1)",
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
            Some(json!({})),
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
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             select 'sb-' || lpad(n::text, 8, '0'), 't1', 'img-1', 'ephemeral', 'destroyed', 'p-human', n, n
             from generate_series(1, 251) as n;
             insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, released_at, created_at)
             select 'l-' || lpad(n::text, 8, '0'), 't1', 'sb-' || lpad(n::text, 8, '0'), n, 2, 1, n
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
    let (app, _) = app(&url).await;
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
/// than a silently defaulted one. A branch still refuses a TTL (branch leasing is A7's).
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

    // A branch body still refuses a TTL: branch leasing is not part of this slice.
    let (_, created) = create(&app, &fx.human, "k-1").await;
    let (_, snap) = snapshot_of(&app, &fx.human, &id(&created), "s", "k-snap").await;
    let (status, out) = send(
        &app,
        request(
            "POST",
            &format!("/v1/snapshots/{}/branches", id(&snap)),
            Some(&fx.human),
            Some(json!({ "ttl_seconds": 60 })),
            Some("k-br"),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{out}");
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
        count, 8,
        "the human mint did not write exactly one approval"
    );
}

/// The agent half of the approval rule, with the row count: an agent cannot mint or widen,
/// and nothing is written either way.
#[tokio::test]
async fn an_agent_writes_no_approval_row() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    for (method, path) in [
        ("POST", "/v1/approvals"),
        ("PATCH", "/v1/approvals/apr-1"),
        ("POST", "/v1/tokens"),
        ("POST", "/v1/sandboxes"),
    ] {
        let _ = send(
            &app,
            request(
                method,
                path,
                Some(&fx.agent),
                Some(json!({ "principal_id": "p-human" })),
                Some("k"),
            ),
        )
        .await;
    }
    let client = raw(&url).await;
    let count: i64 = client
        .query_one("select count(*) from approval", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 7, "an agent wrote an approval row");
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
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ('sb-lease', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 1, 1)",
        )
        .await
        .unwrap();
    let sandbox = "sb-lease".to_string();
    client
        .batch_execute(&format!(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at)
             values ('l1', 't1', '{sandbox}', 1, 2, 1)"
        ))
        .await
        .unwrap();
    let second = client
        .execute(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at)
             values ('l2', 't1', $1, 2, 3, 1)",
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
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at)
             values ('l3', 't1', $1, 3, 4, 1)",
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
            Some(json!({})),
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
            "insert into snapshot (id, tenant_id, sandbox_id, name, state, created_by, created_at)
             values ('sn-x', 't2', '{sandbox}', 'n', 'committed', 'p-other', 1)"
        ),
        format!(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at)
             values ('l-x', 't2', '{sandbox}', 1, 2, 1)"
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

    let report = castellan_api::http::sweep_leases(&db, fake.as_ref(), 2)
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
    let report = castellan_api::http::sweep_leases(&db2, fake2.as_ref(), 2)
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
    })
    .unwrap();
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ('sb-leak', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1);
             insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at)
             values ('ls-leak', 't1', 'sb-leak', 1, 9999999999999, 1);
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

    let report = castellan_api::http::sweep_failed(&db, fake.as_ref())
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
        })
        .unwrap();
    }
    let client = raw(&url).await;
    client
        .batch_execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ('sb-failed-guest', 't1', 'img-1', 'ephemeral', 'failed', 'p-human', 1, 1),
                    ('sb-expired', 't1', 'img-1', 'ephemeral', 'ready', 'p-human', 2, 2);
             insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at)
             values ('ls-expired', 't1', 'sb-expired', 1, 1, 1)",
        )
        .await
        .unwrap();

    let db = Db::open(&url).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(castellan_api::http::serve(listener, db, fake.clone()));
    tokio::time::timeout(Duration::from_secs(10), async {
        while fake.exists("sb-failed-guest") || fake.exists("sb-expired") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("serve did not sweep before answering");
    assert_eq!(stored_status(&client, "sb-failed-guest").await, "destroyed");
    assert_eq!(stored_status(&client, "sb-expired").await, "destroyed");
    server.abort();
}

/// §9: publishing an image needs a recorded human approval for that image. The A2 publish
/// route is later; this is its store-level refusal, proved now.
#[tokio::test]
async fn an_image_cannot_be_published_without_a_recorded_human_approval() {
    let url = fresh_db().await;
    let (_app, db) = app(&url).await;
    let _ = seed(&url).await;
    let now = castellan_api::now_ms();

    assert!(
        db.image_publication_approved("t1", "img-1", "apr-1", now)
            .await
            .unwrap(),
        "a valid human approval was refused"
    );
    for (image, approval) in [
        ("img-1", "apr-agent"),   // issued by an agent
        ("img-1", "apr-expired"), // expired
        ("img-3", "apr-1"),       // names a different image
        ("img-1", "apr-nope"),    // no such approval
        ("img-2", "apr-1"),       // another tenant's image
    ] {
        assert!(
            !db.image_publication_approved("t1", image, approval, now)
                .await
                .unwrap(),
            "publication was allowed by {approval} for {image}"
        );
    }
    assert!(
        db.image_publication_approved("t2", "img-2", "apr-t2", now)
            .await
            .unwrap()
    );
}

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
            Some(json!({})),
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
            Some(json!({})),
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
        Arc::new(FakeAdapter::new().slow(Duration::from_millis(120))),
        Duration::from_millis(40),
    );

    let (status, _) = create(&slow, &fx.human, "k-create").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(400)).await;
    let client = raw(&url).await;
    let sandbox: String = client
        .query_one("select id from sandbox where status = 'ready'", &[])
        .await
        .unwrap()
        .get(0);

    let (status, _) = snapshot_of(&slow, &fx.human, &sandbox, "s", "k-snap").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(800)).await;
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
                Some(json!({})),
                Some(key),
            ),
        )
    };
    let (status, _) = branch("k-br").await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    tokio::time::sleep(Duration::from_millis(400)).await;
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
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ('sb-block', 't1', 'img-1', 'ephemeral', 'creating', 'p-human', 1, 1)",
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
