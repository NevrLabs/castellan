//! Offline proofs for slice A4a against a throwaway Postgres (`gate.sh` provides it).

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use castellan_api::adapter::FakeAdapter;
use castellan_api::catalog::{Db, SCHEMA_VERSION};
use castellan_api::http::router;
use castellan_api::{Error, Status};
use serde_json::{Value, json};
use tokio_postgres::NoTls;
use tower::ServiceExt;

const HUMAN_SECRET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const AGENT_SECRET: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER_SECRET: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

struct Fixture {
    human: String,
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

/// Two tenants; tenant one has a human and an agent principal, each with a token.
async fn seed(url: &str) -> Fixture {
    let client = raw(url).await;
    let (h, a, o) = (
        token("0000000000000001", HUMAN_SECRET),
        token("0000000000000002", AGENT_SECRET),
        token("0000000000000003", OTHER_SECRET),
    );
    client
        .batch_execute(&format!(
            "insert into tenant (id, name, created_at) values ('t1', 'alpha', 1), ('t2', 'beta', 1);
             insert into principal (id, tenant_id, kind, name, created_at) values
               ('p-human', 't1', 'human', 'operator', 1),
               ('p-agent', 't1', 'agent', 'builder', 1),
               ('p-other', 't2', 'human', 'other', 1);
             insert into token (id, tenant_id, principal_id, hash, created_at, expires_at) values
               ('0000000000000001', 't1', 'p-human', '{}', 1, null),
               ('0000000000000002', 't1', 'p-agent', '{}', 1, null),
               ('0000000000000003', 't2', 'p-other', '{}', 1, null);
             insert into image (id, tenant_id, name, created_at) values
               ('img-1', 't1', 'ubuntu-24.04-agent', 1),
               ('img-2', 't2', 'ubuntu-24.04-agent', 1);",
            castellan_api::auth::hash(HUMAN_SECRET),
            castellan_api::auth::hash(AGENT_SECRET),
            castellan_api::auth::hash(OTHER_SECRET),
        ))
        .await
        .expect("seed");
    Fixture {
        human: h,
        agent: a,
        other: o,
    }
}

async fn app(url: &str) -> (Router, Db) {
    let db = Db::open(url).await.unwrap();
    (router(db.clone(), Arc::new(FakeAdapter::new())), db)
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

async fn send(app: &Router, request: Request<Body>) -> (StatusCode, Value) {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).into_owned() }));
    (status, body)
}

async fn create(app: &Router, token: &str, key: &str) -> (StatusCode, Value) {
    send(
        app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(token),
            Some(json!({ "image": "ubuntu-24.04-agent" })),
            Some(key),
        ),
    )
    .await
}

fn id(body: &Value) -> String {
    body["id"].as_str().expect("id").to_string()
}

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
            "insert into token (id, tenant_id, principal_id, hash, created_at, expires_at) values
               ('0000000000000004', 't1', 'p-human', '{}', 1, 1);
             insert into token (id, tenant_id, principal_id, hash, created_at, revoked_at) values
               ('0000000000000005', 't1', 'p-human', '{}', 1, 2);",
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

#[tokio::test]
async fn token_issue_use_and_revoke() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/tokens",
            Some(&fx.human),
            Some(json!({ "principal_id": "p-agent" })),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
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

#[tokio::test]
async fn wrong_tenant_read_exec_and_delete_are_refused_as_not_found() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, created) = create(&app, &fx.human, "k-create").await;
    assert_eq!(status, StatusCode::CREATED);
    let sandbox = id(&created);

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
        request(
            "GET",
            &format!("/v1/sandboxes/{sandbox}/files?path=/w/a"),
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

#[tokio::test]
async fn duplicate_create_returns_the_same_sandbox_and_a_changed_payload_is_refused() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, first) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, again) = create(&app, &fx.human, "k-1").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(id(&first), id(&again));

    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/sandboxes",
            Some(&fx.human),
            Some(json!({ "image": "ubuntu-24.04-agent", "ttl_seconds": 60 })),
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

#[tokio::test]
async fn agent_cannot_mint_or_widen_an_approval() {
    let url = fresh_db().await;
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;

    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/approvals",
            Some(&fx.agent),
            Some(json!({})),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "agent_cannot_approve");

    let (status, body) = send(
        &app,
        request(
            "PATCH",
            "/v1/approvals/APR-1",
            Some(&fx.agent),
            Some(json!({})),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "agent_cannot_approve");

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

    // A human is told the gate is A4b, not handed a fake approval.
    let (status, body) = send(
        &app,
        request(
            "POST",
            "/v1/approvals",
            Some(&fx.human),
            Some(json!({})),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(body["error"], "approval_gate_is_a4b");

    let client = raw(&url).await;
    let count: i64 = client
        .query_one("select count(*) from approval", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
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
    let (app, _) = app(&url).await;
    let fx = seed(&url).await;
    let (status, created) = create(&app, &fx.human, "k-lease").await;
    assert_eq!(status, StatusCode::CREATED);
    let sandbox = id(&created);

    let client = raw(&url).await;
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
    assert!(
        second.is_err(),
        "a second active lease must violate the unique index"
    );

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
        &argv("sandbox create ubuntu-24.04-agent --key cli-1"),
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
