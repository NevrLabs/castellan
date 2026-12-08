//! HTTP API: every handler authorises the caller against the resource's tenant.
//!
//! Cross-tenant is 404, never 403 (the resource is not disclosed). Unknown routes are an
//! explicit error, never a stub. Every response is bounded by the 32 KiB body cap, one
//! Authorization header and one deadline per request.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Extension, Json, Router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::adapter::{Adapter, CreateSpec};
use crate::auth::{self, Kind, Principal};
use crate::catalog::{Db, Reserve, Revoked};
use crate::{BODY_CAP, EXEC_CAP, Error, REQUEST_TIMEOUT, Result, Status, can_transition};

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub adapter: Arc<dyn Adapter>,
}

pub fn router(db: Db, adapter: Arc<dyn Adapter>) -> Router {
    let state = AppState { db, adapter };
    let api = Router::new()
        .route("/v1/tokens", post(mint_token).get(list_tokens))
        .route("/v1/tokens/{id}", delete(revoke_token))
        .route("/v1/approvals", post(mint_approval))
        .route("/v1/approvals/{id}", patch(widen_approval))
        .route("/v1/sandboxes", post(create_sandbox).get(list_sandboxes))
        .route(
            "/v1/sandboxes/{id}",
            get(get_sandbox).delete(destroy_sandbox),
        )
        .route("/v1/sandboxes/{id}/exec", post(exec))
        .route("/v1/sandboxes/{id}/files", put(put_file).get(get_file))
        .route("/v1/sandboxes/{id}/snapshots", post(snapshot))
        .route("/v1/snapshots/{id}/branches", post(branch))
        .route("/v1/leases", get(list_leases))
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .layer(middleware::from_fn(deadline));

    Router::new()
        .route("/health", get(health))
        .merge(api)
        .fallback(unknown)
        .layer(DefaultBodyLimit::max(BODY_CAP))
        .with_state(state)
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    db: Db,
    adapter: Arc<dyn Adapter>,
) -> std::io::Result<()> {
    axum::serve(listener, router(db, adapter)).await
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match &self {
            Error::Db(_) | Error::Schema(_) | Error::Adapter(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Error::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Error::Forbidden(_) => StatusCode::FORBIDDEN,
            Error::NotFound => StatusCode::NOT_FOUND,
            Error::Conflict(_) => StatusCode::CONFLICT,
            Error::BadRequest(_) => StatusCode::BAD_REQUEST,
            Error::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Error::Unavailable(_) => StatusCode::NOT_IMPLEMENTED,
        };
        if matches!(&self, Error::Db(_) | Error::Schema(_) | Error::Adapter(_)) {
            // Local stderr only. Never a credential: nothing here carries one.
            eprintln!("castellan-api: {self}");
        }
        (status, Json(json!({ "error": self.code() }))).into_response()
    }
}

async fn deadline(req: Request, next: Next) -> Response {
    with_deadline(req, next, REQUEST_TIMEOUT).await
}

async fn with_deadline(req: Request, next: Next, limit: std::time::Duration) -> Response {
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(response) => response,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({ "error": "deadline_exceeded" })),
        )
            .into_response(),
    }
}

async fn authenticate(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    match auth::authenticate(&state.db, req.headers()).await {
        Ok(principal) => {
            req.extensions_mut().insert(principal);
            next.run(req).await
        }
        Err(e) => e.into_response(),
    }
}

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

async fn unknown() -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "unknown_route" })),
    )
}

fn idem_key(headers: &HeaderMap) -> Result<String> {
    let key = headers
        .get("idempotency-key")
        .ok_or(Error::BadRequest("idempotency_key_required"))?
        .to_str()
        .map_err(|_| Error::BadRequest("idempotency_key_invalid"))?;
    if key.is_empty() || key.len() > 128 || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::BadRequest("idempotency_key_invalid"));
    }
    Ok(key.to_string())
}

/// Canonical payload fingerprint: the parsed struct serialised with serde's sorted maps.
fn fingerprint<T: serde::Serialize>(body: &T) -> Result<String> {
    let bytes = serde_json::to_vec(body).map_err(|_| Error::BadRequest("invalid_body"))?;
    Ok(crate::cipher::hex(&Sha256::digest(&bytes)))
}

#[derive(serde::Deserialize, serde::Serialize)]
struct CreateBody {
    image: String,
    #[serde(default = "ephemeral")]
    kind: String,
    /// Accepted and ignored in A4a: TTL belongs to leases (A4b).
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

fn ephemeral() -> String {
    "ephemeral".to_string()
}

async fn create_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Json(body): Json<CreateBody>,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    match body.kind.as_str() {
        "ephemeral" => {}
        // docs/concept.md §5.6: persistent creation is refused until park/resume (A7).
        "persistent" => return Err(Error::Conflict("persistent_requires_a7")),
        _ => return Err(Error::BadRequest("invalid_kind")),
    }
    let fingerprint = fingerprint(&body)?;
    let image_id = state
        .db
        .image_id(&principal.tenant_id, &body.image)
        .await?
        .ok_or(Error::NotFound)?;
    let id = format!("sb-{}", crate::random_hex(8));
    let reserve = state
        .db
        .reserve_sandbox(
            &principal.tenant_id,
            &key,
            &fingerprint,
            &id,
            &image_id,
            &body.kind,
        )
        .await?;
    match reserve {
        Reserve::Replay(prior) => {
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &prior)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
        Reserve::New => {
            let spec = CreateSpec {
                sandbox_id: id.clone(),
                image: body.image.clone(),
                kind: body.kind.clone(),
            };
            if let Err(e) = state.adapter.create(&spec) {
                let _ = state
                    .db
                    .set_status(&principal.tenant_id, &id, Status::Failed)
                    .await;
                return Err(e);
            }
            state
                .db
                .set_status(&principal.tenant_id, &id, Status::Ready)
                .await?;
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
    }
}

async fn list_sandboxes(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<crate::catalog::Sandbox>>> {
    Ok(Json(state.db.sandboxes(&principal.tenant_id).await?))
}

async fn get_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<crate::catalog::Sandbox>> {
    state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .map(Json)
        .ok_or(Error::NotFound)
}

#[derive(serde::Deserialize)]
struct ExecBody {
    argv: Vec<String>,
    #[serde(default)]
    max_bytes: Option<usize>,
}

async fn exec(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(body): Json<ExecBody>,
) -> Result<Json<Value>> {
    let sandbox = state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    if body.argv.is_empty() || body.argv.len() > 64 || body.argv.iter().any(|a| a.len() > 4096) {
        return Err(Error::BadRequest("invalid_argv"));
    }
    if !matches!(sandbox.status, Status::Ready | Status::Running) {
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    if sandbox.status == Status::Ready {
        state
            .db
            .set_status(&principal.tenant_id, &id, Status::Running)
            .await?;
    }
    let limit = body.max_bytes.unwrap_or(EXEC_CAP).min(EXEC_CAP);
    let out = state.adapter.exec(&id, &body.argv, limit)?;
    Ok(Json(json!({
        "exit_code": out.exit_code,
        "stdout": out.stdout,
        "truncated": out.truncated,
    })))
}

#[derive(serde::Deserialize)]
struct FileQuery {
    path: String,
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/') && path.len() <= 1024 && !path.contains("..") && !path.contains('\0')
}

async fn put_file(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(query): Query<FileQuery>,
    data: Bytes,
) -> Result<(StatusCode, Json<Value>)> {
    let sandbox = state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    if !matches!(sandbox.status, Status::Ready | Status::Running) {
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    if !valid_path(&query.path) {
        return Err(Error::BadRequest("invalid_path"));
    }
    state.adapter.put(&id, &query.path, &data)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "path": query.path, "bytes": data.len() })),
    ))
}

async fn get_file(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Response> {
    state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    if !valid_path(&query.path) {
        return Err(Error::BadRequest("invalid_path"));
    }
    let data = state.adapter.get(&id, &query.path, crate::BODY_CAP)?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        data,
    )
        .into_response())
}

#[derive(serde::Deserialize, serde::Serialize)]
struct SnapshotBody {
    name: String,
}

async fn snapshot(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<SnapshotBody>,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    if body.name.is_empty()
        || body.name.len() > 128
        || !body.name.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::BadRequest("invalid_name"));
    }
    let sandbox = state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    if !matches!(
        sandbox.status,
        Status::Ready | Status::Running | Status::Stopped
    ) {
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    let fingerprint = fingerprint(&body)?;
    let snapshot_id = format!("snap-{}", crate::random_hex(8));
    match state
        .db
        .reserve_snapshot(
            &principal.tenant_id,
            &key,
            &fingerprint,
            &snapshot_id,
            &id,
            &body.name,
        )
        .await?
    {
        Reserve::Replay(prior) => {
            let snap = state
                .db
                .snapshot(&principal.tenant_id, &prior)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(snap)).into_response())
        }
        Reserve::New => {
            state
                .db
                .set_status(&principal.tenant_id, &id, Status::Snapshotting)
                .await?;
            state.adapter.snapshot(&id, &body.name)?;
            // v1 captures stopped only (docs/concept.md §5.4).
            state
                .db
                .set_status(&principal.tenant_id, &id, Status::Stopped)
                .await?;
            let snap = state
                .db
                .snapshot(&principal.tenant_id, &snapshot_id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(snap)).into_response())
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct BranchBody {
    /// Accepted and ignored in A4a: TTL belongs to leases (A4b).
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

async fn branch(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<BranchBody>,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let snap = state
        .db
        .snapshot(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    let fingerprint = fingerprint(&body)?;
    let sandbox_id = format!("sb-{}", crate::random_hex(8));
    match state
        .db
        .reserve_branch(
            &principal.tenant_id,
            &key,
            &fingerprint,
            &sandbox_id,
            &snap.id,
        )
        .await?
    {
        Reserve::Replay(prior) => {
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &prior)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
        Reserve::New => {
            let spec = CreateSpec {
                sandbox_id: sandbox_id.clone(),
                image: snap.sandbox_id.clone(),
                kind: "ephemeral".to_string(),
            };
            if let Err(e) = state.adapter.branch(&snap.sandbox_id, &spec) {
                let _ = state
                    .db
                    .set_status(&principal.tenant_id, &sandbox_id, Status::Failed)
                    .await;
                return Err(e);
            }
            state
                .db
                .set_status(&principal.tenant_id, &sandbox_id, Status::Ready)
                .await?;
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &sandbox_id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
    }
}

async fn destroy_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let sandbox = state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    if sandbox.status == Status::Destroyed {
        return Ok(Json(json!({ "id": id, "status": "destroyed" })));
    }
    if !can_transition(sandbox.status, Status::Destroyed) {
        return Err(Error::Conflict("invalid_transition"));
    }
    state
        .db
        .set_status(&principal.tenant_id, &id, Status::Destroyed)
        .await?;
    // The fake adapter may already be gone; destroy is idempotent at the boundary.
    match state.adapter.destroy(&id) {
        Ok(()) | Err(Error::NotFound) => {}
        Err(e) => return Err(e),
    }
    Ok(Json(json!({ "id": id, "status": "destroyed" })))
}

async fn list_leases(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<crate::catalog::Lease>>> {
    Ok(Json(state.db.leases(&principal.tenant_id).await?))
}

#[derive(serde::Deserialize)]
struct MintBody {
    principal_id: String,
    #[serde(default)]
    expires_at: Option<i64>,
}

async fn mint_token(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Json(body): Json<MintBody>,
) -> Result<Json<Value>> {
    // An agent that could mint credentials could mint a human one. Human only.
    if principal.kind != Kind::Human {
        return Err(Error::Forbidden("agent_cannot_mint_token"));
    }
    state
        .db
        .principal_kind(&principal.tenant_id, &body.principal_id)
        .await?
        .ok_or(Error::NotFound)?;
    let (id, secret, token) = auth::mint();
    state
        .db
        .insert_token(
            &principal.tenant_id,
            &id,
            &body.principal_id,
            &auth::hash(&secret),
            body.expires_at,
        )
        .await?;
    Ok(Json(json!({
        "id": id,
        "token": token,
        "principal_id": body.principal_id,
        "expires_at": body.expires_at,
    })))
}

async fn list_tokens(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<crate::catalog::TokenRow>>> {
    Ok(Json(state.db.tokens(&principal.tenant_id).await?))
}

async fn revoke_token(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    match state.db.revoke_token(&principal.tenant_id, &id).await? {
        Revoked::Unknown => Err(Error::NotFound),
        Revoked::Now | Revoked::Already => Ok(Json(json!({ "id": id, "revoked": true }))),
    }
}

/// Approvals are human-only and the gate itself is A4b. An agent is refused here, before
/// anything is written; a human gets an explicit 501, not a fake success.
async fn mint_approval(Extension(principal): Extension<Principal>) -> Result<Json<Value>> {
    refuse_agent(&principal)?;
    Err(Error::Unavailable("approval_gate_is_a4b"))
}

async fn widen_approval(
    Extension(principal): Extension<Principal>,
    Path(_id): Path<String>,
) -> Result<Json<Value>> {
    refuse_agent(&principal)?;
    Err(Error::Unavailable("approval_gate_is_a4b"))
}

fn refuse_agent(principal: &Principal) -> Result<()> {
    if principal.kind == Kind::Agent {
        return Err(Error::Forbidden("agent_cannot_approve"));
    }
    Ok(())
}

/// One check per non-trivial branch: the per-request deadline actually fires.
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use axum::body::Body;
    use axum::routing::get as rget;
    use tower::ServiceExt;

    #[tokio::test]
    async fn deadline_turns_a_slow_handler_into_504() {
        let app: Router = Router::new()
            .route(
                "/slow",
                rget(|| async { tokio::time::sleep(Duration::from_secs(5)).await }),
            )
            .layer(middleware::from_fn(|req, next| {
                with_deadline(req, next, Duration::from_millis(20))
            }));
        let response = app
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    }

    #[test]
    fn fingerprints_are_canonical() {
        let a: CreateBody = serde_json::from_str(r#"{"image":"i"}"#).unwrap();
        let b: CreateBody = serde_json::from_str(r#"{"kind":"ephemeral","image":"i"}"#).unwrap();
        assert_eq!(fingerprint(&a).unwrap(), fingerprint(&b).unwrap());
        let c: CreateBody = serde_json::from_str(r#"{"image":"j"}"#).unwrap();
        assert_ne!(fingerprint(&a).unwrap(), fingerprint(&c).unwrap());
    }

    #[test]
    fn paths_are_validated() {
        assert!(valid_path("/workspace/a.txt"));
        assert!(!valid_path("workspace/a.txt"));
        assert!(!valid_path("/workspace/../etc/passwd"));
    }

    #[test]
    fn now_is_milliseconds() {
        assert!(crate::now_ms() > 1_700_000_000_000);
    }
}
