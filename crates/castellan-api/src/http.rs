//! HTTP API: every handler authorises the caller against the resource's tenant.
//!
//! Cross-tenant is 404, never 403 (the resource is not disclosed). Unknown routes are an
//! explicit error, never a stub. One Authorization header per request and one deadline per
//! request; a 32 KiB body cap on every route that reads a body. List responses are bounded
//! by [`LIST_CAP`] and page by keyset cursor `?after=<created_at>:<id>` over the item's own
//! `created_at` and `id`, which every list item carries.
//!
//! Adapter calls are blocking, so each one runs in `spawn_blocking` under the request
//! deadline: a hung backend answers 504 instead of pinning an async worker. Mutations that
//! change the backend and then the catalog run in a spawned task, so a dropped request
//! future (deadline, disconnecting client) cannot leave the two disagreeing.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Extension, Json, Router};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::adapter::{Adapter, AdapterError, CreateSpec, ExecSpec, SnapshotSpec};
use crate::auth::{self, Kind, Principal};
use crate::catalog::{After, Db, Reserve, Revoked};
use crate::{
    AGENT_TOKEN_MAX_MS, BODY_CAP, EXEC_CAP, EXEC_DEADLINE, Error, LIST_CAP, LIST_DEFAULT,
    REQUEST_TIMEOUT, Result, Status, can_transition,
};

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub adapter: Arc<dyn Adapter>,
}

pub fn router(db: Db, adapter: Arc<dyn Adapter>) -> Router {
    router_with(db, adapter, REQUEST_TIMEOUT)
}

/// The deadline is a parameter so a check can prove the adapter path is interruptible.
pub fn router_with(db: Db, adapter: Arc<dyn Adapter>, deadline: Duration) -> Router {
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
        .layer(middleware::from_fn(move |req, next| {
            with_deadline(req, next, deadline)
        }));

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

async fn with_deadline(req: Request, next: Next, limit: Duration) -> Response {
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

/// A dead catalog is not a healthy process: the listener would answer 500 for ever.
async fn health(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    match state.db.ping().await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ok" }))),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unavailable" })),
        ),
    }
}

async fn unknown() -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "error": "unknown_route" })),
    )
}

/// One blocking adapter call, off the async worker, so the request deadline can fire and a
/// hung backend cannot pin the runtime.
async fn run_adapter<T, F>(adapter: Arc<dyn Adapter>, f: F) -> Result<T>
where
    F: FnOnce(&dyn Adapter) -> std::result::Result<T, AdapterError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::task::spawn_blocking(move || f(adapter.as_ref())).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(Error::Adapter("adapter task failed".into())),
    }
}

fn join(e: tokio::task::JoinError) -> Error {
    Error::Adapter(format!("catalog task failed: {e}"))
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

/// The idempotency operation: method, route template and path id. Together with the body
/// fingerprint it makes a key reusable only for exactly the same request.
fn operation(method: &str, route: &str) -> String {
    format!("{method} {route}")
}

fn parse<T: serde::de::DeserializeOwned>(body: &Bytes) -> Result<T> {
    serde_json::from_slice(body).map_err(|_| Error::BadRequest("invalid_body"))
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Paging {
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    after: Option<String>,
}

impl Paging {
    fn limit(&self) -> i64 {
        self.limit.unwrap_or(LIST_DEFAULT).clamp(1, LIST_CAP)
    }

    fn after(&self) -> Result<Option<(i64, String)>> {
        let Some(raw) = self.after.as_deref() else {
            return Ok(None);
        };
        let (at, id) = raw
            .split_once(':')
            .ok_or(Error::BadRequest("invalid_cursor"))?;
        let at: i64 = at
            .parse()
            .map_err(|_| Error::BadRequest("invalid_cursor"))?;
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::BadRequest("invalid_cursor"));
        }
        Ok(Some((at, id.to_string())))
    }
}

fn after<'a>(cursor: &'a Option<(i64, String)>) -> After<'a> {
    cursor.as_ref().map(|(at, id)| (*at, id.as_str()))
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    image: String,
    #[serde(default = "ephemeral")]
    kind: String,
    /// Refused in A4a: TTL belongs to leases (A4b). Accepting it and ignoring it would
    /// hand a caller a sandbox that never expires.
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
    body: Bytes,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let body: CreateBody = parse(&body)?;
    if body.ttl_seconds.is_some() {
        return Err(Error::BadRequest("ttl_seconds_is_a4b"));
    }
    match body.kind.as_str() {
        "ephemeral" => {}
        // docs/concept.md §5.6: persistent creation is refused until park/resume (A7).
        "persistent" => return Err(Error::Conflict("persistent_requires_a7")),
        _ => return Err(Error::BadRequest("invalid_kind")),
    }
    let operation = operation("POST", "/v1/sandboxes");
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
            &principal.id,
            &key,
            &operation,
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
            // A replay answers 200 with the stored resource: nothing was created now.
            Ok((StatusCode::OK, Json(sandbox)).into_response())
        }
        Reserve::New => {
            let spec = CreateSpec {
                tenant: principal.tenant_id.clone(),
                sandbox_id: id.clone(),
                image: body.image.clone(),
                kind: body.kind.clone(),
            };
            let task = tokio::spawn(create_now(
                state.clone(),
                principal.tenant_id.clone(),
                id.clone(),
                spec,
            ));
            // A failed attempt releases its key: the retry is a new attempt, not a replay
            // of a row that is already `failed`.
            if let Err(e) = task.await.map_err(join)? {
                let _ = state
                    .db
                    .release_key(&principal.tenant_id, &principal.id, &key)
                    .await;
                return Err(e);
            }
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
    }
}

/// Backend first, catalog second, and a guest that outlived its row is killed.
async fn create_now(state: AppState, tenant: String, id: String, spec: CreateSpec) -> Result<()> {
    match run_adapter(state.adapter.clone(), move |a| a.create(&spec)).await {
        Ok(created) if created.fence_ok => {}
        Ok(_) => {
            let _ = state.db.set_status(&tenant, &id, Status::Failed).await;
            return Err(Error::Adapter("fence_attestation_failed".into()));
        }
        Err(e) => {
            let _ = state.db.set_status(&tenant, &id, Status::Failed).await;
            return Err(e);
        }
    }
    if let Err(e) = state.db.set_status(&tenant, &id, Status::Ready).await {
        // The guest exists but the catalog no longer accepts it (a destroy raced the
        // create, or the connection died): kill the guest rather than leave it unowned.
        let owned = state.adapter.clone();
        let (tenant, id) = (tenant.clone(), id.clone());
        let _ = run_adapter(owned, move |a| a.destroy(&tenant, &id)).await;
        return Err(e);
    }
    Ok(())
}

async fn list_sandboxes(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(paging): Query<Paging>,
) -> Result<Json<Vec<crate::catalog::Sandbox>>> {
    let cursor = paging.after()?;
    Ok(Json(
        state
            .db
            .sandboxes(&principal.tenant_id, paging.limit(), after(&cursor))
            .await?,
    ))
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
#[serde(deny_unknown_fields)]
struct ExecBody {
    argv: Vec<String>,
    #[serde(default)]
    max_bytes: Option<usize>,
}

async fn exec(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<Value>> {
    let body: ExecBody = parse(&body)?;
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
    let spec = ExecSpec {
        tenant: principal.tenant_id.clone(),
        sandbox_id: id,
        argv: body.argv,
        limit: body.max_bytes.unwrap_or(EXEC_CAP).min(EXEC_CAP),
        deadline: EXEC_DEADLINE,
    };
    let out = run_adapter(state.adapter.clone(), move |a| a.exec(&spec)).await?;
    Ok(Json(json!({
        "exit_code": out.exit_code,
        // Bytes in, text out: the adapter truncates bytes, the edge decodes.
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "truncated": out.truncated,
    })))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
    let (tenant, path) = (principal.tenant_id.clone(), query.path.clone());
    let bytes = data.len();
    let (id, data) = (id, data.to_vec());
    run_adapter(state.adapter.clone(), move |a| {
        a.put(&tenant, &id, &path, &data)
    })
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "path": query.path, "bytes": bytes })),
    ))
}

async fn get_file(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Response> {
    let sandbox = state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    // Same guard as put: a failed, stopped or destroyed sandbox has no live filesystem.
    if !matches!(sandbox.status, Status::Ready | Status::Running) {
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    if !valid_path(&query.path) {
        return Err(Error::BadRequest("invalid_path"));
    }
    let (tenant, path) = (principal.tenant_id.clone(), query.path.clone());
    let data = run_adapter(state.adapter.clone(), move |a| {
        a.get(&tenant, &id, &path, BODY_CAP)
    })
    .await?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        data,
    )
        .into_response())
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotBody {
    name: String,
}

async fn snapshot(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let body: SnapshotBody = parse(&body)?;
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
    let operation = operation("POST", &format!("/v1/sandboxes/{id}/snapshots"));
    let fingerprint = fingerprint(&body)?;
    let snapshot_id = format!("snap-{}", crate::random_hex(8));
    let reserve = state
        .db
        .reserve_snapshot(
            &principal.tenant_id,
            &principal.id,
            &key,
            &operation,
            &fingerprint,
            &snapshot_id,
            &id,
            &body.name,
        )
        .await?;
    match reserve {
        // The replay is answered first, from the stored snapshot, whatever the sandbox's
        // state is now: a retry after a destroy must not become a 409.
        Reserve::Replay(prior) => {
            let snap = state
                .db
                .snapshot(&principal.tenant_id, &prior)
                .await?
                .ok_or(Error::Conflict("snapshot_incomplete"))?;
            Ok((StatusCode::OK, Json(snap)).into_response())
        }
        Reserve::New => {
            if !matches!(
                sandbox.status,
                Status::Ready | Status::Running | Status::Stopped
            ) {
                // This attempt claimed the key and wrote a pending row; free both.
                let _ = state
                    .db
                    .discard_snapshot(&principal.tenant_id, &snapshot_id)
                    .await;
                let _ = state
                    .db
                    .release_key(&principal.tenant_id, &principal.id, &key)
                    .await;
                return Err(Error::Conflict("sandbox_not_ready"));
            }
            let was_running = sandbox.status == Status::Running;
            // Snapshotting is published before the backend is asked, so a concurrent
            // request sees the sandbox busy; the row itself stays pending and invisible.
            state
                .db
                .set_status(&principal.tenant_id, &id, Status::Snapshotting)
                .await?;
            let spec = SnapshotSpec {
                tenant: principal.tenant_id.clone(),
                sandbox_id: id.clone(),
                snapshot_id: snapshot_id.clone(),
                name: body.name.clone(),
            };
            let task = tokio::spawn(snapshot_now(
                state.clone(),
                principal.clone(),
                key,
                spec,
                was_running,
            ));
            task.await.map_err(join)??;
            let snap = state
                .db
                .snapshot(&principal.tenant_id, &snapshot_id)
                .await?
                .ok_or(Error::Conflict("snapshot_incomplete"))?;
            Ok((StatusCode::CREATED, Json(snap)).into_response())
        }
    }
}

/// Take the capture, then commit it. A failure takes the §3 failure edge, publishes
/// nothing and frees the key; a running sandbox is returned to running (§5.4).
async fn snapshot_now(
    state: AppState,
    principal: Principal,
    key: String,
    spec: SnapshotSpec,
    was_running: bool,
) -> Result<()> {
    let tenant = principal.tenant_id.clone();
    let sandbox_id = spec.sandbox_id.clone();
    let snapshot_id = spec.snapshot_id.clone();
    match run_adapter(state.adapter.clone(), move |a| a.snapshot(&spec)).await {
        Ok(_capture) => {}
        Err(e) => {
            // Snapshotting -> Stopped: the local copy is kept, nothing is published.
            let _ = state
                .db
                .set_status(&tenant, &sandbox_id, Status::Stopped)
                .await;
            let _ = state.db.discard_snapshot(&tenant, &snapshot_id).await;
            let _ = state.db.release_key(&tenant, &principal.id, &key).await;
            return Err(e);
        }
    }
    state.db.commit_snapshot(&tenant, &snapshot_id).await?;
    let to = if was_running {
        Status::Running
    } else {
        Status::Stopped
    };
    state.db.set_status(&tenant, &sandbox_id, to).await?;
    Ok(())
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct BranchBody {
    /// Refused in A4a: TTL belongs to leases (A4b).
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

async fn branch(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let body: BranchBody = parse(&body)?;
    if body.ttl_seconds.is_some() {
        return Err(Error::BadRequest("ttl_seconds_is_a4b"));
    }
    let snap = state
        .db
        .snapshot(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    let operation = operation("POST", &format!("/v1/snapshots/{id}/branches"));
    let fingerprint = fingerprint(&body)?;
    let sandbox_id = format!("sb-{}", crate::random_hex(8));
    let reserve = state
        .db
        .reserve_branch(
            &principal.tenant_id,
            &principal.id,
            &key,
            &operation,
            &fingerprint,
            &sandbox_id,
            &snap.id,
        )
        .await?;
    match reserve {
        Reserve::Replay(prior) => {
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &prior)
                .await?
                .ok_or(Error::NotFound)?;
            // A replay answers 200 with the stored resource: nothing was created now.
            Ok((StatusCode::OK, Json(sandbox)).into_response())
        }
        Reserve::New => {
            let spec = CreateSpec {
                tenant: principal.tenant_id.clone(),
                sandbox_id: sandbox_id.clone(),
                image: snap.sandbox_id.clone(),
                kind: "ephemeral".to_string(),
            };
            let task = tokio::spawn(branch_now(
                state.clone(),
                principal.tenant_id.clone(),
                sandbox_id.clone(),
                snap.id.clone(),
                spec,
            ));
            // A failed attempt releases its key, so a retry is a new attempt.
            if let Err(e) = task.await.map_err(join)? {
                let _ = state
                    .db
                    .release_key(&principal.tenant_id, &principal.id, &key)
                    .await;
                return Err(e);
            }
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &sandbox_id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
    }
}

async fn branch_now(
    state: AppState,
    tenant: String,
    id: String,
    snapshot_id: String,
    spec: CreateSpec,
) -> Result<()> {
    let branch_tenant = tenant.clone();
    let made = run_adapter(state.adapter.clone(), move |a| {
        a.branch(&branch_tenant, &snapshot_id, &spec)
    })
    .await;
    match made {
        Ok(created) if created.fence_ok => {}
        Ok(_) => {
            let _ = state.db.set_status(&tenant, &id, Status::Failed).await;
            return Err(Error::Adapter("fence_attestation_failed".into()));
        }
        Err(e) => {
            let _ = state.db.set_status(&tenant, &id, Status::Failed).await;
            return Err(e);
        }
    }
    if let Err(e) = state.db.set_status(&tenant, &id, Status::Ready).await {
        let owned = state.adapter.clone();
        let (tenant, id) = (tenant.clone(), id.clone());
        let _ = run_adapter(owned, move |a| a.destroy(&tenant, &id)).await;
        return Err(e);
    }
    Ok(())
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
    // Backend first: a row marked `destroyed` in front of a live guest cannot be retried,
    // because the retry would take the early return above.
    let (tenant, owned) = (principal.tenant_id.clone(), id.clone());
    match run_adapter(state.adapter.clone(), move |a| a.destroy(&tenant, &owned)).await {
        Ok(()) | Err(Error::NotFound) => {}
        Err(e) => return Err(e),
    }
    state
        .db
        .set_status(&principal.tenant_id, &id, Status::Destroyed)
        .await?;
    Ok(Json(json!({ "id": id, "status": "destroyed" })))
}

async fn list_leases(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(paging): Query<Paging>,
) -> Result<Json<Vec<crate::catalog::Lease>>> {
    let cursor = paging.after()?;
    Ok(Json(
        state
            .db
            .leases(&principal.tenant_id, paging.limit(), after(&cursor))
            .await?,
    ))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MintBody {
    principal_id: String,
    #[serde(default)]
    expires_at: Option<i64>,
}

async fn mint_token(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    body: Bytes,
) -> Result<Response> {
    // An agent that could mint credentials could mint a human one. Human only.
    if principal.kind != Kind::Human {
        return Err(Error::Forbidden("agent_cannot_mint_token"));
    }
    let body: MintBody = parse(&body)?;
    let target = state
        .db
        .principal_kind(&principal.tenant_id, &body.principal_id)
        .await?
        .ok_or(Error::NotFound)?;
    // A human mints for itself or for an agent. Minting for another human is
    // impersonation with no record, so it is refused rather than allowed and audited.
    if target == "human" && body.principal_id != principal.id {
        return Err(Error::Forbidden("cannot_mint_for_another_human"));
    }
    let now = crate::clock_ms()?;
    let expires_at = match (target.as_str(), body.expires_at) {
        ("agent", None) => return Err(Error::BadRequest("agent_token_requires_expiry")),
        ("agent", Some(t)) if t <= now => return Err(Error::BadRequest("expiry_in_the_past")),
        ("agent", Some(t)) if t > now + AGENT_TOKEN_MAX_MS => {
            return Err(Error::BadRequest("expiry_beyond_ceiling"));
        }
        ("agent", Some(t)) => Some(t),
        (_, Some(t)) if t <= now => return Err(Error::BadRequest("expiry_in_the_past")),
        (_, t) => t,
    };
    let (id, secret, token) = auth::mint();
    state
        .db
        .insert_token(
            &principal.tenant_id,
            &id,
            &body.principal_id,
            &auth::hash(&secret),
            &principal.id,
            expires_at,
        )
        .await?;
    Ok((
        // The plaintext is in this body and nowhere else: it must not be cached.
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "id": id,
            "token": token,
            "principal_id": body.principal_id,
            "expires_at": expires_at,
        })),
    )
        .into_response())
}

async fn list_tokens(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(paging): Query<Paging>,
) -> Result<Json<Vec<crate::catalog::TokenRow>>> {
    let cursor = paging.after()?;
    // A human sees the tenant's tokens; an agent sees only the one it authenticated with.
    let only = match principal.kind {
        Kind::Human => None,
        Kind::Agent => Some(principal.token_id.clone()),
    };
    Ok(Json(
        state
            .db
            .tokens(
                &principal.tenant_id,
                only.as_deref(),
                paging.limit(),
                after(&cursor),
            )
            .await?,
    ))
}

async fn revoke_token(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    // A human may revoke any token in the tenant; an agent only the token it holds. Without
    // this, an agent could revoke every human credential in its tenant and keep its own,
    // inverting the human-over-agent control the slice exists to establish.
    if principal.kind != Kind::Human && principal.token_id != id {
        return Err(Error::NotFound);
    }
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

/// An allow-list: a principal kind added later is refused by default, like `mint_token`.
fn refuse_agent(principal: &Principal) -> Result<()> {
    if principal.kind != Kind::Human {
        return Err(Error::Forbidden("agent_cannot_approve"));
    }
    Ok(())
}

/// One check per non-trivial branch: the per-request deadline actually fires.
#[cfg(test)]
mod tests {
    use super::*;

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
    fn unknown_body_fields_are_refused() {
        assert!(serde_json::from_str::<CreateBody>(r#"{"image":"i","knd":"ephemeral"}"#).is_err());
        assert!(serde_json::from_str::<CreateBody>(r#"{"image":"i","ttl_seconds":4}"#).is_ok());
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
