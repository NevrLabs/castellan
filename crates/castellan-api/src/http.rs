//! HTTP API: every handler authorises the caller against the resource's tenant.
//!
//! Cross-tenant is 404, never 403 (the resource is not disclosed). Unknown routes are an
//! explicit error, never a stub. One Authorization header per request and one deadline per
//! request, `/health` included; a 32 KiB body cap on every route that reads a body. List
//! responses are bounded by [`LIST_CAP`] and page by keyset cursor
//! `?after=<created_at>:<id>` over the item's own `created_at` and `id`, newest first,
//! which every list item carries.
//!
//! Adapter calls are blocking, so each one runs in `spawn_blocking` under the request
//! deadline: a hung backend answers 504 instead of pinning an async worker. Create, branch
//! and snapshot run in a spawned task, so a dropped request future (deadline, disconnecting
//! client) cannot leave the backend and the catalog disagreeing — the task also frees its
//! idempotency key and settles a pending row it did not publish. Destroy is the exception:
//! it runs inside the request, backend first, and a retry converges on `NotFound`, so a
//! dropped future costs one retry and never a live guest behind a `destroyed` row.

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

use crate::adapter::{Adapter, AdapterError, BranchSpec, CreateSpec, ExecSpec, SnapshotSpec};
use crate::auth::{self, Kind, Principal};
use crate::catalog::{After, Db, Reserve, Revoked};
use crate::{
    AGENT_TOKEN_MAX_MS, BODY_CAP, EXEC_CAP, EXEC_DEADLINE, Error, LIST_CAP, LIST_DEFAULT,
    REQUEST_TIMEOUT, Result, Status,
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
        .route("/v1/sandboxes/{id}/start", post(start_sandbox))
        .route("/v1/sandboxes/{id}/files", put(put_file).get(get_file))
        .route("/v1/sandboxes/{id}/snapshots", post(snapshot))
        .route("/v1/snapshots/{id}/branches", post(branch))
        .route("/v1/leases", get(list_leases))
        .layer(middleware::from_fn_with_state(state.clone(), authenticate));

    Router::new()
        .route("/health", get(health))
        .merge(api)
        .fallback(unknown)
        .layer(DefaultBodyLimit::max(BODY_CAP))
        // Outermost, so `/health` and the fallback are bounded too: an unauthenticated
        // request must not be able to hold a connection on a wedged catalog.
        .layer(middleware::from_fn(move |req, next| {
            with_deadline(req, next, deadline)
        }))
        .with_state(state)
}

/// Cleartext bearer tokens stay on loopback until there is a TLS door.
pub fn loopback_only(addr: std::net::SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        return Err(Error::BadRequest("bind_must_be_loopback"));
    }
    Ok(())
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    db: Db,
    adapter: Arc<dyn Adapter>,
) -> std::io::Result<()> {
    // Reconcile before the first request, and not in `Db::open`: `bootstrap` opens the same
    // catalog while this process may be running, and must not fail live creates.
    if let Err(e) = db.reconcile_startup().await {
        eprintln!("castellan-api: reconcile: {e}");
        return Err(std::io::Error::other("catalog reconcile failed"));
    }
    axum::serve(listener, router(db, adapter)).await
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match &self {
            Error::Db(_) | Error::Schema(_) | Error::Adapter(_) | Error::AdapterStatus(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            Error::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Error::Forbidden(_) => StatusCode::FORBIDDEN,
            Error::NotFound => StatusCode::NOT_FOUND,
            Error::Conflict(_) => StatusCode::CONFLICT,
            Error::BadRequest(_) => StatusCode::BAD_REQUEST,
            Error::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Error::Unavailable(_) => StatusCode::NOT_IMPLEMENTED,
            Error::Deadline(_) => StatusCode::GATEWAY_TIMEOUT,
        };
        if matches!(
            &self,
            Error::Db(_) | Error::Schema(_) | Error::Adapter(_) | Error::AdapterStatus(_)
        ) {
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
            let task = tokio::spawn(create_now(state.clone(), principal.clone(), key, spec));
            // The key is freed inside the task, not here: a future dropped at the deadline
            // must not spend it on a row the backend has already failed.
            task.await.map_err(join)??;
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
    }
}

/// A failed attempt is a `failed` row and a free key: the retry is a new attempt, not a
/// replay of a row that already failed.
async fn fail_attempt(state: &AppState, principal: &Principal, key: &str, id: &str) {
    let _ = state
        .db
        .set_status(&principal.tenant_id, id, Status::Failed)
        .await;
    let _ = state
        .db
        .release_key(&principal.tenant_id, &principal.id, key)
        .await;
}

/// Kill a guest the catalog will not own. `NotFound` is success: there is nothing to kill.
async fn destroy_guest(state: &AppState, tenant: &str, id: &str) -> bool {
    let (tenant, id) = (tenant.to_string(), id.to_string());
    match run_adapter(state.adapter.clone(), move |a| a.destroy(&tenant, &id)).await {
        Ok(()) | Err(Error::NotFound) => true,
        Err(_) => false,
    }
}

/// Backend first, catalog second; a guest whose fence failed is destroyed (§9).
async fn create_now(
    state: AppState,
    principal: Principal,
    key: String,
    spec: CreateSpec,
) -> Result<()> {
    let id = spec.sandbox_id.clone();
    let fence_ok = match run_adapter(state.adapter.clone(), move |a| a.create(&spec)).await {
        // `create` returning `Err` leaves nothing running: nothing to clean up.
        Ok(created) => created.fence_ok,
        Err(e) => {
            fail_attempt(&state, &principal, &key, &id).await;
            return Err(e);
        }
    };
    if !fence_ok {
        // §9: missing or failed fence stops the isolate. The guest booted, so the row is
        // the only thing that can name it — destroy it before the row is called `failed`,
        // and leave the row `failed` (a DELETE retries it) even if the destroy fails.
        let destroyed = destroy_guest(&state, &principal.tenant_id, &id).await;
        fail_attempt(&state, &principal, &key, &id).await;
        let code = if destroyed {
            "fence_attestation_failed"
        } else {
            // The guest booted, the fence failed and the destroy failed: it is still running
            // and unattested. A plain `adapter_failure` would hide the one fact the caller
            // has to act on, so the code says it. The row stays `failed`, which DELETE
            // retries.
            "fence_failed_guest_running"
        };
        return Err(Error::AdapterStatus(code));
    }
    if let Err(e) = state
        .db
        .set_status(&principal.tenant_id, &id, Status::Ready)
        .await
    {
        // The guest exists but the catalog no longer accepts it (a destroy raced the
        // create, or the connection died): kill the guest rather than leave it unowned.
        let _ = destroy_guest(&state, &principal.tenant_id, &id).await;
        fail_attempt(&state, &principal, &key, &id).await;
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
    // Ready -> Running is a transition two first-execs can race for. Losing the compare-and-
    // set is fine only if the row really is running now: a snapshot that got there first
    // must not be exec'd.
    if sandbox.status == Status::Ready
        && !state
            .db
            .set_status_from(&principal.tenant_id, &id, Status::Ready, Status::Running)
            .await?
    {
        let now = state
            .db
            .sandbox(&principal.tenant_id, &id)
            .await?
            .ok_or(Error::NotFound)?;
        if now.status != Status::Running {
            return Err(Error::Conflict("sandbox_not_ready"));
        }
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

/// §3 `Ready -> Running` (first exec or service start) and `Stopped -> Running` (start);
/// `running` is idempotent. `ready` and `running` both name a **booted** guest, so a
/// `ready` start moves only the catalog. The claim is taken before any backend call, so two
/// starts — or a start and a snapshot — cannot both act on one row: the loser gets
/// `sandbox_busy`.
async fn start_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let sandbox = state
        .db
        .sandbox(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    match sandbox.status {
        // Already up: idempotent, and never a second start on a running guest.
        Status::Running => {}
        // A `ready` guest is booted (§3: `Creating -> Ready` is "restored, fence verified"),
        // so starting it would be the mirror of the snapshot defect: only the catalog moves.
        Status::Ready => {
            if !state
                .db
                .set_status_from(&principal.tenant_id, &id, Status::Ready, Status::Running)
                .await?
            {
                return Err(Error::Conflict("sandbox_busy"));
            }
        }
        Status::Stopped => {
            // Claim first: a snapshot that claimed the row is a 409, not a guest started
            // inside its capture window.
            if !state
                .db
                .set_status_from(&principal.tenant_id, &id, Status::Stopped, Status::Running)
                .await?
            {
                return Err(Error::Conflict("sandbox_busy"));
            }
            let (tenant, owned) = (principal.tenant_id.clone(), id.clone());
            if let Err(e) =
                run_adapter(state.adapter.clone(), move |a| a.start(&tenant, &owned)).await
            {
                // `start` leaves the guest as it was, so the row goes back to `stopped` —
                // but only if nothing else claimed it in the meantime.
                let _ = state
                    .db
                    .set_status_from(&principal.tenant_id, &id, Status::Running, Status::Stopped)
                    .await;
                return Err(e);
            }
        }
        _ => return Err(Error::Conflict("sandbox_not_startable")),
    }
    Ok(Json(json!({ "id": id, "status": "running" })))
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
            let spec = SnapshotSpec {
                tenant: principal.tenant_id.clone(),
                sandbox_id: id.clone(),
                snapshot_id: snapshot_id.clone(),
                name: body.name.clone(),
            };
            // The status guard and the claim live in the task with the capture, and the task
            // frees the key: a request future dropped at the deadline leaves neither a
            // pending row nor a spent key behind.
            let task = tokio::spawn(snapshot_now(
                state.clone(),
                principal.clone(),
                key,
                spec,
                sandbox.status,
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

/// A claimed capture that will not be published: delete the pending row and free the key.
async fn fail_snapshot(state: &AppState, principal: &Principal, key: &str, tenant: &str, id: &str) {
    let _ = state.db.discard_snapshot(tenant, id).await;
    let _ = state.db.release_key(tenant, &principal.id, key).await;
}

/// One `start` of a stopped guest, after the stop half of a capture.
async fn start_guest(state: &AppState, tenant: &str, id: &str) -> Result<()> {
    let (tenant, id) = (tenant.to_string(), id.to_string());
    run_adapter(state.adapter.clone(), move |a| a.start(&tenant, &id)).await
}

/// §5.4: stop, capture, commit, start. `ready` and `running` both name a **booted** guest
/// (§3, and the adapter contract says so), so both are stopped first; only `running` is
/// started again afterwards, and a `ready` row ends `stopped`. `status` is what the handler
/// read: a row that moved since (a destroy, another snapshot, the first exec) loses the
/// compare-and-set instead of being captured anyway. Every exit from `snapshotting` writes
/// the status the backend reached, discards an unpublished row and frees the key.
async fn snapshot_now(
    state: AppState,
    principal: Principal,
    key: String,
    spec: SnapshotSpec,
    status: Status,
) -> Result<()> {
    let tenant = principal.tenant_id.clone();
    let sandbox_id = spec.sandbox_id.clone();
    let snapshot_id = spec.snapshot_id.clone();
    if !matches!(status, Status::Ready | Status::Running | Status::Stopped) {
        fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    if !state
        .db
        .set_status_from(&tenant, &sandbox_id, status, Status::Snapshotting)
        .await?
    {
        // The handler read a status this row no longer has: someone else claimed it.
        fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;
        return Err(Error::Conflict("sandbox_busy"));
    }
    if matches!(status, Status::Ready | Status::Running) {
        // v1 captures a stopped isolate only; the stop is the caller's job, not the
        // backend's, so a capture can never be labelled better than it was.
        let (t, i) = (tenant.clone(), sandbox_id.clone());
        if let Err(e) = run_adapter(state.adapter.clone(), move |a| a.stop(&t, &i)).await {
            // The stop failed, so the guest is still booted. A booted guest is `running`
            // (the trait says so) and `snapshotting -> ready` is not a lifecycle edge, so
            // that is the honest row. Nothing is published or spent.
            let _ = state
                .db
                .set_status(&tenant, &sandbox_id, Status::Running)
                .await;
            fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;
            return Err(e);
        }
    }
    let was_running = status == Status::Running;
    let capture = run_adapter(state.adapter.clone(), move |a| a.snapshot(&spec)).await;
    if let Err(e) = capture {
        // Snapshotting -> Stopped: the local copy is kept, nothing is published.
        let _ = state
            .db
            .set_status(&tenant, &sandbox_id, Status::Stopped)
            .await;
        fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;
        return Err(e);
    }
    if let Err(e) = state.db.commit_snapshot(&tenant, &snapshot_id).await {
        // The capture happened but nothing is published. Leave `snapshotting` the way the
        // failure edge does — restart only if it was running — so the row never claims a
        // guest state the backend did not reach.
        let to = if was_running && start_guest(&state, &tenant, &sandbox_id).await.is_ok() {
            Status::Running
        } else {
            Status::Stopped
        };
        let _ = state.db.set_status(&tenant, &sandbox_id, to).await;
        fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;
        return Err(e);
    }
    let to = if was_running {
        // The restart is part of the snapshot, not a courtesy: a row that says `running`
        // over a stopped guest is a lie no other route would repair.
        match start_guest(&state, &tenant, &sandbox_id).await {
            Ok(()) => Status::Running,
            // The generation is committed. `start` leaving the guest as it was means it is
            // still stopped, so the row says `stopped` and the caller is told: a retry with
            // the same key replays the snapshot instead of believing the sandbox is up.
            Err(e) => {
                let _ = state
                    .db
                    .set_status(&tenant, &sandbox_id, Status::Stopped)
                    .await;
                return Err(e);
            }
        }
    } else {
        Status::Stopped
    };
    // The last write out of `snapshotting`. If the catalog refuses this one the process
    // cannot record anything; the startup reconcile settles a `snapshotting` row to
    // `stopped`, which is the conservative side of a booted guest (exec and start refuse).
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
            let spec = BranchSpec {
                tenant: principal.tenant_id.clone(),
                sandbox_id: sandbox_id.clone(),
                snapshot_id: snap.id.clone(),
            };
            let task = tokio::spawn(branch_now(state.clone(), principal.clone(), key, spec));
            // The key is freed inside the task: a dropped request future must not spend it.
            task.await.map_err(join)??;
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &sandbox_id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
    }
}

/// The branch half of [`create_now`]: the same fence rule, the same destroy, the same key.
async fn branch_now(
    state: AppState,
    principal: Principal,
    key: String,
    spec: BranchSpec,
) -> Result<()> {
    let id = spec.sandbox_id.clone();
    let fence_ok = match run_adapter(state.adapter.clone(), move |a| a.branch(&spec)).await {
        Ok(created) => created.fence_ok,
        Err(e) => {
            fail_attempt(&state, &principal, &key, &id).await;
            return Err(e);
        }
    };
    if !fence_ok {
        // §9: a branch boots with no network and no lease; a failed fence means it is
        // running and unowned, so it is destroyed before the row is called failed.
        let destroyed = destroy_guest(&state, &principal.tenant_id, &id).await;
        fail_attempt(&state, &principal, &key, &id).await;
        let code = if destroyed {
            "fence_attestation_failed"
        } else {
            // Same as create: the branch booted, the fence failed and the destroy failed, so
            // the guest may still be running.
            "fence_failed_guest_running"
        };
        return Err(Error::AdapterStatus(code));
    }
    if let Err(e) = state
        .db
        .set_status(&principal.tenant_id, &id, Status::Ready)
        .await
    {
        let _ = destroy_guest(&state, &principal.tenant_id, &id).await;
        fail_attempt(&state, &principal, &key, &id).await;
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
    // No edge guard here: every state but `destroyed` has a `-> destroyed` edge (the state
    // diagram test pins that), so an unreachable branch would only look like a guard.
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
    // An allow-list, not a deny-list: a principal kind added to the schema later is refused
    // here until someone decides what its expiry means.
    let kind = Kind::parse(&target).ok_or(Error::Forbidden("unknown_principal_kind"))?;
    let now = crate::clock_ms()?;
    let expires_at = match (kind, body.expires_at) {
        (Kind::Agent, None) => return Err(Error::BadRequest("agent_token_requires_expiry")),
        (Kind::Agent, Some(t)) if t <= now => return Err(Error::BadRequest("expiry_in_the_past")),
        (Kind::Agent, Some(t)) if t > now + AGENT_TOKEN_MAX_MS => {
            return Err(Error::BadRequest("expiry_beyond_ceiling"));
        }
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

    /// A cleartext bearer token must not reach a routable address.
    #[test]
    fn only_a_loopback_bind_is_accepted() {
        assert!(loopback_only("127.0.0.1:8787".parse().unwrap()).is_ok());
        assert!(loopback_only("[::1]:8787".parse().unwrap()).is_ok());
        assert!(loopback_only("0.0.0.0:8787".parse().unwrap()).is_err());
        assert!(loopback_only("192.0.2.1:8787".parse().unwrap()).is_err());
    }

    #[test]
    fn now_is_milliseconds() {
        assert!(crate::now_ms() > 1_700_000_000_000);
    }
}
