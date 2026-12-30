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
//! idempotency key and settles a pending row it did not publish. `start` is the same shape:
//! claim and cleanup happen together. DELETE bypasses global capacity, not ID ownership.
//!
//! Every guest-facing route (exec, put, get, start, snapshot) reads the sandbox's lease
//! before it touches the backend: an expired or revoked lease withdraws access at once,
//! whether or not the sweep has run (concept §7.1). `serve` runs both sweeps before it
//! answers and then on a fixed period, so a lease that expires while the process runs is
//! revoked and its guest destroyed without a restart.

use std::net::SocketAddr;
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
use tokio::sync::OwnedSemaphorePermit;

use crate::adapter::{Adapter, AdapterError, BranchSpec, CreateSpec, ExecSpec, SnapshotSpec};
use crate::auth::{self, Kind, Principal};
use crate::catalog::{After, Db, ExpiredLease, Reserve, Revoked, SweepReport};
use crate::{
    AGENT_TOKEN_MAX_MS, BODY_CAP, EXEC_CAP, EXEC_DEADLINE, Error, LIST_CAP, LIST_DEFAULT,
    REQUEST_TIMEOUT, Result, Status,
};

/// Default maximum concurrent blocking adapter calls across user routes (BUILD-MAP P7a).
pub const DEFAULT_MAX_ADAPTER_INFLIGHT: usize = 16;

/// Configuration for [`router_with_config`].
#[derive(Debug, Clone, Copy)]
pub struct RouterConfig {
    pub deadline: Duration,
    pub max_adapter_inflight: usize,
    pub allow_persistent: bool,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            deadline: REQUEST_TIMEOUT,
            max_adapter_inflight: DEFAULT_MAX_ADAPTER_INFLIGHT,
            allow_persistent: false,
        }
    }
}

/// Per-isolate serialization + global concurrency gate for blocking adapter calls (BUILD-MAP
/// P7a) and orphan-sweep exclusion (prevents `sweep_orphan_guests` from racing an in-flight
/// `park` or `resume` on the same sandbox ID).
pub struct AdapterGate {
    global: Arc<tokio::sync::Semaphore>,
    isolates: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

impl AdapterGate {
    pub fn new(max_inflight: usize) -> Self {
        Self {
            global: Arc::new(tokio::sync::Semaphore::new(max_inflight.max(1))),
            isolates: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        }
    }

    fn capacity(&self) -> Result<OwnedSemaphorePermit> {
        self.global
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Saturated("adapter_saturated"))
    }

    fn lock_isolate(&self, sandbox_id: &str) -> Result<IsolateLock> {
        self.try_lock_isolate(sandbox_id)
            .ok_or(Error::Conflict("isolate_busy"))
    }

    /// Acquire ONLY the per-isolate lock (bypasses the global user saturation semaphore). Used
    /// by orphan-guest sweeps and internal lifecycle fencing so cleanup never races `resume`.
    pub fn try_lock_isolate(&self, sandbox_id: &str) -> Option<IsolateLock> {
        let mut busy = self.isolates.lock().unwrap_or_else(|e| e.into_inner());
        if busy.insert(sandbox_id.to_string()) {
            Some(IsolateLock {
                isolates: self.isolates.clone(),
                sandbox_id: sandbox_id.to_string(),
            })
        } else {
            None
        }
    }
}

pub struct IsolateLock {
    isolates: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    sandbox_id: String,
}

impl Drop for IsolateLock {
    fn drop(&mut self) {
        self.isolates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.sandbox_id);
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub adapter: Arc<dyn Adapter>,
    pub adapter_gate: Arc<AdapterGate>,
    pub allow_persistent: bool,
}

pub fn router(db: Db, adapter: Arc<dyn Adapter>) -> Router {
    router_with_config(db, adapter, RouterConfig::default())
}

/// The deadline is a parameter so a check can prove the adapter path is interruptible.
pub fn router_with(db: Db, adapter: Arc<dyn Adapter>, deadline: Duration) -> Router {
    router_with_config(
        db,
        adapter,
        RouterConfig {
            deadline,
            ..RouterConfig::default()
        },
    )
}

/// Build the HTTP router with explicit deadline, adapter concurrency cap (P7a), and persistent
/// isolate switch (A7).
pub fn router_with_config(db: Db, adapter: Arc<dyn Adapter>, cfg: RouterConfig) -> Router {
    router_and_gate_with_config(db, adapter, cfg).0
}

/// Same as [`router_with_config`], returning the shared [`AdapterGate`] so callers (and tests)
/// can run [`sweep_orphan_guests_with_gate`] synchronized with live HTTP operations (M3).
pub fn router_and_gate_with_config(
    db: Db,
    adapter: Arc<dyn Adapter>,
    cfg: RouterConfig,
) -> (Router, Arc<AdapterGate>) {
    let state = AppState::new(db, adapter, cfg);
    let gate = state.adapter_gate.clone();
    (router_with_state(state, cfg.deadline), gate)
}

/// The router over an existing state, so the sweeps share its gate and its persistence switch.
pub fn router_with_state(state: AppState, deadline: Duration) -> Router {
    let api = Router::new()
        .route("/v1/tokens", post(mint_token).get(list_tokens))
        .route("/v1/tokens/{id}", delete(revoke_token))
        .route("/v1/approvals", post(mint_approval))
        .route(
            "/v1/approvals/{id}",
            patch(widen_approval).delete(revoke_approval),
        )
        .route(
            "/v1/approvals/publications",
            post(mint_publication_approval),
        )
        .route(
            "/v1/approvals/publications/{id}",
            delete(revoke_publication_approval),
        )
        .route("/v1/images", get(list_images))
        .route("/v1/images/publish", post(publish_image))
        .route("/v1/images/{id}", delete(delete_image))
        .route("/v1/sandboxes", post(create_sandbox).get(list_sandboxes))
        .route(
            "/v1/sandboxes/{id}",
            get(get_sandbox).delete(destroy_sandbox),
        )
        .route("/v1/sandboxes/{id}/exec", post(exec))
        .route("/v1/sandboxes/{id}/start", post(start_sandbox))
        .route("/v1/sandboxes/{id}/park", post(park_sandbox))
        .route("/v1/sandboxes/{id}/resume", post(resume_sandbox))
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

/// How often `serve` re-runs both sweeps while it is up. A startup constant and a
/// parameter of [`serve_with`], so a check can drive the interval instead of waiting for it.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// How long a client may take to send the request headers. A socket that connects and then
/// says nothing is the cheapest way to hold a connection slot, so the header read has its own
/// deadline inside the connection (m7). `axum::serve` sets no timer and exposes no knob, so the
/// connection is built with the hyper-util one.
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Connections the listener serves at once (m7). An accept beyond the cap is closed at once
/// rather than queued: the process never holds more sockets than this, and the accept loop
/// never waits for a slot.
pub const MAX_CONNECTIONS: usize = 64;

pub async fn serve(
    listener: tokio::net::TcpListener,
    db: Db,
    adapter: Arc<dyn Adapter>,
) -> std::io::Result<()> {
    serve_with(
        listener,
        db,
        adapter,
        SWEEP_INTERVAL,
        HEADER_READ_TIMEOUT,
        MAX_CONNECTIONS,
    )
    .await
}

/// The same server with the sweep period and the two listener limits as parameters. `serve` is
/// the entry that hands over the shipped constants; a check that drives `serve` (not
/// `serve_http`) is what witnesses that the shipped values are the ones in force.
pub async fn serve_with(
    listener: tokio::net::TcpListener,
    db: Db,
    adapter: Arc<dyn Adapter>,
    period: Duration,
    header_timeout: Duration,
    max_connections: usize,
) -> std::io::Result<()> {
    // One control plane per catalog. Without this the second `serve` would fail the first
    // one's in-flight creates and then destroy their guests (R9(4)).
    match db.try_instance_lock().await {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("castellan-api: another control plane holds this catalog; refusing to start");
            return Err(std::io::Error::other("catalog is held by another instance"));
        }
        Err(e) => {
            eprintln!("castellan-api: instance lock: {e}");
            return Err(std::io::Error::other("catalog instance lock failed"));
        }
    }
    // Reconcile before the first request, and not in `Db::open`: `bootstrap` opens the same
    // catalog while this process may be running, and must not fail live creates.
    let stopped = match db.reconcile_startup().await {
        Ok(stopped) => stopped,
        Err(e) => {
            eprintln!("castellan-api: reconcile: {e}");
            return Err(std::io::Error::other("catalog reconcile failed"));
        }
    };
    // A row the reconcile moved to `stopped` may name a guest that is still booted: make the
    // guest match the row (both `stop` idempotence and the trait make this safe). Bounded
    // like every other adapter call, so a hung backend cannot hold the unbooted process.
    for (tenant, id) in stopped {
        let (t, i) = (tenant.clone(), id.clone());
        if let Err(e) =
            adapter_within(adapter.clone(), REQUEST_TIMEOUT, move |a| a.stop(&t, &i)).await
        {
            eprintln!("castellan-api: stop of reconciled row {id}: {e:?}");
        }
    }
    // Expiries are replayed before any new lease (§5.6), and a guest a dead process left
    // behind a `failed` row is destroyed by exact id before anything can ask for it. A
    // catalog that cannot be swept is not a catalog to serve from.
    let cfg = RouterConfig::default();
    let state = AppState::new(db, adapter, cfg);
    if let Err(e) = sweep_once_with_gate(&state, REQUEST_TIMEOUT).await {
        eprintln!("castellan-api: startup sweep: {e}");
        return Err(std::io::Error::other("startup sweep failed"));
    }
    spawn_sweep_supervisor(state.clone(), period);
    serve_http(
        listener,
        router_with_state(state, cfg.deadline),
        header_timeout,
        max_connections,
    )
    .await
}

/// The listener loop: one hyper-util connection per accepted socket, a header-read deadline
/// inside each one, and a cap on how many run at once (m7). `axum::serve` builds a connection
/// with no timer and exposes no header timeout, so it cannot express either rule.
///
/// The deadline and the cap are parameters, so a check can drive them instead of waiting.
pub async fn serve_http(
    listener: tokio::net::TcpListener,
    app: Router,
    header_timeout: Duration,
    max_connections: usize,
) -> std::io::Result<()> {
    serve_loop(Net(listener), app, header_timeout, max_connections).await
}

/// Anything that yields a socket per accept, so a check can fault-inject one error and prove the
/// loop survives it. `Net` is the only production implementation.
trait Accept {
    async fn accept(&self) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>;
}

struct Net(tokio::net::TcpListener);

impl Accept for Net {
    async fn accept(&self) -> std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)> {
        self.0.accept().await
    }
}

/// A failed accept is not a failed server. `axum::serve` ignored connection-level errors and
/// logged-then-slept for the rest (an fd-table flood is `EMFILE`, which is the case its own
/// comment names); the first version of this loop wrote `accept().await?` and turned either into
/// the end of the control plane. Only a listener that is gone for good returns.
async fn serve_loop<L: Accept>(
    listener: L,
    app: Router,
    header_timeout: Duration,
    max_connections: usize,
) -> std::io::Result<()> {
    let permits = Arc::new(tokio::sync::Semaphore::new(max_connections));
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(e) => {
                // One client's aborted handshake is not the listener's problem: keep accepting.
                if is_connection_error(&e) {
                    continue;
                }
                // The listener's own descriptor is gone: nothing can be accepted again.
                if accept_is_fatal(&e) {
                    return Err(e);
                }
                // Out of descriptors, for now: the loop cannot accept until something closes, so
                // wait instead of spinning. One free slot per pass is enough to make progress.
                eprintln!("castellan-api: accept: {e}; retrying in 1 s");
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        // Over the cap: drop this connection at once. The accept loop never waits for a slot,
        // so a socket flood cannot stop the listener from accepting (and refusing) the rest.
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => continue,
        };
        let app = app.clone();
        tokio::spawn(async move {
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(header_timeout);
            let service = hyper::service::service_fn(move |req| {
                let mut app = app.clone();
                async move { tower::Service::call(&mut app, req).await }
            });
            let _ = builder
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
            drop(permit);
        });
    }
}

/// An accept error that came from the peer, not from the listener: the next `accept` can work.
fn is_connection_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset, NotConnected};
    matches!(
        e.kind(),
        ConnectionRefused | ConnectionReset | ConnectionAborted | NotConnected
    )
}

/// An accept error that can never be retried: the listener's descriptor is gone (`EBADF` on
/// Linux and macOS). Everything else — `EMFILE`, `ENFILE`, `ENOMEM` — is transient.
fn accept_is_fatal(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(9)
}

/// Both sweeps, once, under the request deadline. The report is logged here: a guest that
/// survived its TTL is an alert, not a counter nobody reads.
pub async fn sweep_once(db: &Db, adapter: &Arc<dyn Adapter>) -> Result<()> {
    sweep_once_with(db, adapter, REQUEST_TIMEOUT).await
}

/// The same pass with the adapter deadline as a parameter, so a check can prove that one hung
/// backend call is bounded instead of waiting for it.
///
/// Both passes always run: a lease sweep that cannot read the clock (or one whose guest will
/// not die) must not skip the `failed` rows behind it. The first error is what the caller
/// gets, because that is what decides whether `serve` starts.
pub async fn sweep_once_with(
    db: &Db,
    adapter: &Arc<dyn Adapter>,
    deadline: Duration,
) -> Result<()> {
    let state = AppState::new(db.clone(), adapter.clone(), RouterConfig::default());
    sweep_once_with_gate(&state, deadline).await
}

/// The whole pass over a live server's state. Parks run before the `failed` and orphan passes,
/// which remove any guest that settling an expired row leaves behind.
pub async fn sweep_once_with_gate(state: &AppState, deadline: Duration) -> Result<()> {
    let (db, adapter, gate) = (&state.db, &state.adapter, &state.adapter_gate);
    let leases = sweep_leases_with(db, adapter.clone(), deadline).await;
    report(&leases, "expired lease(s) could not destroy their guest");
    let parks = sweep_parks(state, deadline).await;
    report(&parks, "expired persistent lease(s) not parked");
    let failed = sweep_failed_with(db, adapter.clone(), deadline).await;
    report(&failed, "failed row(s) could not destroy their guest");
    let orphans = sweep_orphan_guests_with_gate(db, adapter.clone(), gate, deadline).await;
    report(&orphans, "orphan backend guest(s) could not be destroyed");
    leases?;
    parks?;
    failed?;
    orphans?;
    Ok(())
}

/// One line per pass: a guest that survived its TTL is an alert, and so is a sweep that could
/// not run at all.
fn report(outcome: &Result<SweepReport>, what: &str) {
    match outcome {
        Ok(report) if report.failed.is_empty() => {}
        Ok(report) => eprintln!(
            "castellan-api: ALERT: {} {what}: {:?}",
            report.failed.len(),
            report.failed
        ),
        Err(e) => eprintln!("castellan-api: ALERT: sweep: {what}: {e}"),
    }
}

/// The periodic pass, supervised. A TTL is never advisory, so expiry is not a restart-only
/// event: the loop re-runs both sweeps on the served interval. A clock that cannot be read
/// skips the pass (fail closed: nothing is treated as expired) and says so.
///
/// The pass runs as its own task and the supervisor restarts it if it ends: a panic in one
/// pass must not end expiry for the life of the process with no signal (N4).
fn spawn_sweep_supervisor(state: AppState, period: Duration) -> tokio::task::JoinHandle<()> {
    let pass = move || sweep_loop(state.clone(), period);
    tokio::spawn(supervise(pass, period))
}

/// Run `pass` for ever, restarting it whenever it ends. The pause keeps a pass that panics on
/// every tick from becoming a hot loop.
async fn supervise<F, Fut>(mut pass: F, pause: Duration)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    loop {
        match tokio::spawn(pass()).await {
            Ok(()) => eprintln!("castellan-api: ALERT: the periodic sweep ended; restarting it"),
            Err(e) => {
                eprintln!("castellan-api: ALERT: the periodic sweep panicked ({e}); restarting it")
            }
        }
        tokio::time::sleep(pause).await;
    }
}

async fn sweep_loop(state: AppState, period: Duration) {
    loop {
        tokio::time::sleep(period).await;
        if let Err(e) = sweep_once_with_gate(&state, REQUEST_TIMEOUT).await {
            eprintln!("castellan-api: periodic sweep: {e}");
        }
    }
}

/// Bind a listener only on loopback: the rule is a function with a call site, so it is not
/// only a unit check. Cleartext bearer tokens stay here until there is a TLS door (A6).
pub async fn bind(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    loopback_only(addr)?;
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::Db(e.to_string()))
}

/// TTL sweep: one testable pass, run at startup and then on the served interval. For each
/// expired lease it revokes access first (`revoked_at`), then destroys the guest, then ends
/// the lease and the sandbox. A failed destroy leaves the lease revoked and unreleased, so
/// the next pass retries it.
///
/// The clock is [`Db::now`]: a clock that cannot be read fails the pass instead of reading
/// as time 0 and never expiring anything. The adapter call goes through `spawn_blocking`
/// under `deadline`, so a periodic pass can neither pin an async worker nor wait for ever on
/// one hung backend: a call that outlives the deadline is reported as a failed id and the
/// guest is retried on the next pass.
pub async fn sweep_leases(db: &Db, adapter: Arc<dyn Adapter>) -> Result<SweepReport> {
    sweep_leases_with(db, adapter, REQUEST_TIMEOUT).await
}

/// One expiry pass with the adapter deadline as a parameter.
pub async fn sweep_leases_with(
    db: &Db,
    adapter: Arc<dyn Adapter>,
    deadline: Duration,
) -> Result<SweepReport> {
    let now = db.now()?;
    let leases = db.expired_leases(now, "ephemeral").await?;
    let mut report = SweepReport {
        seen: leases.len(),
        ..Default::default()
    };
    for lease in leases {
        db.revoke_lease(&lease.tenant_id, &lease.id, now).await?;
        let (tenant, sandbox) = (lease.tenant_id.clone(), lease.sandbox_id.clone());
        match adapter_within(adapter.clone(), deadline, move |a| {
            a.destroy(&tenant, &sandbox)
        })
        .await
        {
            Ok(()) | Err(Error::NotFound) => {
                db.finish_expiry(&lease.tenant_id, &lease.sandbox_id, now)
                    .await?;
                report.destroyed += 1;
            }
            Err(e) => {
                // The alert is the report line and stderr: a TTL is never advisory, so a
                // guest that survived its expiry is surfaced, not swallowed.
                eprintln!(
                    "castellan-api: expired lease {} could not destroy {}: {e:?}",
                    lease.id, lease.sandbox_id
                );
                report.failed.push(lease.sandbox_id);
            }
        }
    }
    Ok(report)
}

/// Lease end for persistent isolates (§3): stop, snapshot, drop the local copy; never destroy.
/// A failed park keeps the local copy and the open lease, so the next pass retries it. Each park
/// is its own task and owns the isolate lock: `deadline` ends the wait, not the park.
pub async fn sweep_parks(state: &AppState, deadline: Duration) -> Result<SweepReport> {
    let now = state.db.now()?;
    let leases = state.db.expired_leases(now, "persistent").await?;
    let mut report = SweepReport {
        seen: leases.len(),
        ..Default::default()
    };
    for lease in leases {
        let id = lease.sandbox_id.clone();
        let park = tokio::spawn(park_expired(state.clone(), lease, now));
        let result = match tokio::time::timeout(deadline, park).await {
            Ok(Ok(parked)) => parked,
            Ok(Err(e)) => Err(join(e)),
            Err(_) => Err(Error::Deadline("park_deadline")),
        };
        if let Err(e) = result {
            eprintln!("castellan-api: expired persistent {id} not parked: {e:?}");
            report.failed.push(id);
        }
    }
    Ok(report)
}

/// One expired persistent lease, settled under its isolate lock. Like the other sweeps it needs
/// no adapter permit, so a full request queue cannot refuse it.
async fn park_expired(state: AppState, lease: ExpiredLease, now: i64) -> Result<()> {
    // With persistence off the backend may not keep a capture, so the local copy stays.
    if !state.allow_persistent {
        return Err(Error::Conflict("persistent_requires_a7"));
    }
    let (tenant, id) = (lease.tenant_id, lease.sandbox_id);
    // Even a request the lease check refuses holds the lock for a moment. Retry for about two
    // seconds, so a client that keeps asking cannot put the park off to the next pass each time.
    let mut tries = 40;
    let lock = loop {
        match state.adapter_gate.lock_isolate(&id) {
            Err(_) if tries > 0 => tries -= 1,
            result => break result?,
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    // The list is older than the lock. If this lease has ended since, a park or DELETE settled
    // the row, and a resume may have given it a new lease.
    if !state.db.revoke_lease(&tenant, &lease.id, now).await? {
        return Ok(());
    }
    let row = state.db.sandbox(&tenant, &id).await?;
    let status = row.ok_or(Error::NotFound)?.status;
    if status == Status::Creating {
        // Create, branch and resume hold the lock until they end, so nobody is working on this.
        if lease.resumed {
            state.db.rollback_resume(&tenant, &id, &lease.id).await?;
        } else if !state.db.fail_creating(&tenant, &id).await? {
            // Live after all. Not reachable while the lock is held, so no check covers it.
            return Ok(());
        }
        // If this fails, the `failed` or orphan pass finds the guest behind its settled row.
        let _ = destroy_guest(&state, &tenant, &id).await;
        return Ok(());
    }
    let snapshot_id = format!("sn-park-{}", crate::random_hex(8));
    // No request owns this park, so its key is the new snapshot id, which no caller can know.
    let reserved = state
        .db
        .reserve_park(
            &tenant,
            &lease.created_by,
            &snapshot_id,
            "expiry",
            &lease.id,
            &id,
            &snapshot_id,
        )
        .await?;
    let (Reserve::New, prior_status) = reserved else {
        return Err(Error::Conflict("idempotency_race"));
    };
    park_now(state, tenant, id, snapshot_id, prior_status, lock).await
}

/// P2 sweep: every `failed` row's guest is destroyed by exact id. `NotFound` is success —
/// there is nothing to kill — and the row is closed with its keys; a real failure is logged
/// and reported, and the row stays `failed` so the next pass retries it.
pub async fn sweep_failed(db: &Db, adapter: Arc<dyn Adapter>) -> Result<SweepReport> {
    sweep_failed_with(db, adapter, REQUEST_TIMEOUT).await
}

/// One P2 pass with the adapter deadline as a parameter.
pub async fn sweep_failed_with(
    db: &Db,
    adapter: Arc<dyn Adapter>,
    deadline: Duration,
) -> Result<SweepReport> {
    let rows = db.failed_sandboxes().await?;
    let mut report = SweepReport {
        seen: rows.len(),
        ..Default::default()
    };
    for (tenant, id) in rows {
        let (t, i) = (tenant.clone(), id.clone());
        match adapter_within(adapter.clone(), deadline, move |a| a.destroy(&t, &i)).await {
            Ok(()) | Err(Error::NotFound) => {
                db.close_destroyed(&tenant, &id).await?;
                report.destroyed += 1;
            }
            Err(e) => {
                eprintln!("castellan-api: failed-row sweep could not destroy {id}: {e:?}");
                report.failed.push(id);
            }
        }
    }
    Ok(report)
}

/// Inventory sweep (`BUILD-MAP` `Inventory for a destroyed row`): queries `adapter.inventory()`
/// and destroys any guest whose catalog row is `destroyed`, `parked`, or absent.
pub async fn sweep_orphan_guests(db: &Db, adapter: Arc<dyn Adapter>) -> Result<SweepReport> {
    sweep_orphan_guests_with(db, adapter, REQUEST_TIMEOUT).await
}

/// One inventory orphan pass with an explicit adapter deadline.
pub async fn sweep_orphan_guests_with(
    db: &Db,
    adapter: Arc<dyn Adapter>,
    deadline: Duration,
) -> Result<SweepReport> {
    let gate = AdapterGate::new(DEFAULT_MAX_ADAPTER_INFLIGHT);
    sweep_orphan_guests_with_gate(db, adapter, &gate, deadline).await
}

/// Inventory orphan pass synchronized with `gate`: acquires the per-isolate lock BEFORE reading
/// Postgres status and holds it across `adapter.destroy`, preventing any race against an
/// in-flight `park` or `resume` on the same sandbox ID (closes M3), and uses `entry.tenant`
/// from [`crate::adapter::InventoryEntry`] when a guest has no catalog row (closes M4).
pub async fn sweep_orphan_guests_with_gate(
    db: &Db,
    adapter: Arc<dyn Adapter>,
    gate: &AdapterGate,
    deadline: Duration,
) -> Result<SweepReport> {
    let live_entries = match adapter_within(adapter.clone(), deadline, |a| a.inventory()).await {
        Ok(entries) => entries,
        Err(e) => {
            eprintln!("castellan-api: orphan inventory sweep failed: {e:?}");
            return Ok(SweepReport {
                seen: 0,
                destroyed: 0,
                failed: vec!["inventory".to_string()],
            });
        }
    };
    let mut report = SweepReport::default();
    for entry in live_entries {
        // Skip any isolate currently held by an in-flight adapter/lifecycle operation (M3).
        let Some(lock) = gate.try_lock_isolate(&entry.sandbox_id) else {
            continue;
        };
        match db.sandbox_status_any_tenant(&entry.sandbox_id).await? {
            Some((owner, _)) if owner != entry.tenant => {
                report.seen += 1;
                eprintln!(
                    "castellan-api: inventory owner mismatch: {}",
                    entry.sandbox_id
                );
                report.failed.push(entry.sandbox_id);
                continue;
            }
            Some((_, Status::Destroyed | Status::Parked)) | None => {}
            Some(_) => continue,
        }
        report.seen += 1;
        let id = entry.sandbox_id.clone();
        // A timeout ends the wait, not the blocking destroy. Keep its ID unavailable.
        let result = adapter_within(adapter.clone(), deadline, move |a| {
            let _sweep_lock = lock;
            a.destroy(&entry.tenant, &id)
        })
        .await;
        match result {
            Ok(()) => report.destroyed += 1,
            Err(e) => {
                eprintln!(
                    "castellan-api: orphan inventory sweep could not destroy {}: {e:?}",
                    entry.sandbox_id
                );
                report.failed.push(entry.sandbox_id);
            }
        }
    }
    Ok(report)
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let status = match &self {
            Error::Db(_) | Error::Schema(_) | Error::Adapter(_) | Error::AdapterStatus(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            // Retryable, and not the caller's fault: a broken clock is not a broken catalog.
            Error::Clock(_) => StatusCode::SERVICE_UNAVAILABLE,
            Error::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Error::Forbidden(_) => StatusCode::FORBIDDEN,
            Error::NotFound => StatusCode::NOT_FOUND,
            Error::Conflict(_) => StatusCode::CONFLICT,
            Error::BadRequest(_) => StatusCode::BAD_REQUEST,
            Error::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Error::Unavailable(_) => StatusCode::NOT_IMPLEMENTED,
            Error::Deadline(_) => StatusCode::GATEWAY_TIMEOUT,
            Error::Saturated(_) => StatusCode::SERVICE_UNAVAILABLE,
        };
        if matches!(
            &self,
            Error::Db(_) | Error::Schema(_) | Error::Adapter(_) | Error::AdapterStatus(_)
        ) {
            // Local stderr only. Never a credential: nothing here carries one.
            eprintln!("castellan-api: {self}");
        }
        if matches!(&self, Error::Clock(_)) {
            eprintln!(
                "castellan-api: ALERT: {self}; every request refuses until the clock is fixed"
            );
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

/// A dead catalog is not a healthy process: the listener would answer 500 for ever. A dead
/// clock is a third answer, because every authenticated request refuses while it is broken and
/// the operator has to know which of the two went wrong.
async fn health(State(state): State<AppState>) -> (StatusCode, Json<Value>) {
    if state.db.now().is_err() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "clock_unavailable" })),
        );
    }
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

impl AppState {
    pub fn new(db: Db, adapter: Arc<dyn Adapter>, cfg: RouterConfig) -> Self {
        Self {
            db,
            adapter,
            adapter_gate: Arc::new(AdapterGate::new(cfg.max_adapter_inflight)),
            allow_persistent: cfg.allow_persistent,
        }
    }

    // Prove ownership before touching the lock: a foreign caller must neither see contention
    // nor cause it. Then read the status again, because only a read under the lock is current.
    async fn locked_sandbox(&self, tenant: &str, id: &str) -> Result<(IsolateLock, Status)> {
        self.db.sandbox(tenant, id).await?.ok_or(Error::NotFound)?;
        let lock = self.adapter_gate.lock_isolate(id)?;
        let row = self.db.sandbox(tenant, id).await?.ok_or(Error::NotFound)?;
        Ok((lock, row.status))
    }

    // One permit covers the whole operation, including a snapshot's stop and restart.
    async fn admit_lifecycle(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<(IsolateLock, Status, OwnedSemaphorePermit)> {
        let (lock, status) = self.locked_sandbox(tenant, id).await?;
        Ok((lock, status, self.adapter_gate.capacity()?))
    }

    // Only a matching, completed result can bypass contention. Never reserve on this path.
    async fn denied_replay(
        &self,
        principal: &Principal,
        key: &str,
        operation: &str,
        fingerprint: &str,
        denial: Error,
    ) -> Result<String> {
        let tenant = &principal.tenant_id;
        self.db
            .replay_only(tenant, &principal.id, key, operation, fingerprint)
            .await?
            .ok_or(denial)
    }

    async fn snapshot_replay(&self, tenant: &str, prior: &str) -> Result<Response> {
        let snap = self.db.snapshot(tenant, prior).await?;
        let committed = snap.ok_or(Error::Conflict("snapshot_incomplete"))?;
        Ok(Json(committed).into_response())
    }

    async fn park_replay(&self, tenant: &str, id: &str, prior: &str) -> Result<Response> {
        self.db.check_park(tenant, id, prior).await?;
        let answer = json!({ "id": id, "status": "parked", "snapshot_id": prior });
        Ok(Json(answer).into_response())
    }

    async fn resume_replay(&self, tenant: &str, id: &str, lease: &str) -> Result<Response> {
        let snapshot = self.db.resumed_snapshot(tenant, id, lease).await?;
        Ok(Json(json!({
            "id": id,
            "status": "ready",
            "lease_id": lease,
            "snapshot_id": snapshot,
        }))
        .into_response())
    }

    async fn saturated_replay(
        &self,
        principal: &Principal,
        key: &str,
        operation: &str,
        fingerprint: &str,
    ) -> Result<Response> {
        let tenant = &principal.tenant_id;
        let prior = self
            .db
            .replay_only(tenant, &principal.id, key, operation, fingerprint)
            .await?
            .ok_or(Error::Saturated("adapter_saturated"))?;
        let row = self.db.sandbox(tenant, &prior).await?;
        let sandbox = row.ok_or(Error::NotFound)?;
        Ok(Json(sandbox).into_response())
    }
}

/// The caller owns the isolate lock, possibly across several backend operations.
async fn run_adapter_locked<T, F>(state: &AppState, f: F) -> Result<T>
where
    F: FnOnce(&dyn Adapter) -> std::result::Result<T, AdapterError> + Send + 'static,
    T: Send + 'static,
{
    let permit = state.adapter_gate.capacity()?;
    run_adapter(state.adapter.clone(), move |adapter| {
        let _permit = permit;
        f(adapter)
    })
    .await
}

/// One blocking adapter call, off the async worker, so the request deadline can fire and a
/// hung backend cannot pin the runtime (used by internal cleanup & sweeps so teardown is never
/// blocked by user-request saturation).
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

/// The same call with an explicit deadline. A request gets one from the router's middleware;
/// the sweeps and the startup reconcile have no request, so they pass the same bound by hand
/// and report the failure instead of waiting for a hung backend.
///
/// The blocking thread is not recoverable once started, so a call that outlives the deadline
/// keeps running and its result is dropped: the bound is on the caller, which is what the
/// trait contract asks of the implementation (ADR 0008 decision 6).
async fn adapter_within<T, F>(adapter: Arc<dyn Adapter>, deadline: Duration, f: F) -> Result<T>
where
    F: FnOnce(&dyn Adapter) -> std::result::Result<T, AdapterError> + Send + 'static,
    T: Send + 'static,
{
    match tokio::time::timeout(deadline, run_adapter(adapter, f)).await {
        Ok(result) => result,
        Err(_) => Err(Error::Adapter("adapter call exceeded the deadline".into())),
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
    /// The lease's TTL. A create without one uses the approval's ceiling; a TTL above it
    /// is refused by the gate, never clamped silently.
    #[serde(default)]
    ttl_seconds: Option<i64>,
    /// The approval this create consumes. Optional here only so an idempotency replay is
    /// answered before the gate: a fresh create without it is refused `approval_required`.
    #[serde(default)]
    approval: Option<String>,
    #[serde(default = "default_class")]
    resource_class: String,
}

fn ephemeral() -> String {
    "ephemeral".to_string()
}

fn default_class() -> String {
    "default".to_string()
}

/// A resource class is a name the gate matches and the adapter sizes from, so it is validated
/// like a snapshot name: printable ASCII and bounded. Free text from a body reached the
/// adapter before this (N7).
fn valid_class(class: &str) -> bool {
    !class.is_empty() && class.len() <= 128 && class.bytes().all(|b| b.is_ascii_graphic())
}

async fn create_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let body: CreateBody = parse(&body)?;
    match body.kind.as_str() {
        "ephemeral" => {}
        "persistent" if state.allow_persistent => {}
        // Persistent storage is opt-in for offline fixtures only.
        "persistent" => return Err(Error::Conflict("persistent_requires_a7")),
        _ => return Err(Error::BadRequest("invalid_kind")),
    }
    if !valid_class(&body.resource_class) {
        return Err(Error::BadRequest("invalid_resource_class"));
    }
    let work = create_owned(state, principal, key, body);
    tokio::spawn(work).await.map_err(join)?
}

async fn create_owned(
    state: AppState,
    principal: Principal,
    key: String,
    body: CreateBody,
) -> Result<Response> {
    let operation = operation("POST", "/v1/sandboxes");
    let fingerprint = fingerprint(&body)?;
    let image_id = state
        .db
        .image_id(&principal.tenant_id, &body.image)
        .await?
        .ok_or(Error::NotFound)?;
    let id = format!("sb-{}", crate::random_hex(8));
    let Ok(permit) = state.adapter_gate.capacity() else {
        return state
            .saturated_replay(&principal, &key, &operation, &fingerprint)
            .await;
    };
    let _lock = state.adapter_gate.lock_isolate(&id)?;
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
            body.approval.as_deref(),
            &body.resource_class,
            body.ttl_seconds,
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
                resource_class: body.resource_class.clone(),
            };
            create_now(state.clone(), principal.clone(), spec, permit).await?;
            // The key is freed inside the task, not here: a future dropped at the deadline
            // must not spend it on a row the backend has already failed.
            let sandbox = state
                .db
                .sandbox(&principal.tenant_id, &id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(sandbox)).into_response())
        }
    }
}

/// A failed attempt is a `failed` row, a free key and no active lease: the retry is a new
/// attempt, not a replay of a row that already failed. `true` means the attempt has ended, so
/// its guest may be destroyed. If the catalog cannot say, the guest stays until lease expiry.
async fn fail_attempt(state: &AppState, tenant: &str, id: &str) -> bool {
    match state.db.fail_creating(tenant, id).await {
        Ok(ended) => ended,
        Err(e) => {
            eprintln!("castellan-api: could not settle the failed attempt {id}: {e}");
            false
        }
    }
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
    spec: CreateSpec,
    _permit: OwnedSemaphorePermit,
) -> Result<()> {
    let id = spec.sandbox_id.clone();
    let fence_ok = match run_adapter(state.adapter.clone(), move |a| a.create(&spec)).await {
        // `create` returning `Err` leaves nothing running: nothing to clean up.
        Ok(created) => created.fence_ok,
        Err(e) => {
            fail_attempt(&state, &principal.tenant_id, &id).await;
            return Err(e);
        }
    };
    if !fence_ok {
        // §9: missing or failed fence stops the isolate. The guest booted, so the row is
        // the only thing that can name it — destroy it before the row is called `failed`,
        // and leave the row `failed` (a DELETE retries it) even if the destroy fails.
        let destroyed = destroy_guest(&state, &principal.tenant_id, &id).await;
        if !destroyed {
            eprintln!(
                "castellan-api: unfenced guest {} could not be destroyed",
                id
            );
        }
        fail_attempt(&state, &principal.tenant_id, &id).await;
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
        // The catalog refused the guest or its reply was lost. Settle the row first: only an
        // attempt that ended (failed here, or closed by expiry meanwhile) loses its guest.
        if fail_attempt(&state, &principal.tenant_id, &id).await
            && !destroy_guest(&state, &principal.tenant_id, &id).await
        {
            eprintln!(
                "castellan-api: compensating destroy failed for create {} ({e})",
                id
            );
        }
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
    let (lock, status) = state.locked_sandbox(&principal.tenant_id, &id).await?;
    // The lifecycle state answers first (a destroyed row is not "expired"), then the lease,
    // which withdraws access at once for a row that still looks usable (concept §7.1).
    if body.argv.is_empty() || body.argv.len() > 64 || body.argv.iter().any(|a| a.len() > 4096) {
        return Err(Error::BadRequest("invalid_argv"));
    }
    if !matches!(status, Status::Ready | Status::Running) {
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    state.db.lease_usable(&principal.tenant_id, &id).await?;
    let permit = state.adapter_gate.capacity()?;
    // Ready -> Running is a transition two first-execs can race for. Losing the compare-and-
    // set is fine only if the row really is running now: a snapshot that got there first
    // must not be exec'd.
    if status == Status::Ready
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
        sandbox_id: id.clone(),
        argv: body.argv,
        limit: body.max_bytes.unwrap_or(EXEC_CAP).min(EXEC_CAP),
        deadline: EXEC_DEADLINE,
    };
    let out = run_adapter(state.adapter, move |a| {
        let _held = (lock, permit);
        a.exec(&spec)
    })
    .await?;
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
/// `ready` start moves only the catalog. The `stopped` claim, the backend call and the undo
/// all run in a spawned task, so a request future dropped at the deadline cannot leave
/// `running` over a stopped guest: two starts — or a start and a snapshot — cannot both act
/// on one row, and the loser gets `sandbox_busy` from the task.
async fn start_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let (lock, status) = state.locked_sandbox(&principal.tenant_id, &id).await?;
    // A row that cannot be started answers with its state; a row that can is then checked
    // against its lease, because a start is guest-facing.
    if !matches!(status, Status::Running | Status::Ready | Status::Stopped) {
        return Err(Error::Conflict("sandbox_not_startable"));
    }
    state.db.lease_usable(&principal.tenant_id, &id).await?;
    match status {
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
            let start = start_now(state, principal.tenant_id, id.clone(), lock);
            let task = tokio::spawn(start);
            task.await.map_err(join)??;
        }
        _ => return Err(Error::Conflict("sandbox_not_startable")),
    }
    Ok(Json(json!({ "id": id, "status": "running" })))
}

/// One `start` of a stopped guest: the claim, the backend call and the undo. `start` leaves
/// the guest as it was, so a failure undoes the claim only when nothing else has claimed the
/// row since. The row reads `running` while this runs: the ADR states that `running` after a
/// start means "start issued", and exec or snapshot in that window may be refused by the
/// backend.
async fn start_now(state: AppState, tenant: String, id: String, _lock: IsolateLock) -> Result<()> {
    // Capacity before the claim: a refused start must not write `running`, even briefly.
    let _permit = state.adapter_gate.capacity()?;
    // Claim inside the task: a snapshot that claimed the row is a 409, not a guest
    // started inside its capture window.
    if !state
        .db
        .set_status_from(&tenant, &id, Status::Stopped, Status::Running)
        .await?
    {
        return Err(Error::Conflict("sandbox_busy"));
    }
    let (t, i) = (tenant.clone(), id.clone());
    if let Err(e) = run_adapter(state.adapter.clone(), move |a| a.start(&t, &i)).await {
        let _ = state
            .db
            .set_status_from(&tenant, &id, Status::Running, Status::Stopped)
            .await;
        return Err(e);
    }
    Ok(())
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
    let (lock, status) = state.locked_sandbox(&principal.tenant_id, &id).await?;
    if !matches!(status, Status::Ready | Status::Running) {
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    state.db.lease_usable(&principal.tenant_id, &id).await?;
    if !valid_path(&query.path) {
        return Err(Error::BadRequest("invalid_path"));
    }
    let (tenant, path) = (principal.tenant_id.clone(), query.path.clone());
    let bytes = data.len();
    run_adapter_locked(&state, move |a| {
        let _held = lock;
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
    let (lock, status) = state.locked_sandbox(&principal.tenant_id, &id).await?;
    // Same guard as put: a failed, stopped or destroyed sandbox has no live filesystem.
    if !matches!(status, Status::Ready | Status::Running) {
        return Err(Error::Conflict("sandbox_not_ready"));
    }
    state.db.lease_usable(&principal.tenant_id, &id).await?;
    if !valid_path(&query.path) {
        return Err(Error::BadRequest("invalid_path"));
    }
    let tenant = principal.tenant_id;
    let data = run_adapter_locked(&state, move |a| {
        let _held = lock;
        a.get(&tenant, &id, &query.path, BODY_CAP)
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
    let work = snapshot_owned(state, principal, key, id, body);
    tokio::spawn(work).await.map_err(join)?
}

async fn snapshot_owned(
    state: AppState,
    principal: Principal,
    key: String,
    id: String,
    body: SnapshotBody,
) -> Result<Response> {
    let operation = operation("POST", &format!("/v1/sandboxes/{id}/snapshots"));
    let fingerprint = fingerprint(&body)?;
    let tenant = &principal.tenant_id;
    let (_lock, status, _permit) = match state.admit_lifecycle(tenant, &id).await {
        Err(e @ (Error::Conflict("isolate_busy") | Error::Saturated(_))) => {
            let prior = state
                .denied_replay(&principal, &key, &operation, &fingerprint, e)
                .await?;
            return state.snapshot_replay(tenant, &prior).await;
        }
        result => result?,
    };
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
            status,
        )
        .await?;
    match reserve {
        // The replay is answered first, from the stored snapshot, whatever the sandbox's
        // state is now: a retry after a destroy must not become a 409.
        Reserve::Replay(prior) => state.snapshot_replay(&principal.tenant_id, &prior).await,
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
            snapshot_now(state.clone(), principal.clone(), key, spec, status).await?;
            let snap = state
                .db
                .snapshot(&principal.tenant_id, &snapshot_id)
                .await?
                .ok_or(Error::Conflict("snapshot_incomplete"))?;
            Ok((StatusCode::CREATED, Json(snap)).into_response())
        }
    }
}

/// A claimed capture that will not be published. A capture that did commit keeps its key.
async fn fail_snapshot(state: &AppState, principal: &Principal, key: &str, tenant: &str, id: &str) {
    let _ = state
        .db
        .discard_snapshot(tenant, &principal.id, key, id)
        .await;
}

/// A failed snapshot is not one failure: the caller needs to know whether to retry, to
/// start the sandbox first, or that the generation exists. A backend deadline keeps its
/// 504; every other error becomes the distinct code for the state the sandbox ended in.
fn snapshot_failure(e: Error, code: &'static str) -> Error {
    match e {
        Error::Deadline(_) | Error::Saturated(_) | Error::Conflict(_) => e,
        _ => Error::AdapterStatus(code),
    }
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
            return Err(snapshot_failure(e, "snapshot_failed_sandbox_running"));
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
        return Err(snapshot_failure(e, "snapshot_failed_sandbox_stopped"));
    }
    let capture = capture.expect("Err branch returned above");
    if let Err(e) = state
        .db
        .commit_snapshot(&tenant, &snapshot_id, capture.consistency)
        .await
    {
        // Publication is not confirmed: a retry with the same key replays a commit whose reply
        // was lost. Either way this is §3's failure edge: the local copy is kept and
        // the sandbox stays stopped. The capture-failure exit above follows the same rule
        // (ADR 0008 decision 6): a failed snapshot never restarts the guest.
        eprintln!("castellan-api: snapshot commit failed: {e}");
        let _ = state
            .db
            .set_status(&tenant, &sandbox_id, Status::Stopped)
            .await;
        fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;
        return Err(Error::AdapterStatus("snapshot_not_published"));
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
                return Err(snapshot_failure(e, "snapshot_committed_restart_failed"));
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
    /// A branch is a create (concept §7.1): its own approval, class and TTL.
    #[serde(default)]
    approval: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<i64>,
    #[serde(default = "default_class")]
    resource_class: String,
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
    if !valid_class(&body.resource_class) {
        return Err(Error::BadRequest("invalid_resource_class"));
    }
    let work = branch_owned(state, principal, key, id, body);
    tokio::spawn(work).await.map_err(join)?
}

async fn branch_owned(
    state: AppState,
    principal: Principal,
    key: String,
    id: String,
    body: BranchBody,
) -> Result<Response> {
    let snap = state
        .db
        .snapshot(&principal.tenant_id, &id)
        .await?
        .ok_or(Error::NotFound)?;
    let operation = operation("POST", &format!("/v1/snapshots/{id}/branches"));
    let fingerprint = fingerprint(&body)?;
    let sandbox_id = format!("sb-{}", crate::random_hex(8));
    let Ok(permit) = state.adapter_gate.capacity() else {
        return state
            .saturated_replay(&principal, &key, &operation, &fingerprint)
            .await;
    };
    let _lock = state.adapter_gate.lock_isolate(&sandbox_id)?;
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
            state.allow_persistent,
            body.approval.as_deref(),
            &body.resource_class,
            body.ttl_seconds,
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
                resource_class: body.resource_class.clone(),
            };
            branch_now(state.clone(), principal.clone(), spec, permit).await?;
            // The key is freed inside the task: a dropped request future must not spend it.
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
    spec: BranchSpec,
    _permit: OwnedSemaphorePermit,
) -> Result<()> {
    let id = spec.sandbox_id.clone();
    let fence_ok = match run_adapter(state.adapter.clone(), move |a| a.branch(&spec)).await {
        Ok(created) => created.fence_ok,
        Err(e) => {
            fail_attempt(&state, &principal.tenant_id, &id).await;
            return Err(e);
        }
    };
    if !fence_ok {
        // §9: a branch boots with no network, and its lease names a guest whose fence never
        // passed; so it is destroyed before the row is called failed.
        let destroyed = destroy_guest(&state, &principal.tenant_id, &id).await;
        if !destroyed {
            eprintln!(
                "castellan-api: unfenced branch {} could not be destroyed",
                id
            );
        }
        fail_attempt(&state, &principal.tenant_id, &id).await;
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
        if fail_attempt(&state, &principal.tenant_id, &id).await
            && !destroy_guest(&state, &principal.tenant_id, &id).await
        {
            eprintln!(
                "castellan-api: compensating destroy failed for branch {} ({e})",
                id
            );
        }
        return Err(e);
    }
    Ok(())
}

async fn destroy_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    let destroyed = |id: &str| Json(json!({ "id": id, "status": "destroyed" }));
    let tenant = &principal.tenant_id;
    let lock = match state.locked_sandbox(tenant, &id).await {
        Ok((_, Status::Destroyed)) => return Ok(destroyed(&id)),
        Ok((lock, _)) => lock,
        // `destroyed` is terminal, so it answers even while another operation holds the ID.
        Err(busy @ Error::Conflict("isolate_busy")) => {
            return match state.db.sandbox(tenant, &id).await? {
                Some(row) if row.status == Status::Destroyed => Ok(destroyed(&id)),
                _ => Err(busy),
            };
        }
        Err(e) => return Err(e),
    };
    // Bypass global saturation, not same-ID exclusion. Finish even if HTTP times out.
    tokio::spawn(async move {
        let _held = lock;
        let (tenant, owned) = (principal.tenant_id.clone(), id.clone());
        match run_adapter(state.adapter.clone(), move |a| a.destroy(&tenant, &owned)).await {
            Ok(()) | Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        state.db.close_destroyed(&principal.tenant_id, &id).await?;
        Ok(destroyed(&id))
    })
    .await
    .map_err(join)?
}

#[derive(serde::Deserialize, serde::Serialize, Default)]
#[serde(deny_unknown_fields)]
struct ResumeBody {
    #[serde(default)]
    approval: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<i64>,
}

/// Slice A7: park a persistent isolate stopped, commit its snapshot, drop local copy, release
/// its lease, and transition to `parked` (concept §3, §8 row A7, ADR 0013 decision 3).
/// Runs the backend stop/snapshot/commit/destroy sequence inside `tokio::spawn` (`park_now`)
/// so dropping the HTTP future at the request deadline cannot strand `snapshotting` (M1).
async fn park_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let work = park_owned(state, principal, key, id);
    tokio::spawn(work).await.map_err(join)?
}

async fn park_owned(
    state: AppState,
    principal: Principal,
    key: String,
    id: String,
) -> Result<Response> {
    let operation = operation("POST", &format!("/v1/sandboxes/{id}/park"));
    let fingerprint = fingerprint(&json!({}))?;
    let snapshot_id = format!("sn-park-{}", crate::random_hex(8));
    if !state.allow_persistent {
        return Err(Error::Conflict("persistent_requires_a7"));
    }
    let tenant = &principal.tenant_id;
    let (park_lock, _, _permit) = match state.admit_lifecycle(tenant, &id).await {
        Err(e @ (Error::Conflict("isolate_busy") | Error::Saturated(_))) => {
            let prior = state
                .denied_replay(&principal, &key, &operation, &fingerprint, e)
                .await?;
            return state.park_replay(tenant, &id, &prior).await;
        }
        result => result?,
    };
    let (reserve, prior_status) = state
        .db
        .reserve_park(
            &principal.tenant_id,
            &principal.id,
            &key,
            &operation,
            &fingerprint,
            &id,
            &snapshot_id,
        )
        .await?;
    match reserve {
        Reserve::Replay(prior) => state.park_replay(&principal.tenant_id, &id, &prior).await,
        Reserve::New => {
            park_now(
                state,
                principal.tenant_id,
                id.clone(),
                snapshot_id.clone(),
                prior_status,
                park_lock,
            )
            .await?;
            Ok((
                StatusCode::OK,
                Json(json!({ "id": id, "status": "parked", "snapshot_id": snapshot_id })),
            )
                .into_response())
        }
    }
}

async fn park_now(
    state: AppState,
    tenant: String,
    id: String,
    snapshot_id: String,
    prior_status: Status,
    _park_lock: IsolateLock,
) -> Result<()> {
    let (t, i) = (tenant.clone(), id.clone());
    if let Err(e) = run_adapter(state.adapter.clone(), move |a| a.stop(&t, &i)).await {
        let _ = state
            .db
            .rollback_park(&tenant, &id, &snapshot_id, prior_status)
            .await;
        return Err(e);
    }
    let spec = SnapshotSpec {
        tenant: tenant.clone(),
        sandbox_id: id.clone(),
        snapshot_id: snapshot_id.clone(),
        name: "park".into(),
    };
    let capture = match run_adapter(state.adapter.clone(), move |a| a.snapshot(&spec)).await {
        Ok(c) => c,
        Err(e) => {
            let _ = state
                .db
                .rollback_park(&tenant, &id, &snapshot_id, Status::Stopped)
                .await;
            return Err(e);
        }
    };
    if let Err(e) = state
        .db
        .commit_park(&tenant, &id, &snapshot_id, capture.consistency)
        .await
    {
        let _ = state
            .db
            .rollback_park(&tenant, &id, &snapshot_id, Status::Stopped)
            .await;
        return Err(e);
    }
    // Drop local copy ONLY AFTER catalog commit (concept §5.5). If destroy fails here,
    // the row stays `parked` and `sweep_orphan_guests` destroys it via `inventory()`.
    if !destroy_guest(&state, &tenant, &id).await {
        eprintln!(
            "castellan-api: park of {id} committed snapshot {snapshot_id} but local destroy failed; orphan sweep will retry"
        );
    }
    Ok(())
}

/// Slice A7: resume a `parked` persistent isolate. Re-checks approval expiry/revocation and
/// `max_concurrent` WITHOUT consuming `max_lifetime` even with a replacement approval
/// (concept §7.1, §8 row A7). Runs inside `tokio::spawn` (`resume_now`) while holding the
/// per-isolate lock across reserve->branch->commit so neither request deadlines nor orphan sweeps
/// can race a resume (M1, M3).
async fn resume_sandbox(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let body: ResumeBody = if body.is_empty() {
        ResumeBody::default()
    } else {
        parse(&body)?
    };
    let work = resume_owned(state, principal, key, id, body);
    tokio::spawn(work).await.map_err(join)?
}

async fn resume_owned(
    state: AppState,
    principal: Principal,
    key: String,
    id: String,
    body: ResumeBody,
) -> Result<Response> {
    let operation = operation("POST", &format!("/v1/sandboxes/{id}/resume"));
    let fingerprint = fingerprint(&body)?;
    let lease_id = format!("ls-{}", crate::random_hex(8));
    // The worker owns exclusion before reservation and through publication or rollback.
    if !state.allow_persistent {
        return Err(Error::Conflict("persistent_requires_a7"));
    }
    let tenant = &principal.tenant_id;
    let (_iso_lock, _, _permit) = match state.admit_lifecycle(tenant, &id).await {
        Err(e @ (Error::Conflict("isolate_busy") | Error::Saturated(_))) => {
            let prior = state
                .denied_replay(&principal, &key, &operation, &fingerprint, e)
                .await?;
            return state.resume_replay(tenant, &id, &prior).await;
        }
        result => result?,
    };
    let (reserve, snapshot_id, resource_class, lease_id) = state
        .db
        .reserve_resume(
            &principal.tenant_id,
            &principal.id,
            &key,
            &operation,
            &fingerprint,
            &id,
            body.approval.as_deref(),
            body.ttl_seconds,
            &lease_id,
        )
        .await?;
    match reserve {
        Reserve::Replay(prior) => state.resume_replay(&principal.tenant_id, &id, &prior).await,
        Reserve::New => {
            let spec = BranchSpec {
                tenant: principal.tenant_id.clone(),
                sandbox_id: id.clone(),
                snapshot_id: snapshot_id.clone(),
                resource_class,
            };
            let tenant = principal.tenant_id;
            let boot = resume_now(state, tenant, id.clone(), lease_id.clone(), spec);
            boot.await?;
            Ok((
                StatusCode::OK,
                Json(json!({
                    "id": id,
                    "status": "ready",
                    "lease_id": lease_id,
                    "snapshot_id": snapshot_id,
                })),
            )
                .into_response())
        }
    }
}

async fn resume_now(
    state: AppState,
    tenant: String,
    id: String,
    lease_id: String,
    spec: BranchSpec,
) -> Result<()> {
    let fence_ok = match run_adapter(state.adapter.clone(), move |a| a.branch(&spec)).await {
        Ok(created) => created.fence_ok,
        Err(e) => {
            let _ = state.db.rollback_resume(&tenant, &id, &lease_id).await;
            return Err(e);
        }
    };
    if !fence_ok {
        let destroyed = destroy_guest(&state, &tenant, &id).await;
        let _ = state.db.rollback_resume(&tenant, &id, &lease_id).await;
        let code = if destroyed {
            "fence_attestation_failed"
        } else {
            "fence_failed_guest_running"
        };
        return Err(Error::AdapterStatus(code));
    }
    if let Err(e) = state.db.commit_resume(&tenant, &id, &lease_id).await {
        // A lost COMMIT reply is not proof that the ready write failed. Claim
        // rollback for this exact lease before touching the guest, or leave it alone.
        state.db.rollback_resume(&tenant, &id, &lease_id).await?;
        let _ = destroy_guest(&state, &tenant, &id).await;
        return Err(e);
    }
    Ok(())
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

/// Approvals are human-only. An agent is refused before anything is written; a human gets a
/// real grant naming an image, a resource class and the two counts the gate enforces.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalBody {
    image: String,
    #[serde(default = "default_class")]
    resource_class: String,
    max_ttl_seconds: i64,
    max_concurrent: i32,
    max_lifetime: i32,
    expires_at: i64,
}

async fn mint_approval(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    body: Bytes,
) -> Result<Response> {
    refuse_agent(&principal)?;
    let body: ApprovalBody = parse(&body)?;
    if !valid_class(&body.resource_class) {
        return Err(Error::BadRequest("invalid_resource_class"));
    }
    let now = crate::clock_ms()?;
    check_limits(body.max_ttl_seconds, body.max_concurrent, body.max_lifetime)?;
    if body.expires_at <= now {
        return Err(Error::BadRequest("expiry_in_the_past"));
    }
    let image_id = state
        .db
        .image_id(&principal.tenant_id, &body.image)
        .await?
        .ok_or(Error::NotFound)?;
    let approval = state
        .db
        .mint_approval(
            &principal.tenant_id,
            &principal.id,
            &image_id,
            &body.resource_class,
            body.max_ttl_seconds,
            body.max_concurrent,
            body.max_lifetime,
            body.expires_at,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(approval)).into_response())
}

/// Widen only: the catalog raises each ceiling with `greatest`, so a PATCH grants more and
/// never narrows a live approval. `image` and `resource_class` are immutable.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WidenBody {
    max_ttl_seconds: i64,
    max_concurrent: i32,
    max_lifetime: i32,
    expires_at: i64,
}

async fn widen_approval(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<Json<crate::catalog::Approval>> {
    refuse_agent(&principal)?;
    let body: WidenBody = parse(&body)?;
    check_limits(body.max_ttl_seconds, body.max_concurrent, body.max_lifetime)?;
    let approval = state
        .db
        .widen_approval(
            &principal.tenant_id,
            &id,
            &principal.id,
            body.max_ttl_seconds,
            body.max_concurrent,
            body.max_lifetime,
            body.expires_at,
        )
        .await?;
    Ok(Json(approval))
}

/// A withdrawn grant stops working on the next request: the gate refuses a revoked approval
/// exactly as it refuses an expired one. Humans only, and a tenant's human can only revoke
/// its own tenant's approvals (the catalog's tenant predicate).
async fn revoke_approval(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    refuse_agent(&principal)?;
    match state.db.revoke_approval(&principal.tenant_id, &id).await? {
        Revoked::Unknown => Err(Error::NotFound),
        Revoked::Now | Revoked::Already => Ok(Json(json!({ "id": id, "revoked": true }))),
    }
}

/// One rule for both approval routes: every ceiling is a positive number and a TTL is inside
/// the slice's ceiling, so a grant cannot be minted or widened into an unusable or absurd
/// lease length (a bound on `now + ttl` too, before the gate's checked arithmetic).
fn check_limits(max_ttl_seconds: i64, max_concurrent: i32, max_lifetime: i32) -> Result<()> {
    if max_ttl_seconds < 1 || max_concurrent < 1 || max_lifetime < 1 {
        return Err(Error::BadRequest("invalid_approval_limits"));
    }
    if max_ttl_seconds > crate::APPROVAL_MAX_TTL_SECONDS {
        return Err(Error::BadRequest("approval_ttl_too_large"));
    }
    Ok(())
}

/// An allow-list: a principal kind added later is refused by default, like `mint_token`.
fn refuse_agent(principal: &Principal) -> Result<()> {
    if principal.kind != Kind::Human {
        return Err(Error::Forbidden("agent_cannot_approve"));
    }
    Ok(())
}

fn valid_image_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\' && b != b',')
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicationApprovalBody {
    snapshot_id: String,
    image_name: String,
    secrets_warning_acknowledged: bool,
    expires_at: i64,
}

/// Human-only grant authorising publication of one committed snapshot as a named image.
/// Concept §9: requires explicit retained-secrets warning acknowledgment and bounded expiry.
async fn mint_publication_approval(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    body: Bytes,
) -> Result<Response> {
    refuse_agent(&principal)?;
    let body: PublicationApprovalBody = parse(&body)?;
    if !valid_image_name(&body.image_name) {
        return Err(Error::BadRequest("invalid_image_name"));
    }
    if !body.secrets_warning_acknowledged {
        return Err(Error::BadRequest("secrets_warning_required"));
    }
    let now = state.db.now()?;
    if body.expires_at <= now {
        return Err(Error::BadRequest("expiry_in_the_past"));
    }
    let max_expiry = now.saturating_add(crate::APPROVAL_MAX_TTL_SECONDS * 1000);
    if body.expires_at > max_expiry {
        return Err(Error::BadRequest("approval_ttl_too_large"));
    }
    let grant = state
        .db
        .mint_publication_approval(
            &principal.tenant_id,
            &principal.id,
            &body.snapshot_id,
            &body.image_name,
            body.expires_at,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(grant)).into_response())
}

async fn revoke_publication_approval(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    refuse_agent(&principal)?;
    match state
        .db
        .revoke_publication_approval(&principal.tenant_id, &id)
        .await?
    {
        Revoked::Unknown => Err(Error::NotFound),
        Revoked::Now | Revoked::Already => Ok(Json(json!({ "id": id, "revoked": true }))),
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct PublishImageBody {
    snapshot_id: String,
    name: String,
    #[serde(default)]
    approval: Option<String>,
}

/// Publish a committed snapshot as a named image by consuming a human publication approval.
/// Idempotent: replays the published image if the same key/body already succeeded.
async fn publish_image(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let key = idem_key(&headers)?;
    let body: PublishImageBody = parse(&body)?;
    if !valid_image_name(&body.name) {
        return Err(Error::BadRequest("invalid_image_name"));
    }
    let op = operation("POST", "/v1/images/publish");
    let fp = fingerprint(&body)?;
    let id = format!("img-{}", crate::random_hex(8));
    match state
        .db
        .publish_image(
            &principal.tenant_id,
            &principal.id,
            &key,
            &op,
            &fp,
            &id,
            &body.snapshot_id,
            &body.name,
            body.approval.as_deref(),
        )
        .await?
    {
        Reserve::Replay(prior) => {
            let img = state
                .db
                .image(&principal.tenant_id, &prior)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::OK, Json(img)).into_response())
        }
        Reserve::New => {
            let img = state
                .db
                .image(&principal.tenant_id, &id)
                .await?
                .ok_or(Error::NotFound)?;
            Ok((StatusCode::CREATED, Json(img)).into_response())
        }
    }
}

async fn list_images(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Query(paging): Query<Paging>,
) -> Result<Json<Vec<crate::catalog::ImageRow>>> {
    let cursor = paging.after()?;
    Ok(Json(
        state
            .db
            .images(&principal.tenant_id, paging.limit(), after(&cursor))
            .await?,
    ))
}

async fn delete_image(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Value>> {
    refuse_agent(&principal)?;
    state.db.delete_image(&principal.tenant_id, &id).await?;
    Ok(Json(json!({ "id": id, "deleted": true })))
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

    /// A resource class is a name, not free text: the same rule as a snapshot name.
    #[test]
    fn resource_classes_are_validated_like_names() {
        assert!(valid_class("default"));
        assert!(valid_class("gpu-2"));
        assert!(!valid_class(""));
        assert!(!valid_class("two words"));
        assert!(!valid_class("line\nbreak"));
        assert!(!valid_class(&"x".repeat(129)));
        assert!(valid_class(&"x".repeat(128)));
    }

    /// N4: a panic in one pass must not end expiry. This drives the supervisor itself — the
    /// first pass panics, and the second one has to run.
    #[tokio::test]
    async fn a_panicking_sweep_pass_is_restarted() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let passes = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(tokio::sync::Notify::new());
        let (counter, signal) = (passes.clone(), done.clone());
        let supervisor = tokio::spawn(supervise(
            move || {
                let (counter, signal) = (counter.clone(), signal.clone());
                async move {
                    if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                        panic!("injected sweep panic");
                    }
                    signal.notify_one();
                }
            },
            Duration::from_millis(10),
        ));
        tokio::time::timeout(Duration::from_secs(5), done.notified())
            .await
            .expect("the supervisor did not restart the panicking pass");
        assert!(
            passes.load(Ordering::SeqCst) >= 2,
            "the supervisor ran {} pass(es)",
            passes.load(Ordering::SeqCst)
        );
        supervisor.abort();
    }

    /// Cleartext bearer tokens stay on loopback until there is a TLS door.
    #[test]
    fn only_a_loopback_bind_is_accepted() {
        assert!(loopback_only("127.0.0.1:8787".parse().unwrap()).is_ok());
        assert!(loopback_only("[::1]:8787".parse().unwrap()).is_ok());
        assert!(loopback_only("0.0.0.0:8787".parse().unwrap()).is_err());
        assert!(loopback_only("192.0.2.1:8787".parse().unwrap()).is_err());
    }

    /// The rule has a call site, not only a unit check: `main` binds through `bind`.
    #[tokio::test]
    async fn bind_refuses_a_non_loopback_address() {
        assert!(matches!(
            bind("0.0.0.0:0".parse().unwrap()).await,
            Err(Error::BadRequest("bind_must_be_loopback"))
        ));
        let listener = bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        assert!(listener.local_addr().unwrap().ip().is_loopback());
    }

    /// m7: a client that connects and then withholds its headers is dropped at the
    /// header-read deadline, so one socket cannot hold a connection slot for ever.
    #[tokio::test]
    async fn a_slow_header_client_is_dropped() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app: Router = Router::new().route("/health", rget(|| async { "ok" }));
        let server = tokio::spawn(serve_http(
            listener,
            app,
            Duration::from_millis(150),
            MAX_CONNECTIONS,
        ));
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        // A request line and one header, then nothing: the headers never end.
        sock.write_all(b"GET /health HTTP/1.1\r\nhost: x\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "a client that never finished its headers was kept: {read:?}"
        );
        server.abort();
    }

    /// m7: an accept beyond the cap is closed at once, so the process never holds more
    /// sockets than the cap — and the listener keeps accepting instead of queueing.
    #[tokio::test]
    async fn a_connection_beyond_the_cap_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app: Router = Router::new().route("/health", rget(|| async { "ok" }));
        let server = tokio::spawn(serve_http(listener, app, Duration::from_secs(30), 1));
        // The first connection takes the only permit and holds it (it never finishes its
        // headers, and this run's deadline is far away).
        let mut held = tokio::net::TcpStream::connect(addr).await.unwrap();
        held.write_all(b"G").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut refused = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(2), refused.read(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "a connection beyond the cap was served: {read:?}"
        );
        server.abort();
    }

    /// m7: a failed accept is not a failed server. An `EMFILE`-class error is retried, a
    /// connection-level one is the client's, and only a listener whose descriptor is gone ends
    /// the loop. `accept().await?` ended it on the first error of any kind.
    #[tokio::test]
    async fn an_accept_error_does_not_stop_the_listener() {
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        /// Fails the first accept with `EMFILE`, then serves for real.
        struct Flaky {
            inner: tokio::net::TcpListener,
            injected: AtomicBool,
        }
        impl Accept for Flaky {
            async fn accept(&self) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
                if !self
                    .injected
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
                {
                    // 24 = EMFILE: the fd table is full, which is transient.
                    return Err(std::io::Error::from_raw_os_error(24));
                }
                self.inner.accept().await
            }
        }
        /// A listener that is gone: every accept fails with `EBADF`.
        struct Gone;
        impl Accept for Gone {
            async fn accept(&self) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
                Err(std::io::Error::from_raw_os_error(9))
            }
        }
        /// A listener that is always out of descriptors, and counts its accept attempts.
        struct Flooded {
            attempts: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Accept for Flooded {
            async fn accept(&self) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
                self.attempts
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // A yield point, so the spinning loop can be observed and aborted: a real
                // `accept` is the loop's own await point.
                tokio::task::yield_now().await;
                Err(std::io::Error::from_raw_os_error(24))
            }
        }

        let inner = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = inner.local_addr().unwrap();
        let app: Router = Router::new().route("/health", rget(|| async { "ok" }));
        let server = tokio::spawn(serve_loop(
            Flaky {
                inner,
                injected: AtomicBool::new(false),
            },
            app,
            Duration::from_secs(5),
            MAX_CONNECTIONS,
        ));
        // The loop backs off for a second after the injected error; then it must serve.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let served = tokio::time::timeout(Duration::from_secs(5), async {
            let mut sock = TcpStream::connect(addr).await.unwrap();
            sock.write_all(b"GET /health HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut out = Vec::new();
            sock.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        })
        .await
        .expect("the listener did not recover from one accept error");
        assert!(served.contains("200"), "{served}");
        server.abort();

        // The transient error is retried after a second, not in a spin: a loop that dropped the
        // sleep would call accept thousands of times in the same window (review 2, R2-3).
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let flooded = tokio::spawn(serve_loop(
            Flooded {
                attempts: attempts.clone(),
            },
            Router::new(),
            Duration::from_secs(1),
            1,
        ));
        tokio::time::sleep(Duration::from_millis(500)).await;
        let tries = attempts.load(std::sync::atomic::Ordering::SeqCst);
        flooded.abort();
        assert!(
            tries <= 2,
            "a transient accept error was retried {tries} times in 500 ms: the 1 s back-off is gone"
        );

        // A listener that is gone is the one case that ends the loop, with its error.
        let ended = tokio::time::timeout(
            Duration::from_secs(2),
            serve_loop(Gone, Router::new(), Duration::from_secs(1), 1),
        )
        .await
        .expect("an EBADF listener was retried for ever");
        assert!(
            matches!(ended, Err(ref e) if e.raw_os_error() == Some(9)),
            "{ended:?}"
        );
    }

    #[test]
    fn now_is_milliseconds() {
        assert!(crate::now_ms() > 1_700_000_000_000);
    }
}
