//! The adapter boundary: the only thing the control plane asks of a backend.
//!
//! A1 replaces [`FakeAdapter`] with the Firecracker microVM adapter. The trait is narrow
//! and it is the A1 contract, not a convenience: every call names its tenant, every call
//! returns bytes the caller caps, `create`/`branch` return the fence attestation the node
//! took from the running process, and `snapshot`/`branch` address a snapshot **by id** so
//! an isolate with several snapshots is never ambiguous. `branch` reads the snapshot, not
//! the parent isolate, so a snapshot outlives the isolate it was taken from (§3).
//!
//! The calls are blocking on purpose (the node transport is vsock and request/response),
//! so the API never calls them inline: [`crate::http`] runs each one in `spawn_blocking`
//! under the request deadline. A hung call therefore pins a blocking thread, not an async
//! worker, and the deadline still answers the client. A1's exec must kill then reap before
//! it returns, so a killed call cannot leak a process inside the isolate.
//!
//! Contract, because A1 implements this and nothing else checks it:
//!
//! - Every method returns within the caller's request deadline. There is no deadline on
//!   the trait: a call that outlives the request is a blocked thread the API cannot reap,
//!   so the bound is part of the implementation, not of the caller.
//! - The adapter serialises calls on one isolate. The API may issue `snapshot` and `exec`
//!   for the same sandbox from two requests; the backend decides the order.
//! - `create`/`branch`: an `Err` leaves **nothing running**. A `Created` is a **booted**
//!   guest: it is running but has not executed anything. `fence_ok: false` means that same
//!   guest failed the attestation, so it is running and unowned — the caller destroys it
//!   (§9: failed fence stops the isolate). Both carry the **resource class the approval
//!   gated**: a backend that cannot honour it returns `Failed("resource_class_unsupported")`
//!   and boots nothing, because a size chosen after the gate is a size the approval never saw.
//! - The adapter has no `ready` state. A catalog row is `ready` before the first exec and
//!   `running` after it, but **both name a booted guest**: §3's `Creating -> Ready` is
//!   "restored, fence verified", and `Ready -> Running` is the first exec, not a boot. So a
//!   caller that needs a stopped guest — a capture, or a start — reasons about the guest,
//!   not the row: `stop` is required for a `ready` row as well as a `running` one, and
//!   `start` must not be issued for either.
//! - `stop`/`start`: `stop` on a stopped guest and `start` on a running guest are **no-ops**,
//!   not errors: a route can issue either around a lost race or a reconcile, and idempotence
//!   is the safe answer. Any other `stop`/`start` `Err` leaves the isolate as it was.
//! - `exec`/`put`/`get` run only on a **running** guest; against a stopped one they return
//!   `Failed("guest_stopped")`. They never boot it — the first exec moves the catalog row
//!   from `ready` to `running`, not the backend's power state.
//! - `snapshot` is a **stopped-only** capture. The caller stops the isolate first — for a
//!   `ready` row too — and starts it again afterwards only if the row was `running` (§5.4:
//!   v1 produces the `stopped` level only; the level is therefore not in [`Capture`] — a
//!   node that later records `fs-quiesced` or `crash` reports it with the generation, not
//!   through this trait).
//!
//! The adapter has its own error type: the backend's failures are not the API's vocabulary.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

use tokio::sync::oneshot;

/// The backend's own failures. Mapped to [`crate::Error`] at the API edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    NotFound,
    Failed(&'static str),
    /// Per-operation deadline code (BUILD-MAP P7a, e.g. `"create_deadline"`, `"exec_deadline"`,
    /// `"snapshot_deadline"`).
    DeadlineExceeded(&'static str),
}

pub type AResult<T> = std::result::Result<T, AdapterError>;

#[derive(Debug, Clone)]
pub struct CreateSpec {
    pub tenant: String,
    pub sandbox_id: String,
    pub image: String,
    pub kind: String,
    /// The resource class the approval gated. The backend must honour it or refuse: a size
    /// decided after the gate is a size the approval never saw.
    pub resource_class: String,
}

/// What a create or a branch produced: a **booted** guest. `fence_ok` is the node's
/// host-side attestation that the isolate is fenced (no NIC, no second vsock peer); a row
/// may only reach `ready` when it is true. A `ready` row and a `running` row both name this
/// one booted guest — the first exec does not boot anything.
#[derive(Debug, Clone, Copy)]
pub struct Created {
    pub fence_ok: bool,
}

#[derive(Debug, Clone)]
pub struct SnapshotSpec {
    pub tenant: String,
    pub sandbox_id: String,
    /// The catalog's snapshot id: the backend stores the generation under this id, so a
    /// later `branch` names both the snapshot and the isolate it came from.
    pub snapshot_id: String,
    pub name: String,
}

/// What a branch boots: one stored generation under a new sandbox id. There is no image
/// name here — a snapshot is the bootable artefact, and naming the parent sandbox as an
/// image was a lie A1 would have had to read.
#[derive(Debug, Clone)]
pub struct BranchSpec {
    pub tenant: String,
    pub sandbox_id: String,
    pub snapshot_id: String,
    /// The class the branch's own approval gated, not the parent's: a branch is a create.
    pub resource_class: String,
}

/// What a snapshot captured: the size and the backend-observed consistency level (§5.4, P7b).
#[derive(Debug, Clone, Copy)]
pub struct Capture {
    pub bytes: u64,
    pub consistency: crate::Consistency,
}

#[derive(Debug, Clone)]
pub struct ExecSpec {
    pub tenant: String,
    pub sandbox_id: String,
    pub argv: Vec<String>,
    /// Hard byte cap per stream, applied before any parse.
    pub limit: usize,
    /// The whole call, kill and reap included, must finish inside this.
    pub deadline: Duration,
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    /// Bytes, not text: an argv of multi-byte characters must not be able to make the cap
    /// land inside a character. The HTTP edge decodes.
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    pub truncated: bool,
}

/// One live guest entry reported by [`Adapter::inventory`], carrying both its owning tenant
/// and sandbox ID so orphan sweeps can issue a tenant-scoped `destroy` even when the sandbox
/// row is absent from Postgres (closes M4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    pub tenant: String,
    pub sandbox_id: String,
}

pub trait Adapter: Send + Sync {
    /// Boots a fresh isolate and returns with it **running**: `ready` (before the first exec)
    /// and `running` both name a booted guest. `Ok(Created { fence_ok: false })` leaves the
    /// guest running for the caller to destroy; `Err` leaves nothing running.
    fn create(&self, spec: &CreateSpec) -> AResult<Created>;
    fn exec(&self, spec: &ExecSpec) -> AResult<ExecOutput>;
    fn put(&self, tenant: &str, sandbox_id: &str, path: &str, data: &[u8]) -> AResult<()>;
    /// Refuses rather than truncating: a caller must know it asked for too much.
    fn get(&self, tenant: &str, sandbox_id: &str, path: &str, limit: usize) -> AResult<Vec<u8>>;
    fn stop(&self, tenant: &str, sandbox_id: &str) -> AResult<()>;
    fn start(&self, tenant: &str, sandbox_id: &str) -> AResult<()>;
    /// Captures a **stopped** isolate; captures nothing and returns `Failed` if it is
    /// running, so the caller's stop is a fact and not a wish.
    fn snapshot(&self, spec: &SnapshotSpec) -> AResult<Capture>;
    /// Creates an isolate from a stored snapshot, with a fresh identity (A1 resets it).
    fn branch(&self, spec: &BranchSpec) -> AResult<Created>;
    fn destroy(&self, tenant: &str, sandbox_id: &str) -> AResult<()>;
    /// Lists every guest currently present in the backend with its tenant ID (BUILD-MAP
    /// `Inventory for a destroyed row`), used by startup and periodic orphan sweeps.
    fn inventory(&self) -> AResult<Vec<InventoryEntry>>;
    /// Trait-known default per-call deadline bound (BUILD-MAP P7a).
    fn default_deadline(&self) -> Duration {
        crate::REQUEST_TIMEOUT
    }
}

struct Guest {
    tenant: String,
    files: BTreeMap<String, Vec<u8>>,
    running: bool,
}

#[derive(Default)]
struct State {
    guests: BTreeMap<String, Guest>,
    /// Snapshot contents by snapshot id: a branch copies these, so the parent isolate is
    /// free to be destroyed first.
    snapshots: BTreeMap<String, BTreeMap<String, Vec<u8>>>,
}

/// In-memory backend. Ids are globally unique, so the fake ignores the tenant it is given;
/// a real adapter must not.
#[derive(Default)]
pub struct FakeAdapter {
    state: Mutex<State>,
    fail: BTreeSet<&'static str>,
    /// Operations that boot the guest but fail the fence attestation.
    fence: BTreeSet<&'static str>,
    /// Operations that report `DeadlineExceeded` instead of a result.
    timeout: BTreeSet<&'static str>,
    /// Operations that panic inside the backend call, as a broken adapter would.
    panic: BTreeSet<&'static str>,
    /// Every call this backend served, as `op:id`, in order: the only way a check can see
    /// that the handler stopped before it captured and started after it.
    calls: Mutex<Vec<String>>,
    /// Every exec limit the API handed the backend: the caller's clamp is otherwise
    /// unobservable through an in-memory fake.
    limits: Mutex<Vec<usize>>,
    /// Every resource class a create or branch handed the backend, in call order: the gate's
    /// class is otherwise invisible past the catalog row.
    classes: Mutex<Vec<String>>,
    /// When set, `snapshot` reports `Consistency::Crash` instead of `Consistency::Stopped`
    /// (P7b: proves a non-quiesced capture is labelled as such and never upgraded).
    crash_capture: bool,
    delay: Duration,
    pause: Mutex<Option<Pause>>,
}

struct Pause {
    op: &'static str,
    entered: oneshot::Sender<()>,
    release: mpsc::Receiver<()>,
}

impl FakeAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every operation named here fails, so one check can drive one failure path:
    /// `create`, `exec`, `put`, `get`, `stop`, `start`, `snapshot`, `branch`, `destroy`.
    /// Modes chain, so one fake can fail two calls:
    /// `FakeAdapter::new().unfenced(&["create"]).failing(&["destroy"])`.
    pub fn failing(mut self, ops: &[&'static str]) -> Self {
        self.fail.extend(ops.iter().copied());
        self
    }

    /// `create`/`branch` boot the guest and return `fence_ok: false`, so the caller has a
    /// live, unowned guest it must destroy (§9 fail closed).
    pub fn unfenced(mut self, ops: &[&'static str]) -> Self {
        self.fence.extend(ops.iter().copied());
        self
    }

    /// The adapter's own deadline error, which the API must map to 504 and not to 501.
    pub fn timing_out(mut self, ops: &[&'static str]) -> Self {
        self.timeout.extend(ops.iter().copied());
        self
    }

    /// Operations that panic in the backend call. A real adapter bug must not take the
    /// control plane with it: the sweep pass reports the row and lives on.
    pub fn panicking(mut self, ops: &[&'static str]) -> Self {
        self.panic.extend(ops.iter().copied());
        self
    }

    /// Hold the next matching call after entry, without holding the fake's state mutex.
    pub fn pause_next(&self, op: &'static str) -> (oneshot::Receiver<()>, mpsc::Sender<()>) {
        let (entered, ready) = oneshot::channel();
        let (resume, release) = mpsc::channel();
        let mut pause = self.pause.lock().unwrap();
        assert!(pause.is_none());
        *pause = Some(Pause {
            op,
            entered,
            release,
        });
        (ready, resume)
    }

    /// Slow every call: proves the deadline can interrupt a blocking adapter call, and
    /// chainable so one fake can be both slow and failing.
    pub fn slow(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// Report `Consistency::Crash` on snapshot captures (BUILD-MAP P7b negative control).
    pub fn crashing_capture(mut self) -> Self {
        self.crash_capture = true;
        self
    }

    /// Pre-seed a snapshot in the in-memory fake (used to test branching from a snapshot
    /// migrated out of an interim file catalog, BUILD-MAP M11).
    pub fn seed_snapshot(&self, snapshot_id: &str, files: BTreeMap<String, Vec<u8>>) {
        self.lock().snapshots.insert(snapshot_id.to_string(), files);
    }

    /// Every call this backend served, as `op:id`, in order.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The exec byte caps the API passed, in call order.
    pub fn limits(&self) -> Vec<usize> {
        self.limits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The resource classes the API passed to `create` and `branch`, in call order.
    pub fn classes(&self) -> Vec<String> {
        self.classes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn record_class(&self, class: &str) {
        self.classes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(class.to_string());
    }

    /// The isolate is still present: a `destroy` removed it.
    pub fn exists(&self, sandbox_id: &str) -> bool {
        self.lock().guests.contains_key(sandbox_id)
    }

    /// The isolate is present and booted, as the backend itself sees it.
    pub fn is_running(&self, sandbox_id: &str) -> bool {
        self.lock()
            .guests
            .get(sandbox_id)
            .is_some_and(|g| g.running)
    }

    /// Seed a running guest directly in the backend with its owning tenant (for testing
    /// orphan-guest inventory sweeps behind a `destroyed`, `parked`, or missing catalog row).
    pub fn seed_running_guest(&self, tenant: &str, sandbox_id: &str) {
        self.lock().guests.insert(
            sandbox_id.to_string(),
            Guest {
                tenant: tenant.to_string(),
                files: BTreeMap::new(),
                running: true,
            },
        );
    }

    fn deadline_code(op: &'static str) -> &'static str {
        match op {
            "create" => "create_deadline",
            "exec" => "exec_deadline",
            "put" => "put_deadline",
            "get" => "get_deadline",
            "stop" => "stop_deadline",
            "start" => "start_deadline",
            "snapshot" => "snapshot_deadline",
            "branch" => "branch_deadline",
            "destroy" => "destroy_deadline",
            "inventory" => "inventory_deadline",
            _ => "adapter_deadline",
        }
    }

    fn gate(&self, op: &'static str) -> AResult<()> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        if self.panic.contains(op) {
            panic!("injected adapter panic in {op}");
        }
        if self.timeout.contains(op) {
            return Err(AdapterError::DeadlineExceeded(Self::deadline_code(op)));
        }
        if self.fail.contains(op) {
            return Err(AdapterError::Failed("injected"));
        }
        Ok(())
    }

    /// Record the call before it can fail: the API called it either way.
    fn call(&self, op: &'static str, id: &str) -> AResult<()> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(format!("{op}:{id}"));
        let pause = self.pause.lock().unwrap().take_if(|p| p.op == op);
        if let Some(pause) = pause {
            let _ = pause.entered.send(());
            pause
                .release
                .recv_timeout(Duration::from_secs(10))
                .map_err(|_| AdapterError::Failed("pause not released"))?;
        }
        self.gate(op)
    }

    /// A poisoned lock must not take every request down with it: recover the state and
    /// keep answering. The fake has no invariant a panic can leave half-written.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn guest<'a>(state: &'a mut State, id: &str) -> AResult<&'a mut Guest> {
        state.guests.get_mut(id).ok_or(AdapterError::NotFound)
    }
}

impl Adapter for FakeAdapter {
    fn create(&self, spec: &CreateSpec) -> AResult<Created> {
        self.call("create", &spec.sandbox_id)?;
        self.record_class(&spec.resource_class);
        // A booted guest, not a cold row: §3's `Creating -> Ready` is "restored, fence
        // verified". The catalog calls it `ready` until the first exec, but it is running,
        // so a capture without a stop must be refused.
        self.lock().guests.insert(
            spec.sandbox_id.clone(),
            Guest {
                tenant: spec.tenant.clone(),
                files: BTreeMap::new(),
                running: true,
            },
        );
        Ok(Created {
            fence_ok: !self.fence.contains("create"),
        })
    }

    fn exec(&self, spec: &ExecSpec) -> AResult<ExecOutput> {
        self.call("exec", &spec.sandbox_id)?;
        self.limits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(spec.limit);
        let mut state = self.lock();
        let guest = Self::guest(&mut state, &spec.sandbox_id)?;
        // Exec does not boot: the catalog's first exec moves `ready` to `running`, and the
        // guest was already running from `create`. A stopped guest has no process to exec.
        if !guest.running {
            return Err(AdapterError::Failed("guest_stopped"));
        }
        let mut stdout = format!("fake: {}\n", spec.argv.join(" ")).into_bytes();
        let truncated = stdout.len() > spec.limit;
        stdout.truncate(spec.limit);
        Ok(ExecOutput {
            stdout,
            stderr: Vec::new(),
            exit_code: 0,
            truncated,
        })
    }

    fn put(&self, _tenant: &str, sandbox_id: &str, path: &str, data: &[u8]) -> AResult<()> {
        self.call("put", sandbox_id)?;
        let mut state = self.lock();
        let guest = Self::guest(&mut state, sandbox_id)?;
        if !guest.running {
            return Err(AdapterError::Failed("guest_stopped"));
        }
        guest.files.insert(path.to_string(), data.to_vec());
        Ok(())
    }

    fn get(&self, _tenant: &str, sandbox_id: &str, path: &str, limit: usize) -> AResult<Vec<u8>> {
        self.call("get", sandbox_id)?;
        let mut state = self.lock();
        let guest = Self::guest(&mut state, sandbox_id)?;
        if !guest.running {
            return Err(AdapterError::Failed("guest_stopped"));
        }
        let data = guest.files.get(path).ok_or(AdapterError::NotFound)?;
        if data.len() > limit {
            return Err(AdapterError::Failed("file_exceeds_limit"));
        }
        Ok(data.clone())
    }

    fn stop(&self, _tenant: &str, sandbox_id: &str) -> AResult<()> {
        self.call("stop", sandbox_id)?;
        let mut state = self.lock();
        // Already stopped is a no-op, not an error: the trait says so, and a lost race may
        // issue the stop twice.
        Self::guest(&mut state, sandbox_id)?.running = false;
        Ok(())
    }

    fn start(&self, _tenant: &str, sandbox_id: &str) -> AResult<()> {
        self.call("start", sandbox_id)?;
        let mut state = self.lock();
        // Already running is a no-op, not an error.
        Self::guest(&mut state, sandbox_id)?.running = true;
        Ok(())
    }

    fn snapshot(&self, spec: &SnapshotSpec) -> AResult<Capture> {
        self.call("snapshot", &spec.sandbox_id)?;
        let mut state = self.lock();
        let guest = Self::guest(&mut state, &spec.sandbox_id)?;
        // A running root is not a `stopped` generation: refuse rather than label a live
        // filesystem as quiesced (§5.4). The caller must stop first.
        if guest.running {
            return Err(AdapterError::Failed("guest_running"));
        }
        let files = guest.files.clone();
        let bytes = files.values().map(|v| v.len() as u64).sum();
        state.snapshots.insert(spec.snapshot_id.clone(), files);
        let consistency = if self.crash_capture {
            crate::Consistency::Crash
        } else {
            crate::Consistency::Stopped
        };
        Ok(Capture { bytes, consistency })
    }

    fn branch(&self, spec: &BranchSpec) -> AResult<Created> {
        self.call("branch", &spec.sandbox_id)?;
        self.record_class(&spec.resource_class);
        let mut state = self.lock();
        let files = state
            .snapshots
            .get(&spec.snapshot_id)
            .cloned()
            .ok_or(AdapterError::NotFound)?;
        state.guests.insert(
            spec.sandbox_id.clone(),
            Guest {
                tenant: spec.tenant.clone(),
                files,
                // A branch boots too: `branch` returns a `Created` (§3), and its row is
                // `ready` only in the catalog.
                running: true,
            },
        );
        Ok(Created {
            fence_ok: !self.fence.contains("branch"),
        })
    }

    fn destroy(&self, tenant: &str, sandbox_id: &str) -> AResult<()> {
        self.call("destroy", sandbox_id)?;
        let mut st = self.lock();
        match st.guests.get(sandbox_id) {
            Some(g) if g.tenant == tenant => {
                st.guests.remove(sandbox_id);
                Ok(())
            }
            _ => Err(AdapterError::NotFound),
        }
    }

    fn inventory(&self) -> AResult<Vec<InventoryEntry>> {
        self.call("inventory", "*")?;
        Ok(self
            .lock()
            .guests
            .iter()
            .map(|(id, g)| InventoryEntry {
                tenant: g.tenant.clone(),
                sandbox_id: id.clone(),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str) -> CreateSpec {
        CreateSpec {
            tenant: "t1".into(),
            sandbox_id: id.into(),
            image: "img".into(),
            kind: "ephemeral".into(),
            resource_class: "default".into(),
        }
    }

    fn exec(limit: usize) -> ExecSpec {
        ExecSpec {
            tenant: "t1".into(),
            sandbox_id: "s1".into(),
            argv: vec!["echo".into(), "x".into()],
            limit,
            deadline: Duration::from_secs(5),
        }
    }

    #[test]
    fn exec_is_capped_and_files_round_trip() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        a.put("t1", "s1", "/w/a.txt", b"hi").unwrap();
        assert_eq!(a.get("t1", "s1", "/w/a.txt", 8).unwrap(), b"hi");
        assert!(a.get("t1", "s1", "/w/a.txt", 1).is_err());
        let out = a.exec(&exec(4)).unwrap();
        assert!(out.truncated);
        assert!(out.stdout.len() <= 4);
    }

    #[test]
    fn a_cap_inside_a_multi_byte_character_does_not_panic() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        let mut e = exec(7);
        e.argv = vec!["é".repeat(8)];
        let out = a.exec(&e).unwrap();
        assert!(out.truncated);
        assert_eq!(out.stdout.len(), 7);
        assert!(String::from_utf8_lossy(&out.stdout).len() <= 9);
    }

    #[test]
    fn destroy_removes_the_guest() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        a.destroy("t1", "s1").unwrap();
        assert!(matches!(
            a.exec(&exec(crate::EXEC_CAP)),
            Err(AdapterError::NotFound)
        ));
    }

    #[test]
    fn a_snapshot_outlives_its_isolate() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        a.put("t1", "s1", "/w/a", b"payload").unwrap();
        // A created guest is booted: the capture needs the stop first (§5.4).
        a.stop("t1", "s1").unwrap();
        let cap = a
            .snapshot(&SnapshotSpec {
                tenant: "t1".into(),
                sandbox_id: "s1".into(),
                snapshot_id: "snap-1".into(),
                name: "n".into(),
            })
            .unwrap();
        assert_eq!(cap.bytes, 7);
        a.destroy("t1", "s1").unwrap();
        let made = a
            .branch(&BranchSpec {
                tenant: "t1".into(),
                sandbox_id: "s2".into(),
                snapshot_id: "snap-1".into(),
                resource_class: "default".into(),
            })
            .unwrap();
        assert!(made.fence_ok);
        // A branch boots too: its row is `ready` only in the catalog.
        assert!(a.is_running("s2"));
        assert_eq!(a.get("t1", "s2", "/w/a", 16).unwrap(), b"payload".to_vec());
    }

    /// The fake is the contract's only executable statement: `create` boots, so a capture of
    /// a `ready` row — one that has not exec'd — is refused exactly like a `running` one.
    #[test]
    fn a_running_guest_is_not_captured() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        assert!(a.is_running("s1"), "create must return a booted guest");
        let spec = SnapshotSpec {
            tenant: "t1".into(),
            sandbox_id: "s1".into(),
            snapshot_id: "snap-1".into(),
            name: "n".into(),
        };
        assert!(matches!(
            a.snapshot(&spec),
            Err(AdapterError::Failed("guest_running"))
        ));
        a.exec(&exec(crate::EXEC_CAP)).unwrap();
        assert!(a.is_running("s1"));
        assert!(matches!(
            a.snapshot(&spec),
            Err(AdapterError::Failed("guest_running"))
        ));
        a.stop("t1", "s1").unwrap();
        assert!(a.snapshot(&spec).is_ok());
    }

    /// Q3: a stopped guest has no process, so exec, put and get are refused instead of
    /// silently booting it. The fake is the trait's executable statement (A1 reads it).
    #[test]
    fn a_stopped_guest_refuses_exec_put_and_get() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        a.stop("t1", "s1").unwrap();
        assert!(!a.is_running("s1"));
        assert!(matches!(
            a.exec(&exec(crate::EXEC_CAP)),
            Err(AdapterError::Failed("guest_stopped"))
        ));
        assert!(matches!(
            a.put("t1", "s1", "/w/a", b"x"),
            Err(AdapterError::Failed("guest_stopped"))
        ));
        assert!(matches!(
            a.get("t1", "s1", "/w/a", 8),
            Err(AdapterError::Failed("guest_stopped"))
        ));
    }

    /// Q3: the trait says a repeated stop or start is a no-op, so a route that races a
    /// reconcile cannot turn it into an error.
    #[test]
    fn stop_and_start_are_idempotent() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        a.start("t1", "s1").unwrap();
        assert!(a.is_running("s1"));
        a.stop("t1", "s1").unwrap();
        a.stop("t1", "s1").unwrap();
        assert!(!a.is_running("s1"));
        a.start("t1", "s1").unwrap();
        a.start("t1", "s1").unwrap();
        assert!(a.is_running("s1"));
    }
}
