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
//! The adapter has its own error type: the backend's failures are not the API's vocabulary.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Duration;

/// The backend's own failures. Mapped to [`crate::Error`] at the API edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdapterError {
    NotFound,
    Failed(&'static str),
    DeadlineExceeded,
}

pub type AResult<T> = std::result::Result<T, AdapterError>;

#[derive(Debug, Clone)]
pub struct CreateSpec {
    pub tenant: String,
    pub sandbox_id: String,
    pub image: String,
    pub kind: String,
}

/// What a create or a branch produced. `fence_ok` is the node's host-side attestation that
/// the isolate is fenced (no NIC, no second vsock peer); a row may only reach `ready` when
/// it is true.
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

/// What a snapshot captured: the size of the committed generation.
#[derive(Debug, Clone, Copy)]
pub struct Capture {
    pub bytes: u64,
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

pub trait Adapter: Send + Sync {
    fn create(&self, spec: &CreateSpec) -> AResult<Created>;
    fn exec(&self, spec: &ExecSpec) -> AResult<ExecOutput>;
    fn put(&self, tenant: &str, sandbox_id: &str, path: &str, data: &[u8]) -> AResult<()>;
    /// Refuses rather than truncating: a caller must know it asked for too much.
    fn get(&self, tenant: &str, sandbox_id: &str, path: &str, limit: usize) -> AResult<Vec<u8>>;
    fn stop(&self, tenant: &str, sandbox_id: &str) -> AResult<()>;
    fn start(&self, tenant: &str, sandbox_id: &str) -> AResult<()>;
    fn snapshot(&self, spec: &SnapshotSpec) -> AResult<Capture>;
    /// Creates an isolate from a stored snapshot, with a fresh identity (A1 resets it).
    fn branch(&self, tenant: &str, snapshot_id: &str, spec: &CreateSpec) -> AResult<Created>;
    fn destroy(&self, tenant: &str, sandbox_id: &str) -> AResult<()>;
}

#[derive(Default)]
struct Guest {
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
    delay: Duration,
}

impl FakeAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every operation named here fails, so one check can drive one failure path:
    /// `create`, `exec`, `put`, `get`, `stop`, `start`, `snapshot`, `branch`, `destroy`.
    pub fn failing(ops: &[&'static str]) -> Self {
        Self {
            fail: ops.iter().copied().collect(),
            ..Self::default()
        }
    }

    /// Slow every call: proves the deadline can interrupt a blocking adapter call.
    pub fn with_delay(delay: Duration) -> Self {
        Self {
            delay,
            ..Self::default()
        }
    }

    fn gate(&self, op: &'static str) -> AResult<()> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        if self.fail.contains(op) {
            return Err(AdapterError::Failed("injected"));
        }
        Ok(())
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
        self.gate("create")?;
        self.lock()
            .guests
            .insert(spec.sandbox_id.clone(), Guest::default());
        Ok(Created { fence_ok: true })
    }

    fn exec(&self, spec: &ExecSpec) -> AResult<ExecOutput> {
        self.gate("exec")?;
        let mut state = self.lock();
        Self::guest(&mut state, &spec.sandbox_id)?;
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
        self.gate("put")?;
        let mut state = self.lock();
        Self::guest(&mut state, sandbox_id)?
            .files
            .insert(path.to_string(), data.to_vec());
        Ok(())
    }

    fn get(&self, _tenant: &str, sandbox_id: &str, path: &str, limit: usize) -> AResult<Vec<u8>> {
        self.gate("get")?;
        let mut state = self.lock();
        let data = Self::guest(&mut state, sandbox_id)?
            .files
            .get(path)
            .ok_or(AdapterError::NotFound)?;
        if data.len() > limit {
            return Err(AdapterError::Failed("file_exceeds_limit"));
        }
        Ok(data.clone())
    }

    fn stop(&self, _tenant: &str, sandbox_id: &str) -> AResult<()> {
        self.gate("stop")?;
        let mut state = self.lock();
        Self::guest(&mut state, sandbox_id)?.running = false;
        Ok(())
    }

    fn start(&self, _tenant: &str, sandbox_id: &str) -> AResult<()> {
        self.gate("start")?;
        let mut state = self.lock();
        Self::guest(&mut state, sandbox_id)?.running = true;
        Ok(())
    }

    fn snapshot(&self, spec: &SnapshotSpec) -> AResult<Capture> {
        self.gate("snapshot")?;
        let mut state = self.lock();
        let files = Self::guest(&mut state, &spec.sandbox_id)?.files.clone();
        let bytes = files.values().map(|v| v.len() as u64).sum();
        state.snapshots.insert(spec.snapshot_id.clone(), files);
        Ok(Capture { bytes })
    }

    fn branch(&self, _tenant: &str, snapshot_id: &str, spec: &CreateSpec) -> AResult<Created> {
        self.gate("branch")?;
        let mut state = self.lock();
        let files = state
            .snapshots
            .get(snapshot_id)
            .cloned()
            .ok_or(AdapterError::NotFound)?;
        state.guests.insert(
            spec.sandbox_id.clone(),
            Guest {
                files,
                running: false,
            },
        );
        Ok(Created { fence_ok: true })
    }

    fn destroy(&self, _tenant: &str, sandbox_id: &str) -> AResult<()> {
        self.gate("destroy")?;
        self.lock()
            .guests
            .remove(sandbox_id)
            .map(|_| ())
            .ok_or(AdapterError::NotFound)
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
        let made = a.branch("t1", "snap-1", &spec("s2")).unwrap();
        assert!(made.fence_ok);
        assert_eq!(a.get("t1", "s2", "/w/a", 16).unwrap(), b"payload".to_vec());
    }
}
