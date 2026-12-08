//! The adapter boundary: the only thing the control plane asks of a backend.
//!
//! A1 replaces [`FakeAdapter`] with the Firecracker microVM adapter. The trait stays narrow
//! (create/exec/put/get/snapshot/branch/destroy) and every value it returns is size-capped
//! by the caller, so a hostile guest cannot grow the control plane's memory.
//!
//! ponytail: the trait is synchronous and dyn-safe. The microVM adapter talks to the node
//! agent over vsock; when A1 needs awaits, wrap its call in `spawn_blocking` (or give the
//! trait an async variant then) rather than threading a runtime through the API now.

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::{Error, Result};

#[derive(Debug, Clone)]
pub struct CreateSpec {
    pub sandbox_id: String,
    pub image: String,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub stdout: String,
    pub exit_code: i32,
    pub truncated: bool,
}

pub trait Adapter: Send + Sync {
    fn create(&self, spec: &CreateSpec) -> Result<()>;
    /// `limit` is a hard byte cap on stdout before any parse.
    fn exec(&self, sandbox_id: &str, argv: &[String], limit: usize) -> Result<ExecOutput>;
    fn put(&self, sandbox_id: &str, path: &str, data: &[u8]) -> Result<()>;
    /// Refuses rather than truncating: a caller must know it asked for too much.
    fn get(&self, sandbox_id: &str, path: &str, limit: usize) -> Result<Vec<u8>>;
    fn snapshot(&self, sandbox_id: &str, name: &str) -> Result<()>;
    fn branch(&self, snapshot_sandbox: &str, spec: &CreateSpec) -> Result<()>;
    fn destroy(&self, sandbox_id: &str) -> Result<()>;
}

#[derive(Default)]
pub struct FakeAdapter {
    sandboxes: Mutex<BTreeMap<String, Guest>>,
}

#[derive(Default)]
struct Guest {
    files: BTreeMap<String, Vec<u8>>,
}

impl FakeAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    fn with<T>(&self, id: &str, f: impl FnOnce(&mut Guest) -> Result<T>) -> Result<T> {
        let mut all = self.sandboxes.lock().expect("fake adapter lock");
        let guest = all.get_mut(id).ok_or(Error::NotFound)?;
        f(guest)
    }
}

impl Adapter for FakeAdapter {
    fn create(&self, spec: &CreateSpec) -> Result<()> {
        self.sandboxes
            .lock()
            .expect("fake adapter lock")
            .insert(spec.sandbox_id.clone(), Guest::default());
        Ok(())
    }

    fn exec(&self, sandbox_id: &str, argv: &[String], limit: usize) -> Result<ExecOutput> {
        self.with(sandbox_id, |_| {
            let mut stdout = format!("fake: {}\n", argv.join(" "));
            let truncated = stdout.len() > limit;
            if truncated {
                stdout.truncate(limit);
            }
            Ok(ExecOutput {
                stdout,
                exit_code: 0,
                truncated,
            })
        })
    }

    fn put(&self, sandbox_id: &str, path: &str, data: &[u8]) -> Result<()> {
        self.with(sandbox_id, |g| {
            g.files.insert(path.to_string(), data.to_vec());
            Ok(())
        })
    }

    fn get(&self, sandbox_id: &str, path: &str, limit: usize) -> Result<Vec<u8>> {
        self.with(sandbox_id, |g| {
            let data = g.files.get(path).ok_or(Error::NotFound)?;
            if data.len() > limit {
                return Err(Error::TooLarge("file_exceeds_limit"));
            }
            Ok(data.clone())
        })
    }

    fn snapshot(&self, sandbox_id: &str, _name: &str) -> Result<()> {
        self.with(sandbox_id, |_| Ok(()))
    }

    fn branch(&self, snapshot_sandbox: &str, spec: &CreateSpec) -> Result<()> {
        let files = self.with(snapshot_sandbox, |g| Ok(g.files.clone()))?;
        self.sandboxes
            .lock()
            .expect("fake adapter lock")
            .insert(spec.sandbox_id.clone(), Guest { files });
        Ok(())
    }

    fn destroy(&self, sandbox_id: &str) -> Result<()> {
        self.sandboxes
            .lock()
            .expect("fake adapter lock")
            .remove(sandbox_id)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(id: &str) -> CreateSpec {
        CreateSpec {
            sandbox_id: id.into(),
            image: "img".into(),
            kind: "ephemeral".into(),
        }
    }

    #[test]
    fn exec_is_capped_and_files_round_trip() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        a.put("s1", "/w/a.txt", b"hi").unwrap();
        assert_eq!(a.get("s1", "/w/a.txt", 8).unwrap(), b"hi");
        assert!(matches!(
            a.get("s1", "/w/a.txt", 1),
            Err(Error::TooLarge(_))
        ));
        let out = a.exec("s1", &["echo".into(), "x".into()], 4).unwrap();
        assert!(out.truncated);
        assert!(out.stdout.len() <= 4);
    }

    #[test]
    fn destroy_removes_the_guest() {
        let a = FakeAdapter::new();
        a.create(&spec("s1")).unwrap();
        a.destroy("s1").unwrap();
        assert!(matches!(
            a.exec("s1", &["true".into()], crate::EXEC_CAP),
            Err(Error::NotFound)
        ));
    }
}
