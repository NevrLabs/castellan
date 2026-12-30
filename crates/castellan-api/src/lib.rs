//! Castellan control plane: Postgres catalog, HTTP API, token auth, tenant scoping,
//! approvals, leases and TTL (slices A4a and A4b, offline half).
//!
//! Runs entirely offline against [`adapter::FakeAdapter`]; no microVM, no live host, no
//! snapshot storage. Create **and** branch consume a human-issued approval and take a lease;
//! every guest-facing route reads that lease before it touches the backend, so an expired or
//! revoked lease withdraws access at once and the sweep destroys the guest on the next pass.

pub mod adapter;
pub mod auth;
pub mod catalog;
pub mod cli;
pub mod http;
pub mod migrate;

use std::fmt;

/// Request body cap (port-inventory §12 row S1: 32 KiB).
pub const BODY_CAP: usize = 32 * 1024;
/// Per-request deadline.
pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Bound on adapter exec output and file reads.
pub const EXEC_CAP: usize = 32 * 1024;
/// Deadline handed to the adapter for one exec (kill then reap inside it).
pub const EXEC_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
/// Bound on one list response; `?limit=` may lower it, never raise it.
pub const LIST_CAP: i64 = 200;
/// Default page size for a list without `?limit=`.
pub const LIST_DEFAULT: i64 = 50;
/// Ceiling on an agent token's life. An agent credential always expires.
pub const AGENT_TOKEN_MAX_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// Ceiling on an approval's `max_ttl_seconds` and on a widen: 30 days. A grant that no
/// request could ever need is a grant that outlives its reason, and it keeps `now + ttl`
/// well inside `i64` (the gate still uses checked arithmetic).
pub const APPROVAL_MAX_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;

/// Snapshot consistency level observed by the node (concept §5.4, BUILD-MAP P7b).
/// The guest can never raise this value; v1 produces `Stopped` (with `Crash` as fallback).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Consistency {
    Stopped,
    FsQuiesced,
    Crash,
}

impl Consistency {
    pub fn as_str(self) -> &'static str {
        match self {
            Consistency::Stopped => "stopped",
            Consistency::FsQuiesced => "fs-quiesced",
            Consistency::Crash => "crash",
        }
    }

    pub fn parse(s: &str) -> Option<Consistency> {
        Some(match s {
            "stopped" => Consistency::Stopped,
            "fs-quiesced" => Consistency::FsQuiesced,
            "crash" => Consistency::Crash,
            _ => return None,
        })
    }
}

/// Sandbox lifecycle states, exactly the vocabulary of docs/concept.md §3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Creating,
    Ready,
    Running,
    Stopped,
    Snapshotting,
    Parked,
    Failed,
    Destroyed,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Creating => "creating",
            Status::Ready => "ready",
            Status::Running => "running",
            Status::Stopped => "stopped",
            Status::Snapshotting => "snapshotting",
            Status::Parked => "parked",
            Status::Failed => "failed",
            Status::Destroyed => "destroyed",
        }
    }

    pub fn parse(s: &str) -> Option<Status> {
        Some(match s {
            "creating" => Status::Creating,
            "ready" => Status::Ready,
            "running" => Status::Running,
            "stopped" => Status::Stopped,
            "snapshotting" => Status::Snapshotting,
            "parked" => Status::Parked,
            "failed" => Status::Failed,
            "destroyed" => Status::Destroyed,
            _ => return None,
        })
    }
}

/// Every lifecycle edge, transcribed from the state diagram in docs/concept.md §3.
/// Nothing else is allowed; a state machine test pins this list.
pub const EDGES: &[(Status, Status)] = &[
    (Status::Creating, Status::Ready),
    (Status::Creating, Status::Failed),
    (Status::Creating, Status::Destroyed),
    (Status::Failed, Status::Destroyed),
    (Status::Ready, Status::Running),
    (Status::Ready, Status::Stopped),
    (Status::Ready, Status::Snapshotting),
    (Status::Ready, Status::Destroyed),
    (Status::Running, Status::Stopped),
    (Status::Running, Status::Snapshotting),
    (Status::Running, Status::Destroyed),
    (Status::Stopped, Status::Running),
    (Status::Stopped, Status::Snapshotting),
    (Status::Stopped, Status::Destroyed),
    (Status::Snapshotting, Status::Running),
    (Status::Snapshotting, Status::Stopped),
    (Status::Snapshotting, Status::Parked),
    (Status::Snapshotting, Status::Destroyed),
    (Status::Parked, Status::Creating),
    (Status::Parked, Status::Destroyed),
];

pub fn can_transition(from: Status, to: Status) -> bool {
    EDGES.contains(&(from, to))
}

/// Control-plane error. The code is what a client sees; `Db`/`Schema` detail is for the
/// local stderr only (it never carries a credential).
#[derive(Debug)]
pub enum Error {
    Db(String),
    Schema(String),
    Unauthorized(&'static str),
    Forbidden(&'static str),
    NotFound,
    Conflict(&'static str),
    BadRequest(&'static str),
    TooLarge(&'static str),
    Unavailable(&'static str),
    /// The clock cannot be read. Distinct from a dead catalog: every security-relevant
    /// decision (token expiry, the gate, the lease guard, the sweeps) fails closed on it, and
    /// an operator has to be able to tell a broken clock from a broken database.
    Clock(String),
    /// The backend reported its own deadline. A 504, never a 501: the feature exists.
    Deadline(&'static str),
    /// The API-side adapter concurrency cap is full (BUILD-MAP P7a). Returns 503 immediately
    /// without queuing behind the blocking pool.
    Saturated(&'static str),
    Adapter(String),
    /// A backend failure whose code the client must see. A guest whose fence failed and
    /// whose destroy then failed is still running; `adapter_failure` would hide the one fact
    /// the caller has to act on.
    AdapterStatus(&'static str),
}

impl Error {
    pub fn code(&self) -> &str {
        match self {
            Error::Db(_) => "internal",
            Error::Schema(_) => "schema_refused",
            Error::Unauthorized(c)
            | Error::Forbidden(c)
            | Error::Conflict(c)
            | Error::BadRequest(c)
            | Error::TooLarge(c)
            | Error::Unavailable(c)
            | Error::Deadline(c)
            | Error::Saturated(c)
            | Error::AdapterStatus(c) => c,
            Error::Clock(_) => "clock_unavailable",
            Error::NotFound => "not_found",
            Error::Adapter(_) => "adapter_failure",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Db(m) => write!(f, "database error: {m}"),
            Error::Schema(m) => write!(f, "catalog refused: {m}"),
            Error::Unauthorized(c) => write!(f, "unauthorized: {c}"),
            Error::Forbidden(c) => write!(f, "forbidden: {c}"),
            Error::NotFound => write!(f, "not found"),
            Error::Conflict(c) => write!(f, "conflict: {c}"),
            Error::BadRequest(c) => write!(f, "bad request: {c}"),
            Error::TooLarge(c) => write!(f, "too large: {c}"),
            Error::Unavailable(c) => write!(f, "unavailable: {c}"),
            Error::Clock(m) => write!(f, "clock unavailable: {m}"),
            Error::Deadline(c) => write!(f, "deadline exceeded: {c}"),
            Error::Saturated(c) => write!(f, "saturated: {c}"),
            Error::Adapter(m) => write!(f, "adapter failure: {m}"),
            Error::AdapterStatus(c) => write!(f, "adapter failure: {c}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<adapter::AdapterError> for Error {
    fn from(e: adapter::AdapterError) -> Error {
        match e {
            adapter::AdapterError::NotFound => Error::NotFound,
            adapter::AdapterError::Failed(c) => Error::Adapter(c.to_string()),
            // 504, not 501: a backend that ran out of time is a timeout, not a missing
            // feature. A1's first exec timeout must not tell a client "not implemented".
            adapter::AdapterError::DeadlineExceeded(code) => Error::Deadline(code),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Epoch milliseconds.
///
/// For timestamps that are only ordered (created_at). Anything security-relevant — token
/// expiry — uses [`clock_ms`], which refuses instead of reading a broken clock as time 0
/// (the S3 lesson: expiry must also fire when the clock went backwards).
pub fn now_ms() -> i64 {
    clock_ms().unwrap_or(0)
}

pub fn clock_ms() -> Result<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        // The message says what an operator has to check; the code (`clock_unavailable`) is
        // distinct from a catalog failure on purpose.
        .map_err(|_| Error::Clock("system clock is before the unix epoch".into()))
}

/// Random bytes from the OS. Tokens and ids only: this is not a general RNG.
pub fn os_random(n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .expect("/dev/urandom unavailable");
    buf
}

pub fn random_hex(bytes: usize) -> String {
    cipher::hex(&os_random(bytes))
}

/// Minimal hex encoder: one dependency fewer than the `hex` crate.
pub(crate) mod cipher {
    pub fn hex(bytes: &[u8]) -> String {
        const D: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(D[(b >> 4) as usize] as char);
            out.push(D[(b & 0xf) as usize] as char);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encodes() {
        assert_eq!(cipher::hex(&[0x00, 0x0f, 0xa1, 0xff]), "000fa1ff");
    }

    #[test]
    fn destroyed_is_terminal() {
        // Every other state, not a hand-picked subset (a missing entry would pass a subset).
        for s in [
            Status::Creating,
            Status::Ready,
            Status::Running,
            Status::Stopped,
            Status::Snapshotting,
            Status::Parked,
            Status::Failed,
        ] {
            assert!(!can_transition(Status::Destroyed, s), "{s:?}");
        }
        // And `destroyed` has no outgoing edge at all: it is never a `from` in EDGES.
        assert!(!EDGES.iter().any(|(from, _)| *from == Status::Destroyed));
    }
}
