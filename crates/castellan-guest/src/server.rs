//! Guest side: serve one connection, one request at a time, refusing anything off-spec.

use std::ffi::OsString;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::exec;
use crate::proto::{
    self, Dec, Enc, ErrorMsg, ExecExit, ExecReq, GetReq, Out, ProtoError, PutBegin, QuiesceAction,
    code,
};
use crate::stop;

/// What the guest will accept at all. Every field is a refusal point.
#[derive(Debug, Clone)]
pub struct Policy {
    pub max_frame: usize,
    pub max_output: u32,
    pub max_deadline_ms: u32,
    pub max_put: u64,
    /// One cgroup v2 per exec (O6, ADR 0015). `None`: the `/proc` sweep is the containment.
    pub cgroup: Option<exec::CgroupBase>,
    /// Refuse EXEC rather than run it without a cgroup.
    pub require_cgroup: bool,
    /// Dedicated unprivileged uid/gid for execs (O6b, ADR 0016). Both or neither.
    pub exec_uid: Option<u32>,
    pub exec_gid: Option<u32>,
    /// The exec uid's passwd home (set as HOME for every exec and transfer).
    pub exec_home: Option<String>,
    /// Test override for the agent binary used by `--transfer`; `None` uses the current exe.
    pub transfer_bin: Option<PathBuf>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_frame: proto::MAX_FRAME,
            max_output: proto::MAX_OUTPUT_CAP,
            max_deadline_ms: proto::MAX_DEADLINE_MS,
            max_put: proto::MAX_PUT,
            cgroup: None,
            require_cgroup: false,
            exec_uid: None,
            exec_gid: None,
            exec_home: None,
            transfer_bin: None,
        }
    }
}

impl Policy {
    fn deadline(&self, ms: u32) -> Duration {
        Duration::from_millis(u64::from(ms.min(self.max_deadline_ms)))
    }
}

/// A stream whose reply writes can be bounded in wall-clock time.
pub trait ReplyTimeout: AsRawFd {
    fn set_reply_timeout(&self, d: Option<Duration>) -> io::Result<()>;
}

impl ReplyTimeout for UnixStream {
    fn set_reply_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(d)
    }
}

#[cfg(target_os = "linux")]
impl ReplyTimeout for crate::vsock::Stream {
    fn set_reply_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.set_write_timeout(d)
    }
}

/// Replies with no exec deadline (get, put, hooks, errors) get this named fixed bound: the guest
/// does not know the node's per-operation budget at that point. It is also the exec's grace
/// after its deadline, so it must stay at least as long as the node's `exec_grace`.
const REPLY_WRITE_BOUND: Duration = Duration::from_secs(5);

/// A reply stream whose every write call is bounded. With an absolute limit (an exec reply), the
/// remaining time is recomputed before each write call; without one, each write gets the fixed
/// bound.
struct Reply<'a, S> {
    stream: &'a mut S,
    limit: Option<Instant>,
}

/// A send that ran out of time: the per-call bound (SO_SNDTIMEO) expired, not a broken stream.
fn write_timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

impl<S: Write + ReplyTimeout> Write for Reply<'_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let base = match self.limit {
            Some(limit) => limit,
            None => Instant::now() + REPLY_WRITE_BOUND,
        };
        loop {
            // Order: read the stop atomic, set the socket timeout from it (the signal plus 3 s
            // once stopped: enough for a slow but healthy node to drain the last frame), then
            // write. A signal that arrives while the write is blocked interrupts it (`EINTR`;
            // the handlers have no `SA_RESTART`) and the next pass reads the stop and the shorter
            // limit. A signal landing in the few instructions between the read and the syscall is
            // the watchdog's 4 s to bound.
            let limit = match stop::write_deadline() {
                Some(at) => base.min(at),
                None => base,
            };
            let now = Instant::now();
            if now >= limit {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "reply deadline elapsed",
                ));
            }
            let bound = (limit - now).max(Duration::from_millis(1));
            self.stream.set_reply_timeout(Some(bound))?;
            match self.stream.write(buf) {
                Ok(n) => return Ok(n),
                Err(e) if write_timed_out(&e) || e.kind() == io::ErrorKind::Interrupted => {
                    // A signal interrupted the wait (the handlers have no `SA_RESTART`) or the
                    // bound expired: the next pass re-reads the stop and the limit.
                    if Instant::now() >= limit {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "reply deadline elapsed",
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl<S: Read + ReplyTimeout> Read for Reply<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // An idle read is a wait like any other: it polls the stop pipe too, so a stop ends it
        // at once instead of leaving the agent blocked on a node that sends nothing (ADR 0016).
        if stop::wait_readable(self.stream.as_raw_fd())? {
            return Err(io::Error::other("agent is stopping"));
        }
        self.stream.read(buf)
    }
}

/// A hook refusal: a wire code (so "not wired" is distinguishable from "failed") and a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: u32,
    pub message: String,
}

impl Refusal {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Refusal {
            code,
            message: message.into(),
        }
    }
}

/// The two hooks whose real consumers arrive in A3. A fake is all A0 needs.
pub trait GuestHooks {
    /// Replace guest-agent credentials, machine-id and/or MAC before any lease (concept §3).
    fn reset_identity(&self) -> Result<(), Refusal>;
    /// Freeze or thaw guest filesystem writes for a host-side capture (concept §5.4).
    fn quiesce(&self, action: QuiesceAction) -> Result<(), Refusal>;
}

/// Real A3 identity-reset hook backed by atomic temp-file + fsync + rename on two configured
/// paths (`machine_id_path` and `agent_identity_path`). Refuses relative paths, `..` components,
/// and existing symlink targets; reads entropy strictly from `/dev/urandom` (ADR 0011, O5).
/// `quiesce` remains `UNIMPLEMENTED` until `fs-quiesced` exists (concept §5.4).
#[derive(Debug, Clone)]
pub struct FileIdentityHooks {
    pub machine_id_path: PathBuf,
    pub agent_identity_path: PathBuf,
}

impl FileIdentityHooks {
    fn validate_path(path: &Path) -> Result<(), Refusal> {
        if !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Refusal::new(
                code::BAD_ARG,
                "identity path must be absolute without '..'",
            ));
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(Refusal::new(
                    code::BAD_ARG,
                    "identity path must be a regular file (symlinks refused)",
                ));
            }
        }
        Ok(())
    }

    fn write_random_hex(path: &Path, num_bytes: usize, mode: u32) -> Result<(), Refusal> {
        Self::validate_path(path)?;
        let mut raw = vec![0u8; num_bytes];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut raw))
            .map_err(|e| Refusal::new(code::IO, format!("entropy unavailable: {e}")))?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut line = String::with_capacity(num_bytes * 2 + 1);
        for b in raw {
            line.push(HEX[(b >> 4) as usize] as char);
            line.push(HEX[(b & 0x0f) as usize] as char);
        }
        line.push('\n');
        let mut tmp = TempFile::create(path, 0, mode)
            .map_err(|e| Refusal::new(code::IO, format!("create temp identity file: {e}")))?;
        tmp.file_mut()
            .ok_or_else(|| Refusal::new(code::IO, "temp file missing"))?
            .write_all(line.as_bytes())
            .map_err(|e| Refusal::new(code::IO, format!("write identity file: {e}")))?;
        tmp.commit(path)
            .map_err(|e| Refusal::new(code::IO, format!("commit identity file: {e}")))?;
        Ok(())
    }
}

impl GuestHooks for FileIdentityHooks {
    fn reset_identity(&self) -> Result<(), Refusal> {
        if self.machine_id_path == self.agent_identity_path {
            return Err(Refusal::new(
                code::BAD_ARG,
                "machine_id_path and agent_identity_path must be distinct",
            ));
        }
        // Validate both target paths before mutating either file so an invalid second path never
        // leaves machine-id half-rotated.
        Self::validate_path(&self.machine_id_path)?;
        Self::validate_path(&self.agent_identity_path)?;
        Self::write_random_hex(&self.machine_id_path, 16, 0o444)?;
        Self::write_random_hex(&self.agent_identity_path, 32, 0o600)?;
        Ok(())
    }

    fn quiesce(&self, action: QuiesceAction) -> Result<(), Refusal> {
        Err(Refusal::new(
            code::UNIMPLEMENTED,
            format!("quiesce {action:?} is deferred until fs-quiesced exists"),
        ))
    }
}

/// The A0 binary's hooks: nothing is wired yet, and each refusal says so with `UNIMPLEMENTED`
/// rather than pretending a real hook failed. The identity-reset consumer is A3's branch path;
/// the live half of §8 row A0 therefore has an open item recorded in the README.
pub struct Unwired;

impl GuestHooks for Unwired {
    fn reset_identity(&self) -> Result<(), Refusal> {
        Err(Refusal::new(
            code::UNIMPLEMENTED,
            "identity reset is not wired in A0 (first consumer: A3)",
        ))
    }

    fn quiesce(&self, action: QuiesceAction) -> Result<(), Refusal> {
        Err(Refusal::new(
            code::UNIMPLEMENTED,
            format!("quiesce {action:?} is not wired in A0 (first consumer: A3)"),
        ))
    }
}

/// Serve requests on one connection until the peer goes away or the stream stops framing.
///
/// Request ids must strictly increase. One request is in flight at a time, so a repeated id is
/// either a replay or a bug, and both are refused without touching the host.
pub fn serve<S: Read + Write + ReplyTimeout, H: GuestHooks>(
    s: &mut S,
    hooks: &H,
    policy: &Policy,
) -> Result<(), ProtoError> {
    let mut reply = Reply {
        stream: s,
        limit: None,
    };
    let s = &mut reply;
    // One live-work mark for the whole connection, taken before any stop check: the watchdog does
    // not end the process while a request is in flight, so a refusal or an exec's last frame still
    // goes out, and a stop that lands between a request's read and its dispatch cannot slip past
    // (ADR 0016, decision 1). An idle agent still exits at once: its read wakes on the stop and
    // `serve` returns, which drops the mark.
    let _live = stop::live();
    let mut last = 0u64;
    loop {
        let frame = match proto::read_frame(s, policy.max_frame) {
            Ok(f) => f,
            Err(e) => {
                // A stop ends the wait for the next request: close the connection, no error.
                if stop::stopped() {
                    return Ok(());
                }
                // A frame that cannot be parsed cannot be resynchronised either: refuse and
                // close, rather than guess where the next frame starts. Id 0 means "cannot be
                // attributed": the fault may belong to no request at all.
                let _ = send_error(s, 0, e.code(), &e.to_string());
                return Err(e);
            }
        };
        if frame.id == 0 || frame.id <= last {
            send_error(
                s,
                frame.id,
                code::DUPLICATE,
                "request id is not strictly increasing",
            )?;
            continue;
        }
        last = frame.id;
        if stop::stopped() {
            // A stop refuses every request, not only an exec: the existing `IO` code, then close.
            let _ = send_error(s, frame.id, code::IO, "agent is stopping");
            return Err(ProtoError::Io(io::Error::other("agent is stopping")));
        }
        match frame.kind {
            proto::EXEC => match ExecReq::decode(&frame.payload) {
                Ok(req) => run_exec(s, frame.id, req, policy)?,
                Err(e) => send_error(s, frame.id, e.code(), &e.to_string())?,
            },
            proto::PUT_BEGIN => match PutBegin::decode(&frame.payload) {
                Ok(b) => run_put(s, frame.id, b, policy)?,
                Err(e) => send_error(s, frame.id, e.code(), &e.to_string())?,
            },
            proto::GET => match GetReq::decode(&frame.payload) {
                Ok(g) => run_get(s, frame.id, g, policy)?,
                Err(e) => send_error(s, frame.id, e.code(), &e.to_string())?,
            },
            proto::RESET_IDENTITY => {
                if let Err(e) = Dec::new(&frame.payload).end() {
                    send_error(s, frame.id, e.code(), &e.to_string())?;
                } else {
                    run_hook(s, frame.id, hooks.reset_identity())?;
                }
            }
            proto::QUIESCE => match decode_quiesce(&frame.payload) {
                Ok(action) => run_hook(s, frame.id, hooks.quiesce(action))?,
                Err(e) => send_error(s, frame.id, e.code(), &e.to_string())?,
            },
            _ => send_error(s, frame.id, code::UNKNOWN_OP, "unknown op")?,
        }
    }
}

fn decode_quiesce(payload: &[u8]) -> Result<QuiesceAction, ProtoError> {
    let mut d = Dec::new(payload);
    let action = QuiesceAction::from_u8(d.u8()?)?;
    d.end()?;
    Ok(action)
}

fn send_error<W: Write>(w: &mut W, id: u64, code: u32, message: &str) -> Result<(), ProtoError> {
    let msg = ErrorMsg {
        code,
        message: message.to_owned(),
    };
    proto::write_frame(w, id, proto::ERROR, &msg.encode())
}

fn send_ok<W: Write>(w: &mut W, id: u64, value: u64) -> Result<(), ProtoError> {
    let mut e = Enc::new();
    e.u64(value);
    proto::write_frame(w, id, proto::OK, &e.finish())
}

fn run_hook<S: Write>(s: &mut S, id: u64, result: Result<(), Refusal>) -> Result<(), ProtoError> {
    match result {
        Ok(()) => send_ok(s, id, 0),
        Err(r) => send_error(s, id, r.code, &r.message),
    }
}

fn run_exec<S: Write + ReplyTimeout>(
    s: &mut Reply<'_, S>,
    id: u64,
    req: ExecReq,
    policy: &Policy,
) -> Result<(), ProtoError> {
    // The live-work mark is held by `serve` for the whole request, before its stop check: the
    // watchdog does not end the process until this request's last frame is written.
    if req.argv.is_empty() || req.deadline_ms == 0 {
        return send_error(s, id, code::BAD_ARG, "exec needs argv and a deadline");
    }
    if policy.require_cgroup && policy.cgroup.is_none() {
        return send_error(
            s,
            id,
            code::NO_CGROUP,
            "exec refused: no cgroup per exec (--require-cgroup)",
        );
    }
    if let Err(message) = policy_creds(policy) {
        return send_error(s, id, code::BAD_ARG, message);
    }
    let spec = exec::Spec {
        argv: req.argv,
        env: req.env,
        cwd: req.cwd,
        deadline: policy.deadline(req.deadline_ms),
        stdout_cap: req.stdout_cap.min(policy.max_output) as usize,
        stderr_cap: req.stderr_cap.min(policy.max_output) as usize,
        uid: policy.exec_uid,
        gid: policy.exec_gid,
        home: policy.exec_home.clone(),
    };
    // One absolute limit for every exec reply write, including the EXIT/ERROR frame: the node's
    // client waits the exec deadline plus its grace, so the guest must not cut off the drain.
    let deadline = Instant::now() + spec.deadline + REPLY_WRITE_BOUND;
    s.limit = Some(deadline);
    let mut peer_gone = false;
    let result = exec::run_in(&spec, policy.cgroup.as_ref(), |which: Out, data: &[u8]| {
        let payload =
            proto::encode_chunk(which, data).map_err(|e| std::io::Error::other(e.to_string()))?;
        proto::write_frame(s, id, proto::EXEC_CHUNK, &payload).map_err(|_| {
            peer_gone = true;
            std::io::Error::other("peer stopped reading")
        })
    });
    let outcome = match result {
        Ok(o) => {
            let exit = ExecExit {
                code: o.code,
                signal: o.signal,
                timed_out: o.timed_out,
                drain_uncertain: o.drain_uncertain,
                stdout_truncated: o.stdout_truncated,
                stderr_truncated: o.stderr_truncated,
                stdout_total: o.stdout_total,
                stderr_total: o.stderr_total,
            };
            proto::write_frame(s, id, proto::EXEC_EXIT, &exit.encode())
        }
        // The node vanished mid-stream: end the connection, the child is already dead.
        Err(e) if peer_gone => Err(ProtoError::Io(e)),
        Err(e) => send_error(s, id, code::IO, &e.to_string()),
    };
    s.limit = None;
    outcome
}

/// `O_EXCL` in the same directory with a name nobody can predict: a refused, interrupted or
/// crashed put never occupies the final path, and a reconnect cannot collide with a stale temp.
fn temp_path(path: &Path, id: u64) -> PathBuf {
    let mut name = OsString::from(".");
    if let Some(n) = path.file_name() {
        name.push(n);
    }
    name.push(format!(
        ".castellan-tmp-{}-{id}-{:016x}",
        std::process::id(),
        nonce()
    ));
    path.with_file_name(name)
}

fn nonce() -> u64 {
    let mut b = [0u8; 8];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut b).is_ok() {
            return u64::from_ne_bytes(b);
        }
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// A temp file that removes itself on every exit path until it is renamed into place.
struct TempFile {
    path: PathBuf,
    file: Option<File>,
    armed: bool,
}

impl TempFile {
    fn create(target: &Path, id: u64, mode: u32) -> io::Result<Self> {
        let path = temp_path(target, id);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        // Armed before the chmod: a failed chmod must still remove the file it just created.
        let temp = TempFile {
            path,
            file: Some(file),
            armed: true,
        };
        // chmod, not the create mode: `mode` is exact and is not reduced by the agent's umask.
        if let Some(f) = temp.file.as_ref() {
            f.set_permissions(Permissions::from_mode(mode & 0o777))?;
        }
        Ok(temp)
    }

    fn file_mut(&mut self) -> Option<&mut File> {
        self.file.as_mut()
    }

    /// Sync, then rename into place, then sync the parent directory so the rename survives a
    /// subsequent stop/snapshot (ADR 0011, O7: parent-directory sync failure is an error).
    fn commit(mut self, target: &Path) -> io::Result<()> {
        if let Some(f) = self.file.take() {
            f.sync_all()?;
        }
        std::fs::rename(&self.path, target)?;
        self.armed = false;
        if let Some(dir) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            self.file.take();
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The temp name is the target name plus a suffix, so a target at the name-length limit has no
/// room for a temp file in the same directory. Refused as a bad argument rather than letting
/// `O_EXCL` fail with `ENAMETOOLONG` after the node has started streaming.
fn temp_name_too_long(target: &Path, id: u64) -> bool {
    const NAME_MAX_255: usize = 255;
    temp_path(target, id)
        .file_name()
        .is_some_and(|n| n.as_encoded_bytes().len() > NAME_MAX_255)
}

fn policy_creds(policy: &Policy) -> Result<Option<(u32, u32)>, &'static str> {
    match (policy.exec_uid, policy.exec_gid) {
        (Some(uid), Some(gid)) => {
            if policy.exec_home.is_none() {
                Err("exec uid configured without HOME")
            } else {
                Ok(Some((uid, gid)))
            }
        }
        (None, None) => Ok(None),
        _ => Err("exec uid and gid must be set together"),
    }
}

#[cfg(target_os = "linux")]
fn transfer_bin(policy: &Policy) -> io::Result<PathBuf> {
    match &policy.transfer_bin {
        Some(path) => Ok(path.clone()),
        None => std::env::current_exe(),
    }
}

fn run_put<S: Read + Write>(
    s: &mut S,
    id: u64,
    begin: PutBegin,
    policy: &Policy,
) -> Result<(), ProtoError> {
    enum Sink {
        Temp(TempFile),
        #[cfg(target_os = "linux")]
        Child(crate::file_child::PutChild),
    }

    let declared = begin.len;
    let target = Path::new(&begin.path);
    let mut failure: Option<(u32, String)> = None;
    let mut sink: Option<Sink> = None;
    if begin.path.is_empty() || declared > policy.max_put || target.file_name().is_none() {
        failure = Some((code::BAD_ARG, "unusable path or size".to_owned()));
    } else if temp_name_too_long(target, id) {
        failure = Some((
            code::BAD_ARG,
            "target name leaves no room for a temp file".to_owned(),
        ));
    } else {
        match policy_creds(policy) {
            Err(message) => failure = Some((code::BAD_ARG, message.to_owned())),
            Ok(creds) => {
                #[cfg(target_os = "linux")]
                let started = match creds {
                    Some((uid, gid)) => {
                        let path = temp_path(target, id);
                        let home = policy.exec_home.as_deref();
                        transfer_bin(policy)
                            .and_then(|bin| {
                                crate::file_child::PutChild::spawn(
                                    &bin, target, &path, begin.mode, declared, uid, gid, home,
                                )
                            })
                            .map(Sink::Child)
                    }
                    None => TempFile::create(target, id, begin.mode).map(Sink::Temp),
                };
                #[cfg(not(target_os = "linux"))]
                let started: Result<Sink, io::Error> = match creds {
                    Some(_) => Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "exec uid/gid is Linux only",
                    )),
                    None => TempFile::create(target, id, begin.mode).map(Sink::Temp),
                };
                match started {
                    Ok(s) => sink = Some(s),
                    Err(e) => failure = Some((code::IO, format!("{}: {e}", begin.path))),
                }
            }
        }
    }

    // The stream is consumed to PUT_END even after a refusal: a node stuck in a write that
    // nobody reads is a hang, and a hang is worse than an error.
    let (mut written, mut drained_bytes, mut drained_frames) = (0u64, 0u64, 0u64);
    loop {
        // The put is live work while `serve` holds the request's mark; on a stop this returns
        // and drops the sink (closing the transfer child's stream so it removes its temp file)
        // before the process exits (ADR 0016, decision 1).
        if stop::stopped() {
            return Err(ProtoError::Io(io::Error::other("agent is stopping")));
        }
        let frame = proto::read_frame(s, policy.max_frame)?;
        if frame.id != id {
            // Remove the temp file before the refusal leaves: a caller that reads the error
            // must never find a leftover.
            sink.take();
            let _ = send_error(
                s,
                frame.id,
                code::BAD_FRAME,
                "frame does not belong to the open put",
            );
            return Err(ProtoError::BadFrame("mismatched id during put"));
        }
        match frame.kind {
            proto::PUT_DATA => {
                let data = proto::decode_file_chunk(&frame.payload)?;
                let len = data.len() as u64;
                if let Some((c, m)) = &failure {
                    drained_bytes = drained_bytes.saturating_add(len);
                    drained_frames += 1;
                    if drained_bytes > declared || drained_frames > declared.saturating_add(2) {
                        sink.take();
                        let _ = send_error(s, id, *c, m);
                        return Err(ProtoError::BadFrame("put kept streaming past its refusal"));
                    }
                } else if written.saturating_add(len) > declared {
                    failure = Some((code::TOO_LARGE, "more bytes than declared".to_owned()));
                    sink.take();
                } else {
                    match sink.as_mut() {
                        Some(Sink::Temp(t)) => {
                            if let Some(f) = t.file_mut() {
                                match f.write_all(data) {
                                    Ok(()) => written += len,
                                    Err(e) => failure = Some((code::IO, e.to_string())),
                                }
                            }
                        }
                        #[cfg(target_os = "linux")]
                        Some(Sink::Child(c)) => match c.write(data) {
                            Ok(()) => written += len,
                            Err(e) => {
                                let message = if e.kind() == io::ErrorKind::TimedOut {
                                    e.to_string()
                                } else {
                                    match c.failed() {
                                        Err(real) => real.to_string(),
                                        Ok(()) => e.to_string(),
                                    }
                                };
                                failure = Some((code::IO, message));
                            }
                        },
                        None => {}
                    }
                }
            }
            proto::PUT_END => break,
            _ => {
                sink.take();
                let _ = send_error(s, id, code::BAD_FRAME, "unexpected frame during put");
                return Err(ProtoError::BadFrame("unexpected frame during put"));
            }
        }
    }
    if let Some((c, m)) = failure {
        // Removed before the refusal, as on every other exit path.
        sink.take();
        return send_error(s, id, c, &m);
    }
    if written != declared {
        sink.take();
        return send_error(
            s,
            id,
            code::BAD_ARG,
            &format!("short put: {written} of {declared} bytes"),
        );
    }
    // A stop seen before the commit aborts the put: dropping the sink closes the child's byte
    // stream (it removes its temp file) or removes the temp file. After the commit byte the file
    // is complete and may land, with or without the OK reaching the node (ADR 0016).
    if stop::stopped() {
        sink.take();
        return Err(ProtoError::Io(io::Error::other("agent is stopping")));
    }
    match sink {
        Some(Sink::Temp(t)) => {
            if let Err(e) = t.commit(target) {
                return send_error(s, id, code::IO, &e.to_string());
            }
        }
        #[cfg(target_os = "linux")]
        Some(Sink::Child(c)) => {
            if let Err(e) = c.finish() {
                return send_error(s, id, code::IO, &format!("{}: {e}", begin.path));
            }
        }
        None => {}
    }
    send_ok(s, id, written)
}

fn run_get<S: Write>(s: &mut S, id: u64, get: GetReq, policy: &Policy) -> Result<(), ProtoError> {
    match policy_creds(policy) {
        Err(message) => return send_error(s, id, code::BAD_ARG, message),
        Ok(Some((uid, gid))) => {
            #[cfg(target_os = "linux")]
            {
                let bin = match transfer_bin(policy) {
                    Ok(bin) => bin,
                    Err(e) => return send_error(s, id, code::IO, &e.to_string()),
                };
                return run_get_as_uid(s, id, get, &bin, policy.exec_home.as_deref(), uid, gid);
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (uid, gid);
                return send_error(s, id, code::IO, "exec uid/gid is Linux only");
            }
        }
        Ok(None) => {}
    }
    let path = Path::new(&get.path);
    // Open first, stat the descriptor: a check-then-open follows the path twice, and a guest
    // workload can swap in a FIFO (which blocks `open` forever) or a growing file.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
    };
    if !meta.file_type().is_file() {
        return send_error(s, id, code::BAD_ARG, "not a regular file");
    }
    // At most the size the descriptor reported: a file that keeps growing cannot stream forever.
    let mut reader = file.take(meta.len());
    let mut buf = vec![0u8; proto::CHUNK];
    let mut total = 0u64;
    loop {
        // A stop aborts the transfer between chunks, as it aborts a put (ADR 0016, decision 1).
        if stop::stopped() {
            return Err(ProtoError::Io(std::io::Error::other("agent is stopping")));
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
        };
        total += n as u64;
        let payload = proto::encode_file_chunk(&buf[..n])?;
        if proto::write_frame(s, id, proto::FILE_CHUNK, &payload).is_err() {
            return Err(ProtoError::Io(std::io::Error::other(
                "peer stopped reading",
            )));
        }
    }
    send_ok(s, id, total)
}

#[cfg(target_os = "linux")]
fn run_get_as_uid<S: Write>(
    s: &mut S,
    id: u64,
    get: GetReq,
    bin: &Path,
    home: Option<&str>,
    uid: u32,
    gid: u32,
) -> Result<(), ProtoError> {
    let path = Path::new(&get.path);
    let mut child = match crate::file_child::GetChild::spawn(bin, path, uid, gid, home) {
        Ok(c) => c,
        Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
    };
    let header = match child.header() {
        Ok(h) => h,
        Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
    };
    match header.kind {
        0 => {}
        2 => return send_error(s, id, code::BAD_ARG, "not a regular file"),
        _ => {
            let e = io::Error::from_raw_os_error(header.errno);
            return send_error(s, id, code::IO, &format!("{}: {e}", get.path));
        }
    }
    let mut left = header.len;
    let mut total = 0u64;
    let mut buf = vec![0u8; proto::CHUNK];
    while left > 0 {
        // A stop aborts the transfer between chunks; dropping the child closes its pipe.
        if stop::stopped() {
            return Err(ProtoError::Io(io::Error::other("agent is stopping")));
        }
        let want = left.min(buf.len() as u64) as usize;
        // Fill each frame before sending it: the transfer child writes 8 KiB pieces, and one
        // frame per pipe read would spend the node's 65,536-frame limit at about 512 MiB.
        let mut got = 0usize;
        while got < want {
            match child.read_data(&mut buf[got..want]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
            }
        }
        if got == 0 {
            break;
        }
        total += got as u64;
        left -= got as u64;
        let payload = proto::encode_file_chunk(&buf[..got])?;
        if proto::write_frame(s, id, proto::FILE_CHUNK, &payload).is_err() {
            return Err(ProtoError::Io(io::Error::other("peer stopped reading")));
        }
    }
    let status = match child.finish() {
        Ok(status) => status,
        Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
    };
    if status != 0 {
        let e = io::Error::from_raw_os_error(status);
        return send_error(s, id, code::IO, &format!("{}: {e}", get.path));
    }
    send_ok(s, id, total)
}
