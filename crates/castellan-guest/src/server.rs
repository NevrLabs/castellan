//! Guest side: serve one connection, one request at a time, refusing anything off-spec.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::exec;
use crate::proto::{
    self, Dec, Enc, ErrorMsg, ExecExit, ExecReq, GetReq, Out, ProtoError, PutBegin, QuiesceAction,
    code,
};

/// What the guest will accept at all. Every field is a refusal point.
#[derive(Debug, Clone)]
pub struct Policy {
    pub max_frame: usize,
    pub max_output: u32,
    pub max_deadline_ms: u32,
    pub max_put: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            max_frame: proto::MAX_FRAME,
            max_output: proto::MAX_OUTPUT_CAP,
            max_deadline_ms: proto::MAX_DEADLINE_MS,
            max_put: proto::MAX_PUT,
        }
    }
}

impl Policy {
    fn deadline(&self, ms: u32) -> Duration {
        Duration::from_millis(u64::from(ms.min(self.max_deadline_ms)))
    }
}

/// The two hooks whose real consumers arrive in A3. A fake is all A0 needs.
pub trait GuestHooks {
    /// Replace guest-agent credentials, machine-id and/or MAC before any lease (concept §3).
    fn reset_identity(&self) -> Result<(), String>;
    /// Freeze or thaw guest filesystem writes for a host-side capture (concept §5.4).
    fn quiesce(&self, action: QuiesceAction) -> Result<(), String>;
}

/// Serve requests on one connection until the peer goes away or the stream stops framing.
///
/// Request ids must strictly increase. One request is in flight at a time, so a repeated id is
/// either a replay or a bug, and both are refused without touching the host.
pub fn serve<S: Read + Write, H: GuestHooks>(
    s: &mut S,
    hooks: &H,
    policy: &Policy,
) -> Result<(), ProtoError> {
    let mut last = 0u64;
    loop {
        let frame = match proto::read_frame(s, policy.max_frame) {
            Ok(f) => f,
            Err(e) => {
                // A frame that cannot be parsed cannot be resynchronised either: refuse and
                // close, rather than guess where the next frame starts.
                let _ = send_error(s, last, e.code(), &e.to_string());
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
                Ok(g) => run_get(s, frame.id, g)?,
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

fn send_error<W: Write>(w: &mut W, id: u64, code: u16, message: &str) -> Result<(), ProtoError> {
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

fn run_hook<S: Write>(s: &mut S, id: u64, result: Result<(), String>) -> Result<(), ProtoError> {
    match result {
        Ok(()) => send_ok(s, id, 0),
        Err(message) => send_error(s, id, code::IO, &message),
    }
}

fn run_exec<S: Write>(s: &mut S, id: u64, req: ExecReq, policy: &Policy) -> Result<(), ProtoError> {
    if req.argv.is_empty() || req.deadline_ms == 0 {
        return send_error(s, id, code::BAD_ARG, "exec needs argv and a deadline");
    }
    let spec = exec::Spec {
        argv: req.argv,
        env: req.env,
        cwd: req.cwd,
        deadline: policy.deadline(req.deadline_ms),
        stdout_cap: req.stdout_cap.min(policy.max_output) as usize,
        stderr_cap: req.stderr_cap.min(policy.max_output) as usize,
    };
    let mut peer_gone = false;
    let result = exec::run(&spec, |which: Out, data: &[u8]| {
        let payload =
            proto::encode_chunk(which, data).map_err(|e| std::io::Error::other(e.to_string()))?;
        proto::write_frame(s, id, proto::EXEC_CHUNK, &payload).map_err(|_| {
            peer_gone = true;
            std::io::Error::other("peer stopped reading")
        })
    });
    match result {
        Ok(o) => {
            let exit = ExecExit {
                code: o.code,
                signal: o.signal,
                timed_out: o.timed_out,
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
    }
}

/// The temp name keeps a refused or interrupted put from ever occupying the final path.
fn temp_path(path: &Path, id: u64) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(format!(".castellan-tmp-{}-{id}", std::process::id()));
    path.with_file_name(name)
}

fn run_put<S: Read + Write>(
    s: &mut S,
    id: u64,
    begin: PutBegin,
    policy: &Policy,
) -> Result<(), ProtoError> {
    let declared = begin.len;
    let target = Path::new(&begin.path);
    let mut failure: Option<(u16, String)> = None;
    let mut file: Option<File> = None;
    let mut temp: Option<PathBuf> = None;
    if begin.path.is_empty() || declared > policy.max_put || target.file_name().is_none() {
        failure = Some((code::BAD_ARG, "unusable path or size".to_owned()));
    } else {
        let tmp = temp_path(target, id);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(begin.mode & 0o777)
            .open(&tmp)
        {
            Ok(f) => {
                file = Some(f);
                temp = Some(tmp);
            }
            Err(e) => failure = Some((code::IO, format!("{}: {e}", begin.path))),
        }
    }

    // The stream is consumed to PUT_END even after a refusal: a node stuck in a write that
    // nobody reads is a hang, and a hang is worse than an error.
    let (mut written, mut drained_bytes, mut drained_frames) = (0u64, 0u64, 0u64);
    loop {
        let frame = proto::read_frame(s, policy.max_frame)?;
        if frame.id != id {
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
                        let _ = send_error(s, id, *c, m);
                        return Err(ProtoError::BadFrame("put kept streaming past its refusal"));
                    }
                } else if written.saturating_add(len) > declared {
                    failure = Some((code::TOO_LARGE, "more bytes than declared".to_owned()));
                } else if let Some(f) = file.as_mut() {
                    match f.write_all(data) {
                        Ok(()) => written += len,
                        Err(e) => failure = Some((code::IO, e.to_string())),
                    }
                }
            }
            proto::PUT_END => break,
            _ => {
                let _ = send_error(s, id, code::BAD_FRAME, "unexpected frame during put");
                return Err(ProtoError::BadFrame("unexpected frame during put"));
            }
        }
    }
    drop(file);
    if let Some((c, m)) = failure {
        if let Some(tmp) = &temp {
            let _ = std::fs::remove_file(tmp);
        }
        return send_error(s, id, c, &m);
    }
    if written != declared {
        if let Some(tmp) = &temp {
            let _ = std::fs::remove_file(tmp);
        }
        return send_error(
            s,
            id,
            code::BAD_ARG,
            &format!("short put: {written} of {declared} bytes"),
        );
    }
    if let Some(tmp) = &temp {
        if let Err(e) = std::fs::rename(tmp, target) {
            let _ = std::fs::remove_file(tmp);
            return send_error(s, id, code::IO, &e.to_string());
        }
    }
    send_ok(s, id, written)
}

fn run_get<S: Write>(s: &mut S, id: u64, get: GetReq) -> Result<(), ProtoError> {
    let path = Path::new(&get.path);
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return send_error(s, id, code::BAD_ARG, "not a regular file"),
        Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
    }
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => return send_error(s, id, code::IO, &format!("{}: {e}", get.path)),
    };
    let mut buf = vec![0u8; proto::CHUNK];
    let mut total = 0u64;
    loop {
        let n = match file.read(&mut buf) {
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
