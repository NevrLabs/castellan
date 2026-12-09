//! Node side: a client that treats every guest byte as hostile.
//!
//! Bounds are the client's own, not the guest's: a cap the guest claims to honour is not a cap.
//!
//! Every operation runs under a wall-clock deadline enforced through the transport, and every
//! operation is bounded in bytes and frames. The first fault that is not a peer refusal poisons
//! the client: framing cannot be resynchronised, so a poisoned connection is never reused.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use crate::proto::{
    self, Dec, Enc, ExecExit, ExecReq, GetReq, Out, ProtoError, PutBegin, QuiesceAction,
};

/// Bounds the node will not exceed, whatever the guest claims.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_frame: usize,
    pub max_output: usize,
    pub max_file: usize,
    /// Read budget for an operation that carries no deadline of its own.
    pub io_budget: Duration,
    /// Extra time on top of an exec deadline, so the guest can enforce and report its own timeout.
    pub exec_grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_frame: proto::MAX_FRAME,
            max_output: proto::MAX_OUTPUT_CAP as usize,
            max_file: 1 << 30,
            io_budget: Duration::from_secs(30),
            exec_grace: Duration::from_secs(5),
        }
    }
}

/// Most chunk frames one operation may receive before the peer is refused.
const MAX_CHUNKS: usize = 1 << 16;

/// The transport must be able to bound a read or a write in wall-clock time.
///
/// A peer that stops sending can otherwise pin the node thread forever; a peer that stops
/// reading can pin a write. `None` clears the timeout.
pub trait Transport: Read + Write {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl Transport for std::os::unix::net::UnixStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        std::os::unix::net::UnixStream::set_write_timeout(self, timeout)
    }
}

/// One exec, as the node sees it.
#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub drain_uncertain: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total: u64,
    pub stderr_total: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Client over one byte stream (vsock on Linux, any [`Transport`] in tests).
pub struct Client<S: Transport> {
    stream: S,
    limits: Limits,
    next: u64,
    poisoned: bool,
}

fn exec_budget(deadline_ms: u32, grace: Duration) -> Duration {
    Duration::from_millis(u64::from(deadline_ms.min(proto::MAX_DEADLINE_MS))) + grace
}

impl<S: Transport> Client<S> {
    pub fn new(stream: S) -> Self {
        Client {
            stream,
            limits: Limits::default(),
            next: 0,
            poisoned: false,
        }
    }

    pub fn with_limits(stream: S, limits: Limits) -> Self {
        Client {
            stream,
            limits,
            next: 0,
            poisoned: false,
        }
    }

    /// True once a protocol fault has made this connection unusable.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Consume the stream and hand back the underlying transport.
    pub fn into_inner(self) -> S {
        self.stream
    }

    fn id(&mut self) -> u64 {
        // 0 stays reserved for "cannot be attributed", so a wrap skips it.
        self.next = self.next.wrapping_add(1).max(1);
        self.next
    }

    fn ensure_live(&self) -> Result<(), ProtoError> {
        if self.poisoned {
            Err(ProtoError::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Any fault except a peer's own refusal breaks framing; the connection is never reused.
    fn fault(&mut self, e: ProtoError) -> ProtoError {
        if !matches!(e, ProtoError::Remote { .. }) {
            self.poisoned = true;
        }
        e
    }

    fn write_frame(&mut self, id: u64, kind: u8, payload: &[u8]) -> Result<(), ProtoError> {
        proto::write_frame(&mut self.stream, id, kind, payload).map_err(|e| self.fault(e))
    }

    /// Refresh the socket timeout to the time left, and refuse an expired deadline.
    fn arm(&mut self, deadline: Instant) -> Result<(), ProtoError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(self.fault(ProtoError::Timeout));
        }
        let left = deadline - now;
        // A sub-millisecond remainder truncates to a zero `timeval`, which macOS rejects with
        // EINVAL; one millisecond is the smallest honest bound.
        let left = left.max(Duration::from_millis(1));
        match self.stream.set_read_timeout(Some(left)) {
            Ok(()) => Ok(()),
            // macOS refuses SO_RCVTIMEO once the peer has closed (EINVAL). The next read is EOF
            // immediately, so this cannot pin the thread; anything else is a transport fault.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
            Err(e) => Err(self.fault(ProtoError::Io(e))),
        }
    }

    /// Read the frame that answers `id`, refusing anything else.
    fn response(&mut self, id: u64, deadline: Instant) -> Result<proto::Frame, ProtoError> {
        self.arm(deadline)?;
        let frame = proto::read_frame(&mut self.stream, self.limits.max_frame)
            .map_err(|e| self.fault(e))?;
        if frame.id != id {
            return Err(self.fault(ProtoError::BadFrame("response for another request")));
        }
        Ok(frame)
    }

    fn remote_error(&mut self, payload: &[u8]) -> ProtoError {
        match remote(payload) {
            Ok(e) => e,
            Err(e) => self.fault(e),
        }
    }

    /// Read the `OK` frame that answers `id`, refusing anything else.
    fn expect_ok(&mut self, id: u64, deadline: Instant) -> Result<u64, ProtoError> {
        let frame = self.response(id, deadline)?;
        match frame.kind {
            proto::OK => {
                let mut d = Dec::new(&frame.payload);
                let value = d.u64().map_err(|e| self.fault(e))?;
                d.end().map_err(|e| self.fault(e))?;
                Ok(value)
            }
            proto::ERROR => Err(self.remote_error(&frame.payload)),
            _ => Err(self.fault(ProtoError::BadFrame("unexpected response"))),
        }
    }

    /// Run one child, collecting bounded output.
    pub fn exec(&mut self, req: &ExecReq) -> Result<ExecOutcome, ProtoError> {
        self.exec_with(req, |_, _| {})
    }

    /// Run one child, handing each in-cap chunk to `on_chunk` as it arrives.
    pub fn exec_with<F>(
        &mut self,
        req: &ExecReq,
        mut on_chunk: F,
    ) -> Result<ExecOutcome, ProtoError>
    where
        F: FnMut(Out, &[u8]),
    {
        self.ensure_live()?;
        let budget = exec_budget(req.deadline_ms, self.limits.exec_grace);
        self.stream
            .set_write_timeout(Some(budget))
            .map_err(|e| self.fault(ProtoError::Io(e)))?;
        let id = self.id();
        let payload = req.encode()?;
        self.write_frame(id, proto::EXEC, &payload)?;

        let deadline = Instant::now() + budget;
        let out_cap = (req.stdout_cap as usize).min(self.limits.max_output);
        let err_cap = (req.stderr_cap as usize).min(self.limits.max_output);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut chunks = 0usize;
        loop {
            let frame = self.response(id, deadline)?;
            match frame.kind {
                proto::EXEC_CHUNK => {
                    chunks += 1;
                    if chunks > MAX_CHUNKS {
                        return Err(self.fault(ProtoError::BadFrame("too many output chunks")));
                    }
                    let (which, data) =
                        proto::decode_chunk(&frame.payload).map_err(|e| self.fault(e))?;
                    if data.is_empty() {
                        return Err(self.fault(ProtoError::BadFrame("empty output chunk")));
                    }
                    let (dst, cap) = match which {
                        Out::Stdout => (&mut out, out_cap),
                        Out::Stderr => (&mut err, err_cap),
                    };
                    // Refused before the callback: a streaming consumer never sees an
                    // out-of-cap byte, whatever the guest decides to send.
                    if dst.len() + data.len() > cap {
                        return Err(self.fault(ProtoError::BadPayload(
                            "exec output exceeds the cap the node asked for",
                        )));
                    }
                    on_chunk(which, data);
                    dst.extend_from_slice(data);
                }
                proto::EXEC_EXIT => {
                    let exit = ExecExit::decode(&frame.payload).map_err(|e| self.fault(e))?;
                    let (kept_out, kept_err) = (out.len() as u64, err.len() as u64);
                    if exit.code.is_some() && exit.signal.is_some() {
                        return Err(self.fault(ProtoError::BadPayload(
                            "exit carries both a code and a signal",
                        )));
                    }
                    if exit.stdout_total < kept_out || exit.stderr_total < kept_err {
                        return Err(self.fault(ProtoError::BadPayload(
                            "exit total is smaller than the bytes that arrived",
                        )));
                    }
                    if exit.stdout_truncated != (exit.stdout_total > kept_out)
                        || exit.stderr_truncated != (exit.stderr_total > kept_err)
                    {
                        return Err(self.fault(ProtoError::BadPayload(
                            "truncation flag disagrees with the totals",
                        )));
                    }
                    return Ok(ExecOutcome {
                        code: exit.code,
                        signal: exit.signal,
                        timed_out: exit.timed_out,
                        drain_uncertain: exit.drain_uncertain,
                        stdout_truncated: exit.stdout_truncated,
                        stderr_truncated: exit.stderr_truncated,
                        stdout_total: exit.stdout_total,
                        stderr_total: exit.stderr_total,
                        stdout: out,
                        stderr: err,
                    });
                }
                proto::ERROR => return Err(self.remote_error(&frame.payload)),
                _ => return Err(self.fault(ProtoError::BadFrame("unexpected response to exec"))),
            }
        }
    }

    /// Write one file to the guest.
    pub fn put(&mut self, path: &str, mode: u32, data: &[u8]) -> Result<u64, ProtoError> {
        self.ensure_live()?;
        if data.len() as u64 > proto::MAX_PUT || data.len() > self.limits.max_file {
            return Err(ProtoError::BadPayload("file too large"));
        }
        self.stream
            .set_write_timeout(Some(self.limits.io_budget))
            .map_err(|e| self.fault(ProtoError::Io(e)))?;
        let id = self.id();
        let begin = PutBegin {
            path: path.to_owned(),
            mode,
            len: data.len() as u64,
        };
        let payload = begin.encode()?;
        self.write_frame(id, proto::PUT_BEGIN, &payload)?;
        for chunk in data.chunks(proto::CHUNK) {
            let payload = proto::encode_file_chunk(chunk)?;
            self.write_frame(id, proto::PUT_DATA, &payload)?;
        }
        self.write_frame(id, proto::PUT_END, &[])?;
        self.expect_ok(id, Instant::now() + self.limits.io_budget)
    }

    /// Read one file back, refusing more than `max` (clamped to the node's own file bound).
    pub fn get(&mut self, path: &str, max: usize) -> Result<Vec<u8>, ProtoError> {
        self.ensure_live()?;
        let max = max.min(self.limits.max_file);
        self.stream
            .set_write_timeout(Some(self.limits.io_budget))
            .map_err(|e| self.fault(ProtoError::Io(e)))?;
        let id = self.id();
        let req = GetReq {
            path: path.to_owned(),
        };
        let payload = req.encode()?;
        self.write_frame(id, proto::GET, &payload)?;

        let deadline = Instant::now() + self.limits.io_budget;
        let mut out = Vec::new();
        let mut chunks = 0usize;
        loop {
            let frame = self.response(id, deadline)?;
            match frame.kind {
                proto::FILE_CHUNK => {
                    chunks += 1;
                    if chunks > MAX_CHUNKS {
                        return Err(self.fault(ProtoError::BadFrame("too many file chunks")));
                    }
                    let data =
                        proto::decode_file_chunk(&frame.payload).map_err(|e| self.fault(e))?;
                    if data.is_empty() {
                        return Err(self.fault(ProtoError::BadFrame("empty file chunk")));
                    }
                    if out.len() + data.len() > max {
                        return Err(
                            self.fault(ProtoError::BadPayload("file exceeds the node's bound"))
                        );
                    }
                    out.extend_from_slice(data);
                }
                proto::OK => {
                    let mut d = Dec::new(&frame.payload);
                    let total = d.u64().map_err(|e| self.fault(e))?;
                    d.end().map_err(|e| self.fault(e))?;
                    if total != out.len() as u64 {
                        return Err(self.fault(ProtoError::BadPayload(
                            "file length disagrees with the bytes that arrived",
                        )));
                    }
                    return Ok(out);
                }
                proto::ERROR => return Err(self.remote_error(&frame.payload)),
                _ => return Err(self.fault(ProtoError::BadFrame("unexpected response to get"))),
            }
        }
    }

    pub fn reset_identity(&mut self) -> Result<(), ProtoError> {
        self.ensure_live()?;
        self.stream
            .set_write_timeout(Some(self.limits.io_budget))
            .map_err(|e| self.fault(ProtoError::Io(e)))?;
        let id = self.id();
        self.write_frame(id, proto::RESET_IDENTITY, &[])?;
        self.expect_ok(id, Instant::now() + self.limits.io_budget)
            .map(|_| ())
    }

    pub fn quiesce(&mut self, action: QuiesceAction) -> Result<(), ProtoError> {
        self.ensure_live()?;
        self.stream
            .set_write_timeout(Some(self.limits.io_budget))
            .map_err(|e| self.fault(ProtoError::Io(e)))?;
        let id = self.id();
        let mut e = Enc::new();
        e.u8(action.as_u8());
        self.write_frame(id, proto::QUIESCE, &e.finish())?;
        self.expect_ok(id, Instant::now() + self.limits.io_budget)
            .map(|_| ())
    }
}

/// Turn an `ERROR` payload into an error, bounded like everything else.
fn remote(payload: &[u8]) -> Result<ProtoError, ProtoError> {
    let msg = proto::ErrorMsg::decode(payload)?;
    Ok(ProtoError::Remote {
        code: msg.code,
        message: msg.message,
    })
}
