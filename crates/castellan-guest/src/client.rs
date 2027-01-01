//! Node side: a client that treats every guest byte as hostile.
//!
//! Bounds are the client's own, not the guest's: a cap the guest claims to honour is not a cap.
//!
//! Every operation runs under one absolute wall-clock deadline. Each read and each write
//! polls for at most the time left and then does exactly one `recv`/`send` carrying
//! `MSG_DONTWAIT`, so a peer that trickles a byte just inside each call cannot stretch an
//! operation without limit, and the bound holds whatever file flags the caller's socket has.
//! Every operation is also bounded in bytes and frames. The first fault that is not a peer
//! refusal poisons the client and shuts the socket down: framing cannot be resynchronised, so a
//! poisoned connection is never reused, and the guest is not left blocked mid-request.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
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

/// The transport must expose its descriptor so the client can wait on it with a deadline and do
/// its own `recv`/`send`. It must be a socket. `O_NONBLOCK` belongs to the open file description
/// and every `try_clone` shares it, so the client **sets** it while it works (see
/// [`Client::ready`]) — it does not rely on the caller having set it — and [`Client::into_inner`]
/// restores the flags the socket arrived with. Every call also carries `MSG_DONTWAIT`, which is
/// what keeps the bound when a clone clears the flag behind the client.
pub trait Transport: Read + Write {
    fn as_raw_fd(&self) -> RawFd;
}

impl Transport for std::os::unix::net::UnixStream {
    fn as_raw_fd(&self) -> RawFd {
        AsRawFd::as_raw_fd(self)
    }
}

/// A stream whose every read and every write is bounded by one absolute deadline.
struct Bounded<'a, S: Transport> {
    stream: &'a mut S,
    deadline: Instant,
}

impl<S: Transport> Bounded<'_, S> {
    fn left(&self) -> io::Result<Duration> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "operation deadline elapsed",
            ));
        }
        // A sub-millisecond remainder truncates to zero, which poll would read as "return at
        // once"; one millisecond is the smallest honest bound.
        Ok((self.deadline - now).max(Duration::from_millis(1)))
    }

    /// Wait for `events` for at most the time left; an expired deadline is refused first.
    fn wait(&self, events: libc::c_short) -> io::Result<()> {
        loop {
            let left = self.left()?;
            let ms = left.as_millis().min(i32::MAX as u128) as i32;
            let mut fd = libc::pollfd {
                fd: self.stream.as_raw_fd(),
                events,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut fd, 1, ms) };
            if rc == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "operation deadline elapsed",
                ));
            }
            if rc < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            return Ok(());
        }
    }
}

impl<S: Transport> Read for Bounded<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLIN)?;
            // One `MSG_DONTWAIT` receive: non-blocking for this call alone, whatever the file
            // flags say, so no clone of the socket can turn it into an unbounded block.
            let n = unsafe {
                libc::recv(
                    self.stream.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                continue;
            }
            return Err(e);
        }
    }
}

impl<S: Transport> Write for Bounded<'_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            self.wait(libc::POLLOUT)?;
            // Same for the send, and `MSG_NOSIGNAL` keeps a peer that has gone away an EPIPE
            // rather than a SIGPIPE.
            let n = unsafe {
                libc::send(
                    self.stream.as_raw_fd(),
                    buf.as_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = io::Error::last_os_error();
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                continue;
            }
            return Err(e);
        }
    }

    // The transport is unbuffered, so a flush neither blocks nor needs a fresh bound.
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn flags(fd: RawFd) -> io::Result<i32> {
    let f = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if f < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(f)
}

fn set_flags(fd: RawFd, flags: i32) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Close the client's half after a fault: the guest serves one connection at a time, so a client
/// that gives up must close its half, or the agent stays blocked mid-put with its temp file open.
/// A failure to shut down is ignored: the connection is already unusable.
fn close_half(fd: RawFd) {
    unsafe {
        libc::shutdown(fd, libc::SHUT_RDWR);
    }
}

/// A per-syscall timeout surfacing as an I/O error is the operation deadline, not a fault.
fn deadline_error(e: ProtoError) -> ProtoError {
    match e {
        ProtoError::Io(inner)
            if matches!(
                inner.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) =>
        {
            ProtoError::Timeout
        }
        e => e,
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
    /// The file flags the socket arrived with, so `into_inner` can put them back.
    orig_flags: Option<i32>,
}

fn exec_budget(deadline_ms: u32, grace: Duration) -> Duration {
    Duration::from_millis(u64::from(deadline_ms.min(proto::MAX_DEADLINE_MS))) + grace
}

impl<S: Transport> Client<S> {
    pub fn new(stream: S) -> Self {
        Self::with_limits(stream, Limits::default())
    }

    pub fn with_limits(stream: S, limits: Limits) -> Self {
        let orig_flags = flags(stream.as_raw_fd()).ok();
        Client {
            stream,
            limits,
            next: 0,
            poisoned: false,
            orig_flags,
        }
    }

    /// True once a protocol fault has made this connection unusable.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Consume the stream and hand back the underlying transport, with the file flags it came
    /// with. The client sets `O_NONBLOCK` for itself while it works (see [`Client::ready`]),
    /// so leaving it set would surprise the next user of this socket.
    pub fn into_inner(self) -> S {
        if let Some(orig) = self.orig_flags {
            let _ = set_flags(self.stream.as_raw_fd(), orig);
        }
        self.stream
    }

    /// Keep the deadline bound independent of the caller's flags.
    ///
    /// `O_NONBLOCK` belongs to the open file description, so every `try_clone` shares it and a
    /// caller that clears it would restore blocking I/O behind our back. Every send and receive
    /// also carries `MSG_DONTWAIT`; that is the whole bound on Linux, but macOS ignores it for an
    /// AF_UNIX send (`probe-msg-dontwait.py`, `receipts/msg-dontwait-macos.log`), so the flag is
    /// re-asserted here as the review's stated fallback.
    fn ready(&mut self) -> Result<(), ProtoError> {
        let fd = self.stream.as_raw_fd();
        match flags(fd) {
            Ok(f) if f & libc::O_NONBLOCK != 0 => Ok(()),
            Ok(f) => set_flags(fd, f | libc::O_NONBLOCK).map_err(|e| self.fault(ProtoError::Io(e))),
            Err(e) => Err(self.fault(ProtoError::Io(e))),
        }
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

    /// Any fault except a peer's own refusal breaks framing; the connection is never reused, and
    /// its half is closed so the guest is not left waiting for bytes that will never come.
    fn fault(&mut self, e: ProtoError) -> ProtoError {
        if !matches!(e, ProtoError::Remote { .. }) {
            self.poisoned = true;
            close_half(self.stream.as_raw_fd());
        }
        e
    }

    fn write_frame(
        &mut self,
        id: u64,
        kind: u8,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), ProtoError> {
        self.ready()?;
        let written = {
            let mut bounded = Bounded {
                stream: &mut self.stream,
                deadline,
            };
            proto::write_frame(&mut bounded, id, kind, payload)
        };
        written.map_err(|e| self.fault(deadline_error(e)))
    }

    /// Read the frame that answers `id`, refusing anything else.
    fn response(&mut self, id: u64, deadline: Instant) -> Result<proto::Frame, ProtoError> {
        self.ready()?;
        let max_frame = self.limits.max_frame;
        let read = {
            let mut bounded = Bounded {
                stream: &mut self.stream,
                deadline,
            };
            proto::read_frame(&mut bounded, max_frame)
        };
        let frame = read.map_err(|e| self.fault(deadline_error(e)))?;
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
        let deadline = Instant::now() + budget;
        let id = self.id();
        let payload = req.encode()?;
        self.write_frame(id, proto::EXEC, &payload, deadline)?;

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
        let deadline = Instant::now() + self.limits.io_budget;
        let id = self.id();
        let begin = PutBegin {
            path: path.to_owned(),
            mode,
            len: data.len() as u64,
        };
        let payload = begin.encode()?;
        self.write_frame(id, proto::PUT_BEGIN, &payload, deadline)?;
        for chunk in data.chunks(proto::CHUNK) {
            let payload = proto::encode_file_chunk(chunk)?;
            self.write_frame(id, proto::PUT_DATA, &payload, deadline)?;
        }
        self.write_frame(id, proto::PUT_END, &[], deadline)?;
        self.expect_ok(id, deadline)
    }

    /// Read one file back, refusing more than `max` (clamped to the node's own file bound).
    pub fn get(&mut self, path: &str, max: usize) -> Result<Vec<u8>, ProtoError> {
        self.ensure_live()?;
        let max = max.min(self.limits.max_file);
        let deadline = Instant::now() + self.limits.io_budget;
        let id = self.id();
        let req = GetReq {
            path: path.to_owned(),
        };
        let payload = req.encode()?;
        self.write_frame(id, proto::GET, &payload, deadline)?;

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
        let deadline = Instant::now() + self.limits.io_budget;
        let id = self.id();
        self.write_frame(id, proto::RESET_IDENTITY, &[], deadline)?;
        self.expect_ok(id, deadline).map(|_| ())
    }

    pub fn quiesce(&mut self, action: QuiesceAction) -> Result<(), ProtoError> {
        self.ensure_live()?;
        let deadline = Instant::now() + self.limits.io_budget;
        let id = self.id();
        let mut e = Enc::new();
        e.u8(action.as_u8());
        self.write_frame(id, proto::QUIESCE, &e.finish(), deadline)?;
        self.expect_ok(id, deadline).map(|_| ())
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

/// Open one host connection to a guest vsock port through Firecracker's hybrid-vsock Unix
/// socket: connect to `uds`, send `CONNECT <port>\n`, and read the `OK <port>\n` acknowledgement.
/// Firecracker gives a microVM one vsock device, so the channel and the stop port are two ports
/// on the same device, reached through this same socket (ADR 0017).
pub fn connect_port(uds: &Path, port: u32, limits: &Limits) -> Result<UnixStream, ProtoError> {
    let mut stream = UnixStream::connect(uds).map_err(ProtoError::Io)?;
    let deadline = Instant::now() + limits.io_budget;
    let mut bounded = Bounded {
        stream: &mut stream,
        deadline,
    };
    let request = format!("CONNECT {port}\n");
    bounded
        .write_all(request.as_bytes())
        .map_err(|e| deadline_error(ProtoError::Io(e)))?;
    let mut reply = Vec::with_capacity(32);
    while reply.len() < 64 {
        let mut byte = [0u8; 1];
        let n = bounded
            .read(&mut byte)
            .map_err(|e| deadline_error(ProtoError::Io(e)))?;
        if n == 0 {
            return Err(ProtoError::Truncated);
        }
        reply.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    if !reply.starts_with(b"OK ") || !reply.ends_with(b"\n") {
        return Err(ProtoError::BadFrame("vsock connect refused"));
    }
    Ok(stream)
}

/// Ask the guest to stop (ADR 0017): open a fresh connection to the stop port, send one bounded
/// `STOP` frame, and read its `OK`. A free function, not a method on [`Client`], whose `exec`
/// holds the client until the exec ends. The stop is confirmed by the microVM process exiting;
/// the node's stop deadline and concept §9's escalation cover a guest that never exits.
pub fn stop(uds: &Path, port: u32, limits: &Limits) -> Result<(), ProtoError> {
    let mut stream = connect_port(uds, port, limits)?;
    let deadline = Instant::now() + limits.io_budget;
    let mut bounded = Bounded {
        stream: &mut stream,
        deadline,
    };
    proto::write_frame(&mut bounded, 1, proto::STOP, &[]).map_err(deadline_error)?;
    let frame = proto::read_frame(&mut bounded, limits.max_frame).map_err(deadline_error)?;
    if frame.id != 1 || frame.kind != proto::OK {
        return Err(ProtoError::BadFrame("stop refused"));
    }
    let mut d = Dec::new(&frame.payload);
    let _ = d.u64()?;
    d.end()?;
    Ok(())
}
