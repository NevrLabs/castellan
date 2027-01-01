//! Wire format: one length-prefixed frame per message, big-endian, strictly parsed.
//!
//! ```text
//! frame  = len:u32 (= 9 + payload.len()) | id:u64 | kind:u8 | payload[len - 9]
//! ```
//!
//! Every length field is checked against the remaining bytes *and* a fixed cap before
//! anything is allocated. A peer is untrusted in both directions, so decoding borrows from
//! the already-bounded frame body: a hostile length field can never drive an allocation.

use std::fmt;
use std::io::{self, Read, Write};

/// Largest frame body accepted in either direction, header included.
pub const MAX_FRAME: usize = 1024 * 1024;
/// Largest single string field (path, argv item, env key or value).
pub const MAX_STRING: usize = 64 * 1024;
/// Largest argv / env list length.
pub const MAX_LIST: usize = 1024;
/// Chunk size we emit for streamed output and file data.
pub const CHUNK: usize = 64 * 1024;
/// Ceiling on a caller-requested stdout/stderr cap, and on what the guest will honour.
pub const MAX_OUTPUT_CAP: u32 = 8 * 1024 * 1024;
/// Ceiling on an exec deadline, in milliseconds.
pub const MAX_DEADLINE_MS: u32 = 3_600_000;
/// Ceiling on a declared file size for put.
pub const MAX_PUT: u64 = 1 << 34;
/// Frame header: length, id, kind.
pub const HEADER: usize = 13;

// Node -> guest.
pub const EXEC: u8 = 0x01;
pub const PUT_BEGIN: u8 = 0x02;
pub const PUT_DATA: u8 = 0x03;
pub const PUT_END: u8 = 0x04;
pub const GET: u8 = 0x05;
pub const RESET_IDENTITY: u8 = 0x06;
pub const QUIESCE: u8 = 0x07;
pub const STOP: u8 = 0x08;

/// The guest's stop port on the microVM's single vsock device (ADR 0017). A second port on the
/// same device, not a second vsock: the node opens a second host connection to the same Unix
/// socket and asks Firecracker for this port. The agent's `--stop-port` overrides it.
pub const STOP_PORT: u32 = 1025;

// Guest -> node.
pub const EXEC_CHUNK: u8 = 0x81;
pub const EXEC_EXIT: u8 = 0x82;
pub const FILE_CHUNK: u8 = 0x83;
pub const OK: u8 = 0x84;
pub const ERROR: u8 = 0x85;

/// Wire error codes carried by an [`ERROR`] frame. `u32` end to end: the wire field is `u32`
/// and nothing truncates it on the way in or out.
pub mod code {
    pub const BAD_FRAME: u32 = 1;
    pub const OVERSIZE: u32 = 2;
    pub const UNKNOWN_OP: u32 = 3;
    pub const DUPLICATE: u32 = 4;
    pub const BAD_ARG: u32 = 5;
    pub const IO: u32 = 6;
    pub const UNIMPLEMENTED: u32 = 7;
    pub const TOO_LARGE: u32 = 8;
    /// EXEC refused because a cgroup per exec is required and the agent has none (ADR 0015).
    pub const NO_CGROUP: u32 = 9;
}

/// A framing or payload fault. Never panics: every constructor is a refusal.
#[derive(Debug)]
pub enum ProtoError {
    Io(io::Error),
    /// The peer closed in the middle of a header or body.
    Truncated,
    /// A length field above the cap. Refused before any allocation.
    Oversize {
        len: usize,
        max: usize,
    },
    BadFrame(&'static str),
    UnknownKind(u8),
    BadPayload(&'static str),
    /// A read that did not complete before the operation's wall-clock deadline.
    Timeout,
    /// The client saw a fault it could not recover framing from; later calls are refused.
    Poisoned,
    /// A refusal the peer reported in an `ERROR` frame.
    Remote {
        code: u32,
        message: String,
    },
}

impl ProtoError {
    /// The [`code`] an [`ERROR`] frame carries for this fault.
    pub fn code(&self) -> u32 {
        match self {
            ProtoError::Oversize { .. } => code::OVERSIZE,
            ProtoError::UnknownKind(_) => code::UNKNOWN_OP,
            ProtoError::Remote { code, .. } => *code,
            ProtoError::Io(_)
            | ProtoError::Truncated
            | ProtoError::BadFrame(_)
            | ProtoError::Timeout
            | ProtoError::Poisoned => code::BAD_FRAME,
            ProtoError::BadPayload(_) => code::BAD_ARG,
        }
    }
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtoError::Io(e) => write!(f, "io: {e}"),
            ProtoError::Truncated => write!(f, "truncated frame"),
            ProtoError::Oversize { len, max } => write!(f, "frame of {len} bytes exceeds {max}"),
            ProtoError::BadFrame(why) => write!(f, "bad frame: {why}"),
            ProtoError::UnknownKind(k) => write!(f, "unknown op 0x{k:02x}"),
            ProtoError::BadPayload(why) => write!(f, "bad payload: {why}"),
            ProtoError::Timeout => write!(f, "operation deadline elapsed"),
            ProtoError::Poisoned => write!(f, "client poisoned by an earlier protocol fault"),
            ProtoError::Remote { code, message } => write!(f, "peer refused ({code}): {message}"),
        }
    }
}

impl std::error::Error for ProtoError {}

impl From<io::Error> for ProtoError {
    fn from(e: io::Error) -> Self {
        ProtoError::Io(e)
    }
}

/// One frame. `payload` is bounded by [`MAX_FRAME`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Request id. 0 is reserved: a framing fault that cannot be attributed.
    pub id: u64,
    pub kind: u8,
    pub payload: Vec<u8>,
}

fn read_exact<R: Read + ?Sized>(r: &mut R, buf: &mut [u8]) -> Result<(), ProtoError> {
    match r.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(ProtoError::Truncated),
        // A socket read timeout surfaces as WouldBlock or TimedOut (EAGAIN on macOS): it is the
        // operation deadline, not a broken stream.
        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            Err(ProtoError::Timeout)
        }
        Err(e) => Err(ProtoError::Io(e)),
    }
}

/// Read one frame, refusing a header that claims more than `max` bytes.
pub fn read_frame<R: Read + ?Sized>(r: &mut R, max: usize) -> Result<Frame, ProtoError> {
    let mut hdr = [0u8; 4];
    read_exact(r, &mut hdr)?;
    let len = u32::from_be_bytes(hdr) as usize;
    // The cap is checked against the header alone: nothing is allocated from an
    // untrusted length until it has passed.
    if len > max {
        return Err(ProtoError::Oversize { len, max });
    }
    if len < HEADER - 4 {
        return Err(ProtoError::BadFrame("frame shorter than its header"));
    }
    let mut body = vec![0u8; len];
    read_exact(r, &mut body)?;
    let id = u64::from_be_bytes(
        body[..8]
            .try_into()
            .map_err(|_| ProtoError::BadFrame("id"))?,
    );
    let kind = body[8];
    Ok(Frame {
        id,
        kind,
        payload: body.split_off(9),
    })
}

/// Write one frame and flush it, so a streamed chunk is not held back by buffering.
pub fn write_frame<W: Write + ?Sized>(
    w: &mut W,
    id: u64,
    kind: u8,
    payload: &[u8],
) -> Result<(), ProtoError> {
    let len = payload
        .len()
        .checked_add(HEADER - 4)
        .ok_or(ProtoError::Oversize {
            len: usize::MAX,
            max: MAX_FRAME,
        })?;
    if len > MAX_FRAME {
        return Err(ProtoError::Oversize {
            len,
            max: MAX_FRAME,
        });
    }
    w.write_all(&(len as u32).to_be_bytes())?;
    w.write_all(&id.to_be_bytes())?;
    w.write_all(&[kind])?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

/// Payload builder.
#[derive(Default)]
pub struct Enc(Vec<u8>);

impl Enc {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Length-prefixed bytes, refused above `max`.
    pub fn bytes(&mut self, b: &[u8], max: usize) -> Result<&mut Self, ProtoError> {
        if b.len() > max || b.len() > u32::MAX as usize {
            return Err(ProtoError::BadPayload("field too long"));
        }
        self.0.extend_from_slice(&(b.len() as u32).to_be_bytes());
        self.0.extend_from_slice(b);
        Ok(self)
    }

    /// Length-prefixed UTF-8 string.
    pub fn str(&mut self, s: &str, max: usize) -> Result<&mut Self, ProtoError> {
        self.bytes(s.as_bytes(), max)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// Strict payload reader. Every read is bounded by the frame body it borrows from.
pub struct Dec<'a>(&'a [u8]);

impl<'a> Dec<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Dec(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        if n > self.0.len() {
            return Err(ProtoError::BadPayload("field runs past the frame"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool, ProtoError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtoError::BadPayload("not a boolean")),
        }
    }

    pub fn u32(&mut self) -> Result<u32, ProtoError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes(
            b.try_into().map_err(|_| ProtoError::BadPayload("u32"))?,
        ))
    }

    pub fn u64(&mut self) -> Result<u64, ProtoError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(
            b.try_into().map_err(|_| ProtoError::BadPayload("u64"))?,
        ))
    }

    /// Length-prefixed bytes, refused above `max` and above the remaining body.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], ProtoError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(ProtoError::BadPayload("field too long"));
        }
        self.take(n)
    }

    pub fn string(&mut self, max: usize) -> Result<String, ProtoError> {
        let b = self.bytes(max)?;
        std::str::from_utf8(b)
            .map(|s| s.to_owned())
            .map_err(|_| ProtoError::BadPayload("not utf-8"))
    }

    /// Refuse trailing bytes: a frame means exactly what its schema says.
    pub fn end(self) -> Result<(), ProtoError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::BadPayload("trailing bytes"))
        }
    }
}

/// Which pipe a chunk came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Out {
    Stdout,
    Stderr,
}

impl Out {
    pub fn as_u8(self) -> u8 {
        match self {
            Out::Stdout => 1,
            Out::Stderr => 2,
        }
    }

    fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Out::Stdout),
            2 => Ok(Out::Stderr),
            _ => Err(ProtoError::BadPayload("not an output stream")),
        }
    }
}

/// What a quiesce request asks the guest to do. The real consumer is A3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuiesceAction {
    /// Freeze: flush in-flight writes and stop accepting new ones.
    Freeze,
    /// Thaw: undo a freeze.
    Thaw,
}

impl QuiesceAction {
    pub fn as_u8(self) -> u8 {
        match self {
            QuiesceAction::Freeze => 1,
            QuiesceAction::Thaw => 2,
        }
    }

    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(QuiesceAction::Freeze),
            2 => Ok(QuiesceAction::Thaw),
            _ => Err(ProtoError::BadPayload("not a quiesce action")),
        }
    }
}

/// `EXEC`: one non-interactive child, capped per stream, under one deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecReq {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub deadline_ms: u32,
    pub stdout_cap: u32,
    pub stderr_cap: u32,
}

impl Default for ExecReq {
    fn default() -> Self {
        ExecReq {
            argv: Vec::new(),
            env: Vec::new(),
            cwd: None,
            deadline_ms: 10_000,
            stdout_cap: 1024 * 1024,
            stderr_cap: 256 * 1024,
        }
    }
}

impl ExecReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        if self.argv.len() > MAX_LIST || self.env.len() > MAX_LIST {
            return Err(ProtoError::BadPayload("list too long"));
        }
        let mut e = Enc::new();
        e.u32(self.argv.len() as u32);
        for a in &self.argv {
            e.str(a, MAX_STRING)?;
        }
        e.u32(self.env.len() as u32);
        for (k, v) in &self.env {
            e.str(k, MAX_STRING)?;
            e.str(v, MAX_STRING)?;
        }
        match &self.cwd {
            Some(d) => {
                e.str(d, MAX_STRING)?;
            }
            None => {
                e.bytes(&[], 0)?;
            }
        }
        e.u32(self.deadline_ms)
            .u32(self.stdout_cap)
            .u32(self.stderr_cap);
        Ok(e.finish())
    }

    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec::new(b);
        let n = d.u32()? as usize;
        if n > MAX_LIST {
            return Err(ProtoError::BadPayload("argv too long"));
        }
        let mut argv = Vec::with_capacity(n);
        for _ in 0..n {
            argv.push(d.string(MAX_STRING)?);
        }
        let n = d.u32()? as usize;
        if n > MAX_LIST {
            return Err(ProtoError::BadPayload("env too long"));
        }
        let mut env = Vec::with_capacity(n);
        for _ in 0..n {
            let k = d.string(MAX_STRING)?;
            let v = d.string(MAX_STRING)?;
            // An empty key, or one carrying `=` or NUL, is not an environment variable:
            // `KEY=A=B` would silently become `KEY` with value `A=B`, and NUL fails at spawn.
            if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
                return Err(ProtoError::BadPayload("invalid env key or value"));
            }
            env.push((k, v));
        }
        let cwd = match d.bytes(MAX_STRING)? {
            [] => None,
            raw => Some(
                std::str::from_utf8(raw)
                    .map_err(|_| ProtoError::BadPayload("cwd is not utf-8"))?
                    .to_owned(),
            ),
        };
        let deadline_ms = d.u32()?;
        let stdout_cap = d.u32()?;
        let stderr_cap = d.u32()?;
        d.end()?;
        Ok(ExecReq {
            argv,
            env,
            cwd,
            deadline_ms,
            stdout_cap,
            stderr_cap,
        })
    }
}

impl Enc {
    fn check_chunk(len: usize) -> Result<u32, ProtoError> {
        if len > CHUNK {
            return Err(ProtoError::BadPayload("chunk too long"));
        }
        Ok(len as u32)
    }
}

/// `EXEC_CHUNK`: a slice of stdout or stderr, streamed while the child runs.
pub fn encode_chunk(which: Out, data: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let mut e = Enc::new();
    e.u8(which.as_u8()).u32(Enc::check_chunk(data.len())?);
    e.0.extend_from_slice(data);
    Ok(e.finish())
}

pub fn decode_chunk(b: &[u8]) -> Result<(Out, &[u8]), ProtoError> {
    let mut d = Dec::new(b);
    let which = Out::from_u8(d.u8()?)?;
    let data = d.bytes(CHUNK)?;
    d.end()?;
    Ok((which, data))
}

/// `FILE_CHUNK`: a slice of a file being read.
pub fn encode_file_chunk(data: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let mut e = Enc::new();
    e.bytes(data, CHUNK)?;
    Ok(e.finish())
}

pub fn decode_file_chunk(b: &[u8]) -> Result<&[u8], ProtoError> {
    let mut d = Dec::new(b);
    let data = d.bytes(CHUNK)?;
    d.end()?;
    Ok(data)
}

/// `EXEC_EXIT`: the whole outcome of one exec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecExit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// The guest could not confirm it drained both pipes (a descendant outside the process group
    /// still holds one); output may be short of `*_total`.
    pub drain_uncertain: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total: u64,
    pub stderr_total: u64,
}

impl ExecExit {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u8(self.code.is_some() as u8)
            .u32(self.code.unwrap_or(0) as u32)
            .u8(self.signal.is_some() as u8)
            .u32(self.signal.unwrap_or(0) as u32)
            .u8(self.timed_out as u8)
            .u8(self.drain_uncertain as u8)
            .u8(self.stdout_truncated as u8)
            .u8(self.stderr_truncated as u8)
            .u64(self.stdout_total)
            .u64(self.stderr_total);
        e.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec::new(b);
        let code = if d.bool()? {
            Some(d.u32()? as i32)
        } else {
            d.u32()?;
            None
        };
        let signal = if d.bool()? {
            Some(d.u32()? as i32)
        } else {
            d.u32()?;
            None
        };
        let timed_out = d.bool()?;
        let drain_uncertain = d.bool()?;
        let stdout_truncated = d.bool()?;
        let stderr_truncated = d.bool()?;
        let stdout_total = d.u64()?;
        let stderr_total = d.u64()?;
        d.end()?;
        Ok(ExecExit {
            code,
            signal,
            timed_out,
            drain_uncertain,
            stdout_truncated,
            stderr_truncated,
            stdout_total,
            stderr_total,
        })
    }
}

/// `PUT_BEGIN`: open a file for a streamed write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutBegin {
    pub path: String,
    pub mode: u32,
    pub len: u64,
}

impl PutBegin {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut e = Enc::new();
        e.str(&self.path, MAX_STRING)?.u32(self.mode).u64(self.len);
        Ok(e.finish())
    }

    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec::new(b);
        let path = d.string(MAX_STRING)?;
        let mode = d.u32()?;
        let len = d.u64()?;
        d.end()?;
        Ok(PutBegin { path, mode, len })
    }
}

/// `GET`: read one file back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetReq {
    pub path: String,
}

impl GetReq {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut e = Enc::new();
        e.str(&self.path, MAX_STRING)?;
        Ok(e.finish())
    }

    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec::new(b);
        let path = d.string(MAX_STRING)?;
        d.end()?;
        Ok(GetReq { path })
    }
}

/// `ERROR`: a refusal, attributed to `id` when one was known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorMsg {
    pub code: u32,
    pub message: String,
}

impl ErrorMsg {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.u32(self.code);
        let msg: String = self.message.chars().take(200).collect();
        let _ = e.bytes(msg.as_bytes(), MAX_STRING);
        e.finish()
    }

    pub fn decode(b: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec::new(b);
        let code = d.u32()?;
        let message = String::from_utf8_lossy(d.bytes(MAX_STRING)?).into_owned();
        d.end()?;
        Ok(ErrorMsg { code, message })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_frame(f: &Frame) {
        let mut buf = Vec::new();
        write_frame(&mut buf, f.id, f.kind, &f.payload).unwrap();
        let got = read_frame(&mut buf.as_slice(), MAX_FRAME).unwrap();
        assert_eq!(&got, f);
    }

    #[test]
    fn frames_roundtrip() {
        roundtrip_frame(&Frame {
            id: 7,
            kind: EXEC_CHUNK,
            payload: b"hello".to_vec(),
        });
        roundtrip_frame(&Frame {
            id: u64::MAX,
            kind: OK,
            payload: Vec::new(),
        });
    }

    #[test]
    fn decoding_refuses_every_short_form() {
        // A body one byte short of the header.
        let mut buf = 8u32.to_be_bytes().to_vec();
        buf.extend_from_slice(&[0; 8]);
        assert!(matches!(
            read_frame(&mut buf.as_slice(), MAX_FRAME),
            Err(ProtoError::BadFrame(_))
        ));
        // Header only, body missing.
        let buf = 20u32.to_be_bytes().to_vec();
        assert!(matches!(
            read_frame(&mut buf.as_slice(), MAX_FRAME),
            Err(ProtoError::Truncated)
        ));
        // Trailing bytes in a typed payload.
        let mut d = Dec::new(&[1, 2, 3]);
        assert_eq!(d.u8().unwrap(), 1);
        assert!(d.end().is_err());
        // A boolean that is neither.
        assert!(Dec::new(&[2]).bool().is_err());
    }

    #[test]
    fn typed_messages_roundtrip() {
        let req = ExecReq {
            argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            env: vec![("A".into(), "b".into())],
            cwd: Some("/tmp".into()),
            deadline_ms: 5,
            stdout_cap: 6,
            stderr_cap: 7,
        };
        assert_eq!(ExecReq::decode(&req.encode().unwrap()).unwrap(), req);
        let exit = ExecExit {
            code: Some(3),
            signal: None,
            timed_out: true,
            drain_uncertain: false,
            stdout_truncated: true,
            stderr_truncated: false,
            stdout_total: 1,
            stderr_total: 2,
        };
        assert_eq!(ExecExit::decode(&exit.encode()).unwrap(), exit);
        let put = PutBegin {
            path: "/x".into(),
            mode: 0o600,
            len: 9,
        };
        assert_eq!(PutBegin::decode(&put.encode().unwrap()).unwrap(), put);
        let get = GetReq { path: "/y".into() };
        assert_eq!(GetReq::decode(&get.encode().unwrap()).unwrap(), get);
        let err = ErrorMsg {
            code: 5,
            message: "nope".into(),
        };
        assert_eq!(ErrorMsg::decode(&err.encode()).unwrap(), err);
        // A code above u16::MAX is carried whole, not truncated.
        let big = ErrorMsg {
            code: 0x0001_0005,
            message: "big".into(),
        };
        assert_eq!(ErrorMsg::decode(&big.encode()).unwrap().code, 0x0001_0005);
        let chunk = encode_chunk(Out::Stderr, b"abc").unwrap();
        assert_eq!(decode_chunk(&chunk).unwrap(), (Out::Stderr, &b"abc"[..]));
        let fc = encode_file_chunk(b"xyz").unwrap();
        assert_eq!(decode_file_chunk(&fc).unwrap(), b"xyz");
        assert_eq!(QuiesceAction::from_u8(1).unwrap(), QuiesceAction::Freeze);
        assert!(QuiesceAction::from_u8(3).is_err());
        assert!(Out::from_u8(0).is_err());
    }

    #[test]
    fn a_length_past_the_frame_is_refused_not_allocated_from() {
        // "field of 0xffff bytes" inside a 2-byte body.
        let b = [0xffu8, 0xff, 1, 2];
        let mut d = Dec::new(&b);
        assert!(matches!(
            d.bytes(MAX_STRING),
            Err(ProtoError::BadPayload(_))
        ));
    }
}
