//! Node side: a client that treats every guest byte as hostile.
//!
//! Bounds are the client's own, not the guest's: a cap the guest claims to honour is not a cap.

use std::io::{Read, Write};

use crate::proto::{
    self, Dec, Enc, ExecExit, ExecReq, GetReq, Out, ProtoError, PutBegin, QuiesceAction,
};

/// Bounds the node will not exceed, whatever the guest claims.
#[derive(Debug, Clone)]
pub struct Limits {
    pub max_frame: usize,
    pub max_output: usize,
    pub max_file: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_frame: proto::MAX_FRAME,
            max_output: proto::MAX_OUTPUT_CAP as usize,
            max_file: 1 << 30,
        }
    }
}

/// One exec, as the node sees it.
#[derive(Debug, Clone)]
pub struct ExecOutcome {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total: u64,
    pub stderr_total: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Client over one byte stream (vsock on Linux, any `Read + Write` in tests).
pub struct Client<S: Read + Write> {
    stream: S,
    limits: Limits,
    next: u64,
}

impl<S: Read + Write> Client<S> {
    pub fn new(stream: S) -> Self {
        Client {
            stream,
            limits: Limits::default(),
            next: 0,
        }
    }

    pub fn with_limits(stream: S, limits: Limits) -> Self {
        Client {
            stream,
            limits,
            next: 0,
        }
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

    fn response(&mut self) -> Result<proto::Frame, ProtoError> {
        proto::read_frame(&mut self.stream, self.limits.max_frame)
    }

    /// Read the frame that answers `id`, refusing anything else.
    fn expect_ok(&mut self, id: u64) -> Result<u64, ProtoError> {
        let frame = self.response()?;
        if frame.id != id {
            return Err(ProtoError::BadFrame("response for another request"));
        }
        match frame.kind {
            proto::OK => {
                let mut d = Dec::new(&frame.payload);
                let value = d.u64()?;
                d.end()?;
                Ok(value)
            }
            proto::ERROR => Err(remote(&frame.payload)?),
            _ => Err(ProtoError::BadFrame("unexpected response")),
        }
    }

    /// Run one child, collecting bounded output.
    pub fn exec(&mut self, req: &ExecReq) -> Result<ExecOutcome, ProtoError> {
        self.exec_with(req, |_, _| {})
    }

    /// Run one child, handing each chunk to `on_chunk` as it arrives.
    pub fn exec_with<F>(
        &mut self,
        req: &ExecReq,
        mut on_chunk: F,
    ) -> Result<ExecOutcome, ProtoError>
    where
        F: FnMut(Out, &[u8]),
    {
        let id = self.id();
        proto::write_frame(&mut self.stream, id, proto::EXEC, &req.encode()?)?;
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut over = None;
        loop {
            let frame = self.response()?;
            if frame.id != id {
                return Err(ProtoError::BadFrame("response for another request"));
            }
            match frame.kind {
                proto::EXEC_CHUNK => {
                    let (which, data) = proto::decode_chunk(&frame.payload)?;
                    on_chunk(which, data);
                    let dst = match which {
                        Out::Stdout => &mut out,
                        Out::Stderr => &mut err,
                    };
                    if dst.len() + data.len() > self.limits.max_output {
                        // Keep draining so the guest is never blocked, but never grow past
                        // the bound: a guest that ignores its own cap is refused, not trusted.
                        over = Some("exec output exceeds the node's bound");
                    } else {
                        dst.extend_from_slice(data);
                    }
                }
                proto::EXEC_EXIT => {
                    if let Some(why) = over {
                        return Err(ProtoError::BadPayload(why));
                    }
                    let exit = ExecExit::decode(&frame.payload)?;
                    return Ok(ExecOutcome {
                        code: exit.code,
                        signal: exit.signal,
                        timed_out: exit.timed_out,
                        stdout_truncated: exit.stdout_truncated,
                        stderr_truncated: exit.stderr_truncated,
                        stdout_total: exit.stdout_total,
                        stderr_total: exit.stderr_total,
                        stdout: out,
                        stderr: err,
                    });
                }
                proto::ERROR => return Err(remote(&frame.payload)?),
                _ => return Err(ProtoError::BadFrame("unexpected response to exec")),
            }
        }
    }

    /// Write one file to the guest.
    pub fn put(&mut self, path: &str, mode: u32, data: &[u8]) -> Result<u64, ProtoError> {
        if data.len() as u64 > proto::MAX_PUT {
            return Err(ProtoError::BadPayload("file too large"));
        }
        let id = self.id();
        let begin = PutBegin {
            path: path.to_owned(),
            mode,
            len: data.len() as u64,
        };
        proto::write_frame(&mut self.stream, id, proto::PUT_BEGIN, &begin.encode()?)?;
        for chunk in data.chunks(proto::CHUNK) {
            let payload = proto::encode_file_chunk(chunk)?;
            proto::write_frame(&mut self.stream, id, proto::PUT_DATA, &payload)?;
        }
        proto::write_frame(&mut self.stream, id, proto::PUT_END, &[])?;
        self.expect_ok(id)
    }

    /// Read one file back, refusing more than `max` bytes.
    pub fn get(&mut self, path: &str, max: usize) -> Result<Vec<u8>, ProtoError> {
        let id = self.id();
        let req = GetReq {
            path: path.to_owned(),
        };
        proto::write_frame(&mut self.stream, id, proto::GET, &req.encode()?)?;
        let mut out = Vec::new();
        let mut over = false;
        loop {
            let frame = self.response()?;
            if frame.id != id {
                return Err(ProtoError::BadFrame("response for another request"));
            }
            match frame.kind {
                proto::FILE_CHUNK => {
                    let data = proto::decode_file_chunk(&frame.payload)?;
                    if out.len() + data.len() > max {
                        over = true;
                    } else {
                        out.extend_from_slice(data);
                    }
                }
                proto::OK => {
                    let mut d = Dec::new(&frame.payload);
                    let total = d.u64()?;
                    d.end()?;
                    if over {
                        return Err(ProtoError::BadPayload("file exceeds the node's bound"));
                    }
                    if total != out.len() as u64 {
                        return Err(ProtoError::BadPayload(
                            "file length disagrees with the bytes that arrived",
                        ));
                    }
                    return Ok(out);
                }
                proto::ERROR => return Err(remote(&frame.payload)?),
                _ => return Err(ProtoError::BadFrame("unexpected response to get")),
            }
        }
    }

    pub fn reset_identity(&mut self) -> Result<(), ProtoError> {
        let id = self.id();
        proto::write_frame(&mut self.stream, id, proto::RESET_IDENTITY, &[])?;
        self.expect_ok(id).map(|_| ())
    }

    pub fn quiesce(&mut self, action: QuiesceAction) -> Result<(), ProtoError> {
        let id = self.id();
        let mut e = Enc::new();
        e.u8(action.as_u8());
        proto::write_frame(&mut self.stream, id, proto::QUIESCE, &e.finish())?;
        self.expect_ok(id).map(|_| ())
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
