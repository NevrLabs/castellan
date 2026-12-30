//! M4: every guard on both sides, exercised by a scripted peer that does exactly the wrong
//! thing. Each test here is load-bearing: `red-guards.sh` removes the guard it names and shows
//! the test fail. The M1-M4 and m1-m13 findings map one-to-one onto these tests.

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use castellan_guest::client::{Client, Limits};
use castellan_guest::proto::{
    self, ErrorMsg, ExecExit, ExecReq, Out, ProtoError, PutBegin, QuiesceAction,
};
use castellan_guest::server::{GuestHooks, Policy, Refusal, Unwired, serve};

// ---------------------------------------------------------------- helpers

fn tmpdir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "castellan-guards-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        tag
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fast() -> Limits {
    Limits {
        io_budget: Duration::from_millis(300),
        exec_grace: Duration::from_millis(300),
        ..Limits::default()
    }
}

fn exec_req() -> ExecReq {
    ExecReq {
        argv: vec!["/bin/true".into()],
        ..Default::default()
    }
}

fn chunk(which: Out, data: &[u8]) -> Vec<u8> {
    proto::encode_chunk(which, data).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn exit_frame(
    code: Option<i32>,
    signal: Option<i32>,
    timed_out: bool,
    stdout_truncated: bool,
    stdout_total: u64,
    stderr_truncated: bool,
    stderr_total: u64,
) -> Vec<u8> {
    ExecExit {
        code,
        signal,
        timed_out,
        drain_uncertain: false,
        stdout_truncated,
        stderr_truncated,
        stdout_total,
        stderr_total,
    }
    .encode()
}

/// A client whose peer reads the first request and then runs `script` with that request's id.
fn scripted<F>(limits: Limits, script: F) -> (Client<UnixStream>, JoinHandle<()>)
where
    F: FnOnce(&mut UnixStream, u64) + Send + 'static,
{
    let (near, mut far) = UnixStream::pair().unwrap();
    let h = thread::spawn(move || {
        if let Ok(f) = proto::read_frame(&mut far, proto::MAX_FRAME) {
            script(&mut far, f.id);
        }
    });
    (Client::with_limits(near, limits), h)
}

/// Drain a put: read frames until PUT_END.
fn drain_put(far: &mut UnixStream) {
    loop {
        let f = proto::read_frame(far, proto::MAX_FRAME).unwrap();
        if f.kind == proto::PUT_END {
            return;
        }
    }
}

fn put_frames(s: &mut UnixStream, id: u64, path: &Path, mode: u32, data: &[u8]) {
    let begin = PutBegin {
        path: path.to_str().unwrap().into(),
        mode,
        len: data.len() as u64,
    };
    proto::write_frame(s, id, proto::PUT_BEGIN, &begin.encode().unwrap()).unwrap();
    for c in data.chunks(proto::CHUNK) {
        proto::write_frame(
            s,
            id,
            proto::PUT_DATA,
            &proto::encode_file_chunk(c).unwrap(),
        )
        .unwrap();
    }
    proto::write_frame(s, id, proto::PUT_END, &[]).unwrap();
}

fn put_begin(s: &mut UnixStream, id: u64, path: &Path, len: u64) {
    let begin = PutBegin {
        path: path.to_str().unwrap().into(),
        mode: 0o644,
        len,
    };
    proto::write_frame(s, id, proto::PUT_BEGIN, &begin.encode().unwrap()).unwrap();
}

fn read_error(s: &mut UnixStream) -> (u64, ErrorMsg) {
    let f = proto::read_frame(s, proto::MAX_FRAME).unwrap();
    assert_eq!(f.kind, proto::ERROR, "expected a refusal");
    (f.id, ErrorMsg::decode(&f.payload).unwrap())
}

struct Fake {
    calls: Mutex<Vec<String>>,
}

impl GuestHooks for Fake {
    fn reset_identity(&self) -> Result<(), Refusal> {
        self.calls.lock().unwrap().push("reset".into());
        Ok(())
    }
    fn quiesce(&self, action: QuiesceAction) -> Result<(), Refusal> {
        self.calls.lock().unwrap().push(format!("{action:?}"));
        Ok(())
    }
}

fn server_with<H: GuestHooks + Send + 'static>(
    hooks: H,
    policy: Policy,
) -> (UnixStream, JoinHandle<()>) {
    let (near, mut far) = UnixStream::pair().unwrap();
    // A reply that never comes must fail the test's own assertion, not hang it.
    let limit = Some(Duration::from_secs(10));
    near.set_read_timeout(limit).unwrap();
    let h = thread::spawn(move || {
        let _ = serve(&mut far, &hooks, &policy);
    });
    (near, h)
}

fn temp_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

// ---------------------------------------------------------------- M1: bounds

#[test]
fn a_peer_that_stops_sending_hits_the_deadline() {
    let (mut c, h) = scripted(fast(), |_far, _id| {
        // Say nothing at all, but keep the socket open: the client's own deadline must end it.
        thread::sleep(Duration::from_millis(1500));
    });
    let started = Instant::now();
    let err = c
        .exec(&ExecReq {
            argv: vec!["/bin/true".into()],
            deadline_ms: 0,
            ..Default::default()
        })
        .unwrap_err();
    assert!(
        matches!(err, ProtoError::Timeout),
        "expected a deadline, got {err}"
    );
    assert!(c.is_poisoned(), "a timeout leaves framing unknown");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the client waited {:?}",
        started.elapsed()
    );
    drop(c);
    h.join().unwrap();
}

#[test]
fn an_endless_chunk_stream_is_bounded_by_frames() {
    // One-byte chunks inside the byte cap: only the frame budget (and, if that were removed,
    // the deadline) can end this. Both are far below the exec deadline of 60 s.
    let (mut c, h) = scripted(fast(), |far, id| {
        let payload = chunk(Out::Stdout, b"x");
        while proto::write_frame(far, id, proto::EXEC_CHUNK, &payload).is_ok() {}
    });
    let started = Instant::now();
    let err = c
        .exec(&ExecReq {
            argv: vec!["/bin/true".into()],
            deadline_ms: 60_000,
            stdout_cap: 1 << 20,
            ..Default::default()
        })
        .unwrap_err();
    assert!(
        matches!(err, ProtoError::BadFrame(_)),
        "expected the frame budget, got {err}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(c);
    h.join().unwrap();
}

#[test]
fn an_empty_chunk_flood_is_refused_immediately() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let payload = chunk(Out::Stdout, b"");
        while proto::write_frame(far, id, proto::EXEC_CHUNK, &payload).is_ok() {}
    });
    let started = Instant::now();
    let err = c.exec(&exec_req()).unwrap_err();
    assert!(
        matches!(&err, ProtoError::BadFrame(why) if *why == "empty output chunk"),
        "the empty chunk itself must be refused, not just the frame budget: {err}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(c);
    h.join().unwrap();
}

#[test]
fn over_cap_output_is_refused_at_once_not_drained_to_the_end() {
    let (mut c, h) = scripted(fast(), |far, id| {
        // The guest ignores the cap it was given and never sends EXIT.
        let payload = chunk(Out::Stdout, &[b'x'; 64]);
        while proto::write_frame(far, id, proto::EXEC_CHUNK, &payload).is_ok() {}
    });
    let started = Instant::now();
    let err = c
        .exec(&ExecReq {
            argv: vec!["/bin/true".into()],
            stdout_cap: 8,
            ..Default::default()
        })
        .unwrap_err();
    assert!(matches!(err, ProtoError::BadPayload(_)), "got {err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "kept draining after the cap"
    );
    drop(c);
    h.join().unwrap();
}

// ---------------------------------------------------------------- N2: one absolute deadline

#[test]
fn a_guest_that_trickles_a_frame_hits_the_operation_deadline() {
    // A valid header claiming 64 body bytes, then one byte every 50 ms: every read succeeds well
    // inside a per-call timeout, so only an absolute deadline can end this.
    let (mut c, h) = scripted(fast(), |far, id| {
        let body = 64usize;
        far.write_all(&((proto::HEADER - 4 + body) as u32).to_be_bytes())
            .unwrap();
        far.write_all(&id.to_be_bytes()).unwrap();
        far.write_all(&[proto::EXEC_CHUNK]).unwrap();
        for _ in 0..body {
            if far.write_all(b"x").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let started = Instant::now();
    let err = c
        .exec(&ExecReq {
            argv: vec!["/bin/true".into()],
            deadline_ms: 0,
            ..Default::default()
        })
        .unwrap_err();
    assert!(matches!(err, ProtoError::Timeout), "got {err}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the trickle stretched the operation to {:?}",
        started.elapsed()
    );
    assert!(c.is_poisoned());
    h.join().unwrap();
}

#[test]
fn a_guest_that_reads_a_put_slowly_hits_the_operation_deadline() {
    // The peer drains one byte per 20 ms, so every single write call makes progress well inside a
    // per-call timeout; only an absolute deadline can end the put.
    let (mut c, h) = scripted(fast(), |far, _id| {
        far.set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut byte = [0u8; 1];
        // Drain slowly for about a second, then hold the socket open without reading: the
        // client's absolute write deadline must end the put while this peer is still there.
        for _ in 0..50 {
            if far.read(&mut byte).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(500));
    });
    let data = vec![0u8; 4 << 20];
    let started = Instant::now();
    let err = c.put("/tmp/trickle.bin", 0o600, &data).unwrap_err();
    assert!(matches!(err, ProtoError::Timeout), "got {err}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the slow reader stretched the put to {:?}",
        started.elapsed()
    );
    h.join().unwrap();
}

// ---------------------------------------------------------------- O8: socket ownership

fn open_flags(fd: i32) -> i32 {
    unsafe { libc::fcntl(fd, libc::F_GETFL) }
}

/// A writable socket has room for a whole frame in Linux's default buffer, so no send would ever
/// block. In this one a frame does not fit.
fn shrink_send_buffer(s: &UnixStream) {
    let size: libc::c_int = 16 * 1024;
    let rc = unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&size as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "cannot shrink the send buffer");
}

/// O8 (N12): the client owns the bound while it works and hands the socket back as it found it.
#[test]
fn the_client_restores_the_flags_the_socket_arrived_with() {
    let (a, b) = UnixStream::pair().unwrap();
    let fd = a.as_raw_fd();
    let before = open_flags(fd);
    assert_eq!(
        before & libc::O_NONBLOCK,
        0,
        "a fresh socket starts blocking"
    );

    let mut c = Client::with_limits(a, fast());
    // The peer never answers: one operation, one deadline, one fault.
    c.quiesce(QuiesceAction::Freeze).unwrap_err();
    assert!(c.is_poisoned());
    assert_eq!(
        open_flags(fd) & libc::O_NONBLOCK,
        libc::O_NONBLOCK,
        "the client sets O_NONBLOCK itself while it works"
    );
    let back = c.into_inner();
    assert_eq!(
        open_flags(back.as_raw_fd()),
        before,
        "into_inner must hand back the flags it was given"
    );
    drop(b);
}

/// O8 (N12): a clone that clears `O_NONBLOCK` between operations cannot lose the write bound.
/// On Linux the re-asserted flag and `MSG_DONTWAIT` each hold it alone, so no single mutation turns
/// this red there.
#[test]
fn a_flag_cleared_behind_the_client_does_not_lose_the_write_bound() {
    let (a, b) = UnixStream::pair().unwrap();
    shrink_send_buffer(&a);
    let fd = a.as_raw_fd();
    let mut c = Client::with_limits(a, fast());
    // `O_NONBLOCK` is per open file description: another holder of this socket clears it.
    let f = open_flags(fd);
    unsafe { libc::fcntl(fd, libc::F_SETFL, f & !libc::O_NONBLOCK) };

    let (tx, rx) = std::sync::mpsc::channel();
    let h = thread::spawn(move || {
        let out = c.put("/nonexistent/o8.bin", 0o600, &vec![7u8; 4 << 20]);
        let _ = tx.send(matches!(out, Err(ProtoError::Timeout)));
    });
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(true) => {}
        Ok(false) => panic!("the put did not end in Timeout"),
        Err(_) => panic!("a send outlived the operation deadline"),
    }
    h.join().unwrap();
    drop(b);
}

/// O8 (N12) on Linux: the flag is cleared in `as_raw_fd`, i.e. after `ready()` and immediately
/// before the send, so only `MSG_DONTWAIT` can bound the write. macOS ignores `MSG_DONTWAIT` for an
/// AF_UNIX send (`probe-msg-dontwait.py`, `receipts/msg-dontwait-macos.log`), so this runs on Linux
/// only.
#[cfg(target_os = "linux")]
struct FlagClearing(UnixStream);

#[cfg(target_os = "linux")]
impl Read for FlagClearing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

#[cfg(target_os = "linux")]
impl Write for FlagClearing {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

#[cfg(target_os = "linux")]
impl castellan_guest::client::Transport for FlagClearing {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        let fd = AsRawFd::as_raw_fd(&self.0);
        let f = open_flags(fd);
        unsafe { libc::fcntl(fd, libc::F_SETFL, f & !libc::O_NONBLOCK) };
        fd
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_send_after_the_flag_is_cleared_still_holds_the_deadline() {
    let (a, b) = UnixStream::pair().unwrap();
    shrink_send_buffer(&a);
    let mut c = Client::with_limits(FlagClearing(a), fast());
    let (tx, rx) = std::sync::mpsc::channel();
    let h = thread::spawn(move || {
        let out = c.put("/nonexistent/o8-late.bin", 0o600, &vec![9u8; 4 << 20]);
        let _ = tx.send(matches!(out, Err(ProtoError::Timeout)));
    });
    match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(true) => {}
        Ok(false) => panic!("the put did not end in Timeout"),
        Err(_) => panic!("a send with the flag cleared outlived the operation deadline"),
    }
    h.join().unwrap();
    drop(b);
}

/// O8 (N11): the agent serves one connection at a time, so a client that gives up mid-put must
/// close its half; otherwise the guest stays blocked in `read_frame` with its temp file open.
#[test]
fn a_put_that_times_out_shuts_the_socket_so_the_guest_serve_returns() {
    let dir = tmpdir("o8-shutdown");
    let target = dir.join("file.bin");
    let (a, b) = UnixStream::pair().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let h = thread::spawn(move || {
        // Start serving only after the client has already given up.
        thread::sleep(Duration::from_millis(600));
        let mut g = b;
        let _ = tx.send(serve(&mut g, &Unwired, &Policy::default()).is_err());
    });

    let mut c = Client::with_limits(a, fast());
    let err = c
        .put(target.to_str().unwrap(), 0o600, &vec![0u8; 4 << 20])
        .unwrap_err();
    assert!(matches!(err, ProtoError::Timeout), "got {err}");

    // While the client is still alive, the guest must already be out of serve.
    let returned = rx.recv_timeout(Duration::from_secs(5)).is_ok();
    drop(c);
    h.join().unwrap();
    assert!(
        returned,
        "the guest stayed blocked on a half-put after the client failed"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !leftovers.iter().any(|n| n.contains("castellan-tmp")),
        "temp file left behind: {leftovers:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------- M2: node caps

#[test]
fn the_node_enforces_its_own_output_cap_over_the_requested_one() {
    let limits = Limits {
        max_output: 4,
        ..fast()
    };
    let (mut c, h) = scripted(limits, |far, id| {
        let payload = chunk(Out::Stdout, &[b'x'; 8]);
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &payload);
    });
    let err = c
        .exec(&ExecReq {
            argv: vec!["/bin/true".into()],
            stdout_cap: 1 << 20, // the guest is asked for far more than the node accepts
            ..Default::default()
        })
        .unwrap_err();
    assert!(matches!(err, ProtoError::BadPayload(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn the_callback_never_sees_a_byte_past_the_cap() {
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"1234"));
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"5678"));
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"9"));
    });
    let err = c
        .exec_with(
            &ExecReq {
                argv: vec!["/bin/true".into()],
                stdout_cap: 4,
                ..Default::default()
            },
            |_, data| {
                counter.fetch_add(data.len(), Ordering::Relaxed);
            },
        )
        .unwrap_err();
    assert!(matches!(err, ProtoError::BadPayload(_)), "got {err}");
    assert_eq!(
        seen.load(Ordering::Relaxed),
        4,
        "the callback saw bytes beyond the cap"
    );
    h.join().unwrap();
}

#[test]
fn an_exit_total_smaller_than_the_bytes_that_arrived_is_refused() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"abcd"));
        let payload = exit_frame(Some(0), None, false, false, 3, false, 0);
        let _ = proto::write_frame(far, id, proto::EXEC_EXIT, &payload);
    });
    let err = c.exec(&exec_req()).unwrap_err();
    assert!(matches!(err, ProtoError::BadPayload(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn a_truncation_flag_that_contradicts_the_totals_is_refused() {
    // total == kept but the guest claims truncation
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"abcd"));
        let _ = proto::write_frame(
            far,
            id,
            proto::EXEC_EXIT,
            &exit_frame(Some(0), None, false, true, 4, false, 0),
        );
    });
    assert!(matches!(
        c.exec(&exec_req()).unwrap_err(),
        ProtoError::BadPayload(_)
    ));
    h.join().unwrap();

    // total > kept but the guest claims it was not truncated
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"abcd"));
        let _ = proto::write_frame(
            far,
            id,
            proto::EXEC_EXIT,
            &exit_frame(Some(0), None, false, false, 99, false, 0),
        );
    });
    assert!(matches!(
        c.exec(&exec_req()).unwrap_err(),
        ProtoError::BadPayload(_)
    ));
    h.join().unwrap();
}

#[test]
fn an_exit_stderr_total_smaller_than_the_bytes_that_arrived_is_refused() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stderr, b"abcd"));
        let payload = exit_frame(Some(0), None, false, false, 0, false, 3);
        let _ = proto::write_frame(far, id, proto::EXEC_EXIT, &payload);
    });
    let err = c.exec(&exec_req()).unwrap_err();
    assert!(matches!(err, ProtoError::BadPayload(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn a_stderr_truncation_flag_that_contradicts_the_totals_is_refused() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stderr, b"abcd"));
        let _ = proto::write_frame(
            far,
            id,
            proto::EXEC_EXIT,
            &exit_frame(Some(0), None, false, false, 0, true, 4),
        );
    });
    assert!(matches!(
        c.exec(&exec_req()).unwrap_err(),
        ProtoError::BadPayload(_)
    ));
    h.join().unwrap();
}

#[test]
fn an_exit_with_both_a_code_and_a_signal_is_refused() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(
            far,
            id,
            proto::EXEC_EXIT,
            &exit_frame(Some(0), Some(9), false, false, 0, false, 0),
        );
    });
    assert!(matches!(
        c.exec(&exec_req()).unwrap_err(),
        ProtoError::BadPayload(_)
    ));
    h.join().unwrap();
}

#[test]
fn chunk_decoders_refuse_trailing_bytes() {
    // A chunk means exactly the bytes its length field declares; padding would otherwise make the
    // per-operation byte budget the frame budget (64 GiB) instead of about the cap.
    let mut padded = proto::encode_chunk(Out::Stdout, b"x").unwrap();
    padded.push(b'!');
    assert!(proto::decode_chunk(&padded).is_err());

    let mut padded = proto::encode_file_chunk(b"xyz").unwrap();
    padded.push(b'!');
    assert!(proto::decode_file_chunk(&padded).is_err());
}

// ---------------------------------------------------------------- m1: poison

#[test]
fn a_wrong_id_on_a_response_refuses_and_poisons_the_client() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let mut e = proto::Enc::new();
        e.u64(0);
        let _ = proto::write_frame(far, id + 1, proto::OK, &e.finish());
    });
    let err = c.reset_identity().unwrap_err();
    assert!(matches!(err, ProtoError::BadFrame(_)), "got {err}");
    assert!(c.is_poisoned());

    // Later calls are refused without touching the wire: the fake has already gone away, so a
    // second write would fail; the error must be Poisoned, not an I/O fault.
    let again = c.reset_identity().unwrap_err();
    assert!(matches!(again, ProtoError::Poisoned), "got {again}");
    h.join().unwrap();
}

#[test]
fn a_peer_refusal_does_not_poison_the_client() {
    let (mut c, h) = scripted(fast(), |far, _id| {
        for id in [1u64, 2u64] {
            drain_put(far);
            let _ = proto::write_frame(
                far,
                id,
                proto::ERROR,
                &ErrorMsg {
                    code: proto::code::IO,
                    message: "no".into(),
                }
                .encode(),
            );
        }
    });
    for _ in 0..2 {
        let err = c.put("/nowhere", 0o644, b"x").unwrap_err();
        assert!(
            matches!(&err, ProtoError::Remote { code, .. } if *code == proto::code::IO),
            "got {err}"
        );
        assert!(!c.is_poisoned(), "a refusal is not a protocol fault");
    }
    h.join().unwrap();
}

// ---------------------------------------------------------------- M4: client guards

#[test]
fn an_unexpected_response_kind_is_refused() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let mut e = proto::Enc::new();
        e.u64(0);
        let _ = proto::write_frame(far, id, proto::OK, &e.finish());
    });
    let err = c.exec(&exec_req()).unwrap_err();
    assert!(matches!(err, ProtoError::BadFrame(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn get_refuses_more_than_its_max() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(
            far,
            id,
            proto::FILE_CHUNK,
            &proto::encode_file_chunk(&[b'x'; 16]).unwrap(),
        );
        let mut e = proto::Enc::new();
        e.u64(16);
        let _ = proto::write_frame(far, id, proto::OK, &e.finish());
    });
    let err = c.get("/x", 4).unwrap_err();
    assert!(matches!(err, ProtoError::BadPayload(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn get_refuses_more_than_limits_max_file_even_when_the_caller_asks_for_more() {
    let limits = Limits {
        max_file: 4,
        ..fast()
    };
    let (mut c, h) = scripted(limits, |far, id| {
        let _ = proto::write_frame(
            far,
            id,
            proto::FILE_CHUNK,
            &proto::encode_file_chunk(&[b'x'; 8]).unwrap(),
        );
        let mut e = proto::Enc::new();
        e.u64(8);
        let _ = proto::write_frame(far, id, proto::OK, &e.finish());
    });
    let err = c.get("/x", 1 << 20).unwrap_err();
    assert!(
        matches!(err, ProtoError::BadPayload(_)),
        "Limits.max_file was not enforced: {err}"
    );
    h.join().unwrap();
}

#[test]
fn get_refuses_a_total_that_disagrees_with_the_bytes_that_arrived() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(
            far,
            id,
            proto::FILE_CHUNK,
            &proto::encode_file_chunk(b"abcd").unwrap(),
        );
        let mut e = proto::Enc::new();
        e.u64(5);
        let _ = proto::write_frame(far, id, proto::OK, &e.finish());
    });
    let err = c.get("/x", 64).unwrap_err();
    assert!(matches!(err, ProtoError::BadPayload(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn get_refuses_a_chunk_for_another_request() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(
            far,
            id + 1,
            proto::FILE_CHUNK,
            &proto::encode_file_chunk(b"x").unwrap(),
        );
    });
    let err = c.get("/x", 64).unwrap_err();
    assert!(matches!(err, ProtoError::BadFrame(_)), "got {err}");
    assert!(c.is_poisoned());
    h.join().unwrap();
}

#[test]
fn get_refuses_an_unexpected_response_kind() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"x"));
    });
    let err = c.get("/x", 64).unwrap_err();
    assert!(matches!(err, ProtoError::BadFrame(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn get_refuses_an_empty_file_chunk() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let _ = proto::write_frame(
            far,
            id,
            proto::FILE_CHUNK,
            &proto::encode_file_chunk(b"").unwrap(),
        );
    });
    let err = c.get("/x", 64).unwrap_err();
    assert!(
        matches!(&err, ProtoError::BadFrame(why) if *why == "empty file chunk"),
        "got {err}"
    );
    h.join().unwrap();
}

#[test]
fn an_endless_file_chunk_stream_is_bounded_by_frames() {
    // 65536 chunks is the node's budget; the 65537th must be refused even inside the byte cap.
    let limits = Limits {
        io_budget: Duration::from_secs(5),
        ..fast()
    };
    let (mut c, h) = scripted(limits, |far, id| {
        let payload = proto::encode_file_chunk(b"x").unwrap();
        for _ in 0..65_537 {
            if proto::write_frame(far, id, proto::FILE_CHUNK, &payload).is_err() {
                break;
            }
        }
    });
    let err = c.get("/x", 1 << 20).unwrap_err();
    assert!(
        matches!(&err, ProtoError::BadFrame(why) if *why == "too many file chunks"),
        "got {err}"
    );
    h.join().unwrap();
}

#[test]
fn put_refuses_an_ok_for_another_request() {
    let (mut c, h) = scripted(fast(), |far, id| {
        drain_put(far);
        let mut e = proto::Enc::new();
        e.u64(1);
        let _ = proto::write_frame(far, id + 1, proto::OK, &e.finish());
    });
    let err = c.put("/tmp/x", 0o600, b"hello").unwrap_err();
    assert!(matches!(err, ProtoError::BadFrame(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn put_refuses_an_unexpected_response_kind() {
    let (mut c, h) = scripted(fast(), |far, id| {
        drain_put(far);
        let _ = proto::write_frame(far, id, proto::EXEC_CHUNK, &chunk(Out::Stdout, b"x"));
    });
    let err = c.put("/tmp/x", 0o600, b"hello").unwrap_err();
    assert!(matches!(err, ProtoError::BadFrame(_)), "got {err}");
    h.join().unwrap();
}

#[test]
fn an_error_code_above_u16_max_is_carried_whole() {
    let (mut c, h) = scripted(fast(), |far, id| {
        let msg = ErrorMsg {
            code: 0x0001_0005,
            message: "big".into(),
        };
        let _ = proto::write_frame(far, id, proto::ERROR, &msg.encode());
    });
    let err = c.reset_identity().unwrap_err();
    assert!(
        matches!(&err, ProtoError::Remote { code, .. } if *code == 0x0001_0005),
        "the code was truncated: {err}"
    );
    h.join().unwrap();
}

// ---------------------------------------------------------------- M4: guest guards

#[test]
fn a_framing_fault_is_reported_under_reserved_id_zero() {
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    // One completed request first: id 0 must be used even though `last` is now 1.
    proto::write_frame(&mut peer, 1, proto::RESET_IDENTITY, &[]).unwrap();
    let f = proto::read_frame(&mut peer, proto::MAX_FRAME).unwrap();
    assert_eq!(f.kind, proto::OK);
    peer.write_all(&(proto::MAX_FRAME as u32 + 1).to_be_bytes())
        .unwrap();
    let (id, err) = read_error(&mut peer);
    assert_eq!(
        id, 0,
        "an unattributable fault must use id 0, not the last id"
    );
    assert_eq!(err.code, proto::code::OVERSIZE);
    drop(peer);
    h.join().unwrap();
}

#[test]
fn an_env_key_with_an_equals_sign_is_refused() {
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    for (n, (kind, key)) in [("equals", "A=B"), ("nul", "A\0B"), ("empty", "")]
        .into_iter()
        .enumerate()
    {
        let req = ExecReq {
            argv: vec!["/bin/true".into()],
            env: vec![(key.into(), "x".into())],
            ..Default::default()
        };
        proto::write_frame(&mut peer, n as u64 + 1, proto::EXEC, &req.encode().unwrap()).unwrap();
        let (_, err) = read_error(&mut peer);
        assert_eq!(err.code, proto::code::BAD_ARG, "{kind}: {}", err.message);
    }
    // The connection survives a payload refusal.
    proto::write_frame(&mut peer, 4, proto::RESET_IDENTITY, &[]).unwrap();
    let f = proto::read_frame(&mut peer, proto::MAX_FRAME).unwrap();
    assert_eq!(f.kind, proto::OK);
    drop(peer);
    h.join().unwrap();
}

#[test]
fn an_unwired_hook_refuses_with_unimplemented() {
    let (mut peer, h) = server_with(Unwired, Policy::default());
    proto::write_frame(&mut peer, 1, proto::RESET_IDENTITY, &[]).unwrap();
    let (_, err) = read_error(&mut peer);
    assert_eq!(err.code, proto::code::UNIMPLEMENTED, "{}", err.message);
    let mut q = proto::Enc::new();
    q.u8(QuiesceAction::Freeze.as_u8());
    proto::write_frame(&mut peer, 2, proto::QUIESCE, &q.finish()).unwrap();
    let (_, err) = read_error(&mut peer);
    assert_eq!(err.code, proto::code::UNIMPLEMENTED, "{}", err.message);
    drop(peer);
    h.join().unwrap();
}

#[test]
fn a_quiesce_action_outside_the_wire_enum_is_refused() {
    let hooks = Arc::new(Fake {
        calls: Mutex::new(Vec::new()),
    });
    let seen = hooks.clone();
    let (mut peer, h) = server_with(SeenHook(hooks), Policy::default());
    let mut q = proto::Enc::new();
    q.u8(9);
    proto::write_frame(&mut peer, 1, proto::QUIESCE, &q.finish()).unwrap();
    let (_, err) = read_error(&mut peer);
    assert_eq!(err.code, proto::code::BAD_ARG, "{}", err.message);
    assert!(seen.calls.lock().unwrap().is_empty(), "the hook ran anyway");

    let mut ok = proto::Enc::new();
    ok.u8(QuiesceAction::Freeze.as_u8());
    proto::write_frame(&mut peer, 2, proto::QUIESCE, &ok.finish()).unwrap();
    let f = proto::read_frame(&mut peer, proto::MAX_FRAME).unwrap();
    assert_eq!(f.kind, proto::OK);
    assert_eq!(*seen.calls.lock().unwrap(), vec!["Freeze".to_string()]);
    drop(peer);
    h.join().unwrap();
}

struct SeenHook(Arc<Fake>);

impl GuestHooks for SeenHook {
    fn reset_identity(&self) -> Result<(), Refusal> {
        self.0.reset_identity()
    }
    fn quiesce(&self, action: QuiesceAction) -> Result<(), Refusal> {
        self.0.quiesce(action)
    }
}

#[test]
fn a_put_writes_exactly_the_mode_it_was_given_not_a_umasked_one() {
    let dir = tmpdir("mode");
    let path = dir.join("mode.bin");
    let (peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    let mut peer = peer;
    let old = unsafe { libc::umask(0o022) };
    put_frames(&mut peer, 1, &path, 0o666, b"x");
    let f = proto::read_frame(&mut peer, proto::MAX_FRAME).unwrap();
    assert_eq!(f.kind, proto::OK);
    let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o666, "mode was reduced by the umask");
    unsafe { libc::umask(old) };
    drop(peer);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_refused_put_never_touches_an_existing_file() {
    let dir = tmpdir("keep");
    let path = dir.join("keep.bin");
    std::fs::write(&path, b"original").unwrap();
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    // Declares 10 bytes, sends 4: a short put that must leave the existing file alone.
    put_begin(&mut peer, 1, &path, 10);
    proto::write_frame(
        &mut peer,
        1,
        proto::PUT_DATA,
        &proto::encode_file_chunk(b"only").unwrap(),
    )
    .unwrap();
    proto::write_frame(&mut peer, 1, proto::PUT_END, &[]).unwrap();
    let (_, err) = read_error(&mut peer);
    assert_eq!(err.code, proto::code::BAD_ARG, "{}", err.message);
    assert_eq!(std::fs::read(&path).unwrap(), b"original");
    assert_eq!(
        temp_names(&dir),
        vec!["keep.bin".to_string()],
        "a temp file leaked"
    );
    drop(peer);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_put_that_breaks_mid_stream_leaves_no_temp_file() {
    let dir = tmpdir("broken");
    let path = dir.join("target.bin");
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    put_begin(&mut peer, 1, &path, 10);
    proto::write_frame(
        &mut peer,
        1,
        proto::PUT_DATA,
        &proto::encode_file_chunk(b"abc").unwrap(),
    )
    .unwrap();
    // A frame for another request ends the put without PUT_END.
    proto::write_frame(&mut peer, 2, proto::RESET_IDENTITY, &[]).unwrap();
    let (id, err) = read_error(&mut peer);
    assert_eq!(id, 2);
    assert_eq!(err.code, proto::code::BAD_FRAME, "{}", err.message);
    drop(peer);
    h.join().unwrap();
    assert!(!path.exists());
    assert!(
        temp_names(&dir).is_empty(),
        "a temp file leaked: {:?}",
        temp_names(&dir)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_put_with_more_bytes_than_declared_is_refused() {
    let dir = tmpdir("overlong");
    let path = dir.join("over.bin");
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    put_begin(&mut peer, 1, &path, 2);
    proto::write_frame(
        &mut peer,
        1,
        proto::PUT_DATA,
        &proto::encode_file_chunk(b"abcd").unwrap(),
    )
    .unwrap();
    proto::write_frame(&mut peer, 1, proto::PUT_END, &[]).unwrap();
    let (_, err) = read_error(&mut peer);
    assert_eq!(err.code, proto::code::TOO_LARGE, "{}", err.message);
    assert!(!path.exists());
    drop(peer);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_put_with_no_room_for_a_temp_name_is_refused() {
    let dir = tmpdir("longname");
    // 240 bytes + a ~60-byte temp suffix exceeds NAME_MAX (255), so the temp file cannot exist
    // in this directory. Refused as a bad argument instead of failing after the stream starts.
    let path = dir.join("a".repeat(240));
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    put_begin(&mut peer, 1, &path, 1);
    proto::write_frame(
        &mut peer,
        1,
        proto::PUT_DATA,
        &proto::encode_file_chunk(b"x").unwrap(),
    )
    .unwrap();
    proto::write_frame(&mut peer, 1, proto::PUT_END, &[]).unwrap();
    let (_, err) = read_error(&mut peer);
    assert_eq!(err.code, proto::code::BAD_ARG, "{}", err.message);
    assert!(!path.exists(), "a refused put left a file");
    assert!(temp_names(&dir).is_empty(), "a temp file leaked");
    drop(peer);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_put_frame_for_another_request_is_refused() {
    let dir = tmpdir("putid");
    let path = dir.join("id.bin");
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    put_begin(&mut peer, 1, &path, 4);
    proto::write_frame(
        &mut peer,
        2,
        proto::PUT_DATA,
        &proto::encode_file_chunk(b"abcd").unwrap(),
    )
    .unwrap();
    let (id, err) = read_error(&mut peer);
    assert_eq!(id, 2);
    assert_eq!(err.code, proto::code::BAD_FRAME, "{}", err.message);
    drop(peer);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_unexpected_frame_during_put_is_refused() {
    let dir = tmpdir("putkind");
    let path = dir.join("kind.bin");
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    put_begin(&mut peer, 1, &path, 4);
    proto::write_frame(&mut peer, 1, proto::EXEC, &exec_req().encode().unwrap()).unwrap();
    let (id, err) = read_error(&mut peer);
    assert_eq!(id, 1);
    assert_eq!(err.code, proto::code::BAD_FRAME, "{}", err.message);
    drop(peer);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_refused_put_that_keeps_streaming_is_cut_off() {
    let dir = tmpdir("drain");
    let path = dir.join("drain.bin");
    let (mut peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    put_begin(&mut peer, 1, &path, 0);
    // The first byte is already more than declared; the second trips the drain bound.
    proto::write_frame(
        &mut peer,
        1,
        proto::PUT_DATA,
        &proto::encode_file_chunk(b"a").unwrap(),
    )
    .unwrap();
    proto::write_frame(
        &mut peer,
        1,
        proto::PUT_DATA,
        &proto::encode_file_chunk(b"b").unwrap(),
    )
    .unwrap();
    let (_, err) = read_error(&mut peer);
    assert_eq!(err.code, proto::code::TOO_LARGE, "{}", err.message);
    drop(peer);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------- M4: exec isolation

#[test]
fn exec_clears_the_agent_environment() {
    let (near, mut far) = UnixStream::pair().unwrap();
    let h = thread::spawn(move || {
        let _ = serve(
            &mut far,
            &Fake {
                calls: Mutex::new(Vec::new()),
            },
            &Policy::default(),
        );
    });
    let mut c = Client::new(near);
    let out = c
        .exec(&ExecReq {
            argv: vec!["/usr/bin/env".into()],
            env: vec![("FOO".into(), "bar".into())],
            ..Default::default()
        })
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines.len(),
        2,
        "the agent's environment leaked into the child: {lines:?}"
    );
    assert!(lines[0] == "FOO=bar" || lines[1] == "FOO=bar", "{lines:?}");
    assert!(lines.iter().any(|l| l.starts_with("PATH=")), "{lines:?}");
    drop(c);
    h.join().unwrap();
}

// ---------------------------------------------------------------- m6: get races

#[test]
fn get_refuses_a_fifo_instead_of_blocking_forever() {
    let dir = tmpdir("fifo");
    let path = dir.join("pipe");
    let c_path = CString::new(path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let (peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    // A short budget: if `open` blocks on the FIFO (no O_NONBLOCK) this test fails on the timeout,
    // not on a 30 s wall.
    let mut c = Client::with_limits(
        peer,
        Limits {
            io_budget: Duration::from_secs(1),
            ..Limits::default()
        },
    );
    let started = Instant::now();
    let err = c.get(path.to_str().unwrap(), 64).unwrap_err();
    assert!(
        matches!(&err, ProtoError::Remote { code, .. } if *code == proto::code::BAD_ARG),
        "a FIFO must be refused, not opened: {err}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(c);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn get_refuses_a_symlink_instead_of_following_it() {
    let dir = tmpdir("symlink");
    let real = dir.join("real.bin");
    let link = dir.join("link.bin");
    std::fs::write(&real, b"secret").unwrap();
    symlink(&real, &link).unwrap();
    let (peer, h) = server_with(
        Fake {
            calls: Mutex::new(Vec::new()),
        },
        Policy::default(),
    );
    let mut c = Client::new(peer);
    let err = c.get(link.to_str().unwrap(), 64).unwrap_err();
    assert!(
        matches!(&err, ProtoError::Remote { code, .. } if *code == proto::code::IO),
        "O_NOFOLLOW must refuse the link: {err}"
    );
    drop(c);
    h.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
