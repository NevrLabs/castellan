//! Whole path in one process: guest `serve` on one end of a socketpair, node `Client` on the
//! other. No VM, no root, no network — this is the offline half of A0.

use std::io::Write;
use std::net::Shutdown;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use castellan_guest::client::Client;
use castellan_guest::proto::{self, ErrorMsg, ExecExit, ExecReq, ProtoError, QuiesceAction};
use castellan_guest::server::{GuestHooks, Policy, Refusal, serve};

#[derive(Default)]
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

/// Serve one connection on the far end of a socketpair; return the near end.
fn pair(hooks: Arc<Fake>) -> (UnixStream, JoinHandle<()>) {
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &*hooks, &Policy::default());
    });
    (near, srv)
}

fn sh(script: &str) -> Vec<String> {
    vec!["/bin/sh".into(), "-c".into(), script.into()]
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "castellan-guest-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed),
        tag
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn read_exit(s: &mut UnixStream) -> ExecExit {
    loop {
        let f = proto::read_frame(s, proto::MAX_FRAME).unwrap();
        match f.kind {
            proto::EXEC_CHUNK => {}
            proto::EXEC_EXIT => return ExecExit::decode(&f.payload).unwrap(),
            other => panic!("unexpected frame 0x{other:02x}"),
        }
    }
}

fn read_error(s: &mut UnixStream) -> ErrorMsg {
    let f = proto::read_frame(s, proto::MAX_FRAME).unwrap();
    assert_eq!(f.kind, proto::ERROR, "expected a refusal");
    ErrorMsg::decode(&f.payload).unwrap()
}

/// Reaped and gone, not a zombie: the numeric pid no longer exists at all. An orphan is init's to
/// reap, so that can come a moment after the exec returns.
fn assert_gone(pid: i32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(Instant::now() < deadline, "pid {pid} survived");
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH),
        "pid {pid} is not gone"
    );
}

#[test]
fn exec_streams_stdout_with_env_and_cwd() {
    let (peer, srv) = pair(Arc::new(Fake::default()));
    let dir = tmpdir("echo");
    let cwd = std::fs::canonicalize(&dir).unwrap();
    let mut c = Client::new(peer);
    let out = c
        .exec(&ExecReq {
            argv: sh(r#"printf '%s:%s' "$FOO" "$PWD""#),
            env: vec![("FOO".into(), "bar".into())],
            cwd: Some(cwd.to_string_lossy().into_owned()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(out.code, Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("bar:{}", cwd.display())
    );
    assert!(out.stderr.is_empty());
    assert!(!out.stdout_truncated && !out.stderr_truncated);
    assert_eq!(out.stdout_total, out.stdout.len() as u64);
    drop(c);
    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn exec_output_overflow_is_truncated_with_an_explicit_flag() {
    let (peer, srv) = pair(Arc::new(Fake::default()));
    let mut c = Client::new(peer);
    let out = c
        .exec(&ExecReq {
            argv: sh("head -c 200000 /dev/zero"),
            stdout_cap: 4096,
            ..Default::default()
        })
        .unwrap();
    assert!(
        out.stdout_truncated,
        "overflow must be reported, not hidden"
    );
    assert_eq!(out.stdout.len(), 4096, "kept bytes are the cap");
    assert_eq!(out.stdout_total, 200_000, "total is the whole stream");
    assert_eq!(out.code, Some(0), "the child still ran to completion");
    drop(c);
    srv.join().unwrap();
}

#[test]
fn deadline_kills_the_child_and_its_grandchild() {
    let (peer, srv) = pair(Arc::new(Fake::default()));
    let dir = tmpdir("deadline");
    let (child_pid, grandchild_pid) = (dir.join("child"), dir.join("grandchild"));
    let script = format!(
        "sh -c 'sleep 300 & echo $! > {g}; sleep 300' & echo $! > {c}; wait",
        g = grandchild_pid.display(),
        c = child_pid.display()
    );
    let mut c = Client::new(peer);
    let started = std::time::Instant::now();
    let out = c
        .exec(&ExecReq {
            argv: sh(&script),
            deadline_ms: 1500,
            ..Default::default()
        })
        .unwrap();
    assert!(out.timed_out, "deadline must be reported");
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    let read_pid = |p: &std::path::Path| -> i32 {
        std::fs::read_to_string(p)
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
            .trim()
            .parse()
            .unwrap()
    };
    for pid in [read_pid(&child_pid), read_pid(&grandchild_pid)] {
        assert_gone(pid);
    }
    drop(c);
    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// The leader has already exited, so the `/proc` sweep cannot trace its child: only the group kill
/// can reach it.
#[test]
fn a_background_child_dies_with_the_group_after_the_leader_exits() {
    let (peer, srv) = pair(Arc::new(Fake::default()));
    let mut c = Client::new(peer);
    let out = c
        .exec(&ExecReq {
            argv: sh("sleep 30 & echo $!"),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(out.code, Some(0));
    assert!(!out.drain_uncertain, "a group member kept the pipe");
    let pid = String::from_utf8(out.stdout).unwrap();
    assert_gone(pid.trim().parse().unwrap());
    drop(c);
    srv.join().unwrap();
}

#[test]
fn an_oversize_frame_is_refused_before_it_is_read() {
    let (mut peer, srv) = pair(Arc::new(Fake::default()));
    peer.write_all(&(proto::MAX_FRAME as u32 + 1).to_be_bytes())
        .unwrap();
    let err = read_error(&mut peer);
    assert_eq!(err.code, proto::code::OVERSIZE, "{}", err.message);
    srv.join().unwrap();
}

#[test]
fn a_truncated_frame_is_refused() {
    let (mut peer, srv) = pair(Arc::new(Fake::default()));
    peer.write_all(&200u32.to_be_bytes()).unwrap();
    peer.write_all(b"abcde").unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    let err = read_error(&mut peer);
    assert_eq!(err.code, proto::code::BAD_FRAME, "{}", err.message);
    srv.join().unwrap();
}

#[test]
fn an_unknown_op_is_refused_and_the_connection_survives() {
    let (mut peer, srv) = pair(Arc::new(Fake::default()));
    proto::write_frame(&mut peer, 1, 0x33, b"").unwrap();
    let err = read_error(&mut peer);
    assert_eq!(err.code, proto::code::UNKNOWN_OP, "{}", err.message);

    let req = ExecReq {
        argv: sh("printf ok"),
        ..Default::default()
    };
    proto::write_frame(&mut peer, 2, proto::EXEC, &req.encode().unwrap()).unwrap();
    assert_eq!(read_exit(&mut peer).code, Some(0));
    drop(peer);
    srv.join().unwrap();
}

#[test]
fn a_duplicate_request_id_is_refused() {
    let (mut peer, srv) = pair(Arc::new(Fake::default()));
    let req = ExecReq {
        argv: sh("printf ok"),
        ..Default::default()
    };
    let payload = req.encode().unwrap();
    proto::write_frame(&mut peer, 1, proto::EXEC, &payload).unwrap();
    assert_eq!(read_exit(&mut peer).code, Some(0));

    for _ in 0..2 {
        proto::write_frame(&mut peer, 1, proto::EXEC, &payload).unwrap();
        let err = read_error(&mut peer);
        assert_eq!(err.code, proto::code::DUPLICATE, "{}", err.message);
    }

    proto::write_frame(&mut peer, 2, proto::EXEC, &payload).unwrap();
    assert_eq!(read_exit(&mut peer).code, Some(0));
    drop(peer);
    srv.join().unwrap();
}

#[test]
fn a_non_empty_payload_on_a_hook_is_refused() {
    let (mut peer, srv) = pair(Arc::new(Fake::default()));
    proto::write_frame(&mut peer, 1, proto::RESET_IDENTITY, b"extra").unwrap();
    let err = read_error(&mut peer);
    assert_eq!(err.code, proto::code::BAD_ARG, "{}", err.message);
    drop(peer);
    srv.join().unwrap();
}

#[test]
fn put_and_get_round_trip_byte_identically() {
    let (peer, srv) = pair(Arc::new(Fake::default()));
    let dir = tmpdir("files");
    let mut c = Client::new(peer);

    let big: Vec<u8> = (0..2 * 1024 * 1024 + 7).map(|i| (i % 251) as u8).collect();
    for (name, data, mode) in [
        ("empty.bin", &b""[..], 0o644u32),
        ("one.bin", &b"x"[..], 0o600),
        ("big.bin", &big[..], 0o644),
    ] {
        let path = dir.join(name);
        let p = path.to_str().unwrap();
        assert_eq!(c.put(p, mode, data).unwrap(), data.len() as u64, "{name}");
        assert_eq!(
            std::fs::metadata(&path).unwrap().mode() & 0o777,
            mode,
            "{name} mode"
        );
        let back = c.get(p, 64 << 20).unwrap();
        assert_eq!(back, data, "{name} bytes");
    }

    let missing = c
        .get(dir.join("nope").to_str().unwrap(), 1 << 20)
        .unwrap_err();
    assert_eq!(missing.code(), proto::code::IO, "{missing}");
    drop(c);
    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_short_put_is_refused_and_leaves_no_file() {
    let (mut peer, srv) = pair(Arc::new(Fake::default()));
    let dir = tmpdir("short");
    let path = dir.join("short.bin");
    let begin = proto::PutBegin {
        path: path.to_str().unwrap().into(),
        mode: 0o644,
        len: 10,
    };
    proto::write_frame(&mut peer, 1, proto::PUT_BEGIN, &begin.encode().unwrap()).unwrap();
    let mut chunk = proto::Enc::new();
    chunk.bytes(b"only4", 64).unwrap();
    proto::write_frame(&mut peer, 1, proto::PUT_DATA, &chunk.finish()).unwrap();
    proto::write_frame(&mut peer, 1, proto::PUT_END, b"").unwrap();
    let err = read_error(&mut peer);
    assert_eq!(err.code, proto::code::BAD_ARG, "{}", err.message);
    assert!(!path.exists(), "a refused put must not leave a file");
    drop(peer);
    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn hooks_run_in_the_order_the_node_asked_for() {
    let hooks = Arc::new(Fake::default());
    let (peer, srv) = pair(hooks.clone());
    let mut c = Client::new(peer);
    c.reset_identity().unwrap();
    c.quiesce(QuiesceAction::Freeze).unwrap();
    c.quiesce(QuiesceAction::Thaw).unwrap();
    assert_eq!(
        *hooks.calls.lock().unwrap(),
        vec!["reset".to_string(), "Freeze".into(), "Thaw".into()]
    );
    drop(c);
    srv.join().unwrap();
}

#[test]
fn a_hook_refusal_reaches_the_node() {
    struct Refuses;
    impl GuestHooks for Refuses {
        fn reset_identity(&self) -> Result<(), Refusal> {
            Err(Refusal::new(proto::code::IO, "no identity file"))
        }
        fn quiesce(&self, _: QuiesceAction) -> Result<(), Refusal> {
            Ok(())
        }
    }
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Refuses, &Policy::default());
    });
    let mut c = Client::new(near);
    let err = c.reset_identity().unwrap_err();
    assert!(matches!(err, ProtoError::Remote { code, .. } if code == proto::code::IO));
    drop(c);
    srv.join().unwrap();
}

#[cfg(target_os = "linux")]
fn shrink_send_buffer(s: &UnixStream) {
    use std::os::fd::AsRawFd;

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

#[cfg(target_os = "linux")]
#[test]
fn a_stalled_node_ends_the_exec_within_deadline_plus_5s() {
    let (mut peer, far) = UnixStream::pair().unwrap();
    shrink_send_buffer(&far);
    let (tx, rx) = std::sync::mpsc::channel();
    let srv = thread::spawn(move || {
        let mut far = far;
        let result = serve(&mut far, &Fake::default(), &Policy::default());
        let _ = tx.send(result.is_err());
    });
    let deadline_ms = 1000;
    let req = ExecReq {
        argv: sh("head -c 4194304 /dev/zero"),
        deadline_ms,
        ..Default::default()
    };
    let started = Instant::now();
    proto::write_frame(&mut peer, 1, proto::EXEC, &req.encode().unwrap()).unwrap();
    // The node stops reading: the socket buffer fills and the agent's reply write must time out.
    // Window: at least the 1000 ms deadline (an immediate give-up fails) and at most deadline +
    // 5 s + 2 s margin.
    let bound = Duration::from_millis(u64::from(deadline_ms))
        + Duration::from_secs(5)
        + Duration::from_secs(2);
    match rx.recv_timeout(bound) {
        Ok(true) => {}
        Ok(false) => panic!("the stalled exec ended without an error"),
        Err(_) => panic!(
            "the stalled exec did not end within {bound:?} (deadline {deadline_ms} ms plus 5 s)"
        ),
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(u64::from(deadline_ms)),
        "the stalled exec gave up before its deadline: {elapsed:?}"
    );
    assert!(
        elapsed <= bound,
        "the stalled exec ended after {elapsed:?}, past the {bound:?} bound"
    );
    srv.join().unwrap();
    drop(peer);
}

#[cfg(target_os = "linux")]
#[test]
fn a_slow_live_node_still_gets_the_timed_out_outcome() {
    let (mut peer, far) = UnixStream::pair().unwrap();
    shrink_send_buffer(&far);
    let (tx, rx) = std::sync::mpsc::channel();
    let srv = thread::spawn(move || {
        let mut far = far;
        let result = serve(&mut far, &Fake::default(), &Policy::default());
        let _ = tx.send(result.is_ok());
    });
    let deadline_ms = 300;
    let req = ExecReq {
        argv: sh("head -c 4194304 /dev/zero"),
        deadline_ms,
        ..Default::default()
    };
    proto::write_frame(&mut peer, 1, proto::EXEC, &req.encode().unwrap()).unwrap();
    let bound = Duration::from_millis(u64::from(deadline_ms))
        + Duration::from_secs(5)
        + Duration::from_secs(2);
    peer.set_read_timeout(Some(bound)).unwrap();
    let started = Instant::now();
    let mut timed_out = false;
    loop {
        assert!(
            started.elapsed() < bound,
            "the slow live node did not get an outcome within {bound:?} (deadline {deadline_ms} ms plus 5 s)"
        );
        thread::sleep(Duration::from_millis(5));
        let frame = match proto::read_frame(&mut peer, proto::MAX_FRAME) {
            Ok(frame) => frame,
            Err(e) => panic!("the slow live node lost the outcome: {e}"),
        };
        match frame.kind {
            proto::EXEC_CHUNK => {}
            proto::EXEC_EXIT => {
                let exit = ExecExit::decode(&frame.payload).unwrap();
                timed_out = exit.timed_out;
                break;
            }
            other => panic!("unexpected frame 0x{other:02x}"),
        }
    }
    assert!(timed_out, "the slow live node did not receive timed_out");
    match rx.recv_timeout(bound) {
        Ok(true) => {}
        Ok(false) => panic!("serve returned an error instead of the outcome"),
        Err(_) => panic!("serve did not finish within deadline {deadline_ms} ms + 5 s + 2 s"),
    }
    srv.join().unwrap();
    drop(peer);
}

#[test]
fn file_identity_hooks_rotate_machine_id_and_agent_identity_and_refuse_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tmpdir("id-reset");
    let mid = dir.join("machine-id");
    let aid = dir.join("agent-identity");
    std::fs::write(&mid, "00000000000000000000000000000000\n").unwrap();
    std::fs::write(&aid, "old-secret-identity\n").unwrap();

    let hooks = castellan_guest::server::FileIdentityHooks {
        machine_id_path: mid.clone(),
        agent_identity_path: aid.clone(),
    };
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &hooks, &Policy::default());
    });
    let mut c = Client::new(near);

    c.reset_identity().unwrap();
    let mid1 = std::fs::read_to_string(&mid).unwrap();
    let aid1 = std::fs::read_to_string(&aid).unwrap();
    assert_eq!(mid1.trim().len(), 32);
    assert_ne!(mid1.trim(), "00000000000000000000000000000000");
    assert_eq!(
        std::fs::metadata(&mid).unwrap().permissions().mode() & 0o777,
        0o444
    );
    assert_eq!(aid1.trim().len(), 64);
    assert_ne!(aid1.trim(), "old-secret-identity");
    assert_eq!(
        std::fs::metadata(&aid).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Second reset rotates both to fresh distinct values.
    c.reset_identity().unwrap();
    let mid2 = std::fs::read_to_string(&mid).unwrap();
    let aid2 = std::fs::read_to_string(&aid).unwrap();
    assert_ne!(mid1, mid2);
    assert_ne!(aid1, aid2);

    // Quiesce remains unimplemented until fs-quiesced exists.
    let err = c.quiesce(QuiesceAction::Freeze).unwrap_err();
    assert!(matches!(err, ProtoError::Remote { code, .. } if code == proto::code::UNIMPLEMENTED));

    drop(c);
    srv.join().unwrap();

    // Symlink target must be refused with BAD_ARG.
    let target = dir.join("real-target");
    std::fs::write(&target, "untouched").unwrap();
    let link = dir.join("symlink-mid");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let bad_hooks = castellan_guest::server::FileIdentityHooks {
        machine_id_path: link,
        agent_identity_path: aid,
    };
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &bad_hooks, &Policy::default());
    });
    let mut c = Client::new(near);
    let err = c.reset_identity().unwrap_err();
    assert!(matches!(err, ProtoError::Remote { code, .. } if code == proto::code::BAD_ARG));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    drop(c);
    srv.join().unwrap();

    // Relative, '..', and identical paths are refused before mutating either file.
    for (m_path, a_path) in [
        (std::path::PathBuf::from("relative/mid"), dir.join("aid-ok")),
        (dir.join("../escape"), dir.join("aid-ok")),
        (dir.join("same-path"), dir.join("same-path")),
    ] {
        let bad_hooks = castellan_guest::server::FileIdentityHooks {
            machine_id_path: m_path,
            agent_identity_path: a_path,
        };
        let (near, far) = UnixStream::pair().unwrap();
        let srv = thread::spawn(move || {
            let mut far = far;
            let _ = serve(&mut far, &bad_hooks, &Policy::default());
        });
        let mut c = Client::new(near);
        let err = c.reset_identity().unwrap_err();
        assert!(matches!(err, ProtoError::Remote { code, .. } if code == proto::code::BAD_ARG));
        drop(c);
        srv.join().unwrap();
    }

    // O7 negative control: when parent directory is mode 0300 (-wx------), temp creation and
    // rename succeed, but `File::open(dir)?.sync_all()?` fails with EACCES and MUST propagate
    // an error instead of returning OK.
    let no_read_dir = dir.join("dir-0300");
    std::fs::create_dir(&no_read_dir).unwrap();
    std::fs::set_permissions(&no_read_dir, std::fs::Permissions::from_mode(0o300)).unwrap();
    let put_target = no_read_dir.join("payload.txt");
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(
            &mut far,
            &castellan_guest::server::Unwired,
            &Policy::default(),
        );
    });
    let mut c = Client::new(near);
    let put_err = c.put(put_target.to_str().unwrap(), 0o600, b"o7-durability");
    std::fs::set_permissions(&no_read_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(put_err, Err(ProtoError::Remote { code, .. }) if code == proto::code::IO),
        "expected O7 parent-dir sync failure to return IO error, got {put_err:?}"
    );
    drop(c);
    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
