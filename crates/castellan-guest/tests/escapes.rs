//! M3: a descendant that leaves the process group must not pin the agent or leak its pipes.
//!
//! Its own binary, one test at a time: it counts the process's own file descriptors (and, on
//! Linux, threads), so no other test may hold a descriptor at the same time.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use castellan_guest::client::Client;
use castellan_guest::proto::QuiesceAction;
use castellan_guest::server::{GuestHooks, Policy, Refusal, serve};

/// The counts below are process-wide, so the tests in this binary must never overlap.
static SERIAL: Mutex<()> = Mutex::new(());

struct Fake;

impl GuestHooks for Fake {
    fn reset_identity(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn quiesce(&self, _: QuiesceAction) -> Result<(), Refusal> {
        Ok(())
    }
}

fn open_fds() -> usize {
    // macOS exposes an fd directory at /dev/fd; Linux at /proc/self/fd.
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0)
}

/// Threads this test started, itself included. A new thread inherits its parent's name and the
/// harness names each test's thread after the test, so a waiting sibling test is not counted.
/// macOS has no /proc: the thread half of the leak assertion is Linux-only and this returns 0.
fn threads() -> usize {
    let name = |task: &Path| std::fs::read_to_string(task.join("comm")).ok();
    let mine = name(Path::new("/proc/thread-self"));
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    tasks.flatten().filter(|t| name(&t.path()) == mine).count()
}

/// Call it while an escapee still holds its pipe: its death would let a stuck reader finish.
fn assert_no_leaks(fds_before: usize, threads_before: usize) {
    let fds_after = open_fds();
    assert!(
        fds_after <= fds_before,
        "leaked file descriptors: {fds_before} before, {fds_after} after"
    );
    // A joined thread can stay listed for a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    while threads() > threads_before && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let threads_after = threads();
    assert!(
        threads_after <= threads_before,
        "leaked threads: {threads_before} before, {threads_after} after"
    );
}

/// The process a script recorded, killed when the test ends, however it ends.
struct Escapee(i32);

impl Escapee {
    fn read(path: &Path, exec: &impl std::fmt::Debug) -> Self {
        let pid = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("no pid file: {e}; the exec gave {exec:?}"));
        Escapee(pid.trim().parse().expect("no pid recorded"))
    }
}

impl Drop for Escapee {
    fn drop(&mut self) {
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

#[test]
fn a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("castellan-escape-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pidfile = dir.join("escape.pid");

    // The baseline is taken before the socketpair and the server thread exist, so the assertion
    // below sees a descriptor the exec leaked, not the test's own plumbing.
    let fds_before = open_fds();
    let threads_before = threads();
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &Policy::default());
    });

    // Python runs one level below the leader's own child, so killing that child first would orphan
    // it. It calls setsid, takes a name that is not UTF-8 (Linux), records its pid, writes one byte
    // and then holds the stdout write end for far longer than the exec deadline.
    let script = format!(
        "(python3 -c 'import os,sys,time; os.setsid(); os.path.exists(\"/proc/self/comm\") and open(\"/proc/self/comm\",\"wb\").write(b\"\\xff\"); open(sys.argv[1],\"w\").write(str(os.getpid())); sys.stdout.write(\"x\"); sys.stdout.flush(); time.sleep(300)' {} & wait) & wait",
        pidfile.display()
    );

    let started = Instant::now();
    let mut c = Client::new(near);
    let out = c.exec(&castellan_guest::ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), script],
        deadline_ms: 2000,
        ..Default::default()
    });
    let elapsed = started.elapsed();
    let escapee = Escapee::read(&pidfile, &out);
    let out = out.unwrap();

    assert!(out.timed_out, "the deadline must be reported");
    assert!(
        elapsed < Duration::from_secs(15),
        "exec took {elapsed:?}: a set-sid holder pinned it"
    );
    // Linux finds and kills the escapee, which closes the pipe. Elsewhere it keeps the write end,
    // so the guest cannot call the drain complete.
    let held = !cfg!(target_os = "linux");
    assert_eq!(out.drain_uncertain, held, "wrong drain verdict");

    let pid = escapee.0;
    if cfg!(target_os = "linux") {
        // The /proc sweep must have killed it before the group kill.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let gone = unsafe { libc::kill(pid, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if gone {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "set-sid descendant {pid} survived the sweep"
            );
            thread::sleep(Duration::from_millis(20));
        }
    } else {
        // No /proc sweep here: prove the escape happened.
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "escapee vanished");
    }

    drop(c);
    srv.join().unwrap();
    assert_no_leaks(fds_before, threads_before);
    let _ = std::fs::remove_dir_all(&dir);
}

/// O4: once its parent has exited, an escapee can no longer be traced to the exec, so the sweep
/// misses it on Linux too. It may live on until there is a cgroup per exec (O6), but it must not
/// pin the exec or leave the agent holding its pipe.
#[test]
fn an_escapee_whose_leader_exits_first_cannot_pin_the_exec() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("castellan-orphan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pidfile = dir.join("escape.pid");

    let fds_before = open_fds();
    let threads_before = threads();
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &Policy::default());
    });

    // The leader leaves only after the grandchild has its own session and has recorded its pid.
    let script = format!(
        "python3 -c 'import os,sys,time; os.setsid(); open(sys.argv[1],\"w\").write(str(os.getpid())); time.sleep(60)' {0} & while [ ! -s {0} ]; do sleep 0.05; done",
        pidfile.display()
    );
    let started = Instant::now();
    let mut c = Client::new(near);
    let out = c.exec(&castellan_guest::ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), script],
        ..Default::default()
    });
    let elapsed = started.elapsed();
    let _escapee = Escapee::read(&pidfile, &out);
    let out = out.expect("a held pipe pinned the exec");

    assert_eq!(out.code, Some(0));
    assert!(!out.timed_out);
    assert!(out.drain_uncertain, "a held pipe must be reported");
    assert!(elapsed < Duration::from_secs(8), "exec took {elapsed:?}");

    drop(c);
    srv.join().unwrap();
    assert_no_leaks(fds_before, threads_before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_client_can_still_exec_after_an_escape() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // Nothing from the escaped exec may have poisoned the process or the next run.
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &Policy::default());
    });
    let mut c = Client::new(near);
    let out = c
        .exec(&castellan_guest::ExecReq {
            argv: vec!["/bin/echo".into(), "ok".into()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(out.code, Some(0));
    assert_eq!(out.stdout, b"ok\n");
    drop(c);
    srv.join().unwrap();
}
