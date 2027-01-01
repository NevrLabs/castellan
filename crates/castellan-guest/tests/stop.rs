//! L9: the agent's orderly stop (ADR 0016, decision 1). The real `castellan-agent` binary over a
//! socketpair: `SIGTERM` ends a live exec with its frame sent, and the agent exits 0 inside the
//! init's 5 s grace.
//!
//! Each test opens a socket, so they take the crate's serial lock and never overlap.
#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use castellan_guest::client::Client;
use castellan_guest::proto::{self, ExecReq, ProtoError};

const AGENT: &str = env!("CARGO_BIN_EXE_castellan-agent");

/// The init's grace: the agent must be gone inside it (`src/init.rs` `TERM_GRACE`).
const GRACE: Duration = Duration::from_secs(5);

/// A stop cuts a stalled reply write to the signal plus 3 s (`src/stop.rs` `STOP_WRITE_GRACE`),
/// then the exec ends and the agent exits; 0.6 s of margin for the cleanup. The watchdog's 4 s is
/// past this bound, so it cannot cover for a write limit that is not cut.
const STOP_WRITE_LIMIT: Duration = Duration::from_millis(3600);

static SERIAL: Mutex<()> = Mutex::new(());

/// A process this test started, killed when the test ends, however it ends.
struct Kill(Option<i32>);

impl Kill {
    fn new(pid: i32) -> Self {
        Kill(Some(pid))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for Kill {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// The agent under test: killed and reaped on drop, so a failed test leaves nothing behind.
struct Agent {
    child: Child,
    pid: i32,
}

impl Drop for Agent {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
        }
        let _ = self.child.wait();
    }
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("castellan-stop-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sh(script: &str) -> Vec<String> {
    vec!["/bin/sh".into(), "-c".into(), script.into()]
}

/// Spawn the real agent serving one connection on `far`, a socketpair end passed as `--fd`.
fn spawn_agent(far: UnixStream, cgroup_root: Option<&Path>) -> Agent {
    let fd = far.as_raw_fd();
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, 0) },
        0,
        "cannot clear CLOEXEC on the agent's end of the socketpair"
    );
    let mut command = Command::new(AGENT);
    command.arg("--fd").arg(fd.to_string());
    // The gate exports CASTELLAN_CGROUP_ROOT: only a test that asks for a cgroup uses it.
    command.env_remove("CASTELLAN_CGROUP_ROOT");
    if let Some(root) = cgroup_root {
        command.arg("--cgroup-root").arg(root);
    }
    let child = command.spawn().expect("spawn castellan-agent");
    let pid = i32::try_from(child.id()).expect("agent pid out of range");
    // The agent holds its own copy of the connection now.
    drop(far);
    Agent { child, pid }
}

/// The base this test's agent may create cgroups under, or `None` when the gate set none.
fn cgroup_root(tag: &str) -> Option<PathBuf> {
    let root = std::env::var_os("CASTELLAN_CGROUP_ROOT")?;
    let name = format!("agent-{}-{tag}", std::process::id());
    Some(PathBuf::from(root).join(name))
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_pidfile(path: &Path, timeout: Duration) -> i32 {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                if pid > 0 {
                    return pid;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "no pid in {} after {timeout:?}",
            path.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// The put's temporary file in `dir` (`.castellan-tmp-*`), waited for: a put creates it at
/// `PUT_BEGIN`.
fn wait_temp(dir: &Path, timeout: Duration) -> PathBuf {
    let deadline = Instant::now() + timeout;
    loop {
        let mut found = temp_files(dir);
        if let Some(path) = found.pop() {
            return path;
        }
        assert!(
            Instant::now() < deadline,
            "no temporary file in {} after {timeout:?}",
            dir.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

/// Every temporary file a put left in `dir`.
fn temp_files(dir: &Path) -> Vec<PathBuf> {
    let mut left = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return left;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().contains(".castellan-tmp-") {
            left.push(entry.path());
        }
    }
    left
}

/// Reaped and gone: the numeric pid no longer exists at all.
fn assert_gone(pid: i32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(Instant::now() < deadline, "pid {pid} survived the stop");
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH),
        "pid {pid} is not gone"
    );
}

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

/// A command that prints `started`, starts an escapee in a session of its own (`setsid`, so only
/// the cgroup or the `/proc` sweep reaches it), records the pids, and sleeps.
fn long_exec(dir: &Path) -> (String, PathBuf, PathBuf, PathBuf) {
    let leader = dir.join("leader.pid");
    let escapee = dir.join("escapee.pid");
    let cgroup = dir.join("cgroup.txt");
    let script = format!(
        "echo $$ > {leader}; cat /proc/self/cgroup > {cgroup}; echo started; \
         python3 -c 'import os,sys,time; os.setsid(); \
         open(sys.argv[1],\"w\").write(str(os.getpid())); time.sleep(300)' {escapee} & \
         while [ ! -s {escapee} ]; do sleep 0.02; done; exec sleep 300",
        leader = leader.display(),
        cgroup = cgroup.display(),
        escapee = escapee.display(),
    );
    (script, leader, escapee, cgroup)
}

/// Run `long_exec` under the agent, stop it, and check the frame and the exit.
fn stop_a_long_exec(cgroup_root: Option<&Path>, dir: &Path) -> (Agent, PathBuf) {
    let (script, leader_file, escapee_file, cgroup_file) = long_exec(dir);
    let (near, far) = UnixStream::pair().unwrap();
    let mut agent = spawn_agent(far, cgroup_root);
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let exec = thread::spawn(move || {
        let mut c = Client::new(near);
        let req = ExecReq {
            argv: sh(&script),
            deadline_ms: 300_000,
            ..Default::default()
        };
        c.exec_with(&req, |_, data| {
            let _ = tx.send(data.to_vec());
        })
    });
    let first = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the exec produced no output");
    assert!(
        String::from_utf8_lossy(&first).contains("started"),
        "unexpected first output: {first:?}"
    );
    let leader_pid = wait_pidfile(&leader_file, Duration::from_secs(10));
    let escapee_pid = wait_pidfile(&escapee_file, Duration::from_secs(10));
    let mut leader_kill = Kill::new(leader_pid);
    let mut escapee_kill = Kill::new(escapee_pid);

    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    let outcome = exec
        .join()
        .unwrap()
        .expect("the node never received the exec's final frame");
    assert_eq!(
        outcome.signal,
        Some(libc::SIGKILL),
        "the child was not ended by the stop: {outcome:?}"
    );
    assert!(!outcome.timed_out, "a stop is not a deadline timeout");
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("the agent did not exit inside the grace after a stop");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    let elapsed = stopped.elapsed();
    assert!(
        elapsed < GRACE,
        "the agent took {elapsed:?} to exit after the stop"
    );
    assert_gone(leader_pid);
    assert_gone(escapee_pid);
    leader_kill.disarm();
    escapee_kill.disarm();
    (agent, cgroup_file)
}

#[test]
fn a_stop_ends_a_live_exec_in_its_cgroup_and_sends_its_frame() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some(root) = cgroup_root("cgroup") else {
        eprintln!(
            "SKIPPED: no CASTELLAN_CGROUP_ROOT (a writable cgroup v2 directory); \
             the hosted Linux gate runs this"
        );
        return;
    };
    let dir = tmpdir("cgroup");
    let (_agent, cgroup_file) = stop_a_long_exec(Some(&root), &dir);
    let inside = std::fs::read_to_string(&cgroup_file).unwrap_or_default();
    assert!(
        inside.contains("/exec-"),
        "the command did not run in its own cgroup: {inside:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir(&root);
}

#[test]
fn a_stop_ends_a_live_exec_with_the_sweep_when_there_is_no_cgroup() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("sweep");
    let (_agent, _) = stop_a_long_exec(None, &dir);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stop_with_no_live_exec_exits_promptly() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (near, far) = UnixStream::pair().unwrap();
    let mut agent = spawn_agent(far, None);
    let mut client = Client::new(near);
    // A round trip proves the agent is serving this connection and idle between requests.
    let reply = client.get("/nonexistent-castellan-stop-probe", 1024);
    let err = reply.unwrap_err();
    assert!(
        matches!(err, ProtoError::Remote { code, .. } if code == proto::code::IO),
        "unexpected reply from the idle agent: {err}"
    );
    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("an idle agent did not exit inside the grace on SIGTERM");
    assert_eq!(
        status.code(),
        Some(0),
        "an idle agent must exit 0 on a stop, not die from the signal: {status:?}"
    );
    let elapsed = stopped.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "an idle agent took {elapsed:?} to exit after the stop"
    );
    drop(client);
}

#[test]
fn a_stop_ends_a_blocked_write_and_exits_within_the_grace() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("blocked-write");
    let leader_file = dir.join("leader.pid");
    // SIGPIPE ignored: after the agent is gone the child keeps writing and stays alive, so a
    // stop that only exited the process without ending the exec leaves it behind.
    let script = format!(
        "echo $$ > {}; trap '' PIPE; while :; do head -c 65536 /dev/zero; sleep 0.01; done",
        leader_file.display()
    );
    let (near, far) = UnixStream::pair().unwrap();
    shrink_send_buffer(&far);
    let mut agent = spawn_agent(far, None);
    let req = ExecReq {
        argv: sh(&script),
        deadline_ms: 300_000,
        ..Default::default()
    };
    // The node sends the exec and stops reading: the agent's reply write blocks on a full socket.
    let mut node = &near;
    proto::write_frame(&mut node, 1, proto::EXEC, &req.encode().unwrap()).unwrap();
    let leader_pid = wait_pidfile(&leader_file, Duration::from_secs(10));
    let mut leader_kill = Kill::new(leader_pid);
    thread::sleep(Duration::from_millis(500));
    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("an agent blocked in a write did not exit inside the grace");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    let elapsed = stopped.elapsed();
    assert!(
        elapsed < STOP_WRITE_LIMIT,
        "the blocked agent took {elapsed:?} to exit after the stop; a stalled write gives up at \
         signal + 3 s and the watchdog is only the 4 s backstop"
    );
    assert_gone(leader_pid);
    leader_kill.disarm();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stop_during_a_put_removes_the_temporary_file() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("put");
    let target = dir.join("payload.bin");
    let (near, far) = UnixStream::pair().unwrap();
    let mut agent = spawn_agent(far, None);
    let begin = proto::PutBegin {
        path: target.to_str().unwrap().into(),
        mode: 0o644,
        len: 64,
    };
    let mut node = &near;
    proto::write_frame(&mut node, 1, proto::PUT_BEGIN, &begin.encode().unwrap()).unwrap();
    let mut chunk = proto::Enc::new();
    chunk.bytes(b"0123456789", 64).unwrap();
    proto::write_frame(&mut node, 1, proto::PUT_DATA, &chunk.finish()).unwrap();
    // The put is in progress: its temporary file is on disk and it waits for the rest of its
    // byte stream (no PUT_END).
    let temp = wait_temp(&dir, Duration::from_secs(10));
    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("an agent in the middle of a put did not exit inside the grace");
    assert_eq!(
        status.code(),
        Some(0),
        "the agent exited with {status:?} during a put"
    );
    let elapsed = stopped.elapsed();
    assert!(
        elapsed < GRACE,
        "the agent took {elapsed:?} to exit after the stop during a put"
    );
    assert!(
        !target.exists(),
        "an aborted put left a file at the final path"
    );
    assert!(
        !temp.exists(),
        "an aborted put left its temporary file: {}",
        temp.display()
    );
    let left = temp_files(&dir);
    assert!(
        left.is_empty(),
        "a stop during a put left temporary files: {left:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
