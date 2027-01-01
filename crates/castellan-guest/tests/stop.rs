//! L9: the agent's orderly stop (ADR 0016, decision 1). The real `castellan-agent` binary over a
//! socketpair: `SIGTERM` ends a live exec with its frame sent, and the agent exits 0 inside the
//! init's 5 s grace.
//!
//! Each test opens a socket, so they take the crate's serial lock and never overlap. The agent
//! runs in its own process group and every guard kills its whole tree, so a test that fails early
//! or hangs leaves no command running.
#![cfg(target_os = "linux")]

use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use castellan_guest::client::{Client, ExecOutcome, Limits};
use castellan_guest::proto::{self, ErrorMsg, ExecExit, ExecReq, ProtoError};

const AGENT: &str = env!("CARGO_BIN_EXE_castellan-agent");
const EXEC_UID: u32 = 65534;
const EXEC_GID: u32 = 65534;

/// The init's grace: the agent must be gone inside it (`src/init.rs` `TERM_GRACE`).
const GRACE: Duration = Duration::from_secs(5);

/// A stop cuts a stalled reply write to the signal plus 3 s (`src/stop.rs` `STOP_WRITE_GRACE`),
/// then the exec ends and the agent exits; 0.6 s of margin for the cleanup. The watchdog's 4 s is
/// past this bound, so it cannot cover for a write limit that is not cut.
const STOP_WRITE_LIMIT: Duration = Duration::from_millis(3600);

/// The watchdog's own bound (`src/stop.rs` `STOP_GRACE`), with a little margin either side.
const FOUR_SECONDS: Duration = Duration::from_millis(4000);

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
                libc::kill(-pid, libc::SIGKILL);
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// The agent under test: its whole process tree is killed and the child reaped on drop, so a
/// failed or hung test leaves nothing behind.
struct Agent {
    child: Child,
    pid: i32,
}

impl Drop for Agent {
    fn drop(&mut self) {
        kill_tree(self.pid);
        let _ = self.child.wait();
    }
}

/// SIGKILL `pid`, its process group and every descendant: a test that fails early or hangs must
/// not leave a command running.
fn kill_tree(pid: i32) {
    let mut victims = vec![pid];
    let mut next = 0;
    while next < victims.len() {
        let parent = victims[next];
        next += 1;
        for child in children_of(parent) {
            if !victims.contains(&child) {
                victims.push(child);
            }
        }
    }
    for &victim in &victims {
        unsafe {
            libc::kill(-victim, libc::SIGKILL);
            libc::kill(victim, libc::SIGKILL);
        }
    }
}

/// The direct children of `pid`, from `/proc`.
fn children_of(pid: i32) -> Vec<i32> {
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(other) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(stat) = std::fs::read(format!("/proc/{other}/stat")) else {
            continue;
        };
        let stat = String::from_utf8_lossy(&stat);
        if let Some((_, rest)) = stat.rsplit_once(')') {
            let mut fields = rest.split_whitespace();
            let _state = fields.next();
            if fields.next().and_then(|s| s.parse::<i32>().ok()) == Some(pid) {
                out.push(other);
            }
        }
    }
    out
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
    spawn_agent_as(far, cgroup_root, None)
}

/// Spawn the agent, optionally as root with `--exec-uid/--exec-gid` using the copied binary at
/// `bin` (the exec uid must be able to reach and execute it). The uid cases run under
/// `stop_uid_helper`, which the parent test starts with `sudo -n`.
fn spawn_agent_as(
    far: UnixStream,
    cgroup_root: Option<&Path>,
    uid: Option<(u32, u32, &Path)>,
) -> Agent {
    let fd = far.as_raw_fd();
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, 0) },
        0,
        "cannot clear CLOEXEC on the agent's end of the socketpair"
    );
    let mut command = match uid {
        Some((uid, gid, bin)) => {
            let mut c = Command::new(bin);
            c.arg("--fd")
                .arg(fd.to_string())
                .arg("--exec-uid")
                .arg(uid.to_string())
                .arg("--exec-gid")
                .arg(gid.to_string());
            c.env_remove("CASTELLAN_CGROUP_ROOT");
            c
        }
        None => {
            let mut c = Command::new(AGENT);
            c.arg("--fd").arg(fd.to_string());
            // The gate exports CASTELLAN_CGROUP_ROOT: only a test that asks for a cgroup uses it.
            c.env_remove("CASTELLAN_CGROUP_ROOT");
            if let Some(root) = cgroup_root {
                c.arg("--cgroup-root").arg(root);
            }
            c
        }
    };
    // Its own process group: the guard can kill the agent and everything still in that group.
    command.process_group(0);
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

/// A node that reads at `chunk` bytes per `every`, charged by the bytes read so a 4-byte frame
/// header costs almost nothing: slow against the exec's firehose, so the agent's reply writes
/// block on a full socket, and fast enough to drain the last frame inside the stop's 3 s write
/// cap (16 KiB per 250 ms is 64 KiB/s; the pending buffer plus the chunk in hand is about 40 KiB).
struct Slow {
    inner: UnixStream,
    every: Duration,
    chunk: usize,
    due: Instant,
}

impl Read for Slow {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let now = Instant::now();
        if now < self.due {
            thread::sleep(self.due - now);
        }
        let n = buf.len().min(self.chunk);
        let got = self.inner.read(&mut buf[..n])?;
        let share = self.every * got as u32 / self.chunk as u32;
        self.due = Instant::now() + share;
        Ok(got)
    }
}

/// Read frames from a slow node until the exec's exit frame arrives; `first` fires on the first
/// output chunk.
fn slow_exec(near: UnixStream, first: mpsc::Sender<()>) -> Result<ExecExit, String> {
    let mut slow = Slow {
        inner: near,
        every: Duration::from_millis(250),
        chunk: 16 * 1024,
        due: Instant::now(),
    };
    let mut saw = false;
    loop {
        let frame = proto::read_frame(&mut slow, proto::MAX_FRAME).map_err(|e| e.to_string())?;
        match frame.kind {
            proto::EXEC_CHUNK => {
                if !saw {
                    saw = true;
                    let _ = first.send(());
                }
            }
            proto::EXEC_EXIT => return ExecExit::decode(&frame.payload).map_err(|e| e.to_string()),
            proto::ERROR => return Err("error frame".into()),
            _ => return Err(format!("unexpected frame kind {}", frame.kind)),
        }
    }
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
    let (done_tx, done_rx) = mpsc::channel::<Result<ExecOutcome, ProtoError>>();
    let _exec = thread::spawn(move || {
        let mut c = Client::new(near);
        let req = ExecReq {
            argv: sh(&script),
            deadline_ms: 300_000,
            ..Default::default()
        };
        let result = c.exec_with(&req, |_, data| {
            let _ = tx.send(data.to_vec());
        });
        let _ = done_tx.send(result);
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
    let outcome = done_rx
        .recv_timeout(GRACE)
        .expect("the node never received the exec's final frame")
        .expect("the exec request failed");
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

/// Start a put in `dir` and wait for its temporary file. The put is live work: the agent is
/// parked in the put's request read.
fn start_put_as(
    dir: &Path,
    with_data: bool,
    uid: Option<(u32, u32)>,
) -> (Agent, UnixStream, PathBuf, PathBuf) {
    let data: &[u8] = if with_data { b"0123456789" } else { &[] };
    start_put_data(dir, uid, data)
}

fn start_put_data(
    dir: &Path,
    uid: Option<(u32, u32)>,
    data: &[u8],
) -> (Agent, UnixStream, PathBuf, PathBuf) {
    let target = dir.join("payload.bin");
    let (near, far) = UnixStream::pair().unwrap();
    let agent = match uid {
        Some((uid, gid)) => {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            let bin_dir = dir.join("bin");
            std::fs::create_dir(&bin_dir).unwrap();
            std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let bin = bin_dir.join("castellan-agent");
            std::fs::copy(AGENT, &bin).expect("copy agent for the exec uid");
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            spawn_agent_as(far, None, Some((uid, gid, &bin)))
        }
        None => spawn_agent(far, None),
    };
    let begin = proto::PutBegin {
        path: target.to_str().unwrap().into(),
        mode: 0o644,
        len: 64,
    };
    let mut node = &near;
    proto::write_frame(&mut node, 1, proto::PUT_BEGIN, &begin.encode().unwrap()).unwrap();
    if !data.is_empty() {
        let mut chunk = proto::Enc::new();
        chunk.bytes(data, 64).unwrap();
        proto::write_frame(&mut node, 1, proto::PUT_DATA, &chunk.finish()).unwrap();
    }
    let temp = wait_temp(dir, Duration::from_secs(10));
    (agent, near, target, temp)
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
fn a_stop_ends_a_live_exec_for_a_slow_reader_and_sends_its_frame() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("slow-reader");
    let (near, far) = UnixStream::pair().unwrap();
    // A 16 KiB send buffer (32 KiB as the kernel reports it): the firehose fills it at once and
    // the agent blocks in a reply write. The node reads at 64 KiB/s (`Slow`), so the buffer plus
    // the 8 KiB chunk in hand (about 40 KiB) drains well inside the stop's 3 s write cap, while a
    // full pump pass of 512 KiB would take 8 s, past the 4 s bound.
    shrink_send_buffer(&far);
    let mut agent = spawn_agent(far, None);
    let req = ExecReq {
        argv: sh("while :; do head -c 8192 /dev/zero; sleep 0.01; done"),
        deadline_ms: 300_000,
        ..Default::default()
    };
    let (first_tx, first_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<Result<ExecExit, String>>();
    let mut node = &near;
    proto::write_frame(&mut node, 1, proto::EXEC, &req.encode().unwrap()).unwrap();
    let _exec = thread::spawn(move || {
        let _ = done_tx.send(slow_exec(near, first_tx));
    });
    first_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the slow node saw no output");
    // Let the socket fill behind the slow reader: the stop must land while the agent is blocked
    // in a reply write, not before the first chunk is out (or the check between chunks would end
    // the exec and the per-chunk check would never run).
    thread::sleep(Duration::from_millis(500));
    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    let exit = done_rx
        .recv_timeout(GRACE)
        .expect("the slow node never received the exec's final frame")
        .expect("the slow node's exec failed");
    assert_eq!(
        exit.signal,
        Some(libc::SIGKILL),
        "the stop did not end the exec: {exit:?}"
    );
    assert!(!exit.timed_out, "a stop is not a deadline timeout");
    let elapsed = stopped.elapsed();
    assert!(
        elapsed < GRACE,
        "the slow node's frame took {elapsed:?} after the stop"
    );
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("the agent did not exit inside the grace after a stop");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stop_exits_at_four_seconds_when_the_main_thread_cannot_progress() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("four-seconds");
    let leader_file = dir.join("leader.pid");
    let script = format!(
        "echo $$ > {}; while :; do head -c 65536 /dev/zero; sleep 0.01; done",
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
    // The node never reads: the main thread blocks in a reply write whose limit is the exec's own
    // (300 s), not the stop's.
    let mut node = &near;
    proto::write_frame(&mut node, 1, proto::EXEC, &req.encode().unwrap()).unwrap();
    let leader_pid = wait_pidfile(&leader_file, Duration::from_secs(10));
    let _leader_kill = Kill::new(leader_pid);
    thread::sleep(Duration::from_millis(500));
    // The signal goes to the watchdog thread, not the main one: the main thread is blocked in a
    // write that is never interrupted and cannot make progress at all. Only the watchdog's 4 s
    // clause can end the process, and the child outlives it until the guard below kills it.
    let tid = watchdog_tid(agent.pid);
    let stopped = Instant::now();
    let rc = unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            libc::c_long::from(agent.pid),
            libc::c_long::from(tid),
            libc::c_long::from(libc::SIGTERM),
        )
    };
    assert_eq!(rc, 0, "tgkill to the watchdog thread failed");
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("the agent did not exit inside the grace on a stop");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    let elapsed = stopped.elapsed();
    assert!(
        elapsed >= FOUR_SECONDS - Duration::from_millis(500),
        "the agent exited at {elapsed:?}: the 4 s clause did not end it"
    );
    assert!(
        elapsed < FOUR_SECONDS + Duration::from_millis(800),
        "the agent took {elapsed:?}: the 4 s clause was late"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The agent's watchdog thread: the one thread beside the main one while an exec runs.
fn watchdog_tid(pid: i32) -> i32 {
    let mut tids = Vec::new();
    let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return 0;
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(tid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        if tid != pid {
            tids.push(tid);
        }
    }
    assert_eq!(
        tids.len(),
        1,
        "expected one watchdog thread beside the main one: {tids:?}"
    );
    tids[0]
}

fn stop_during_put(dir: &Path, uid: Option<(u32, u32)>) {
    // PUT_BEGIN and one PUT_DATA, no PUT_END: the put is in progress, its temporary file is on
    // disk, and the agent waits for the rest of the byte stream.
    let (mut agent, _near, target, temp) = start_put_as(dir, true, uid);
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
    let left = temp_files(dir);
    assert!(
        left.is_empty(),
        "a stop during a put left temporary files: {left:?}"
    );
}

fn run_stop_uid_helper(mode: &str) {
    let exe = std::env::current_exe().expect("current test exe");
    let mut command = Command::new("sudo");
    command
        .arg("-n")
        .arg("/usr/bin/env")
        .arg(format!("CASTELLAN_STOP_UID_HELPER={mode}"))
        .arg(exe.to_str().expect("test exe path is UTF-8"))
        .arg("--exact")
        .arg("stop_uid_helper")
        .arg("--nocapture");
    let mut child = command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sudo stop uid helper");
    let status = wait_exit(&mut child, Duration::from_secs(30))
        .expect("the uid stop helper did not finish inside 30 s");
    let mut err = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut err);
    }
    assert!(
        status.success(),
        "uid stop helper {mode} failed: {status:?}: {err}"
    );
}

#[test]
fn stop_uid_helper() {
    let Ok(mode) = std::env::var("CASTELLAN_STOP_UID_HELPER") else {
        return;
    };
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    match mode.as_str() {
        "put" => {
            let dir = tmpdir("put-uid");
            stop_during_put(&dir, Some((EXEC_UID, EXEC_GID)));
            let _ = std::fs::remove_dir_all(&dir);
        }
        "parked" => {
            let dir = tmpdir("parked-uid");
            stop_parked_in_request_read(&dir, Some((EXEC_UID, EXEC_GID)));
            let _ = std::fs::remove_dir_all(&dir);
        }
        "owner" => stop_put_owner_check(),
        "gap" => {
            let dir = tmpdir("gap-uid");
            stop_before_put_end(&dir, Some((EXEC_UID, EXEC_GID)));
            let _ = std::fs::remove_dir_all(&dir);
        }
        other => panic!("unknown stop uid helper mode {other}"),
    }
}

#[test]
fn a_stop_during_a_put_removes_the_temporary_file() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("put");
    stop_during_put(&dir, None);
    let _ = std::fs::remove_dir_all(&dir);
    run_stop_uid_helper("put");
}

#[test]
fn a_stop_before_put_end_aborts_the_put() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("gap");
    stop_before_put_end(&dir, None);
    let _ = std::fs::remove_dir_all(&dir);
    run_stop_uid_helper("gap");
}

fn agent_state(pid: i32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|state| state.chars().next())
}

fn wait_agent_state(pid: i32, state: char, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if agent_state(pid) == Some(state) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "agent pid {pid} did not enter the {what} state"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn stop_before_put_end(dir: &Path, uid: Option<(u32, u32)>) {
    let (mut agent, mut near, target, temp) = start_put_data(dir, uid, &[b'x'; 64]);
    // The temp file at its full declared size proves the agent has forwarded every PUT_DATA
    // frame and is parked in its request read.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let len = std::fs::metadata(&temp).map(|m| m.len()).unwrap_or(0);
        if len == 64 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the temp file never received all 64 bytes"
        );
        thread::sleep(Duration::from_millis(10));
    }
    // Force the order: wait until the agent is sleeping in its request read, then freeze it,
    // queue SIGTERM on the main thread and the whole PUT_END frame, and only then resume it.
    // The main thread's tid equals the pid; the handler runs on it before any of its user code,
    // so the stop flag is set before the PUT_END read and the post-loop recheck is what decides
    // between abort and commit.
    wait_agent_state(agent.pid, 'S', "sleeping");
    unsafe {
        libc::kill(agent.pid, libc::SIGSTOP);
    }
    wait_agent_state(agent.pid, 'T', "stopped");
    let rc = unsafe { libc::tgkill(agent.pid, agent.pid, libc::SIGTERM) };
    assert_eq!(
        rc,
        0,
        "tgkill SIGTERM to the main thread: {}",
        io::Error::last_os_error()
    );
    proto::write_frame(&mut near, 1, proto::PUT_END, &[]).expect("send PUT_END after SIGTERM");
    unsafe {
        libc::kill(agent.pid, libc::SIGCONT);
    }
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("an agent in the middle of a put did not exit inside the grace");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    assert!(
        !target.exists(),
        "a stop before PUT_END let the put commit the final file"
    );
    assert!(
        !temp.exists(),
        "a stop before PUT_END left the temp file: {}",
        temp.display()
    );
    let left = temp_files(dir);
    assert!(
        left.is_empty(),
        "a stop before PUT_END left temporary files: {left:?}"
    );
}

fn stop_put_owner_check() {
    let dir = tmpdir("put-uid-owner");
    let (mut agent, _near, target, temp) = start_put_as(&dir, true, Some((EXEC_UID, EXEC_GID)));
    let meta = std::fs::metadata(&temp).expect("stat the temp file");
    assert_eq!(
        meta.uid(),
        EXEC_UID,
        "the temp file must be owned by the exec uid"
    );
    assert_eq!(
        meta.gid(),
        EXEC_GID,
        "the temp file must be owned by the exec gid"
    );
    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("an agent in the middle of a put did not exit inside the grace");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    assert!(
        stopped.elapsed() < GRACE,
        "the agent took {:?} to exit after the stop during a put",
        stopped.elapsed()
    );
    assert!(!target.exists(), "an aborted put left the final file");
    assert!(!temp.exists(), "an aborted put left its temp file");
    let left = temp_files(&dir);
    assert!(
        left.is_empty(),
        "a stop during a put left temporary files: {left:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stop_during_a_put_under_exec_uid_leaves_no_temp_and_owner_is_exec_uid() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    run_stop_uid_helper("owner");
}

fn stop_parked_in_request_read(dir: &Path, uid: Option<(u32, u32)>) {
    // PUT_BEGIN and nothing more: the put is live and the agent is parked in its request read, so
    // the watchdog is waiting for the put rather than exiting on its own.
    let (mut agent, _near, target, temp) = start_put_as(dir, false, uid);
    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("an agent parked in a request read did not exit inside the grace");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    let elapsed = stopped.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "the parked agent took {elapsed:?}: the request read must wake on the stop, not the 4 s \
         watchdog"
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
}

#[test]
fn a_stop_ends_an_agent_parked_in_a_request_read() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("parked");
    stop_parked_in_request_read(&dir, None);
    let _ = std::fs::remove_dir_all(&dir);
    run_stop_uid_helper("parked");
}

#[test]
fn a_queued_request_after_a_stop_is_refused() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("refuse");
    let leader_file = dir.join("leader.pid");
    let script = format!("echo $$ > {}; exec sleep 300", leader_file.display());
    let (near, far) = UnixStream::pair().unwrap();
    // Bound every read on the node: a broken watchdog fails the test instead of hanging it.
    near.set_read_timeout(Some(GRACE)).unwrap();
    let mut agent = spawn_agent(far, None);
    let mut node = &near;
    let exec = ExecReq {
        argv: sh(&script),
        deadline_ms: 300_000,
        ..Default::default()
    };
    proto::write_frame(&mut node, 1, proto::EXEC, &exec.encode().unwrap()).unwrap();
    let leader_pid = wait_pidfile(&leader_file, Duration::from_secs(10));
    let mut leader_kill = Kill::new(leader_pid);
    // A second request while the exec runs: the agent is inside the exec, so the frame waits in
    // the socket and `serve` reads it only after the stop has ended the exec.
    let get = proto::GetReq {
        path: "/nonexistent-castellan-stop-probe".into(),
    };
    proto::write_frame(&mut node, 2, proto::GET, &get.encode().unwrap()).unwrap();
    let stopped = Instant::now();
    unsafe {
        libc::kill(agent.pid, libc::SIGTERM);
    }
    // The exec's final frame, then the refusal of the queued request, then the close.
    let mut exit = None;
    let (id, msg) = loop {
        let frame = proto::read_frame(&mut node, proto::MAX_FRAME).expect("a frame after a stop");
        match frame.kind {
            proto::EXEC_CHUNK => {}
            proto::EXEC_EXIT => exit = Some(ExecExit::decode(&frame.payload).unwrap()),
            proto::ERROR => break (frame.id, ErrorMsg::decode(&frame.payload).unwrap()),
            other => panic!("unexpected frame kind {other}"),
        }
    };
    let exit = exit.expect("the exec's final frame never arrived");
    assert_eq!(
        exit.signal,
        Some(libc::SIGKILL),
        "the stop did not end the exec: {exit:?}"
    );
    assert_eq!(id, 2, "the refusal is not for the queued request");
    assert_eq!(msg.code, proto::code::IO, "unexpected refusal: {msg:?}");
    assert!(
        msg.message.contains("agent is stopping"),
        "unexpected refusal message: {msg:?}"
    );
    assert!(
        proto::read_frame(&mut node, proto::MAX_FRAME).is_err(),
        "the connection stayed open after the refusal"
    );
    let status = wait_exit(&mut agent.child, GRACE)
        .expect("the agent did not exit inside the grace after a stop");
    assert_eq!(status.code(), Some(0), "the agent exited with {status:?}");
    let elapsed = stopped.elapsed();
    assert!(
        elapsed < GRACE,
        "the refusal took {elapsed:?} after the stop; the watchdog is not the exiter"
    );
    assert_gone(leader_pid);
    leader_kill.disarm();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The node's stop free function (ADR 0017): it opens its own connection to the stop port,
/// performs Firecracker's `CONNECT <port>\n` handshake, sends one bounded STOP frame, and reads
/// the OK. Tested over a Unix listener standing in for Firecracker's hybrid-vsock socket.
#[test]
fn the_stop_function_opens_its_own_connection_and_sends_stop() {
    let dir = tmpdir("stop-port");
    let path = dir.join("vsock-iso-1.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let stop_port = proto::STOP_PORT;
    let server = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = conn.read(&mut byte).unwrap();
            assert_eq!(n, 1);
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        assert_eq!(
            String::from_utf8(line).unwrap(),
            format!("CONNECT {stop_port}\n")
        );
        conn.write_all(b"OK 1073741824\n").unwrap();
        let frame = proto::read_frame(&mut conn, proto::MAX_FRAME).unwrap();
        assert_eq!(frame.kind, proto::STOP);
        assert!(frame.payload.is_empty(), "STOP carries no payload");
        let mut enc = proto::Enc::new();
        enc.u64(0);
        proto::write_frame(&mut conn, frame.id, proto::OK, &enc.finish()).unwrap();
    });
    let limits = Limits::default();
    castellan_guest::client::stop(&path, stop_port, &limits).unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
