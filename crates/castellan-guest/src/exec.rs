//! Bounded child I/O: one process group, one deadline, capped streams, kill then reap.
//!
//! Ported lessons from the predecessor gateway's `src/exec.rs` (bounded output, process-group
//! identity anchored until the kill, concurrent draining of both pipes, never assume a killed
//! child is reaped). The SSH/mux half of that file is deliberately absent: this is child I/O only.
//!
//! Both pipes are read with `poll` on the calling thread, so an exec owns no reader threads that
//! a descendant could pin. A descendant that calls `setsid` leaves the process group; Linux gets a
//! bounded `/proc` sweep before the group kill, and everywhere the drain is time-bounded and both
//! pipe descriptors are closed before `run` returns.

use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

pub use crate::proto::Out;

/// How long a kill may take to become a reap before the exec is called uncertain.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// How long the drain may run after the kill before output is declared uncertain.
const DRAIN_GRACE: Duration = Duration::from_secs(1);
/// Polling interval while the child runs; also the chunk-forwarding granularity.
const POLL: Duration = Duration::from_millis(20);
/// Read size from one pipe.
const READ_BUF: usize = 8192;
/// Reads per pipe per wakeup, so a firehose cannot starve the deadline check.
const READ_BUDGET: usize = 64;

/// One exec request, already clamped to the guest's policy.
#[derive(Debug, Clone)]
pub struct Spec {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<String>,
    pub deadline: Duration,
    pub stdout_cap: usize,
    pub stderr_cap: usize,
}

/// What the child did.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    /// Both pipes were not drained to EOF inside [`DRAIN_GRACE`]: output may be short.
    pub drain_uncertain: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total: u64,
    pub stderr_total: u64,
}

/// Run one child. `sink` receives each capped chunk as it arrives; if it fails, the group is
/// killed and the error is returned (the caller's peer is gone).
pub fn run<F>(spec: &Spec, mut sink: F) -> io::Result<Outcome>
where
    F: FnMut(Out, &[u8]) -> io::Result<()>,
{
    if spec.argv.is_empty() || spec.argv[0].is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty argv"));
    }
    let mut cmd = Command::new(&spec.argv[0]);
    cmd.args(&spec.argv[1..]);
    // A guest exec gets the environment it asked for, not whatever the agent inherited.
    cmd.env_clear();
    if !spec.env.iter().any(|(k, _)| k == "PATH") {
        cmd.env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    if let Some(dir) = &spec.cwd {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let pid = match i32::try_from(child.id()) {
        Ok(pid) => pid,
        Err(_) => {
            // Nothing has been built that could reap this child yet: do it here.
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("child pid out of range"));
        }
    };
    // The group exists before any fallible pipe setup, so every `?` below drops a `Group` that
    // kills and reaps the child instead of dropping a bare `Child` (which does neither).
    let mut group = Group {
        child: Some(child),
        pid,
    };
    let stdout = group
        .child
        .as_mut()
        .and_then(|c| c.stdout.take())
        .ok_or_else(|| io::Error::other("no stdout pipe"))?;
    let stderr = group
        .child
        .as_mut()
        .and_then(|c| c.stderr.take())
        .ok_or_else(|| io::Error::other("no stderr pipe"))?;

    let mut out = Pipe::new(stdout, Out::Stdout, spec.stdout_cap)?;
    let mut err = Pipe::new(stderr, Out::Stderr, spec.stderr_cap)?;

    let deadline = Instant::now() + spec.deadline;
    let driven = drive(&mut group, &mut out, &mut err, &mut sink, deadline);

    // Whatever happened, kill and reap before returning. The unreaped leader still anchors the
    // process-group id, so the group is signalled before `wait`.
    group.sweep_descendants();
    group.kill();
    let status = group.reap(KILL_GRACE);
    let timed_out = driven?;
    let status = status?;

    // Data already in the pipes survives the writers: drain it, bounded, before reporting.
    // A descendant that left the group can hold a write end open indefinitely; when the budget
    // runs out the pipes are closed anyway, so no descriptor outlives `run`.
    let mut drain_uncertain = false;
    let drain_deadline = Instant::now() + DRAIN_GRACE;
    while !(out.eof && err.eof) {
        let now = Instant::now();
        if now >= drain_deadline {
            drain_uncertain = true;
            break;
        }
        let wait = (drain_deadline - now).min(POLL);
        let (ro, re) = wait_ready([out.fd, err.fd], wait)?;
        if ro {
            out.pump(&mut sink)?;
        }
        if re {
            err.pump(&mut sink)?;
        }
    }
    let (stdout_total, stderr_total) = (out.total, err.total);
    let (stdout_truncated, stderr_truncated) =
        (out.total > out.cap as u64, err.total > err.cap as u64);
    drop(out);
    drop(err);

    Ok(Outcome {
        code: status.code(),
        signal: status.signal(),
        timed_out,
        drain_uncertain,
        stdout_truncated,
        stderr_truncated,
        stdout_total,
        stderr_total,
    })
}

/// The main loop: forward output until the deadline, the exit, or both pipes closing.
fn drive<P: Read + AsRawFd, Q: Read + AsRawFd>(
    group: &mut Group,
    out: &mut Pipe<P>,
    err: &mut Pipe<Q>,
    sink: &mut impl FnMut(Out, &[u8]) -> io::Result<()>,
    deadline: Instant,
) -> io::Result<bool> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Ok(true);
        }
        if out.eof && err.eof {
            return Ok(false);
        }
        let wait = (deadline - now).min(POLL);
        let (ro, re) = wait_ready([out.fd, err.fd], wait)?;
        if ro {
            out.pump(sink)?;
        }
        if re {
            err.pump(sink)?;
        }
        if group.exited()? {
            return Ok(false);
        }
    }
}

/// One read end, its forwarding state and its counters.
struct Pipe<P: Read> {
    io: P,
    fd: RawFd,
    which: Out,
    cap: usize,
    total: u64,
    sent: usize,
    eof: bool,
}

impl<P: Read + AsRawFd> Pipe<P> {
    fn new(io: P, which: Out, cap: usize) -> io::Result<Self> {
        let fd = io.as_raw_fd();
        set_nonblocking(fd)?;
        Ok(Pipe {
            io,
            fd,
            which,
            cap,
            total: 0,
            sent: 0,
            eof: false,
        })
    }

    /// Read what is ready, counting every byte and forwarding only the first `cap`.
    fn pump(&mut self, sink: &mut impl FnMut(Out, &[u8]) -> io::Result<()>) -> io::Result<()> {
        if self.eof {
            return Ok(());
        }
        let mut buf = [0u8; READ_BUF];
        for _ in 0..READ_BUDGET {
            match self.io.read(&mut buf) {
                Ok(0) => {
                    self.eof = true;
                    // A closed pipe reports POLLHUP on every poll. Stop polling it, or the loop
                    // wakes immediately for ever while the other pipe is still open.
                    self.fd = -1;
                    return Ok(());
                }
                Ok(n) => {
                    self.total += n as u64;
                    let keep = self.cap.saturating_sub(self.sent).min(n);
                    if keep > 0 {
                        self.sent += keep;
                        sink(self.which, &buf[..keep])?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Wait until either descriptor is readable (or hung up) or `timeout` elapses.
fn wait_ready(fds: [RawFd; 2], timeout: Duration) -> io::Result<(bool, bool)> {
    let mut p = [
        libc::pollfd {
            fd: fds[0],
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: fds[1],
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    let rc = unsafe { libc::poll(p.as_mut_ptr(), 2, ms) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok((false, false));
        }
        return Err(e);
    }
    Ok((p[0].revents != 0, p[1].revents != 0))
}

/// Best effort against a descendant that left the group (`setsid`, `setpgid`, `daemon(3)`).
///
/// A cgroup per exec is the real containment; A0 has none, so on Linux the leader's whole tree is
/// taken from one reading of `/proc` and killed **before** the leader dies. Killing while still
/// walking would lose the lower levels: once a parent dies its children reparent and can no longer
/// be attributed. The repeats catch what the leader started meanwhile. A descendant whose parent
/// has already exited, or that is forked while the sweep runs, still escapes the kill; the bounded
/// drain and the dropped pipe descriptors keep that escape from leaking anything in the agent.
#[cfg(target_os = "linux")]
fn sweep_descendants(root: i32) {
    use std::collections::{HashMap, HashSet};

    let mut killed = HashSet::new();
    for _ in 0..4 {
        let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
        for (pid, ppid) in proc_ppids() {
            children.entry(ppid).or_default().push(pid);
        }
        let mut tree = vec![root];
        let mut next = 0;
        while next < tree.len() {
            let found = children.remove(&tree[next]).unwrap_or_default();
            tree.extend(found);
            next += 1;
        }
        tree.retain(|&pid| pid != root && killed.insert(pid));
        if tree.is_empty() {
            break;
        }
        for pid in tree {
            // A session/group leader's own group first, then the pid itself.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn sweep_descendants(_root: i32) {}

#[cfg(target_os = "linux")]
fn proc_ppids() -> Vec<(i32, i32)> {
    let mut v = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return v;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
            continue;
        };
        // The process chose its own name: one that is not UTF-8 must not hide it from the sweep.
        let stat = String::from_utf8_lossy(&stat);
        // `pid (comm) state ppid ...`: comm can contain spaces and parentheses.
        if let Some((_, rest)) = stat.rsplit_once(')') {
            let mut fields = rest.split_whitespace();
            let _state = fields.next();
            if let Some(ppid) = fields.next().and_then(|s| s.parse::<i32>().ok()) {
                v.push((pid, ppid));
            }
        }
    }
    v
}

/// Child plus its process-group id. The group id is disarmed before any reap, so a reused
/// numeric id is never signalled.
struct Group {
    child: Option<Child>,
    pid: i32,
}

impl Group {
    /// Exit observed without reaping: `WNOWAIT` keeps the leader unreaped, so its numeric
    /// process-group id stays reserved until we have signalled it.
    fn exited(&mut self) -> io::Result<bool> {
        if self.pid == 0 {
            return Ok(true);
        }
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                self.pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { info.si_pid() } != 0)
    }

    fn sweep_descendants(&mut self) {
        if self.pid > 0 {
            sweep_descendants(self.pid);
        }
    }

    /// SIGKILL the whole group. A group holding only an exited zombie returns EPERM on macOS
    /// and ESRCH once every member is gone; both are expected and ignored.
    fn kill(&mut self) {
        if self.pid > 0 {
            unsafe {
                libc::kill(-self.pid, libc::SIGKILL);
            }
        }
    }

    /// Wait for the exit to be observable, then reap. A leader that is not reapable inside
    /// `grace` (for example uninterruptible sleep) is handed to a background reaper so it can
    /// never become a zombie; the exec still reports the failure.
    fn reap(&mut self, grace: Duration) -> io::Result<ExitStatus> {
        if self.pid == 0 {
            return Err(io::Error::other("child already reaped"));
        }
        let deadline = Instant::now() + grace;
        loop {
            if self.exited()? {
                break;
            }
            if Instant::now() >= deadline {
                if let Some(mut child) = self.child.take() {
                    self.pid = 0;
                    std::thread::spawn(move || {
                        let _ = child.wait();
                    });
                }
                return Err(io::Error::other(
                    "child not reapable; handed to a background reaper",
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.pid = 0;
        match self.child.take() {
            Some(mut child) => child.wait(),
            None => Err(io::Error::other("child already taken")),
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
        let _ = self.reap(Duration::from_millis(500));
    }
}
