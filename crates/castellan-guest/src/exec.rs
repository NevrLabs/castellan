//! Bounded child I/O: one process group, one deadline, capped streams, kill then reap.
//!
//! Ported lessons from the predecessor gateway's `src/exec.rs` (bounded output, process-group
//! identity anchored until the kill, concurrent draining of both pipes, never assume a killed
//! child is reaped). The SSH/mux half of that file is deliberately absent: this is child I/O only.
//!
//! Both pipes are read with `poll` on the calling thread, so an exec owns no reader threads that
//! a descendant could pin. With a [`CgroupBase`] every exec gets a cgroup v2 of its own and ends
//! with `cgroup.kill`, which no double fork or `setsid` escapes (O6, ADR 0015). Without one, a
//! descendant that calls `setsid` leaves the process group and Linux gets a bounded `/proc`
//! sweep; everywhere the drain is time-bounded and both pipe descriptors are closed before `run`
//! returns.

use std::ffi::CString;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub use crate::proto::Out;

use crate::stop;

/// How long a kill may take to become a reap before the exec is called uncertain.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// How long the drain may run after the kill before output is declared uncertain.
const DRAIN_GRACE: Duration = Duration::from_secs(1);
/// How long a killed cgroup may take to become empty and removable before containment is
/// called uncertain. A process forked while the kill was running, or moved in afterwards, can
/// still be listed; a zombie is not, because `cgroup.procs` lists live processes only.
const CGROUP_GRACE: Duration = Duration::from_secs(2);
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
    /// What contained the exec's descendants at the end of it.
    pub containment: Containment,
}

/// How the exec's descendants were contained. The node is told nothing: this is for the agent's
/// own log, so a configured cgroup that did not work is never mistaken for a working one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Containment {
    /// `cgroup.kill` was written and the cgroup was removed empty.
    Cgroup,
    /// No cgroup was configured: the process group and, on Linux, the `/proc` sweep.
    Sweep,
    /// A cgroup was configured but could not be killed, emptied or removed in time, so something
    /// may have survived the exec. The sweep ran as well only when the kill write itself failed.
    Uncertain,
}

/// The cgroup v2 directory under which every exec gets a cgroup of its own (O6, ADR 0015).
///
/// No controller is enabled on the per-exec cgroups: only `cgroup.kill` is used, so the agent's
/// own process may stay where it is and the base itself holds no processes. Enabling controllers
/// later would need the agent to live in a leaf cgroup of its own (the v2 "no internal process"
/// rule). One agent per base: the startup sweep kills every `exec-*` cgroup under the base,
/// whoever started it.
#[derive(Debug, Clone)]
pub struct CgroupBase {
    root: PathBuf,
}

impl CgroupBase {
    /// Open the base, creating it if missing. Only a cgroup v2 directory has `cgroup.kill`;
    /// anything else is refused, so a misconfigured image never reports containment it lacks.
    /// The root must be absolute: the child would open a relative one from the request's
    /// working directory, move nothing, and be reported clean.
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Self> {
        let root = root.into();
        if !root.is_absolute() {
            return Err(io::Error::other(format!(
                "{} is not an absolute path",
                root.display()
            )));
        }
        std::fs::create_dir_all(&root)?;
        if !root.join("cgroup.kill").try_exists()? {
            return Err(io::Error::other(format!(
                "{} is not a cgroup v2 directory",
                root.display()
            )));
        }
        // Prove that a cgroup can be created here, so an unwritable base is refused now rather
        // than by every exec, and that it can be listed, or the startup sweep could not see what
        // a previous agent left (a directory with mode 0300 allows the first and not the second).
        let probe = new_dir(&root)?;
        std::fs::remove_dir(&probe.dir)?;
        std::fs::read_dir(&root)?;
        Ok(CgroupBase { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Kill and remove every `exec-*` cgroup under the base. Returns the ones still there
    /// after [`CGROUP_GRACE`]: something survived a SIGKILL, or the directory did not go. A base
    /// that cannot be listed is an error, never "nothing stale".
    pub fn sweep_stale(&self) -> io::Result<Vec<PathBuf>> {
        let mut left = Vec::new();
        for entry in std::fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            let is_exec = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("exec-"));
            if !is_exec {
                continue;
            }
            // `drain_and_remove` kills what is still inside, then waits for it to be reaped.
            let kept = ExecCgroup { dir: path.clone() }.drain_and_remove(CGROUP_GRACE);
            if kept == Containment::Uncertain {
                left.push(path);
            }
        }
        Ok(left)
    }

    /// A new cgroup for one exec.
    fn exec_dir(&self) -> io::Result<ExecCgroup> {
        new_dir(&self.root)
    }
}

/// A new cgroup under `base`. The name carries the agent's pid and a counter, so a name is never
/// reused within one agent and a leftover of an earlier run is skipped, not reused.
fn new_dir(base: &Path) -> io::Result<ExecCgroup> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    loop {
        let dir = base.join(format!(
            "exec-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(ExecCgroup { dir }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// One exec's cgroup. Killed and removed on every exit path; a populated one cannot be removed,
/// so a survivor is left behind for the next agent's [`CgroupBase::sweep_stale`], never called
/// clean.
struct ExecCgroup {
    dir: PathBuf,
}

impl ExecCgroup {
    /// SIGKILL the cgroup tree: the kernel kills the cgroup and every cgroup under it, so one
    /// write also covers what the command made below its own. Membership does not depend on
    /// any parent being alive, which is what a double fork or `setsid` exploits against the
    /// `/proc` sweep.
    fn kill(&self) -> io::Result<()> {
        std::fs::write(self.dir.join("cgroup.kill"), b"1")
    }

    /// `<dir>/cgroup.procs`, built before the fork: the child writes its own pid into it.
    fn procs(&self) -> io::Result<CString> {
        CString::new(self.dir.join("cgroup.procs").as_os_str().as_bytes())
            .map_err(|_| io::Error::other("cgroup path contains NUL"))
    }

    /// Remove the cgroup and any cgroup made under it, deepest first. The plain removal is
    /// tried first because it needs no descriptor: the walk holds one per level, and its time
    /// grows with the tree (ponytail: not bounded here; a hostile tree makes one call slow, and
    /// the caller's deadline still ends the wait as `Uncertain`). The kernel's interface files
    /// are not directories and are not touched.
    fn remove_tree(dir: &Path) -> io::Result<()> {
        if std::fs::remove_dir(dir).is_ok() {
            return Ok(());
        }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                Self::remove_tree(&entry.path())?;
            }
        }
        std::fs::remove_dir(dir)
    }

    /// Wait for the cgroup to be empty and remove it. The removal is the proof: the kernel
    /// removes a cgroup only when it has no children and no live processes, so a process
    /// forked while a kill was running, moved in afterwards, or left in a nested cgroup makes
    /// the removal fail and the wait continue. A cgroup that is gone before this ran is not
    /// clean either: something else removed it, and that is reported, never assumed away.
    fn drain_and_remove(self, budget: Duration) -> Containment {
        let deadline = Instant::now() + budget;
        loop {
            match std::fs::read_to_string(self.dir.join("cgroup.procs")) {
                Err(_) => return Containment::Uncertain,
                Ok(procs) if !procs.trim().is_empty() => {}
                Ok(_) => {
                    if Self::remove_tree(&self.dir).is_ok() {
                        return Containment::Cgroup;
                    }
                }
            }
            if Instant::now() >= deadline {
                return Containment::Uncertain;
            }
            let _ = self.kill();
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ExecCgroup {
    fn drop(&mut self) {
        // Kill first: an error after the spawn must not leave a `setsid` process alive in here.
        let _ = self.kill();
        // Best effort. What cannot be removed is named here, and the next agent's sweep gets it.
        if let Err(e) = Self::remove_tree(&self.dir) {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "castellan-guest: exec cgroup not removed: {}: {e}",
                    self.dir.display()
                );
            }
        }
    }
}

/// Run one child with no cgroup: the process group and the `/proc` sweep are the containment.
pub fn run<F>(spec: &Spec, sink: F) -> io::Result<Outcome>
where
    F: FnMut(Out, &[u8]) -> io::Result<()>,
{
    run_in(spec, None, sink)
}

/// Run one child. With a base, the child joins a cgroup of its own before anything it runs can
/// fork, and the cgroup is killed at the end of the exec, whatever ended it. `sink` receives each
/// capped chunk as it arrives; if it fails, the group is killed and the error is returned (the
/// caller's peer is gone).
pub fn run_in<F>(spec: &Spec, cgroup: Option<&CgroupBase>, mut sink: F) -> io::Result<Outcome>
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
    // Created before the fork and removed on every exit path, including a failed spawn.
    let exec_cgroup = match cgroup {
        Some(base) => Some(base.exec_dir()?),
        None => None,
    };
    if let Some(cg) = &exec_cgroup {
        let procs = cg.procs()?;
        // The child joins the exec cgroup itself, before `exec`. No untrusted code runs between
        // the move and `exec`, so every descendant inherits the cgroup. `cgroup.procs` takes a
        // numeric pid only (`self` is EINVAL). Only `open`, `getpid`, `write` and `close` after
        // the fork, with a stack buffer and nothing allocated: async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let mut buf = [0u8; 12];
                let mut end = buf.len();
                let mut pid = libc::getpid() as u32;
                loop {
                    end -= 1;
                    buf[end] = b'0' + (pid % 10) as u8;
                    pid /= 10;
                    if pid == 0 {
                        break;
                    }
                }
                let (ptr, len) = (buf[end..].as_ptr(), buf.len() - end);
                let rc = libc::write(fd, ptr.cast::<libc::c_void>(), len);
                let err = io::Error::last_os_error();
                libc::close(fd);
                if rc < 0 {
                    return Err(err);
                }
                Ok(())
            });
        }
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

    // Whatever happened, kill and reap before returning. With a cgroup, `cgroup.kill` goes first:
    // membership does not depend on any parent being alive, so a double fork or `setsid` cannot
    // escape it. Without one, the unreaped leader still anchors both its process-group id and its
    // tree, so the sweep and the group signal both come before `wait`.
    let mut containment = Containment::Sweep;
    match &exec_cgroup {
        Some(cg) => match cg.kill() {
            Ok(()) => containment = Containment::Cgroup,
            Err(_) => group.sweep_descendants(),
        },
        None => group.sweep_descendants(),
    }
    group.kill();
    let status = group.reap(KILL_GRACE);
    // Before the `?`s, so a failed drive still cleans up and the outcome is still logged. Only
    // an empty cgroup can be removed, so a survivor is never called clean.
    if let Some(cg) = exec_cgroup {
        let dir = cg.dir.display().to_string();
        containment = cg.drain_and_remove(CGROUP_GRACE);
        if containment == Containment::Uncertain {
            eprintln!("castellan-guest: exec cgroup not removed: {dir}");
        }
    }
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
        containment,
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
        // A stop ends the exec the way the deadline does, so its frame still goes out
        // (ADR 0016, decision 1). Checked between chunks: the poll below wakes at least every
        // `POLL` and a stop signal interrupts it.
        if stop::stopped() {
            return Ok(false);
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
                        // A stop ends the exec after the chunk in hand, even mid-firehose: the
                        // sink can block on a slow node, so a pass over `READ_BUDGET` chunks must
                        // not delay the stop past the grace (ADR 0016, decision 1).
                        if stop::stopped() {
                            return Ok(());
                        }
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
/// A cgroup per exec is the real containment; without a base there is none, so on Linux the
/// leader's whole tree is taken from one reading of `/proc` and killed **before** the leader
/// dies. Killing while still walking would lose the lower levels: once a parent dies its
/// children reparent and can no longer be attributed. The repeats catch what the leader started
/// meanwhile. A descendant whose parent has already exited, or that is forked while the sweep
/// runs, still escapes the kill; the bounded drain and the dropped pipe descriptors keep that
/// escape from leaking anything in the agent.
#[cfg(target_os = "linux")]
fn sweep_descendants(root: i32) {
    use std::collections::{HashMap, HashSet};

    let mut killed = HashSet::new();
    for _ in 0..4 {
        let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
        let Ok(ppids) = proc_ppids() else {
            break;
        };
        for (pid, ppid) in ppids {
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
pub(crate) fn proc_ppids() -> io::Result<Vec<(i32, i32)>> {
    let mut v = Vec::new();
    let dir = std::fs::read_dir("/proc")?;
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
    Ok(v)
}

/// Reap a child that could not be waited for inside the grace in the background, so it can never
/// become a zombie; the exec still reports the failure.
pub fn reap_in_background(mut child: Child) {
    std::thread::spawn(move || {
        let _ = child.wait();
    });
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
                if let Some(child) = self.child.take() {
                    self.pid = 0;
                    reap_in_background(child);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_directory_is_not_a_cgroup_base() {
        let dir = std::env::temp_dir().join(format!("castellan-notcgroup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            CgroupBase::open(&dir).is_err(),
            "a directory without cgroup.kill was accepted as a cgroup base"
        );
        let _ = std::fs::remove_dir(&dir);
    }
}
