//! Bounded child I/O: one process group, one deadline, capped streams, kill then reap.
//!
//! Ported lessons from the predecessor gateway's `src/exec.rs` (bounded output, process-group
//! identity anchored until the kill, concurrent draining of both pipes, never assume a killed
//! child is reaped). The SSH/mux half of that file is deliberately absent: this is child I/O only.

use std::io::{self, Read};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub use crate::proto::Out;

/// How long a kill may take to become a reap before the exec is called uncertain.
const KILL_GRACE: Duration = Duration::from_secs(2);
/// Polling interval while the child runs; also the chunk-forwarding granularity.
const POLL: Duration = Duration::from_millis(20);
/// Read size from one pipe.
const READ_BUF: usize = 8192;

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
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout_total: u64,
    pub stderr_total: u64,
}

type Pumped = JoinHandle<io::Result<(u64, bool)>>;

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
    let pid = child
        .id()
        .try_into()
        .map_err(|_| io::Error::other("child pid out of range"))?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no stdout pipe"))?;
    let err = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("no stderr pipe"))?;
    let mut group = Group { child, pid };
    let (tx, rx) = sync_channel::<(Out, Vec<u8>)>(16);
    let ho = pump(out, Out::Stdout, spec.stdout_cap, tx.clone());
    let he = pump(err, Out::Stderr, spec.stderr_cap, tx);

    let deadline = Instant::now() + spec.deadline;
    let mut timed_out = false;
    loop {
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        match rx.recv_timeout(POLL) {
            Ok((which, data)) => {
                if let Err(e) = sink(which, &data) {
                    group.kill();
                    let _ = group.reap(KILL_GRACE);
                    return Err(e);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            // Both pipes closed: every writer in the group is gone.
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if group.exited()? {
            break;
        }
    }

    // Signal before reaping: the unreaped leader still anchors the process-group id, and a
    // grandchild holding a pipe is what would otherwise leave the drain below waiting forever.
    group.kill();
    let status = group.reap(KILL_GRACE)?;

    // Data already in the pipes survives the writers: drain it, bounded, before reporting.
    let drain_deadline = Instant::now() + KILL_GRACE;
    loop {
        match rx.recv_timeout(POLL) {
            Ok((which, data)) => sink(which, &data)?,
            Err(RecvTimeoutError::Timeout) => {
                if Instant::now() >= drain_deadline {
                    return Err(io::Error::other("output drain uncertain"));
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let (stdout_total, stdout_truncated) = join(ho)?;
    let (stderr_total, stderr_truncated) = join(he)?;

    Ok(Outcome {
        code: status.code(),
        signal: status.signal(),
        timed_out,
        stdout_truncated,
        stderr_truncated,
        stdout_total,
        stderr_total,
    })
}

fn join(h: Pumped) -> io::Result<(u64, bool)> {
    h.join()
        .map_err(|_| io::Error::other("output reader panicked"))?
}

/// Read one pipe until EOF, forwarding at most `cap` bytes and counting everything.
fn pump(
    mut pipe: impl Read + Send + 'static,
    which: Out,
    cap: usize,
    tx: SyncSender<(Out, Vec<u8>)>,
) -> Pumped {
    thread::spawn(move || {
        let mut buf = [0u8; READ_BUF];
        let (mut total, mut sent) = (0u64, 0usize);
        loop {
            let n = pipe.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            let keep = cap.saturating_sub(sent).min(n);
            if keep > 0 {
                sent += keep;
                // A dead receiver is not an error: keep draining so the child is never
                // blocked forever on a full pipe.
                let _ = tx.send((which, buf[..keep].to_vec()));
            }
        }
        Ok((total, total > cap as u64))
    })
}

/// Child plus its process-group id. The group id is disarmed before any reap, so a reused
/// numeric id is never signalled.
struct Group {
    child: Child,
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

    /// SIGKILL the whole group. A group holding only an exited zombie returns EPERM on macOS
    /// and ESRCH once every member is gone; both are expected and ignored.
    fn kill(&mut self) {
        if self.pid > 0 {
            unsafe {
                libc::kill(-self.pid, libc::SIGKILL);
            }
        }
    }

    /// Wait for the exit to be observable, then reap.
    fn reap(&mut self, grace: Duration) -> io::Result<std::process::ExitStatus> {
        if self.pid == 0 {
            return Err(io::Error::other("child already reaped"));
        }
        let deadline = Instant::now() + grace;
        loop {
            if self.exited()? {
                break;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other("child not reaped"));
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.pid = 0;
        self.child.wait()
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.kill();
        let _ = self.reap(Duration::from_millis(500));
    }
}
