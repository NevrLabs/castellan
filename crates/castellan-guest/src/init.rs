//! `castellan-init`: the minimal PID 1 for the guest image (ADR 0015, decision 3).
//!
//! It runs one child (`ARGV...`), becomes a child subreaper so every orphan among its descendants
//! reparents to it, reaps every child, forwards `SIGTERM`/`SIGINT` to the child, and on exit kills
//! whatever is left that has become its child. It exits with the child's status (`128 + signal`
//! when the child died from a signal).
//!
//! Signals use a self-pipe and `poll`, not `sigtimedwait`: a blocked signal mask is inherited
//! across `exec`, so a blocked `SIGTERM` would leave the child deaf to the forward, while handled
//! dispositions are reset on `exec`. One `poll` on the self-pipe also gives the 5 s kill deadline
//! without a timer, and the same loop reaps with `waitpid(-1, WNOHANG)`.
#![cfg(target_os = "linux")]

use std::ffi::OsString;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

/// How long the child has to exit after a forwarded `SIGTERM`/`SIGINT` before its group is
/// `SIGKILL`ed.
const TERM_GRACE: Duration = Duration::from_secs(5);
/// How long the final sweep keeps killing children that reparent to the init as their parent dies.
const SWEEP_GRACE: Duration = Duration::from_secs(5);
/// Sleep between passes of the final sweep.
const SWEEP_PAUSE: Duration = Duration::from_millis(20);

static SIGNAL_FD: AtomicI32 = AtomicI32::new(-1);
/// A shutdown signal whose wake-pipe write failed because the pipe was full; 0 means none.
static LATCHED_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Best-effort diagnostic: a closed console must never panic and skip the sync and reboot.
fn note(args: std::fmt::Arguments<'_>) {
    let mut err = io::stderr();
    let _ = err.write_fmt(args);
    let _ = err.write_all(b"\n");
}

macro_rules! note {
    ($($arg:tt)*) => {
        note(format_args!($($arg)*))
    };
}

extern "C" fn on_signal(sig: libc::c_int) {
    let errno = unsafe { *libc::__errno_location() };
    let fd = SIGNAL_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = sig as u8;
        let ptr = std::ptr::from_ref(&byte).cast::<libc::c_void>();
        let written = unsafe { libc::write(fd, ptr, 1) };
        if written != 1 && sig != libc::SIGCHLD {
            LATCHED_SIGNAL.store(sig, Ordering::SeqCst);
        }
    }
    unsafe {
        *libc::__errno_location() = errno;
    }
}

fn become_subreaper() -> io::Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unblock_signals() -> io::Result<()> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        if libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Make stderr non-blocking once: `note!` ignores write errors, so a blocked console fails with
/// `EAGAIN` instead of hanging the sync and reboot.
fn make_stderr_nonblocking() {
    unsafe {
        let flags = libc::fcntl(libc::STDERR_FILENO, libc::F_GETFL);
        if flags >= 0 {
            let flags = flags | libc::O_NONBLOCK;
            let _ = libc::fcntl(libc::STDERR_FILENO, libc::F_SETFL, flags);
        }
    }
}

fn install_handlers(fd: i32) -> io::Result<()> {
    SIGNAL_FD.store(fd, Ordering::SeqCst);
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGCHLD] {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
        action.sa_flags = 0;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(sig, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Run `ARGV...` as the only planned child, sweep what is left, then end: as PID 1 the machine
/// itself, otherwise with the child's status.
pub fn run(argv: &[OsString]) -> ! {
    let code = run_inner(argv);
    let my_pid = unsafe { libc::getpid() };
    sweep_children(my_pid);
    exit_init(code)
}

/// The single exit funnel. A PID 1 exit would panic the kernel (`panic=1 reboot=k` would reset
/// without syncing), so as PID 1 the init syncs and reboots the machine itself; off PID 1 it
/// exits with `code`.
fn exit_init(code: i32) -> ! {
    if unsafe { libc::getpid() } == 1 {
        note!("castellan-init: PID 1 exiting with code {code}; syncing and rebooting");
        unsafe {
            libc::sync();
            let rc = libc::reboot(libc::RB_AUTOBOOT);
            if rc != 0 {
                note!(
                    "castellan-init: reboot failed: {}",
                    io::Error::last_os_error()
                );
            }
        }
    }
    std::process::exit(code)
}

fn run_inner(argv: &[OsString]) -> i32 {
    make_stderr_nonblocking();
    if argv.is_empty() || argv[0].is_empty() {
        note!("castellan-init: usage: castellan-init ARGV...");
        return 2;
    }
    if let Err(e) = become_subreaper() {
        note!("castellan-init: cannot become a child subreaper: {e}");
        return 1;
    }
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        note!(
            "castellan-init: cannot create the signal pipe: {}",
            io::Error::last_os_error()
        );
        return 1;
    }
    let (wake_read, wake_write) = (fds[0], fds[1]);
    // Handlers first, then the unblock: a `SIGTERM` already pending at start-up must meet the
    // handler when it is delivered, not the default action.
    if let Err(e) = install_handlers(wake_write) {
        note!("castellan-init: cannot install signal handlers: {e}");
        return 1;
    }
    if let Err(e) = unblock_signals() {
        note!("castellan-init: cannot unblock SIGTERM/SIGINT/SIGCHLD: {e}");
        return 1;
    }
    let mut command = Command::new(&argv[0]);
    command.args(&argv[1..]).process_group(0);
    // The child is reaped through `waitpid(-1, WNOHANG)` with its orphans; the `Child` handle is
    // not used for waiting and is dropped at the end of this block.
    let child_pid = {
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(e) => {
                note!("castellan-init: cannot run {:?}: {e}", argv[0]);
                return 127;
            }
        };
        match i32::try_from(child.id()) {
            Ok(pid) => pid,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return 127;
            }
        }
    };
    let mut kill_deadline = None;
    let status = loop {
        if let Some(status) = reap_all(child_pid) {
            break status;
        }
        if kill_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            unsafe {
                if libc::getpgid(child_pid) != child_pid {
                    libc::kill(child_pid, libc::SIGKILL);
                }
                libc::kill(-child_pid, libc::SIGKILL);
            }
            kill_deadline = None;
        }
        let timeout =
            kill_deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
        if let Err(e) = poll_wakeup(wake_read, timeout) {
            note!("castellan-init: poll failed: {e}");
            return 1;
        }
        if let Err(e) = handle_wakeup(wake_read, child_pid, &mut kill_deadline) {
            note!("castellan-init: cannot read the signal pipe: {e}");
            return 1;
        }
    };
    exit_code(status)
}

/// Reap every exited child without blocking; remember the direct child's status.
fn reap_all(child_pid: i32) -> Option<i32> {
    let mut child_status = None;
    loop {
        let mut status = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if pid > 0 {
            if pid == child_pid {
                child_status = Some(status);
            }
            continue;
        }
        if pid == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break;
    }
    child_status
}

/// Wait for a signal byte, or for `timeout` to elapse when one is armed.
fn poll_wakeup(fd: i32, timeout: Option<Duration>) -> io::Result<()> {
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let ms = match timeout {
        Some(d) => d.as_millis().min(i32::MAX as u128) as i32,
        None => -1,
    };
    let rc = unsafe { libc::poll(&mut pollfd, 1, ms) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(e);
    }
    Ok(())
}

/// Forward a shutdown signal to the child and arm the 5 s kill deadline on the first one.
fn handle_signal(sig: i32, child_pid: i32, deadline: &mut Option<Instant>) {
    if sig == libc::SIGTERM || sig == libc::SIGINT {
        unsafe {
            libc::kill(child_pid, sig);
        }
        if deadline.is_none() {
            *deadline = Some(Instant::now() + TERM_GRACE);
        }
    }
}

/// Read every pending signal byte: forward `SIGTERM`/`SIGINT` to the child and arm the 5 s kill
/// deadline on the first one, then handle any shutdown signal latched by a full pipe.
fn handle_wakeup(fd: i32, child_pid: i32, deadline: &mut Option<Instant>) -> io::Result<()> {
    let mut buf = [0u8; 64];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
        if n > 0 {
            for &byte in &buf[..n as usize] {
                handle_signal(i32::from(byte), child_pid, deadline);
            }
            continue;
        }
        if n == 0 {
            break;
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => break,
            _ => return Err(e),
        }
    }
    let latched = LATCHED_SIGNAL.swap(0, Ordering::SeqCst);
    if latched != 0 {
        handle_signal(latched, child_pid, deadline);
    }
    Ok(())
}

/// Kill everything that is now a child of the init, repeating as grandchildren reparent to it,
/// bounded by [`SWEEP_GRACE`]. Never `kill(-1, ...)`: in every test but one the init is not
/// PID 1 (the exception runs inside a child PID namespace).
fn sweep_children(my_pid: i32) {
    let deadline = Instant::now() + SWEEP_GRACE;
    let mut unmounted_logged = false;
    let mut survivors = 0usize;
    // Set on every pass before it is read: true when the count could not be taken.
    let mut unknown;
    loop {
        let _ = reap_all(-1);
        let remaining = match children_remain() {
            Ok(remaining) => remaining,
            Err(e) => {
                note!("castellan-init: final sweep waitpid failed: {e}");
                unknown = true;
                break;
            }
        };
        if !remaining {
            return;
        }
        let ppids = match crate::exec::proc_ppids() {
            Ok(ppids) => ppids,
            Err(e) => {
                note!("castellan-init: final sweep cannot read /proc: {e}");
                unknown = true;
                break;
            }
        };
        let children: Vec<i32> = ppids
            .into_iter()
            .filter(|&(pid, ppid)| ppid == my_pid && pid != my_pid)
            .map(|(pid, _)| pid)
            .collect();
        if children.is_empty() {
            if !unmounted_logged {
                note!(
                    "castellan-init: final sweep sees children but /proc lists none: /proc is not mounted"
                );
                unmounted_logged = true;
            }
            unknown = true;
        } else {
            survivors = children.len();
            unknown = false;
        }
        for &pid in &children {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(SWEEP_PAUSE);
    }
    let _ = reap_all(-1);
    if let Ok(true) = children_remain() {
        if unknown {
            note!("castellan-init: final sweep left some children alive (count unknown)");
        } else {
            note!("castellan-init: final sweep left up to {survivors} children alive after 5 s");
        }
    }
}

/// Whether `waitpid(-1, WNOHANG)` reports that children still exist. `ECHILD` is the only proof
/// that nothing is left: an empty `/proc` listing can also mean `/proc` is not mounted.
fn children_remain() -> io::Result<bool> {
    let mut status = 0;
    loop {
        let waited = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
        if waited > 0 {
            continue;
        }
        if waited == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if e.raw_os_error() == Some(libc::ECHILD) {
            return Ok(false);
        }
        return Err(e);
    }
}

fn exit_code(status: i32) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}
