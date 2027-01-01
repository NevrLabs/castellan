//! The agent's orderly stop (ADR 0016, decision 1): `SIGTERM`/`SIGINT` end every live exec, then
//! the process exits inside the init's 5 s grace.
//!
//! The handlers are the init's self-pipe pattern (`src/init.rs`): the handler writes one byte and
//! does nothing else. A watchdog thread waits on that pipe, marks the agent stopped, and exits the
//! process (`process::exit(0)`) as soon as no exec is live, or 4 s after the signal at the latest,
//! so the bound holds even when the main thread is blocked in a write to a stalled node. Every
//! idle wait (accept, a request read, a reply write) polls the same pipe, so the main thread ends
//! its live execs and sends their frames instead of being killed at the signal.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long after the stop signal the agent may still be running. It sits inside the init's 5 s
/// grace (`src/init.rs` `TERM_GRACE`), which SIGKILLs whatever is left after it.
pub const STOP_GRACE: Duration = Duration::from_secs(4);

/// The read end of the self-pipe; -1 until [`install`] runs (and always on a non-Linux build).
static WAKE_READ: AtomicI32 = AtomicI32::new(-1);
/// The write end the signal handler writes one byte to.
static WAKE_WRITE: AtomicI32 = AtomicI32::new(-1);
static STOPPED: AtomicBool = AtomicBool::new(false);
/// Execs started and not yet finished, their last frame included.
static LIVE_EXECS: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_os = "linux")]
fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(not(target_os = "linux"))]
fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

/// Writes one byte to the self-pipe and nothing else: `write` is async-signal-safe, `errno` is
/// restored, and a full pipe (a signal already pending) is ignored.
extern "C" fn on_signal(sig: libc::c_int) {
    let errno = unsafe { *errno_location() };
    let fd = WAKE_WRITE.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = sig as u8;
        let ptr = std::ptr::from_ref(&byte).cast::<libc::c_void>();
        let _ = unsafe { libc::write(fd, ptr, 1) };
    }
    unsafe {
        *errno_location() = errno;
    }
}

/// Neither stop signal is blocked in the agent, so no exec inherits a blocked one. Unblocked here
/// too: a parent that blocked them must not leave the agent deaf to the forward.
fn unblock_signals() -> io::Result<()> {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        if libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Install the `SIGTERM`/`SIGINT` handlers and start the stop watchdog.
pub fn install() -> io::Result<()> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (read, write) = (fds[0], fds[1]);
    for fd in [read, write] {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    WAKE_READ.store(read, Ordering::SeqCst);
    WAKE_WRITE.store(write, Ordering::SeqCst);
    for sig in [libc::SIGTERM, libc::SIGINT] {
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
    unblock_signals()?;
    let _watchdog = std::thread::spawn(watch);
    Ok(())
}

/// The stop watchdog: waits for the first stop signal, then exits the process as soon as no exec
/// is live, or [`STOP_GRACE`] after the signal. A second signal changes nothing: the grace is
/// armed once and the pipe is never drained, so every waiter keeps seeing the stop.
fn watch() {
    wait_wakeup();
    STOPPED.store(true, Ordering::SeqCst);
    let deadline = Instant::now() + STOP_GRACE;
    loop {
        if LIVE_EXECS.load(Ordering::SeqCst) == 0 || Instant::now() >= deadline {
            std::process::exit(0);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn wait_wakeup() {
    let fd = WAKE_READ.load(Ordering::SeqCst);
    if fd < 0 {
        return;
    }
    loop {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut p, 1, -1) };
        if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return;
    }
}

/// Whether a stop signal has been seen.
pub fn stopped() -> bool {
    STOPPED.load(Ordering::SeqCst)
}

/// Marks one exec live until dropped: the watchdog does not exit the process while one is held,
/// so the exec's last frame still goes out. Take it before checking [`stopped`], so a stop that
/// lands in between cannot let the watchdog exit first.
pub(crate) struct LiveExec;

/// Take the live-exec mark for one exec.
pub(crate) fn live_exec() -> LiveExec {
    LIVE_EXECS.fetch_add(1, Ordering::SeqCst);
    LiveExec
}

impl Drop for LiveExec {
    fn drop(&mut self) {
        LIVE_EXECS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Wait for `fd` to become readable, or for a stop signal. `true` when a stop signal arrived; the
/// connection is checked first, so a request already queued is read and refused rather than
/// dropped. With no handler installed this returns at once and the caller reads directly.
pub fn wait_readable(fd: RawFd) -> io::Result<bool> {
    let wake = WAKE_READ.load(Ordering::Relaxed);
    if wake < 0 {
        return Ok(false);
    }
    loop {
        let mut fds = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if fds[0].revents != 0 {
            return Ok(false);
        }
        if fds[1].revents != 0 {
            // The watchdog may not have run yet; mark it here so `stopped()` is already true
            // for the caller that is about to close the connection.
            STOPPED.store(true, Ordering::SeqCst);
            return Ok(true);
        }
    }
}
