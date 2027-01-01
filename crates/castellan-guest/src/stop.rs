//! The agent's orderly stop (ADR 0016, decision 1): `SIGTERM`/`SIGINT` end every live exec, then
//! the process exits inside the init's 5 s grace.
//!
//! The handlers are the init's self-pipe pattern (`src/init.rs`): the handler sets the state
//! (`STOPPED` and the reply write deadline) and writes one byte to the pipe, and nothing else.
//! The pipe is only ever **polled, never drained**, so no waiter can hide the signal from another;
//! the state is the atomic the handler set. A watchdog thread waits on the pipe and ends the
//! process (`libc::_exit(0)`) as soon as no work is live, or 4 s after the signal at the latest,
//! so the bound holds even when the main thread is blocked in a write to a stalled node. The
//! handlers are installed without `SA_RESTART`, so a blocked write returns `EINTR` on the signal
//! and the main thread re-checks the stop at once. The accept loop and a request read poll the
//! pipe beside their socket, and a reply write reads the stop atomic before each write, so the
//! main thread ends its live execs and sends their frames instead of being killed at the signal.

use std::io;
use std::os::fd::RawFd;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long after the stop signal the agent may still be running. It sits inside the init's 5 s
/// grace (`src/init.rs` `TERM_GRACE`), which SIGKILLs whatever is left after it.
pub const STOP_GRACE: Duration = Duration::from_secs(4);

/// How long a reply write may still run after a stop: the signal plus this much, enough for a slow
/// but healthy node to drain the last frame. It is not an absolute bound from now, so a healthy
/// reader is not cut off.
pub const STOP_WRITE_GRACE: Duration = Duration::from_secs(3);

/// The read end of the self-pipe; -1 until [`install`] runs (and always on a non-Linux build).
static WAKE_READ: AtomicI32 = AtomicI32::new(-1);
/// The write end the signal handler writes one byte to.
static WAKE_WRITE: AtomicI32 = AtomicI32::new(-1);
/// Set by the handler on the first stop signal. The pipe wakes waiters; this is the state.
static STOPPED: AtomicBool = AtomicBool::new(false);
/// Milliseconds since [`BASE`] at which a reply write gives up after a stop (the signal plus
/// [`STOP_WRITE_GRACE`]) plus one; 0 until a stop arrives. Armed once, by the first signal.
static STOP_WRITE_AT: AtomicU64 = AtomicU64::new(0);
/// Execs and puts started and not yet finished (a put until its temporary file is gone).
static LIVE_WORK: AtomicUsize = AtomicUsize::new(0);
/// The clock [`STOP_WRITE_AT`] is measured from.
static BASE: OnceLock<Instant> = OnceLock::new();

#[cfg(target_os = "linux")]
fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

#[cfg(not(target_os = "linux"))]
fn errno_location() -> *mut libc::c_int {
    unsafe { libc::__error() }
}

/// Sets the state and writes one byte to the self-pipe, and nothing else: `write`, the clock
/// (`Instant::now`) and the lock-free atomics are async-signal-safe, `errno` is restored, and a
/// full pipe (a signal already pending) is ignored. A second signal changes nothing: the state is
/// already set and the write deadline is armed only once.
extern "C" fn on_signal(sig: libc::c_int) {
    let errno = unsafe { *errno_location() };
    STOPPED.store(true, Ordering::SeqCst);
    if let Some(base) = BASE.get() {
        let grace = STOP_WRITE_GRACE.as_millis() as u64;
        let at = base.elapsed().as_millis() as u64 + grace + 1;
        let _ = STOP_WRITE_AT.compare_exchange(0, at, Ordering::SeqCst, Ordering::SeqCst);
    }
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

/// Install the `SIGTERM`/`SIGINT` handlers and the self-pipe they write to.
pub fn install() -> io::Result<()> {
    let _ = BASE.set(Instant::now());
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
        // No `SA_RESTART`: a blocked write must return `EINTR` on the signal, not be restarted
        // with the limit it had before the stop.
        action.sa_flags = 0;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(sig, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    unblock_signals()
}

/// Start the stop watchdog thread. An error leaves the handlers installed and the agent running
/// without a watchdog: a stop then still ends its execs, but nothing exits the process at the 4 s
/// bound, so the caller must say so on stderr.
pub fn start_watchdog() -> io::Result<()> {
    std::thread::Builder::new()
        .name("stop-watchdog".to_owned())
        .spawn(watch)?;
    Ok(())
}

/// The stop watchdog: waits for the first stop signal, then ends the process as soon as no work
/// is live, or [`STOP_GRACE`] after the signal. The pipe is polled, never drained.
fn watch() {
    wait_wakeup();
    let deadline = Instant::now() + STOP_GRACE;
    loop {
        if LIVE_WORK.load(Ordering::SeqCst) == 0 || Instant::now() >= deadline {
            // `_exit`, not `exit`: the library `exit` runs clean-up handlers and can race another
            // thread mid-frame (ADR 0016).
            unsafe {
                libc::_exit(0);
            }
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

/// The instant a reply write must give up after a stop (the signal plus [`STOP_WRITE_GRACE`]), or
/// `None` while no stop has been seen.
pub fn write_deadline() -> Option<Instant> {
    let at = STOP_WRITE_AT.load(Ordering::SeqCst);
    if at == 0 {
        return None;
    }
    let base = BASE.get()?;
    Some(*base + Duration::from_millis(at - 1))
}

/// Marks one unit of work live until dropped (an exec, or a put whose temporary file must be
/// removed): the watchdog does not exit the process while one is held, so the exec's last frame
/// still goes out and the put's temporary file is removed. Take it before checking [`stopped`],
/// so a stop that lands in between cannot let the watchdog exit first.
pub(crate) struct Live;

/// Take the live-work mark for one exec or put.
pub(crate) fn live() -> Live {
    LIVE_WORK.fetch_add(1, Ordering::SeqCst);
    Live
}

impl Drop for Live {
    fn drop(&mut self) {
        LIVE_WORK.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Wait for `fd` to become readable, or for a stop signal. `true` when a stop signal arrived; the
/// connection is checked first, so a request already queued is read and refused rather than
/// dropped. The pipe is polled, never read. With no handler installed this returns at once and
/// the caller reads directly.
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
            return Ok(true);
        }
    }
}
