//! N1: a pipe that has reached EOF must leave the poll set, or the exec loop spins at 100 % CPU
//! while the other pipe is still open.
//!
//! This lives in its own binary because it measures the whole process's CPU time; any other test
//! running in the same process would be counted too.

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use castellan_guest::client::Client;
use castellan_guest::proto::{ExecReq, QuiesceAction};
use castellan_guest::server::{GuestHooks, Policy, Refusal, serve};

struct Fake;

impl GuestHooks for Fake {
    fn reset_identity(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn quiesce(&self, _: QuiesceAction) -> Result<(), Refusal> {
        Ok(())
    }
}

/// This process's user + system CPU time, in total. Child processes are not counted, so a busy
/// poll loop in the agent thread shows up while the child sleeps.
fn cpu_time() -> Duration {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) }, 0);
    let secs = (ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) as u64;
    let micros = (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) as u64;
    Duration::from_secs(secs) + Duration::from_micros(micros)
}

#[test]
fn a_closed_output_pipe_does_not_spin_the_poll_loop() {
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &Policy::default());
    });
    let mut c = Client::new(near);
    let before = cpu_time();
    let out = c
        .exec(&ExecReq {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                // stdout is closed, stderr stays open: a closed pipe reports POLLHUP forever.
                "exec 1>&-; sleep 2".into(),
            ],
            deadline_ms: 1000,
            ..Default::default()
        })
        .unwrap();
    let spent = cpu_time() - before;
    assert!(out.timed_out, "the deadline must be reported");
    assert!(
        spent < Duration::from_millis(400),
        "the poll loop burned {spent:?} of CPU in a 1 s exec"
    );
    drop(c);
    srv.join().unwrap();
}
