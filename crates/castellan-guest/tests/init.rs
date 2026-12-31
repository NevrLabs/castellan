//! PID 1 init (ADR 0015, decision 3): `castellan-init` runs one child, reaps every orphan,
//! forwards `SIGTERM`/`SIGINT`, kills what is left on exit and returns the child's status.
//!
//! Each test kills every process it started through a [`Kill`] or [`InitGuard`] guard, however it
//! ends, and never blocks on a process it may have failed to kill.
#![cfg(target_os = "linux")]

use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::thread;
use std::time::{Duration, Instant};

const INIT: &str = env!("CARGO_BIN_EXE_castellan-init");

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

/// The init under test: on drop it kills any descendants that are still its children, then the
/// init itself, so a failed set-up cannot leave the script's processes behind.
struct InitGuard(Option<i32>);

impl InitGuard {
    fn new(pid: i32) -> Self {
        InitGuard(Some(pid))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for InitGuard {
    fn drop(&mut self) {
        let Some(root) = self.0 else {
            return;
        };
        for _ in 0..20 {
            let children = children_of(root);
            if children.is_empty() {
                break;
            }
            for pid in children {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        unsafe {
            libc::kill(root, libc::SIGKILL);
        }
    }
}

fn children_of(parent: i32) -> Vec<i32> {
    let mut children = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return children;
    };
    for entry in dir.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        if proc_stat(pid).is_some_and(|(_, ppid)| ppid == parent) {
            children.push(pid);
        }
    }
    children
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("castellan-init-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn spawn_init(args: &[&str]) -> Child {
    Command::new(INIT)
        .args(args)
        .spawn()
        .expect("spawn castellan-init")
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

/// State and ppid from `/proc/<pid>/stat`; `None` when the process is gone.
fn proc_stat(pid: i32) -> Option<(char, i32)> {
    let path = format!("/proc/{pid}/stat");
    let stat = std::fs::read_to_string(path).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<i32>().ok()?;
    Some((state, ppid))
}

fn wait_ppid(pid: i32, parent: i32, timeout: Duration) -> Option<i32> {
    let deadline = Instant::now() + timeout;
    let mut last = None;
    loop {
        if let Some((_, ppid)) = proc_stat(pid) {
            last = Some(ppid);
            if ppid == parent {
                return last;
            }
        }
        if Instant::now() >= deadline {
            return last;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// A python sleeper that records its own pid; run it under a subshell that exits so it reparents.
fn orphan_python(pidfile: &Path) -> String {
    format!(
        "python3 -c 'import os,sys,time; open(sys.argv[1],\"w\").write(str(os.getpid())); time.sleep(300)' {}",
        pidfile.display()
    )
}

#[test]
fn an_orphan_is_reparented_to_the_init_and_reaped_when_it_dies() {
    let dir = tmpdir("a");
    let child_file = dir.join("child.pid");
    let orphan_file = dir.join("orphan.pid");
    let script = format!(
        "echo $$ > {}; ( {} & ); exec sleep 300",
        child_file.display(),
        orphan_python(&orphan_file)
    );
    let mut child = spawn_init(&["/bin/sh", "-c", script.as_str()]);
    let init_pid = i32::try_from(child.id()).unwrap();
    let mut init_guard = InitGuard::new(init_pid);
    let child_pid = wait_pidfile(&child_file, Duration::from_secs(5));
    let _child_guard = Kill::new(child_pid);
    let orphan_pid = wait_pidfile(&orphan_file, Duration::from_secs(5));
    let mut orphan_guard = Kill::new(orphan_pid);

    let got = wait_ppid(orphan_pid, init_pid, Duration::from_secs(5));
    assert_eq!(
        got,
        Some(init_pid),
        "orphan {orphan_pid} was not reparented to the init {init_pid}: ppid {got:?}"
    );

    unsafe {
        libc::kill(orphan_pid, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match proc_stat(orphan_pid) {
            None => break,
            Some((state, ppid)) if state == 'Z' && ppid == init_pid => {
                assert!(
                    Instant::now() < deadline,
                    "orphan {orphan_pid} left a zombie whose ppid is the init {init_pid}"
                );
            }
            Some(_) => {
                assert!(
                    Instant::now() < deadline,
                    "orphan {orphan_pid} did not die after SIGKILL"
                );
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    orphan_guard.disarm();

    // Assertions are done; kill what we started and reap the init.
    unsafe {
        libc::kill(init_pid, libc::SIGKILL);
        libc::kill(child_pid, libc::SIGKILL);
    }
    if wait_exit(&mut child, Duration::from_secs(2)).is_some() {
        init_guard.disarm();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sigterm_to_the_init_reaches_the_child_and_the_orphan_is_killed() {
    let dir = tmpdir("b");
    let child_file = dir.join("child.pid");
    let orphan_file = dir.join("orphan.pid");
    let marker = dir.join("got-term");
    let script = format!(
        "echo $$ > {child}; trap 'echo got > {marker}; exit 42' TERM; ( {python} & ); while [ ! -s {orphan} ]; do sleep 0.05; done; while :; do sleep 0.05; done",
        child = child_file.display(),
        marker = marker.display(),
        python = orphan_python(&orphan_file),
        orphan = orphan_file.display()
    );
    let mut child = spawn_init(&["/bin/sh", "-c", script.as_str()]);
    let init_pid = i32::try_from(child.id()).unwrap();
    let mut init_guard = InitGuard::new(init_pid);
    let child_pid = wait_pidfile(&child_file, Duration::from_secs(5));
    let mut child_guard = Kill::new(child_pid);
    let orphan_pid = wait_pidfile(&orphan_file, Duration::from_secs(5));
    let mut orphan_guard = Kill::new(orphan_pid);
    let got = wait_ppid(orphan_pid, init_pid, Duration::from_secs(5));
    assert_eq!(
        got,
        Some(init_pid),
        "orphan {orphan_pid} did not reparent to the init {init_pid}: ppid {got:?}"
    );

    unsafe {
        libc::kill(init_pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while !marker.exists() {
        assert!(
            Instant::now() < deadline,
            "the child never received SIGTERM: the init did not forward it"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let status = wait_exit(&mut child, Duration::from_secs(10))
        .expect("the init did not exit after the child exited");
    init_guard.disarm();
    child_guard.disarm();
    assert_eq!(
        status.code(),
        Some(42),
        "the init did not exit with the child's status: {status:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if proc_stat(orphan_pid).is_none() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "orphan {orphan_pid} survived the init: the final kill did not reach it"
        );
        thread::sleep(Duration::from_millis(20));
    }
    orphan_guard.disarm();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_sigterm_blocked_in_the_parent_mask_still_reaches_the_child() {
    let dir = tmpdir("blocked-term");
    let child_file = dir.join("child.pid");
    let marker = dir.join("got-term");
    // The trap comes first: the test sends `SIGTERM` as soon as it reads the pid, and a signal
    // that lands before the trap is set would kill the script and fail the test by chance.
    let script = format!(
        "trap 'echo got > {marker}; exit 42' TERM; echo $$ > {child}; while :; do sleep 0.05; done",
        child = child_file.display(),
        marker = marker.display()
    );
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut old: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old),
            0,
            "cannot block SIGTERM in the test thread"
        );
    }
    let mut child = spawn_init(&["/bin/sh", "-c", script.as_str()]);
    unsafe {
        libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
    }
    let init_pid = i32::try_from(child.id()).unwrap();
    let mut init_guard = InitGuard::new(init_pid);
    let child_pid = wait_pidfile(&child_file, Duration::from_secs(5));
    let mut child_guard = Kill::new(child_pid);

    unsafe {
        libc::kill(init_pid, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while !marker.exists() {
        assert!(
            Instant::now() < deadline,
            "the child never received SIGTERM: the init did not unblock it"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let status = wait_exit(&mut child, Duration::from_secs(10))
        .expect("the init did not exit after the child exited");
    init_guard.disarm();
    child_guard.disarm();
    assert_eq!(
        status.code(),
        Some(42),
        "the init did not exit with the child's status: {status:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_child_that_ignores_sigterm_is_sigkilled_and_the_init_exits() {
    let dir = tmpdir("c");
    let child_file = dir.join("child.pid");
    let script = format!(
        "trap '' TERM; echo $$ > {}; exec sleep 300",
        child_file.display()
    );
    let mut child = spawn_init(&["/bin/sh", "-c", script.as_str()]);
    let init_pid = i32::try_from(child.id()).unwrap();
    let mut init_guard = InitGuard::new(init_pid);
    let child_pid = wait_pidfile(&child_file, Duration::from_secs(5));
    let mut child_guard = Kill::new(child_pid);

    let started = Instant::now();
    unsafe {
        libc::kill(init_pid, libc::SIGTERM);
    }
    let status = wait_exit(&mut child, Duration::from_secs(8))
        .expect("the init did not exit after SIGKILLing a child that ignored SIGTERM");
    init_guard.disarm();
    child_guard.disarm();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(7),
        "the init took {elapsed:?} to kill a child that ignored SIGTERM"
    );
    assert!(
        elapsed >= Duration::from_secs(4),
        "the init SIGKILLed the child before the 5 s grace: {elapsed:?}"
    );
    assert_eq!(
        status.code(),
        Some(137),
        "the init did not exit with the SIGKILLed child's status: {status:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_child_that_leaves_the_process_group_is_still_sigkilled_and_the_init_exits() {
    let dir = tmpdir("c-moved");
    let ready = dir.join("ready.pid");
    let code = concat!(
        "import os,signal,sys,time; ",
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); ",
        "os.setpgid(0, os.getpgid(os.getppid())); ",
        "open(sys.argv[1],\"w\").write(str(os.getpid())); ",
        "time.sleep(300)"
    );
    let ready_arg = ready.to_str().unwrap();
    let mut child = spawn_init(&["python3", "-c", code, ready_arg]);
    let init_pid = i32::try_from(child.id()).unwrap();
    let mut init_guard = InitGuard::new(init_pid);
    let child_pid = wait_pidfile(&ready, Duration::from_secs(5));
    let mut child_guard = Kill::new(child_pid);

    let started = Instant::now();
    unsafe {
        libc::kill(init_pid, libc::SIGTERM);
    }
    let status = wait_exit(&mut child, Duration::from_secs(8))
        .expect("the init did not exit after SIGKILLing a child that left its process group");
    init_guard.disarm();
    child_guard.disarm();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(7),
        "the init took {elapsed:?} to kill a child that left its process group"
    );
    assert!(
        elapsed >= Duration::from_secs(4),
        "the init SIGKILLed the child before the 5 s grace: {elapsed:?}"
    );
    assert_eq!(
        status.code(),
        Some(137),
        "the init did not exit with the SIGKILLed child's status: {status:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_exit_code_propagates_from_the_child() {
    let mut child = spawn_init(&["/bin/sh", "-c", "exit 7"]);
    let init_pid = i32::try_from(child.id()).unwrap();
    let mut init_guard = InitGuard::new(init_pid);
    let status = wait_exit(&mut child, Duration::from_secs(5))
        .expect("the init did not exit when the child did");
    init_guard.disarm();
    assert_eq!(
        status.code(),
        Some(7),
        "the init did not propagate the child's exit code: {status:?}"
    );
}

#[test]
fn as_pid_1_the_init_reboots_its_namespace_instead_of_exiting() {
    // reboot(2), "Behavior inside PID namespaces": with LINUX_REBOOT_CMD_RESTART (RB_AUTOBOOT),
    // "The 'init' process is terminated, and wait(2) in the parent process reports that the child
    // was killed with a SIGHUP signal." unshare(1) and sudo re-raise the signal that killed their
    // child, so the parent sees SIGHUP only when the init called reboot; a normal PID 1 exit would
    // report the child's status (7) instead. `-n` fails at once without passwordless sudo, and
    // `--kill-child` takes the namespace's init down with `unshare` if the test is killed. The
    // root `timeout` wrapper cleans up on expiry; timeout(1): "124 if COMMAND times out, and
    // --preserve-status is not specified ... the exit status of COMMAND otherwise", and it does
    // not expire here, so it propagates the command's signal death unchanged.
    let mut command = Command::new("sudo");
    command.args([
        "-n",
        "timeout",
        "--signal=KILL",
        "15",
        "unshare",
        "--pid",
        "--fork",
        "--kill-child",
        "--mount-proc",
        INIT,
        "/bin/sh",
        "-c",
        "exit 7",
    ]);
    let mut child = command
        .spawn()
        .expect("spawn sudo unshare: the gate has passwordless sudo");
    let sudo_pid = i32::try_from(child.id()).unwrap();
    let mut guard = InitGuard::new(sudo_pid);
    let status =
        wait_exit(&mut child, Duration::from_secs(20)).expect("sudo unshare did not finish");
    guard.disarm();
    assert_eq!(
        status.signal(),
        Some(libc::SIGHUP),
        "as PID 1 the init exited instead of rebooting its namespace: {status:?}"
    );
}
