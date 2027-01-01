//! M3: a descendant that leaves the process group must not pin the agent or leak its pipes.
//!
//! Its own binary, one test at a time: it counts the process's own file descriptors (and, on
//! Linux, threads), so no other test may hold a descriptor at the same time.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use castellan_guest::client::Client;
use castellan_guest::exec;
use castellan_guest::proto::{self, ProtoError, QuiesceAction};
use castellan_guest::server::{GuestHooks, Policy, Refusal, serve};

/// The counts below are process-wide, so the tests in this binary must never overlap.
static SERIAL: Mutex<()> = Mutex::new(());

struct Fake;

impl GuestHooks for Fake {
    fn reset_identity(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn quiesce(&self, _: QuiesceAction) -> Result<(), Refusal> {
        Ok(())
    }
}

fn open_fds() -> usize {
    // macOS exposes an fd directory at /dev/fd; Linux at /proc/self/fd.
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0)
}

/// Threads this test started, itself included. A new thread inherits its parent's name and the
/// harness names each test's thread after the test, so a waiting sibling test is not counted.
/// macOS has no /proc: the thread half of the leak assertion is Linux-only and this returns 0.
fn threads() -> usize {
    let name = |task: &Path| std::fs::read_to_string(task.join("comm")).ok();
    let mine = name(Path::new("/proc/thread-self"));
    let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    tasks.flatten().filter(|t| name(&t.path()) == mine).count()
}

/// Call it while an escapee still holds its pipe: its death would let a stuck reader finish.
fn assert_no_leaks(fds_before: usize, threads_before: usize) {
    let fds_after = open_fds();
    assert!(
        fds_after <= fds_before,
        "leaked file descriptors: {fds_before} before, {fds_after} after"
    );
    // A joined thread can stay listed for a moment.
    let deadline = Instant::now() + Duration::from_secs(5);
    while threads() > threads_before && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let threads_after = threads();
    assert!(
        threads_after <= threads_before,
        "leaked threads: {threads_before} before, {threads_after} after"
    );
}

/// The process a script recorded, killed when the test ends, however it ends.
struct Escapee(i32);

impl Escapee {
    fn read(path: &Path, exec: &impl std::fmt::Debug) -> Self {
        let pid = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("no pid file: {e}; the exec gave {exec:?}"));
        Escapee(pid.trim().parse().expect("no pid recorded"))
    }
}

impl Drop for Escapee {
    fn drop(&mut self) {
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_background_reaper_reaps_a_killed_child() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = i32::try_from(child.id()).unwrap();
    exec::reap_in_background(child);
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok();
        match stat {
            None => break,
            Some(stat) => {
                let state = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().next())
                    .unwrap_or("?");
                assert!(
                    Instant::now() < deadline,
                    "pid {pid} was not reaped by the background thread within 5 s (state {state})"
                );
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut status = 0;
    let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    let err = std::io::Error::last_os_error();
    assert_eq!(
        rc, -1,
        "the test's own waitpid reaped pid {pid} instead of the background thread"
    );
    assert_eq!(
        err.raw_os_error(),
        Some(libc::ECHILD),
        "waitpid on pid {pid} did not report ECHILD: {err}"
    );
}

#[test]
fn a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("castellan-escape-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pidfile = dir.join("escape.pid");

    // The baseline is taken before the socketpair and the server thread exist, so the assertion
    // below sees a descriptor the exec leaked, not the test's own plumbing.
    let fds_before = open_fds();
    let threads_before = threads();
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &Policy::default());
    });

    // Python runs one level below the leader's own child, so killing that child first would orphan
    // it. It calls setsid, takes a name that is not UTF-8 (Linux), records its pid, writes one byte
    // and then holds the stdout write end for far longer than the exec deadline.
    let script = format!(
        "(python3 -c 'import os,sys,time; os.setsid(); os.path.exists(\"/proc/self/comm\") and open(\"/proc/self/comm\",\"wb\").write(b\"\\xff\"); open(sys.argv[1],\"w\").write(str(os.getpid())); sys.stdout.write(\"x\"); sys.stdout.flush(); time.sleep(300)' {} & wait) & wait",
        pidfile.display()
    );

    let started = Instant::now();
    let mut c = Client::new(near);
    let out = c.exec(&castellan_guest::ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), script],
        deadline_ms: 2000,
        ..Default::default()
    });
    let elapsed = started.elapsed();
    let escapee = Escapee::read(&pidfile, &out);
    let out = out.unwrap();

    assert!(out.timed_out, "the deadline must be reported");
    assert!(
        elapsed < Duration::from_secs(15),
        "exec took {elapsed:?}: a set-sid holder pinned it"
    );
    // Linux finds and kills the escapee, which closes the pipe. Elsewhere it keeps the write end,
    // so the guest cannot call the drain complete.
    let held = !cfg!(target_os = "linux");
    assert_eq!(out.drain_uncertain, held, "wrong drain verdict");

    let pid = escapee.0;
    if cfg!(target_os = "linux") {
        // The /proc sweep must have killed it before the group kill.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let gone = unsafe { libc::kill(pid, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            if gone {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "set-sid descendant {pid} survived the sweep"
            );
            thread::sleep(Duration::from_millis(20));
        }
    } else {
        // No /proc sweep here: prove the escape happened.
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "escapee vanished");
    }

    drop(c);
    srv.join().unwrap();
    assert_no_leaks(fds_before, threads_before);
    let _ = std::fs::remove_dir_all(&dir);
}

/// O4: once its parent has exited, an escapee can no longer be traced to the exec, so the sweep
/// misses it on Linux too. Without a cgroup per exec it lives on, but it must not pin the exec or
/// leave the agent holding its pipe. With a cgroup it dies: see
/// `a_command_runs_in_its_own_cgroup_and_an_orphan_dies_with_it`.
#[test]
fn an_escapee_whose_leader_exits_first_cannot_pin_the_exec() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = std::env::temp_dir().join(format!("castellan-orphan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pidfile = dir.join("escape.pid");

    let fds_before = open_fds();
    let threads_before = threads();
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &Policy::default());
    });

    // The leader leaves only after the grandchild has its own session and has recorded its pid.
    let script = orphan_script(&pidfile);
    let started = Instant::now();
    let mut c = Client::new(near);
    let out = c.exec(&castellan_guest::ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), script],
        ..Default::default()
    });
    let elapsed = started.elapsed();
    let _escapee = Escapee::read(&pidfile, &out);
    let out = out.expect("a held pipe pinned the exec");

    assert_eq!(out.code, Some(0));
    assert!(!out.timed_out);
    assert!(out.drain_uncertain, "a held pipe must be reported");
    assert!(elapsed < Duration::from_secs(8), "exec took {elapsed:?}");

    drop(c);
    srv.join().unwrap();
    assert_no_leaks(fds_before, threads_before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_client_can_still_exec_after_an_escape() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // Nothing from the escaped exec may have poisoned the process or the next run.
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &Policy::default());
    });
    let mut c = Client::new(near);
    let out = c
        .exec(&castellan_guest::ExecReq {
            argv: vec!["/bin/echo".into(), "ok".into()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(out.code, Some(0));
    assert_eq!(out.stdout, b"ok\n");
    drop(c);
    srv.join().unwrap();
}

/// O6: a cgroup v2 base this process may create cgroups under and move processes into. Only the
/// hosted Linux gate provides one (`CASTELLAN_CGROUP_ROOT`, delegated in the workflow). Unset,
/// the cgroup tests print SKIPPED, never green. Set but unusable is a failure, never a skip: a
/// gate that exports it must be able to use it.
fn cgroup_base() -> Option<(exec::CgroupBase, PathBuf)> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let root = std::env::var_os("CASTELLAN_CGROUP_ROOT")?;
    let dir = PathBuf::from(root).join(format!("agent-{}", std::process::id()));
    let base = exec::CgroupBase::open(&dir)
        .unwrap_or_else(|e| panic!("CASTELLAN_CGROUP_ROOT is set but unusable: {e}"));
    Some((base, dir))
}

/// Reaped and gone: the numeric pid no longer exists at all.
fn gone(pid: i32) -> bool {
    let rc = unsafe { libc::kill(pid, 0) };
    rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// The double-fork orphan the `/proc` sweep cannot attribute: its own session, its intermediate
/// parent gone by the time the exec ends.
fn orphan_script(pidfile: &Path) -> String {
    format!(
        "python3 -c 'import os,sys,time; os.setsid(); open(sys.argv[1],\"w\").write(str(os.getpid())); time.sleep(60)' {0} & while [ ! -s {0} ]; do sleep 0.05; done",
        pidfile.display()
    )
}

/// O6: with a cgroup per exec the command runs inside it, and an orphan the sweep cannot trace
/// dies with the exec, because `cgroup.kill` does not depend on any parent being alive.
#[test]
fn a_command_runs_in_its_own_cgroup_and_an_orphan_dies_with_it() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((base, dir)) = cgroup_base() else {
        eprintln!(
            "SKIPPED: no CASTELLAN_CGROUP_ROOT (a writable cgroup v2 directory); \
             the hosted Linux gate runs this"
        );
        return;
    };
    let work = std::env::temp_dir().join(format!("castellan-cgroup-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let pidfile = work.join("orphan.pid");
    let policy = Policy {
        cgroup: Some(base),
        ..Policy::default()
    };

    let fds_before = open_fds();
    let threads_before = threads();
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &policy);
    });
    let mut c = Client::new(near);

    // The witness of the move: the command's own cgroup is the exec's, not this test's.
    let out = c
        .exec(&castellan_guest::ExecReq {
            argv: vec!["/bin/cat".into(), "/proc/self/cgroup".into()],
            ..Default::default()
        })
        .expect("the witness exec");
    let inside = String::from_utf8_lossy(&out.stdout);
    assert!(
        inside.contains("/exec-"),
        "the command did not run in its own cgroup: {inside}"
    );

    let out = c.exec(&castellan_guest::ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), orphan_script(&pidfile)],
        ..Default::default()
    });
    let escapee = Escapee::read(&pidfile, &out);
    let out = out.expect("a held pipe pinned the exec");
    assert_eq!(out.code, Some(0));
    assert!(
        !out.drain_uncertain,
        "the orphan outlived the exec: it still held the pipe"
    );

    let pid = escapee.0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !gone(pid) {
        assert!(
            Instant::now() < deadline,
            "orphan {pid} survived cgroup.kill"
        );
        thread::sleep(Duration::from_millis(20));
    }

    drop(c);
    srv.join().unwrap();
    assert_no_leaks(fds_before, threads_before);
    // The base also holds the kernel's own interface files; only an `exec-*` left behind counts.
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .filter(|n| n.to_string_lossy().starts_with("exec-"))
        .collect();
    assert!(left.is_empty(), "exec cgroups left behind: {left:?}");
    let _ = std::fs::remove_dir(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

/// O6: an agent that starts over a base a previous one left behind kills and removes its exec
/// cgroups, so a survivor of a dead agent cannot run on for ever.
#[test]
fn stale_exec_cgroups_are_killed_and_removed_at_startup() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_base, dir)) = cgroup_base() else {
        eprintln!(
            "SKIPPED: no CASTELLAN_CGROUP_ROOT (a writable cgroup v2 directory); \
             the hosted Linux gate runs this"
        );
        return;
    };
    // The survivor, moved into a stale exec cgroup by its pid, as a dead agent would have left it.
    let mut sleeper = std::process::Command::new("/bin/sleep")
        .arg("300")
        .spawn()
        .unwrap();
    let pid = i32::try_from(sleeper.id()).unwrap();
    let _escapee = Escapee(pid);
    let stale = dir.join("exec-stale");
    std::fs::create_dir(&stale).unwrap();
    std::fs::write(stale.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    let procs = std::fs::read_to_string(stale.join("cgroup.procs")).unwrap();
    assert!(
        procs.contains(&pid.to_string()),
        "the sleeper was not moved into the stale cgroup: {procs:?}"
    );
    // Its parent reaps it when it dies, as init does for a real orphan.
    let reaper = thread::spawn(move || {
        let _ = sleeper.wait();
    });

    let base = exec::CgroupBase::open(&dir).unwrap();
    let left = base.sweep_stale().unwrap();
    // Before the join: with no kill the sleeper lives for 300 s and the join would hang instead
    // of failing. A panic here drops the pid guard, which kills it.
    assert!(left.is_empty(), "stale cgroups still populated: {left:?}");
    assert!(!stale.exists(), "the stale cgroup was not removed");
    reaper.join().unwrap();
    let _ = std::fs::remove_dir(&dir);
}

/// O6: a command that makes a cgroup under its own and leaves a process in it is cleaned up like
/// any other: the kill and the removal cover what it made.
#[test]
fn a_nested_cgroup_left_by_the_command_is_removed_with_the_exec() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((base, dir)) = cgroup_base() else {
        eprintln!(
            "SKIPPED: no CASTELLAN_CGROUP_ROOT (a writable cgroup v2 directory); \
             the hosted Linux gate runs this"
        );
        return;
    };
    // The cgroup v2 mount is the delegated root with this process's own cgroup path taken off.
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let own = own.trim().rsplit_once(':').unwrap().1;
    let root = std::env::var_os("CASTELLAN_CGROUP_ROOT").unwrap();
    let root = root.to_string_lossy();
    let mount = PathBuf::from(&root[..root.find(own).unwrap()]);
    let work = std::env::temp_dir().join(format!("castellan-nested-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let pidfile = work.join("nested.pid");
    // Make a cgroup under the exec's own, park a process in it, and say which. Every step is
    // fatal and the move is read back, so a setup failure cannot pass as a clean removal of a
    // cgroup that was never made. The sleeper gets its own session, so the group kill cannot
    // reach it: only a `cgroup.kill` that covers the whole tree can. The script waits until the
    // sleeper's session id is its own pid before it says which, so the proof never rests on a
    // `setsid` that has not run yet.
    let script = format!(
        "d=\"$CGMOUNT$(cut -d: -f3 /proc/self/cgroup)\"; mkdir \"$d/sub\" || exit 3; setsid sleep 300 & p=$!; i=0; while [ \"$(cut -d' ' -f6 /proc/$p/stat 2>/dev/null)\" != \"$p\" ]; do i=$((i+1)); [ $i -lt 500 ] || exit 6; sleep 0.01; done; echo \"$p\" > \"$d/sub/cgroup.procs\" || exit 4; grep -qx \"$p\" \"$d/sub/cgroup.procs\" || exit 5; echo \"$p\" > {}",
        pidfile.display()
    );
    let policy = Policy {
        cgroup: Some(base),
        ..Policy::default()
    };
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &policy);
    });
    let mut c = Client::new(near);
    let out = c.exec(&castellan_guest::ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), script],
        env: vec![("CGMOUNT".into(), mount.to_string_lossy().into_owned())],
        ..Default::default()
    });
    let sleeper = Escapee::read(&pidfile, &out);
    let out = out.expect("the nested exec");
    drop(c);
    srv.join().unwrap();
    assert_eq!(out.code, Some(0), "the command failed: {:?}", out.stderr);

    let pid = sleeper.0;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !gone(pid) {
        assert!(
            Instant::now() < deadline,
            "nested sleeper {pid} survived cgroup.kill"
        );
        thread::sleep(Duration::from_millis(20));
    }
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .filter(|n| n.to_string_lossy().starts_with("exec-"))
        .collect();
    assert!(left.is_empty(), "exec cgroups left behind: {left:?}");
    let _ = std::fs::remove_dir(&dir);
    let _ = std::fs::remove_dir_all(&work);
}

/// O6: a base the agent cannot create a cgroup in is refused when it is opened, so
/// `--require-cgroup` stops the agent instead of failing every exec.
#[test]
fn an_unwritable_base_is_refused_when_opened() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_base, dir)) = cgroup_base() else {
        eprintln!(
            "SKIPPED: no CASTELLAN_CGROUP_ROOT (a writable cgroup v2 directory); \
             the hosted Linux gate runs this"
        );
        return;
    };
    let writable = std::fs::metadata(&dir).unwrap().permissions();
    let mut read_only = writable.clone();
    read_only.set_readonly(true);
    std::fs::set_permissions(&dir, read_only).unwrap();
    let opened = exec::CgroupBase::open(&dir);
    // Restored before any assertion, so a failure still leaves the base removable.
    let _ = std::fs::set_permissions(&dir, writable);
    assert!(
        opened.is_err(),
        "a base the agent cannot create a cgroup in was accepted"
    );
    let _ = std::fs::remove_dir(&dir);
}

/// O6: a base the agent can create in but not list (mode 0300) passes the create-and-remove
/// probe and would make the startup sweep look empty. `open` refuses it.
#[test]
fn an_unlistable_base_is_refused_when_opened() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_base, dir)) = cgroup_base() else {
        eprintln!(
            "SKIPPED: no CASTELLAN_CGROUP_ROOT (a writable cgroup v2 directory); \
             the hosted Linux gate runs this"
        );
        return;
    };
    let writable = std::fs::metadata(&dir).unwrap().permissions();
    let mut write_only = writable.clone();
    write_only.set_mode(0o300);
    std::fs::set_permissions(&dir, write_only).unwrap();
    let opened = exec::CgroupBase::open(&dir);
    // Restored before any assertion, so a failure still leaves the base removable.
    let _ = std::fs::set_permissions(&dir, writable);
    assert!(opened.is_err(), "a base the agent cannot list was accepted");
    let _ = std::fs::remove_dir(&dir);
}

/// O6: a relative root is refused before anything is created. The child would open it from the
/// request's working directory, move nothing, and the exec would be reported clean.
#[test]
fn a_relative_cgroup_root_is_refused_before_anything_is_created() {
    const PROBE: &str = "castellan-relative-root-probe";
    let dir = PathBuf::from(PROBE).join("root");
    let _ = std::fs::remove_dir_all(PROBE);
    let opened = exec::CgroupBase::open(&dir);
    let created = dir.exists();
    let _ = std::fs::remove_dir_all(PROBE);
    assert!(
        opened.is_err(),
        "a relative root was accepted as a cgroup base"
    );
    assert!(
        !created,
        "a relative root was created on disk before being refused"
    );
}

/// O6: an agent told to require a cgroup, with none it can use, runs nothing at all.
#[test]
fn require_cgroup_refuses_exec_without_a_base() {
    // The leak checks elsewhere count descriptors and threads process-wide.
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let policy = Policy {
        require_cgroup: true,
        ..Policy::default()
    };
    let (near, far) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let mut far = far;
        let _ = serve(&mut far, &Fake, &policy);
    });
    let work = std::env::temp_dir().join(format!("castellan-require-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let marker = work.join("ran");
    let mut c = Client::new(near);
    let err = c
        .exec(&castellan_guest::ExecReq {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!("echo ran > {}", marker.display()),
            ],
            ..Default::default()
        })
        .unwrap_err();
    assert!(
        matches!(&err, ProtoError::Remote { code, .. } if *code == proto::code::NO_CGROUP),
        "got {err}"
    );
    assert!(!marker.exists(), "the refused command ran");
    drop(c);
    srv.join().unwrap();
    let _ = std::fs::remove_dir_all(&work);
}
