//! O6b: execs run under a dedicated unprivileged uid (ADR 0016 decision 2).
//!
//! The root half is this same test binary re-executed under `sudo -n`, selected by environment
//! markers as an ordinary helper test, as the PID 1 test runs `sudo unshare`; the parent talks to
//! it over a Unix listener. Tests that open a socket or count processes take the serial lock.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use castellan_guest::client::Client;
use castellan_guest::exec::{CgroupBase, exec_home};
use castellan_guest::proto::{self, ExecReq, ProtoError, QuiesceAction};
use castellan_guest::server::{GuestHooks, Policy, Refusal, serve};

static SERIAL: Mutex<()> = Mutex::new(());
const AGENT: &str = env!("CARGO_BIN_EXE_castellan-agent");
const EXEC_UID: u32 = 65534;
const EXEC_GID: u32 = 65534;
const HELPER_GROUP: libc::gid_t = 12345;

struct Fake;

impl GuestHooks for Fake {
    fn reset_identity(&self) -> Result<(), Refusal> {
        Ok(())
    }
    fn quiesce(&self, _: QuiesceAction) -> Result<(), Refusal> {
        Ok(())
    }
}

fn tmpdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("castellan-o6b-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// Run as root by [`start_root_agent`]; the environment marker selects this helper test, so a
/// normal unprivileged run returns without doing anything.
#[test]
fn o6b_root_agent_helper() {
    let Ok(sock) = std::env::var("CASTELLAN_O6B_SOCKET") else {
        return;
    };
    let pidfile = std::env::var("CASTELLAN_O6B_PIDFILE").expect("pidfile");
    let uid: u32 = std::env::var("CASTELLAN_O6B_UID")
        .expect("uid")
        .parse()
        .expect("numeric uid");
    let gid: u32 = std::env::var("CASTELLAN_O6B_GID")
        .expect("gid")
        .parse()
        .expect("numeric gid");
    std::fs::write(&pidfile, std::process::id().to_string()).expect("write helper pid");
    // Give the agent a supplementary group the exec must clear: root's own groups may be empty,
    // so without this the setgroups guard would be invisible.
    let groups: [libc::gid_t; 1] = [HELPER_GROUP];
    let rc = unsafe { libc::setgroups(1, groups.as_ptr()) };
    assert_eq!(
        rc,
        0,
        "helper setgroups: {}",
        std::io::Error::last_os_error()
    );
    let mut stream = UnixStream::connect(&sock).expect("helper connect");
    let cgroup = std::env::var_os("CASTELLAN_CGROUP_ROOT")
        .filter(|v| !v.is_empty())
        .map(|root| CgroupBase::open(root).expect("open cgroup root"));
    let transfer = Path::new(&sock)
        .parent()
        .expect("socket has a parent")
        .join("castellan-agent");
    let policy = Policy {
        cgroup,
        exec_uid: Some(uid),
        exec_gid: Some(gid),
        exec_home: Some(exec_home(uid).expect("passwd home for exec uid")),
        transfer_bin: Some(transfer),
        ..Policy::default()
    };
    let _ = serve(&mut stream, &Fake, &policy);
}

/// Run as root by [`transfer_probe_requires_exec_uid_access`]; checks the startup transfer probe
/// accepts a binary the exec uid can reach and refuses one it cannot.
#[test]
fn o6b_transfer_probe_helper() {
    let Ok(ok) = std::env::var("CASTELLAN_O6B_PROBE_OK") else {
        return;
    };
    let bad = std::env::var("CASTELLAN_O6B_PROBE_BAD").expect("probe bad path");
    castellan_guest::exec::check_transfer_bin(Path::new(&ok), EXEC_UID, EXEC_GID)
        .expect("exec uid can run the accessible transfer binary");
    assert!(
        castellan_guest::exec::check_transfer_bin(Path::new(&bad), EXEC_UID, EXEC_GID).is_err(),
        "an inaccessible transfer binary must fail the startup probe"
    );
}

struct RootAgent {
    child: Option<Child>,
    pid: i32,
}

impl RootAgent {
    fn finish(mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
            }
        }
    }
}

impl Drop for RootAgent {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn start_root_agent_stream(dir: &Path) -> (UnixStream, RootAgent) {
    let sock = dir.join("agent.sock");
    let pidfile = dir.join("agent.pid");
    let transfer = dir.join("castellan-agent");
    std::fs::copy(AGENT, &transfer).expect("copy transfer binary");
    std::fs::set_permissions(&transfer, std::fs::Permissions::from_mode(0o755))
        .expect("chmod transfer binary");
    let listener = UnixListener::bind(&sock).expect("bind helper socket");
    listener.set_nonblocking(true).unwrap();
    let exe = std::env::current_exe().expect("current test exe");
    let cgroup_root = std::env::var_os("CASTELLAN_CGROUP_ROOT")
        .filter(|v| !v.is_empty())
        .expect("CASTELLAN_CGROUP_ROOT must be set (the gate sets it)");
    let mut command = Command::new("sudo");
    command
        .arg("-n")
        .arg("/usr/bin/env")
        .arg(format!("CASTELLAN_O6B_SOCKET={}", sock.display()))
        .arg(format!("CASTELLAN_O6B_PIDFILE={}", pidfile.display()))
        .arg(format!("CASTELLAN_O6B_UID={EXEC_UID}"))
        .arg(format!("CASTELLAN_O6B_GID={EXEC_GID}"))
        .arg(format!(
            "CASTELLAN_CGROUP_ROOT={}",
            Path::new(&cgroup_root).display()
        ))
        .arg(exe.to_str().expect("test exe path is UTF-8"))
        .arg("--exact")
        .arg("o6b_root_agent_helper")
        .arg("--nocapture");
    let mut child = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sudo helper: the gate has passwordless sudo");
    let deadline = Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Ok(Some(status)) = child.try_wait() {
                    let mut err = String::new();
                    if let Some(mut stderr) = child.stderr.take() {
                        let _ = stderr.read_to_string(&mut err);
                    }
                    panic!("root helper exited before connecting: {status:?}: {err}");
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("root helper did not connect within 10 s");
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("accept helper: {e}");
            }
        }
    };
    let pid = loop {
        if let Ok(text) = std::fs::read_to_string(&pidfile) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                break pid;
            }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("root helper did not write its pid");
        }
        thread::sleep(Duration::from_millis(10));
    };
    drop(listener);
    let agent = RootAgent {
        child: Some(child),
        pid,
    };
    (stream, agent)
}

fn start_root_agent(dir: &Path) -> (Client<UnixStream>, RootAgent) {
    let (stream, agent) = start_root_agent_stream(dir);
    (Client::new(stream), agent)
}

#[test]
fn exec_uid_cannot_write_cgroup_procs() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("cgroup");
    let (mut client, agent) = start_root_agent(&dir);
    let root = PathBuf::from(
        std::env::var_os("CASTELLAN_CGROUP_ROOT").expect("CASTELLAN_CGROUP_ROOT must be set"),
    );
    let outside = [
        root.join("cgroup.procs"),
        root.parent()
            .expect("cgroup root has a parent")
            .join("cgroup.procs"),
    ];
    let script = dir.join("probe.py");
    std::fs::write(
        &script,
        r#"import os, sys
print("uid=" + str(os.getuid()))
print("gid=" + str(os.getgid()))
print("groups=" + ",".join(str(g) for g in sorted(os.getgroups())))
for p in sys.argv[1:]:
    try:
        fd = os.open(p, os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        print("proc=wrote:" + p)
    except OSError as e:
        print("proc=" + str(e.errno) + ":" + p)
"#,
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut argv = vec!["python3".to_string(), script.display().to_string()];
    for p in &outside {
        argv.push(p.display().to_string());
    }
    let out = client
        .exec(&ExecReq {
            argv,
            cwd: Some("/tmp".into()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("exec probe");
    assert_eq!(
        out.code,
        Some(0),
        "probe failed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("probe stdout is UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    let want_uid = format!("uid={EXEC_UID}");
    let want_gid = format!("gid={EXEC_GID}");
    assert!(lines.contains(&want_uid.as_str()), "uid: {text}");
    assert!(lines.contains(&want_gid.as_str()), "gid: {text}");
    assert!(
        lines.contains(&"groups="),
        "supplementary groups were not cleared: {text}"
    );
    for p in &outside {
        let want = format!("proc={}:{}", libc::EACCES, p.display());
        assert!(
            lines.contains(&want.as_str()),
            "expected EACCES writing {}; got: {text}",
            p.display()
        );
    }
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn exec_uid_cannot_signal_the_agent() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("signal");
    let (mut client, agent) = start_root_agent(&dir);
    let out = client
        .exec(&ExecReq {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import os, signal, sys\ntry:\n os.kill(int(sys.argv[1]), signal.SIGTERM)\n print('kill=signalled')\nexcept OSError as e:\n print('kill=' + str(e.errno))\n".into(),
                agent.pid.to_string(),
            ],
            cwd: Some("/tmp".into()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("exec signal probe");
    assert_eq!(
        out.code,
        Some(0),
        "probe failed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).expect("probe stdout is UTF-8");
    let want_kill = format!("kill={}", libc::EPERM);
    assert!(
        text.contains(&want_kill),
        "expected EPERM signalling the agent; got: {text}"
    );
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn exec_uid_clears_supplementary_groups() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("groups");
    let (mut client, agent) = start_root_agent(&dir);
    let out = client
        .exec(&ExecReq {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import os; print(','.join(str(g) for g in sorted(os.getgroups())))".into(),
            ],
            cwd: Some("/tmp".into()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("exec groups probe");
    assert_eq!(
        out.code,
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let groups = String::from_utf8(out.stdout).expect("groups stdout is UTF-8");
    assert_eq!(
        groups.trim(),
        "",
        "supplementary groups were not cleared: {groups:?}"
    );
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn put_and_get_run_as_the_exec_uid() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("files");
    let work = dir.join("work");
    std::fs::create_dir(&work).unwrap();
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o777)).unwrap();
    let root_only = dir.join("root-only");
    std::fs::create_dir(&root_only).unwrap();
    std::fs::set_permissions(&root_only, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (mut client, agent) = start_root_agent(&dir);
    let target = work.join("owned.txt");
    let target_str = target.to_string_lossy().into_owned();
    let written = client
        .put(&target_str, 0o600, b"hello")
        .expect("put as exec uid");
    assert_eq!(written, 5);
    let out = client
        .exec(&ExecReq {
            argv: vec![
                "/usr/bin/stat".into(),
                "-c".into(),
                "%u:%g %a".into(),
                target_str.clone(),
            ],
            cwd: Some("/tmp".into()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("stat put file");
    assert_eq!(
        out.code,
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let want_stat = format!("{EXEC_UID}:{EXEC_GID} 600");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        want_stat,
        "put file ownership/mode"
    );
    let got = client.get(&target_str, 1024).expect("get as exec uid");
    assert_eq!(got, b"hello");
    let denied_path = root_only.join("no").to_string_lossy().into_owned();
    // 1 MiB is more than the pipe holds, so the failed write returns through `failed()` and must
    // carry the child's real errno rather than the broken pipe.
    let denied_data = vec![0u8; 1024 * 1024];
    match client.put(&denied_path, 0o600, &denied_data) {
        Err(ProtoError::Remote { code, message }) => {
            assert_eq!(code, proto::code::IO);
            assert!(
                message.contains("Permission denied"),
                "the child's real error must be reported, not a broken pipe: {message}"
            );
            assert!(
                !message.contains("Broken pipe"),
                "a broken pipe hid the child's error: {message}"
            );
        }
        other => panic!("put into a root-only directory must fail: {other:?}"),
    }
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn get_refuses_a_root_only_file() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("get-root-only");
    let root_only = dir.join("secret");
    std::fs::write(&root_only, b"secret").unwrap();
    std::fs::set_permissions(&root_only, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (mut client, agent) = start_root_agent(&dir);
    let path = root_only.to_string_lossy().into_owned();
    let got = client.get(&path, 1024);
    assert!(
        matches!(got, Err(ProtoError::Remote { code, .. }) if code == proto::code::IO),
        "get of a root-only file must fail as the exec uid: {got:?}"
    );
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dropped_exec_can_write_dev_stdout_and_stderr() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("dev-stdio");
    let (mut client, agent) = start_root_agent(&dir);
    let out = client
        .exec(&ExecReq {
            argv: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo out > /dev/stdout; echo err > /dev/stderr".into(),
            ],
            cwd: Some("/tmp".into()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("exec dev stdout/stderr");
    assert_eq!(
        out.code,
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("out"),
        "stdout did not arrive: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("err"),
        "stderr did not arrive: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn large_get_fills_each_file_chunk_frame() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("large-get");
    let file = dir.join("big");
    let file_len: u64 = 520 * 1024 * 1024;
    let f = std::fs::File::create(&file).unwrap();
    f.set_len(file_len).unwrap();
    drop(f);
    let (mut stream, agent) = start_root_agent_stream(&dir);
    let req = proto::GetReq {
        path: file.to_string_lossy().into_owned(),
    };
    let payload = req.encode().unwrap();
    proto::write_frame(&mut stream, 1, proto::GET, &payload).unwrap();
    let mut frames = 0usize;
    let mut bytes = 0u64;
    loop {
        let frame = proto::read_frame(&mut stream, proto::MAX_FRAME).expect("read frame");
        assert_eq!(frame.id, 1);
        match frame.kind {
            proto::FILE_CHUNK => {
                let data = proto::decode_file_chunk(&frame.payload).unwrap();
                assert!(!data.is_empty());
                frames += 1;
                bytes += data.len() as u64;
            }
            proto::OK => break,
            other => panic!("unexpected frame kind {other:#x}"),
        }
    }
    assert_eq!(bytes, file_len);
    // 520 MiB at 64 KiB per frame is 8,320 frames, well under the node's 65,536-frame limit;
    // without filling each frame an 8 KiB pipe read would send 66,560 frames and be refused.
    assert_eq!(
        frames, 8320,
        "large get did not fill each 64 KiB file frame"
    );
    assert!(frames < 65_536);
    drop(stream);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn exec_sets_home_to_the_exec_uid_passwd_home() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("home");
    let (mut client, agent) = start_root_agent(&dir);
    let expected = exec_home(EXEC_UID).expect("passwd home for exec uid");
    let out = client
        .exec(&ExecReq {
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import os; print(os.environ.get('HOME', '<unset>'))".into(),
            ],
            env: vec![("HOME".into(), "/wrong".into())],
            cwd: Some("/tmp".into()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("exec HOME probe");
    assert_eq!(
        out.code,
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let home = String::from_utf8(out.stdout).expect("HOME stdout is UTF-8");
    assert_eq!(
        home.trim(),
        expected.as_str(),
        "the agent did not set HOME to the exec uid's passwd home"
    );
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn exec_cwd_is_entered_after_the_drop() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("cwd");
    let work = dir.join("workspace");
    std::fs::create_dir(&work).unwrap();
    let work_str = std::fs::canonicalize(&work)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let owner = format!("{EXEC_UID}:{EXEC_GID}");
    let status = Command::new("sudo")
        .args(["-n", "chown", owner.as_str()])
        .arg(&work)
        .status()
        .expect("sudo chown workspace");
    assert!(status.success(), "sudo chown failed: {status:?}");
    let status = Command::new("sudo")
        .args(["-n", "chmod", "700"])
        .arg(&work)
        .status()
        .expect("sudo chmod workspace");
    assert!(status.success(), "sudo chmod failed: {status:?}");
    let root_only = dir.join("root-only");
    std::fs::create_dir(&root_only).unwrap();
    std::fs::set_permissions(&root_only, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (mut client, agent) = start_root_agent(&dir);
    let out = client
        .exec(&ExecReq {
            argv: vec!["/bin/pwd".into()],
            cwd: Some(work_str.clone()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("exec pwd in the exec-uid workspace");
    assert_eq!(
        out.code,
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        work_str.as_str(),
        "the child did not enter the workspace as the exec uid"
    );
    let denied = client.exec(&ExecReq {
        argv: vec!["/bin/true".into()],
        cwd: Some(root_only.to_string_lossy().into_owned()),
        deadline_ms: 5000,
        ..Default::default()
    });
    assert!(
        matches!(denied, Err(ProtoError::Remote { code, .. }) if code == proto::code::IO),
        "a directory the exec uid cannot enter must fail the exec: {denied:?}"
    );
    drop(client);
    agent.finish();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn agent_startup_refuses_uid_without_passwd_entry() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let child = Command::new("sudo")
        .args([
            "-n",
            "timeout",
            "10",
            AGENT,
            "--exec-uid",
            "4294967295",
            "--exec-gid",
            "65534",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sudo castellan-agent");
    let (status, err) = wait_agent(child, Duration::from_secs(5));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(1),
        "a uid without a passwd home must fail startup: {err}"
    );
    assert!(
        err.contains("passwd entry or empty home"),
        "missing passwd-home refusal message; stderr: {err}"
    );
}

struct SetuidId {
    path: PathBuf,
}

impl Drop for SetuidId {
    fn drop(&mut self) {
        let _ = Command::new("sudo")
            .args(["-n", "chmod", "000"])
            .arg(&self.path)
            .status();
        if std::fs::remove_file(&self.path).is_err() {
            let _ = Command::new("sudo")
                .args(["-n", "rm", "-f"])
                .arg(&self.path)
                .status();
        }
    }
}

fn make_setuid_root_id(dir: &Path) -> SetuidId {
    let dst = dir.join("id");
    std::fs::copy("/usr/bin/id", &dst).expect("copy /usr/bin/id");
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
    let status = Command::new("sudo")
        .args(["-n", "chown", "root:root"])
        .arg(&dst)
        .status()
        .expect("sudo chown");
    assert!(status.success(), "sudo chown failed: {status:?}");
    let status = Command::new("sudo")
        .args(["-n", "chmod", "4755"])
        .arg(&dst)
        .status()
        .expect("sudo chmod");
    assert!(status.success(), "sudo chmod failed: {status:?}");
    let meta = std::fs::metadata(&dst).unwrap();
    assert_eq!(meta.uid(), 0, "setuid test binary is not owned by root");
    assert_ne!(meta.mode() & 0o4000, 0, "setuid bit not set");
    SetuidId { path: dst }
}

#[test]
fn setuid_root_binary_does_not_regain_root() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("suid");
    let binary = make_setuid_root_id(&dir);
    let (mut client, agent) = start_root_agent(&dir);
    let out = client
        .exec(&ExecReq {
            argv: vec![binary.path.display().to_string(), "-u".into()],
            cwd: Some("/tmp".into()),
            deadline_ms: 5000,
            ..Default::default()
        })
        .expect("exec setuid id -u");
    assert_eq!(
        out.code,
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("id stdout is UTF-8");
    let want = EXEC_UID.to_string();
    assert_eq!(
        stdout.trim(),
        want,
        "setuid-root binary regained root or printed another uid: {stdout:?}"
    );
    drop(client);
    agent.finish();
    drop(binary);
    let _ = std::fs::remove_dir_all(dir);
}

fn spawn_agent(args: &[&str]) -> Child {
    Command::new(AGENT)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn castellan-agent")
}

fn wait_agent(child: Child, timeout: Duration) -> (Option<ExitStatus>, String) {
    let mut child = child;
    let stderr = child.stderr.take();
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().expect("try_wait castellan-agent") {
            Some(status) => break Some(status),
            None if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let mut text = String::new();
    if let Some(mut stderr) = stderr {
        let _ = stderr.read_to_string(&mut text);
    }
    (status, text)
}

#[test]
fn transfer_probe_requires_exec_uid_access() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("probe");
    let ok_dir = dir.join("ok");
    std::fs::create_dir(&ok_dir).unwrap();
    std::fs::set_permissions(&ok_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ok = ok_dir.join("castellan-agent");
    std::fs::copy(AGENT, &ok).expect("copy accessible transfer binary");
    std::fs::set_permissions(&ok, std::fs::Permissions::from_mode(0o755)).unwrap();
    let blocked_dir = dir.join("blocked");
    std::fs::create_dir(&blocked_dir).unwrap();
    let bad = blocked_dir.join("castellan-agent");
    std::fs::copy(AGENT, &bad).expect("copy blocked transfer binary");
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let exe = std::env::current_exe().expect("current test exe");
    let mut command = Command::new("sudo");
    command
        .arg("-n")
        .arg("/usr/bin/env")
        .arg(format!("CASTELLAN_O6B_PROBE_OK={}", ok.display()))
        .arg(format!("CASTELLAN_O6B_PROBE_BAD={}", bad.display()))
        .arg(exe.to_str().expect("test exe path is UTF-8"))
        .arg("--exact")
        .arg("o6b_transfer_probe_helper")
        .arg("--nocapture");
    let child = command
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sudo transfer probe helper");
    let (status, err) = wait_agent(child, Duration::from_secs(10));
    assert!(
        matches!(status, Some(s) if s.success()),
        "transfer probe helper failed: {err}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn agent_startup_refuses_when_transfer_probe_fails() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tmpdir("probe-startup");
    let blocked_dir = dir.join("blocked");
    std::fs::create_dir(&blocked_dir).unwrap();
    let bin = blocked_dir.join("castellan-agent");
    std::fs::copy(AGENT, &bin).expect("copy blocked agent");
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let child = Command::new("sudo")
        .args(["-n", "timeout", "10"])
        .arg(&bin)
        .args(["--exec-uid", "65534", "--exec-gid", "65534"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sudo castellan-agent");
    let (status, err) = wait_agent(child, Duration::from_secs(10));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(1),
        "a failing transfer probe must stop startup: {err}"
    );
    assert!(
        err.contains("cannot run transfer binary"),
        "missing transfer-probe refusal message; stderr: {err}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn agent_reports_exec_uid_fallback_and_require_refuses_without_flags() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut child = spawn_agent(&[]);
    let stderr = child.stderr.take().expect("stderr pipe");
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = String::new();
    let mut reported = false;
    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                seen.push_str(&line);
                seen.push('\n');
                if line.contains("execs run as the agent") {
                    reported = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    assert!(
        reported,
        "agent without --exec-uid did not say execs run as the agent; stderr: {seen}"
    );
    let child = spawn_agent(&["--require-exec-uid"]);
    let (status, err) = wait_agent(child, Duration::from_secs(5));
    let status = status.expect("--require-exec-uid did not exit within 5 s");
    assert_eq!(status.code(), Some(2), "stderr: {err}");
    assert!(
        err.contains("--require-exec-uid needs --exec-uid and --exec-gid"),
        "require refusal message missing; stderr: {err}"
    );
    // One flag without the other, uid 0, and the agent's own uid are refused as bad flags.
    let child = spawn_agent(&["--exec-uid", "65534"]);
    let (status, err) = wait_agent(child, Duration::from_secs(5));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(2),
        "one flag without the other: {err}"
    );
    let child = spawn_agent(&["--exec-uid", "0", "--exec-gid", "65534"]);
    let (status, err) = wait_agent(child, Duration::from_secs(5));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(2),
        "uid 0 must be refused: {err}"
    );
    let child = spawn_agent(&["--exec-uid", "65534", "--exec-gid", "0"]);
    let (status, err) = wait_agent(child, Duration::from_secs(5));
    assert_eq!(
        status.and_then(|s| s.code()),
        Some(2),
        "gid 0 must be refused: {err}"
    );
    let agent_uid = unsafe { libc::getuid() };
    let agent_gid = unsafe { libc::getgid() };
    if agent_uid != 0 {
        let own = agent_uid.to_string();
        let child = spawn_agent(&["--exec-uid", own.as_str(), "--exec-gid", "65534"]);
        let (status, err) = wait_agent(child, Duration::from_secs(5));
        assert_eq!(
            status.and_then(|s| s.code()),
            Some(2),
            "the agent's own uid must be refused: {err}"
        );
        // The flags need root (uid 0): ambient capabilities make a non-root drop unsafe.
        let child = spawn_agent(&["--exec-uid", "65534", "--exec-gid", "65534"]);
        let (status, err) = wait_agent(child, Duration::from_secs(5));
        assert_eq!(
            status.and_then(|s| s.code()),
            Some(1),
            "a non-root agent must refuse the flags: {err}"
        );
        assert!(
            err.contains("need the agent to run as uid 0"),
            "root requirement message missing; stderr: {err}"
        );
    }
    if agent_gid != 0 {
        let own_gid = agent_gid.to_string();
        let child = spawn_agent(&["--exec-uid", "65534", "--exec-gid", own_gid.as_str()]);
        let (status, err) = wait_agent(child, Duration::from_secs(5));
        assert_eq!(
            status.and_then(|s| s.code()),
            Some(2),
            "the agent's own gid must be refused: {err}"
        );
    }
}
