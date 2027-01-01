//! L8h: one real boot of the guest image on GitHub's hosted runner (ADR 0017 decision 5).
//!
//! Without `CASTELLAN_BOOT=1` this test prints SKIPPED and returns: the offline gate has no KVM
//! and no assembled image. With it, a missing or unwritable `/dev/kvm` is a failure, never a skip.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use castellan_guest::ExecOutcome;
use castellan_guest::client::{self as guest_client, Client, Limits};
use castellan_guest::proto::{self, ExecReq, STOP_PORT};
use castellan_microvm::jailer::isolate_root;
use castellan_microvm::launch::{Artefact, LaunchSpec, Observed, Sha256, Vsock};

const CHANNEL_PORT: u32 = 1024;
const EXEC_DEADLINE_MS: u32 = 60_000;
const IMAGE_ENV: &str = "CASTELLAN_BOOT_IMAGE";
const KERNEL_ENV: &str = "CASTELLAN_BOOT_KERNEL";
const FIRECRACKER_ENV: &str = "CASTELLAN_BOOT_FIRECRACKER";
const WORK_ENV: &str = "CASTELLAN_BOOT_WORK";

fn env_path(name: &str) -> PathBuf {
    match std::env::var_os(name) {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => panic!("{name} is not set"),
    }
}

fn sha256_hex(path: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("run sha256sum");
    assert!(
        out.status.success(),
        "sha256sum failed for {}",
        path.display()
    );
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .expect("sha256sum digest")
        .to_string()
}

fn sudo(args: &[&str]) {
    let status = Command::new("sudo")
        .arg("-n")
        .args(args)
        .status()
        .expect("run sudo");
    assert!(status.success(), "sudo {args:?} failed: {status}");
}

fn wait_vsock(path: &Path, child: &mut Child, console: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if path.exists() {
            // Firecracker runs as root inside the chroot, so the socket it creates is root-owned;
            // the test process connects as the job user, so the socket must be writable by it.
            let path_str = path.to_str().expect("utf-8 socket path");
            sudo(&["chmod", "0666", path_str]);
            return;
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "Firecracker exited before creating {}: {status}; console:\n{}",
                path.display(),
                fs::read_to_string(console).unwrap_or_default()
            );
        }
        assert!(
            Instant::now() < deadline,
            "Firecracker did not create {} in {timeout:?}; console:\n{}",
            path.display(),
            fs::read_to_string(console).unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(100));
    }
}

fn connect_channel(vsock: &Path) -> UnixStream {
    let limits = Limits::default();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match guest_client::connect_port(vsock, CHANNEL_PORT, &limits) {
            Ok(stream) => return stream,
            Err(e) => {
                assert!(
                    Instant::now() < deadline,
                    "the guest agent did not accept a connection on port {CHANNEL_PORT}: {e}"
                );
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn sh(client: &mut Client<UnixStream>, script: &str) -> ExecOutcome {
    let req = ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        cwd: Some("/workspace".into()),
        deadline_ms: 10_000,
        stdout_cap: 64 * 1024,
        stderr_cap: 64 * 1024,
        ..Default::default()
    };
    client
        .exec(&req)
        .unwrap_or_else(|e| panic!("exec {script:?} failed: {e}"))
}

fn ok_stdout(out: ExecOutcome, what: &str) -> String {
    assert_eq!(
        out.code,
        Some(0),
        "{what}: exit {:?}, stderr: {}",
        out.code,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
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

/// The Firecracker process, killed if the test panics before it exits.
struct Vm {
    child: Child,
}

impl Drop for Vm {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = Command::new("sudo")
                .args(["-n", "pkill", "-9", "-x", "firecracker"])
                .status();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
fn boot_proves_l8h() {
    if std::env::var_os("CASTELLAN_BOOT").as_deref() != Some(OsStr::new("1")) {
        println!(
            "SKIPPED: CASTELLAN_BOOT=1 is not set; the hosted boot gate is the only place this test runs"
        );
        return;
    }
    if !cfg!(target_os = "linux") {
        panic!("CASTELLAN_BOOT=1 needs Linux with KVM");
    }
    if let Err(e) = OpenOptions::new().read(true).write(true).open("/dev/kvm") {
        panic!("CASTELLAN_BOOT=1 but /dev/kvm is not writable: {e}");
    }
    let image = env_path(IMAGE_ENV);
    let kernel = env_path(KERNEL_ENV);
    let firecracker = env_path(FIRECRACKER_ENV);
    let work = env_path(WORK_ENV);
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).expect("create boot work dir");
    let chroot_base = work.join("jailer");
    let exec_file = PathBuf::from("/usr/local/bin/firecracker");
    let root = isolate_root(&chroot_base, &exec_file, "iso-1").expect("isolate root");
    fs::create_dir_all(root.join("dev")).expect("create chroot dev");
    let kernel_path = root.join("vmlinux");
    let rootfs_path = root.join("root.raw");
    let vsock_path = root.join("vsock-iso-1.sock");
    fs::copy(&kernel, &kernel_path).expect("copy kernel into chroot");
    fs::copy(&image, &rootfs_path).expect("copy image into chroot");
    fs::copy(&firecracker, root.join("firecracker")).expect("copy firecracker into chroot");
    fs::set_permissions(root.join("firecracker"), fs::Permissions::from_mode(0o755))
        .expect("chmod firecracker");
    let dev_kvm = root.join("dev/kvm");
    let dev_kvm_str = dev_kvm.to_str().expect("utf-8 kvm path");
    sudo(&["mknod", dev_kvm_str, "c", "10", "232"]);
    sudo(&["chmod", "0666", dev_kvm_str]);

    let kernel_sha = Sha256::parse(&sha256_hex(&kernel_path)).expect("kernel digest");
    let rootfs_sha = Sha256::parse(&sha256_hex(&rootfs_path)).expect("rootfs digest");
    let spec = LaunchSpec {
        id: "iso-1".into(),
        exec_file: exec_file.clone(),
        chroot_base: chroot_base.clone(),
        kernel: Artefact {
            path: kernel_path.clone(),
            sha256: kernel_sha,
        },
        rootfs: Artefact {
            path: rootfs_path.clone(),
            sha256: rootfs_sha,
        },
        vcpus: 2,
        mem_mib: 1024,
        vsocks: vec![Vsock {
            guest_cid: 3,
            uds: vsock_path.clone(),
        }],
        network: None,
    };
    let observed = Observed::new()
        .with(kernel_path.clone(), kernel_sha)
        .with(rootfs_path.clone(), rootfs_sha);
    let config = spec.launch_config(&observed).expect("launch config");
    fs::write(&config.config_path, &config.json).expect("write config.json");

    let console_path = work.join("console.log");
    let log_path = work.join("firecracker.log");
    let stdout = File::create(&console_path).expect("create console log");
    let stderr = File::create(&log_path).expect("create firecracker log");
    let mut command = Command::new("sudo");
    command
        .args(["-n", "chroot"])
        .arg(&root)
        .args(["/firecracker", "--no-api", "--config-file", "/config.json"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    command.process_group(0);
    let mut vm = Vm {
        child: command.spawn().expect("spawn firecracker"),
    };
    wait_vsock(
        &vsock_path,
        &mut vm.child,
        &console_path,
        Duration::from_secs(30),
    );
    let stream = connect_channel(&vsock_path);
    let mut client = Client::new(stream);

    let out = ok_stdout(sh(&mut client, "cat /proc/1/comm"), "PID 1 comm");
    assert_eq!(out.trim(), "castellan-init", "PID 1 is castellan-init");

    let out = ok_stdout(
        sh(
            &mut client,
            "stat -c '%u:%g' /usr/local/bin/castellan-agent",
        ),
        "agent owner",
    );
    assert_eq!(out.trim(), "0:0", "agent binary is owned by 0:0");

    let probe = "printf 'uid=%s\\n' \"$(id -u)\"; printf 'gid=%s\\n' \"$(id -g)\"; printf 'groups=%s\\n' \"$(sed -n 's/^Groups:[[:space:]]*//p' /proc/self/status)\"; printf 'nnp=%s\\n' \"$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/self/status)\"; printf 'cgroup=%s\\n' \"$(sed -n 's/^[0-9]*:[0-9]*:\\(.*\\)$/\\1/p' /proc/self/cgroup)\"; printf 'kernel=%s\\n' \"$(uname -r)\"";
    let out = ok_stdout(sh(&mut client, probe), "exec identity probe");
    let field = |key: &str| -> String {
        let prefix = format!("{key}=");
        out.lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("missing {key} in exec identity probe: {out:?}"))
            .to_string()
    };
    assert_eq!(field("uid"), "1000", "exec runs as uid 1000");
    assert_eq!(field("gid"), "1000", "exec runs as gid 1000");
    assert_eq!(field("groups"), "", "exec has no supplementary groups");
    assert_eq!(field("nnp"), "1", "exec runs under NO_NEW_PRIVS");
    assert!(
        field("cgroup").starts_with("/castellan/exec-"),
        "exec runs in its own cgroup, got {:?}",
        field("cgroup")
    );
    assert_eq!(
        field("kernel"),
        "6.1.188+",
        "guest runs the pinned kernel 6.1.188"
    );

    let out = sh(
        &mut client,
        "touch /tmp/castellan-boot-tmp && touch /workspace/castellan-boot-ws && stat -c '%n %u:%g %a' /workspace /tmp",
    );
    let out = ok_stdout(out, "writable /tmp and workspace");
    let mut workspace_ok = false;
    let mut tmp_ok = false;
    for line in out.lines() {
        match line {
            "/workspace 1000:1000 755" => workspace_ok = true,
            "/tmp 0:0 1777" => tmp_ok = true,
            _ => {}
        }
    }
    assert!(
        workspace_ok,
        "the workspace is owned by 1000:1000 with mode 755: {out:?}"
    );
    assert!(tmp_ok, "/tmp is owned by 0:0 with mode 1777: {out:?}");

    let payload = b"castellan-l8h-roundtrip\n";
    let written = client
        .put("/workspace/roundtrip", 0o644, payload)
        .expect("put into the workspace");
    assert_eq!(written, payload.len() as u64, "put wrote every byte");
    let got = client
        .get("/workspace/roundtrip", 4096)
        .expect("get from the workspace");
    assert_eq!(got, payload, "put and get round-trip");
    let out = ok_stdout(
        sh(&mut client, "stat -c '%u:%g' /workspace/roundtrip"),
        "roundtrip owner",
    );
    assert_eq!(out.trim(), "1000:1000", "put file is owned by 1000:1000");

    let out = ok_stdout(
        sh(
            &mut client,
            "if command -v sshd >/dev/null 2>&1; then echo sshd=present; else echo sshd=absent; fi",
        ),
        "sshd absent from PATH",
    );
    assert!(
        out.contains("sshd=absent"),
        "sshd is absent from PATH: {out:?}"
    );

    let marker = format!("castellan-l8h-marker-{}", std::process::id());
    let script = format!("printf '%s' '{marker}' > /workspace/marker; echo ready; exec sleep 300");
    let req = ExecReq {
        argv: vec!["/bin/sh".into(), "-c".into(), script],
        cwd: Some("/workspace".into()),
        deadline_ms: EXEC_DEADLINE_MS,
        stdout_cap: 4096,
        stderr_cap: 4096,
        ..Default::default()
    };
    let (ready_tx, ready_rx) = mpsc::channel();
    let exec_thread = thread::spawn(move || {
        let mut sent = false;
        client.exec_with(&req, |_, data| {
            if !sent && String::from_utf8_lossy(data).contains("ready") {
                sent = true;
                let _ = ready_tx.send(());
            }
        })
    });
    ready_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("the long exec printed ready before the stop");
    assert!(
        !exec_thread.is_finished(),
        "the long silent exec is live before the stop"
    );
    let limits = Limits::default();
    let dropped = guest_client::connect_port(&vsock_path, STOP_PORT, &limits)
        .expect("stop port accepts a connection");
    drop(dropped);
    let mut wrong = guest_client::connect_port(&vsock_path, STOP_PORT, &limits)
        .expect("stop port accepts a second connection");
    proto::write_frame(&mut wrong, 1, proto::QUIESCE, &[])
        .expect("send a wrong frame to the stop port");
    drop(wrong);
    let stop_started = Instant::now();
    guest_client::stop(&vsock_path, STOP_PORT, &limits).expect("STOP accepted");
    let outcome = exec_thread
        .join()
        .expect("exec thread")
        .expect("exec outcome after STOP");
    assert_eq!(
        outcome.signal,
        Some(9),
        "STOP ends the live exec with EXEC_EXIT signal 9"
    );
    assert_eq!(outcome.code, None, "the stopped exec has no exit code");
    assert!(
        !outcome.timed_out,
        "STOP ends the live exec with EXEC_EXIT signal 9 and timed_out false"
    );
    let stop_elapsed = stop_started.elapsed();
    assert!(
        stop_elapsed < Duration::from_secs(10),
        "STOP ends the live exec in under 10 s, took {stop_elapsed:?}"
    );

    let status = wait_exit(&mut vm.child, Duration::from_secs(30))
        .expect("Firecracker exits after the stop");
    assert!(status.success(), "Firecracker exits cleanly: {status}");

    let console = fs::read_to_string(&console_path).unwrap_or_default();
    assert!(
        console.contains("PID 1 exiting with code 0"),
        "console shows PID 1 exiting with code 0:\n{console}"
    );
    assert!(
        !console.contains("Kernel panic"),
        "console has no Kernel panic:\n{console}"
    );

    let copy = work.join("root-copy.raw");
    fs::copy(&rootfs_path, &copy).expect("copy root.raw after the stop");
    let e2fsck = Command::new("e2fsck")
        .arg("-fy")
        .arg(&copy)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run e2fsck -fy");
    let code = e2fsck.code().unwrap_or(-1);
    assert!(
        (0..=1).contains(&code),
        "e2fsck -fy replay failed: {e2fsck}"
    );
    let debugfs = Command::new("debugfs")
        .arg("-R")
        .arg("cat /workspace/marker")
        .arg(&copy)
        .output()
        .expect("run debugfs");
    let read_back = String::from_utf8_lossy(&debugfs.stdout);
    assert_eq!(
        &*read_back,
        marker.as_str(),
        "marker is on disk after the stop (debugfs stderr: {})",
        String::from_utf8_lossy(&debugfs.stderr)
    );

    let auth_keys = Command::new("debugfs")
        .arg("-R")
        .arg("stat /root/.ssh/authorized_keys")
        .arg(&copy)
        .output()
        .expect("run debugfs");
    let mut auth_text = String::from_utf8_lossy(&auth_keys.stdout).into_owned();
    auth_text.push_str(&String::from_utf8_lossy(&auth_keys.stderr));
    assert!(
        auth_text.contains("File not found"),
        "no authorized_keys exists (debugfs: {auth_text:?})"
    );
}
