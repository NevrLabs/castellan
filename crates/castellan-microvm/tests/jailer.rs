//! The jailer invocation: one golden file, and one test per refusal.

use std::path::{Path, PathBuf};

use castellan_microvm::Refusal;
use castellan_microvm::jailer::{
    Cgroup, Invocation, JailerSpec, Seccomp, invocation, isolate_root,
};

const CONFIG: &str = "/srv/jailer/firecracker/iso-1/root/config.json";

fn spec() -> JailerSpec {
    JailerSpec {
        id: "iso-1".into(),
        exec_file: PathBuf::from("/usr/local/bin/firecracker"),
        uid: 10001,
        gid: 10001,
        chroot_base: PathBuf::from("/srv/jailer"),
        cgroups: vec![
            Cgroup {
                key: "memory.max".into(),
                value: "1073741824".into(),
            },
            Cgroup {
                key: "cpu.max".into(),
                value: "200000 100000".into(),
            },
        ],
        new_pid_ns: true,
        netns: None,
        seccomp: Seccomp::Builtin,
        guest_args: vec!["--no-api".into(), "--config-file".into(), CONFIG.into()],
    }
}

fn refused(result: Result<Invocation, Refusal>) -> &'static str {
    match result {
        Ok(inv) => panic!("expected a refusal, got {:?}", inv.argv),
        Err(e) => e.rule,
    }
}

fn golden_argv() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("jailer.invocation.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_golden_invocation_is_exactly_what_the_jailer_is_exec_d_with() {
    let inv = invocation(&spec(), false).unwrap();
    assert_eq!(inv.argv, golden_argv());
    assert!(
        inv.env.is_empty(),
        "the jailer clears the environment; we pass none"
    );
}

#[test]
fn the_isolate_root_follows_the_jailers_own_layout() {
    let root = isolate_root(
        Path::new("/srv/jailer"),
        Path::new("/usr/local/bin/firecracker"),
        "iso-1",
    )
    .unwrap();
    assert_eq!(root, Path::new("/srv/jailer/firecracker/iso-1/root"));
}

#[test]
fn a_root_uid_or_gid_is_refused() {
    let mut s = spec();
    s.uid = 0;
    assert_eq!(refused(invocation(&s, false)), "privileged uid");
    let mut s = spec();
    s.gid = 0;
    assert_eq!(refused(invocation(&s, false)), "privileged uid");
}

#[test]
fn an_existing_chroot_is_refused() {
    assert_eq!(refused(invocation(&spec(), true)), "chroot already exists");
}

#[test]
fn an_unbounded_cgroup_is_refused() {
    let mut s = spec();
    s.cgroups.retain(|c| c.key != "memory.max");
    assert_eq!(refused(invocation(&s, false)), "unbounded cgroup");

    let mut s = spec();
    s.cgroups[0].value = "max".into();
    assert_eq!(refused(invocation(&s, false)), "unbounded cgroup");

    let mut s = spec();
    s.cgroups[1].value = "".into();
    assert_eq!(refused(invocation(&s, false)), "unbounded cgroup");
}

#[test]
fn a_network_namespace_is_refused() {
    let mut s = spec();
    s.netns = Some(PathBuf::from("/var/run/netns/tap0"));
    assert_eq!(refused(invocation(&s, false)), "network namespace");
}

#[test]
fn seccomp_cannot_be_turned_off_and_a_missing_pid_namespace_is_refused() {
    let mut s = spec();
    s.seccomp = Seccomp::Disabled;
    assert_eq!(refused(invocation(&s, false)), "seccomp");

    let mut s = spec();
    s.new_pid_ns = false;
    assert_eq!(refused(invocation(&s, false)), "new PID namespace required");
}

#[test]
fn an_invalid_jail_id_is_refused() {
    let long = "x".repeat(65);
    for id in ["", "iso/1", "iso 1", long.as_str()] {
        let mut s = spec();
        s.id = id.to_string();
        assert_eq!(
            refused(invocation(&s, false)),
            "invalid jailer id",
            "id {id:?}"
        );
    }
}

#[test]
fn a_config_outside_the_chroot_is_refused() {
    let mut s = spec();
    s.guest_args = vec![
        "--no-api".into(),
        "--config-file".into(),
        "/etc/castellan/config.json".into(),
    ];
    assert_eq!(refused(invocation(&s, false)), "path outside the chroot");

    let mut s = spec();
    s.guest_args = vec!["--no-api".into()];
    assert_eq!(refused(invocation(&s, false)), "config outside the chroot");
}

#[test]
fn an_argument_outside_the_a1_launcher_is_refused() {
    let mut s = spec();
    s.guest_args.push("--api-sock".into());
    assert_eq!(refused(invocation(&s, false)), "unexpected exec argument");
}

#[test]
fn the_argv_carries_no_shell_string_and_no_daemonize() {
    let inv = invocation(&spec(), false).unwrap();
    for forbidden in ["--daemonize", "--netns", "--seccomp-filter"] {
        assert!(
            !inv.argv.iter().any(|a| a == forbidden),
            "{forbidden} has no place in an A1 invocation"
        );
    }
    assert!(inv.argv.iter().any(|a| a == "--new-pid-ns"));
    assert_eq!(inv.argv.last().unwrap().as_str(), CONFIG);
}
