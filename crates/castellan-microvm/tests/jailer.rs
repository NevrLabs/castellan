//! The jailer invocation: one hand-written golden, and one test per refusal.

use std::path::{Path, PathBuf};

use castellan_microvm::Refusal;
use castellan_microvm::jailer::{
    Cgroup, ChrootEntry, ChrootPlan, EntryKind, HostIds, Invocation, JailerSpec, Resources,
    Seccomp, check_guest_args, invocation, isolate_root,
};
use castellan_microvm::launch::{Artefact, LaunchSpec, Sha256, Vsock};

const ROOT: &str = "/srv/jailer/firecracker/iso-1/root";
const UID: u32 = 1_000_001;
const KERNEL_SHA: &str = "c7f899cbd24b856bca2a6db1736a48f90b4fe1f75cd3f53e775f36d8e8b00a40";
const ROOT_SHA: &str = "3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d";

/// The chroot as the node populated it: exactly these three files, owned by the isolate uid.
static ENTRIES: [ChrootEntry<'static>; 3] = [
    ChrootEntry {
        name: "config.json",
        kind: EntryKind::File,
        uid: UID,
    },
    ChrootEntry {
        name: "vmlinux",
        kind: EntryKind::File,
        uid: UID,
    },
    ChrootEntry {
        name: "root.raw",
        kind: EntryKind::File,
        uid: UID,
    },
];

fn launch() -> LaunchSpec {
    LaunchSpec {
        id: "iso-1".into(),
        exec_file: PathBuf::from("/usr/local/bin/firecracker"),
        chroot_base: PathBuf::from("/srv/jailer"),
        kernel: Artefact {
            path: PathBuf::from(format!("{ROOT}/vmlinux")),
            sha256: Sha256::parse(KERNEL_SHA).unwrap(),
        },
        rootfs: Artefact {
            path: PathBuf::from(format!("{ROOT}/root.raw")),
            sha256: Sha256::parse(ROOT_SHA).unwrap(),
        },
        vcpus: 2,
        mem_mib: 1024,
        vsocks: vec![Vsock {
            guest_cid: 3,
            uds: PathBuf::from(format!("{ROOT}/vsock.sock")),
        }],
        network: None,
    }
}

fn cgroups() -> Vec<Cgroup> {
    vec![
        Cgroup {
            key: "cpu.max".into(),
            value: "200000 100000".into(),
        },
        Cgroup {
            key: "io.max".into(),
            value: "8:0 rbps=104857600 wbps=52428800".into(),
        },
        Cgroup {
            key: "memory.max".into(),
            value: "1342177280".into(),
        },
        Cgroup {
            key: "memory.swap.max".into(),
            value: "0".into(),
        },
        Cgroup {
            key: "pids.max".into(),
            value: "512".into(),
        },
    ]
}

fn spec_with<'a>(entries: &'a [ChrootEntry<'a>]) -> JailerSpec<'a> {
    JailerSpec {
        jailer_path: PathBuf::from("/usr/local/bin/jailer"),
        uid: UID,
        gid: UID,
        host: HostIds {
            uid: 1000,
            gid: 1000,
        },
        resources: Resources {
            vcpus: 2,
            mem_mib: 1024,
        },
        cgroups: cgroups(),
        netns: Some(PathBuf::from("/var/run/netns/castellan-iso-1")),
        seccomp: Seccomp::Builtin,
        chroot: ChrootPlan { entries },
    }
}

fn spec() -> JailerSpec<'static> {
    spec_with(&ENTRIES)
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
    let inv = invocation(&spec(), &launch()).unwrap();
    assert_eq!(inv.argv, golden_argv());
    assert!(
        inv.env.is_empty(),
        "the jailer clears the environment; we pass none"
    );
}

#[test]
fn the_forwarded_config_path_is_the_one_the_jailed_process_sees() {
    // M7: the path after `--` must resolve inside the chroot, not on the host. A host path is a
    // launch that cannot start; `/config.json` is what the jailed Firecracker can open.
    let inv = invocation(&spec(), &launch()).unwrap();
    let tail = inv.argv.iter().position(|a| a == "--").unwrap() + 1;
    let args: Vec<&str> = inv.argv[tail..].iter().map(String::as_str).collect();
    assert_eq!(args, ["--no-api", "--config-file", "/config.json"]);
    assert!(
        !inv.argv.iter().any(|a| a == &format!("{ROOT}/config.json")),
        "the host path must not be forwarded: {:?}",
        inv.argv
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
    assert_eq!(root, Path::new(ROOT));
    assert_eq!(launch().isolate_root().unwrap(), root);
}

#[test]
fn a_root_uid_or_gid_is_refused() {
    let mut s = spec();
    s.uid = 0;
    assert_eq!(refused(invocation(&s, &launch())), "privileged id");
    let mut s = spec();
    s.gid = 0;
    assert_eq!(refused(invocation(&s, &launch())), "privileged id");
}

#[test]
fn a_system_uid_is_refused() {
    // 65534 is shared by every nobody on the node; 1 is daemon.
    for id in [1, 999, 65_534] {
        let mut s = spec();
        s.uid = id;
        assert_eq!(refused(invocation(&s, &launch())), "privileged id", "{id}");
        let mut s = spec();
        s.gid = id;
        assert_eq!(refused(invocation(&s, &launch())), "privileged id", "{id}");
    }
}

#[test]
fn the_hosts_own_uid_is_refused() {
    let mut s = spec();
    s.host.uid = UID;
    assert_eq!(refused(invocation(&s, &launch())), "node's own id");
    let mut s = spec();
    s.host.gid = UID;
    assert_eq!(refused(invocation(&s, &launch())), "node's own id");
}

#[test]
fn an_id_outside_the_isolate_range_is_refused() {
    let mut s = spec();
    s.uid = 2_000_001;
    assert_eq!(
        refused(invocation(&s, &launch())),
        "isolate id out of range"
    );
}

#[test]
fn a_missing_network_namespace_is_refused() {
    // ADR 0009: sharing the host netns is refused, not defaulted to.
    let mut s = spec();
    s.netns = None;
    assert_eq!(
        refused(invocation(&s, &launch())),
        "network namespace required"
    );
}

#[test]
fn a_relative_path_is_refused() {
    let mut s = spec();
    s.jailer_path = PathBuf::from("jailer");
    assert_eq!(refused(invocation(&s, &launch())), "relative jailer path");

    let mut l = launch();
    l.exec_file = PathBuf::from("firecracker");
    assert_eq!(refused(invocation(&spec(), &l)), "relative exec file");

    let mut s = spec();
    s.netns = Some(PathBuf::from("netns/iso-1"));
    assert_eq!(
        refused(invocation(&s, &launch())),
        "invalid network namespace"
    );

    let mut l = launch();
    l.chroot_base = PathBuf::from("jailer");
    assert_eq!(refused(invocation(&spec(), &l)), "invalid chroot base");
}

#[test]
fn a_missing_required_cgroup_is_refused() {
    for key in ["cpu.max", "memory.max", "memory.swap.max", "pids.max"] {
        let mut s = spec();
        s.cgroups.retain(|c| c.key != key);
        assert_eq!(
            refused(invocation(&s, &launch())),
            "missing cgroup",
            "{key}"
        );
    }
}

#[test]
fn an_unknown_cgroup_key_is_refused() {
    // `cgroup.procs=1` is numeric and would move a process, not bound one.
    for key in ["cgroup.procs", "cgroup.subtree_control", "memory.high"] {
        let mut s = spec();
        s.cgroups.push(Cgroup {
            key: key.into(),
            value: "1".into(),
        });
        assert_eq!(
            refused(invocation(&s, &launch())),
            "unknown cgroup",
            "{key}"
        );
    }
}

#[test]
fn a_duplicate_cgroup_key_is_refused() {
    let mut s = spec();
    s.cgroups.push(Cgroup {
        key: "pids.max".into(),
        value: "64".into(),
    });
    assert_eq!(refused(invocation(&s, &launch())), "duplicate cgroup");
}

#[test]
fn a_non_zero_swap_limit_is_refused() {
    let mut s = spec();
    s.cgroups[3].value = "max".into();
    assert_eq!(refused(invocation(&s, &launch())), "swap enabled");
}

#[test]
fn an_unbounded_cgroup_is_refused() {
    // `+1` parses as a number but is not a plain digit; `max` and the empty string are not numbers.
    for (index, value) in [(4, "+1"), (4, "max"), (4, "")] {
        let mut s = spec();
        s.cgroups[index].value = value.into();
        assert_eq!(
            refused(invocation(&s, &launch())),
            "unbounded cgroup",
            "{}={value:?}",
            s.cgroups[index].key
        );
    }
}

#[test]
fn a_memory_limit_below_the_machine_size_is_refused() {
    // 1024 MiB + 32 MiB of overhead must fit inside memory.max.
    let mut s = spec();
    s.cgroups[2].value = (1024u64 * 1024 * 1024).to_string();
    assert_eq!(refused(invocation(&s, &launch())), "unbounded cgroup");
}

#[test]
fn a_cpu_quota_above_the_vcpu_count_is_refused() {
    let mut s = spec();
    s.cgroups[0].value = "300000 100000".into();
    assert_eq!(refused(invocation(&s, &launch())), "unbounded cgroup");
}

#[test]
fn a_pids_limit_out_of_range_is_refused() {
    for value in ["0", "8193"] {
        let mut s = spec();
        s.cgroups[4].value = value.into();
        assert_eq!(refused(invocation(&s, &launch())), "unbounded cgroup");
    }
}

#[test]
fn a_malformed_io_limit_is_refused() {
    for value in ["8:0", "8:0 rbps", "8:0 iops=1", "eight:0 rbps=1", ""] {
        let mut s = spec();
        s.cgroups[1].value = value.into();
        assert_eq!(
            refused(invocation(&s, &launch())),
            "unbounded cgroup",
            "io.max={value:?}"
        );
    }
}

#[test]
fn a_missing_chroot_file_is_refused() {
    let entries = &ENTRIES[..2];
    let s = spec_with(entries);
    assert_eq!(
        refused(invocation(&s, &launch())),
        "chroot content mismatch"
    );
}

#[test]
fn an_extra_file_in_the_chroot_is_refused() {
    let mut entries = ENTRIES.to_vec();
    entries.push(ChrootEntry {
        name: "authorized_keys",
        kind: EntryKind::File,
        uid: UID,
    });
    let s = spec_with(&entries);
    assert_eq!(
        refused(invocation(&s, &launch())),
        "chroot content mismatch"
    );
}

#[test]
fn a_duplicate_chroot_file_is_refused() {
    let mut entries = ENTRIES.to_vec();
    entries.push(ENTRIES[1].clone());
    let s = spec_with(&entries);
    assert_eq!(
        refused(invocation(&s, &launch())),
        "chroot content mismatch"
    );
}

#[test]
fn a_chroot_file_not_owned_by_the_isolate_uid_is_refused() {
    let mut entries = ENTRIES.to_vec();
    entries[1].uid = 0;
    let s = spec_with(&entries);
    assert_eq!(refused(invocation(&s, &launch())), "chroot file owner");
}

#[test]
fn two_artefacts_with_one_file_name_are_refused() {
    // A kernel and a rootfs with the same name collapse into one chroot entry, so a plan holding
    // exactly that one file is indistinguishable from the plan the launch needs.
    let entries = &ENTRIES[..2];
    let mut l = launch();
    l.rootfs.path = l.kernel.path.clone();
    assert_eq!(
        refused(invocation(&spec_with(entries), &l)),
        "chroot content mismatch"
    );
}

#[test]
fn a_symlink_in_the_chroot_is_refused() {
    let mut entries = ENTRIES.to_vec();
    entries[2].kind = EntryKind::Symlink;
    let s = spec_with(&entries);
    assert_eq!(refused(invocation(&s, &launch())), "symlink in the chroot");
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

const CONFIG: &str = "/config.json";

#[test]
fn guest_args_without_no_api_are_refused() {
    // Without `--no-api` Firecracker opens an API socket inside the chroot, and a later
    // `PATCH /drives` defeats the digest check.
    let root = Path::new(ROOT);
    assert_eq!(
        check_guest_args(&args(&["--config-file", CONFIG]), root)
            .unwrap_err()
            .rule,
        "api socket"
    );
}

#[test]
fn guest_args_with_two_no_api_are_refused() {
    let root = Path::new(ROOT);
    assert_eq!(
        check_guest_args(
            &args(&["--no-api", "--no-api", "--config-file", CONFIG]),
            root
        )
        .unwrap_err()
        .rule,
        "api socket"
    );
}

#[test]
fn api_and_seccomp_flags_are_refused() {
    let root = Path::new(ROOT);
    for flag in [
        "--no-seccomp",
        "--seccomp-filter",
        "--api-sock",
        "--daemonize",
    ] {
        assert_eq!(
            check_guest_args(&args(&["--no-api", flag, "--config-file", CONFIG]), root)
                .unwrap_err()
                .rule,
            "unexpected exec argument",
            "{flag}"
        );
    }
}

#[test]
fn a_host_config_path_is_refused() {
    let root = Path::new(ROOT);
    let host = format!("{ROOT}/config.json");
    assert_eq!(
        check_guest_args(&args(&["--no-api", "--config-file", &host]), root)
            .unwrap_err()
            .rule,
        "config outside the chroot"
    );
    // An in-chroot path that is not this isolate's config is refused too.
    assert_eq!(
        check_guest_args(&args(&["--no-api", "--config-file", "/other.json"]), root)
            .unwrap_err()
            .rule,
        "config outside the chroot"
    );
    // And the good one is accepted.
    check_guest_args(&args(&["--no-api", "--config-file", CONFIG]), root).unwrap();
}

#[test]
fn an_invalid_jail_id_is_refused() {
    let long = "x".repeat(65);
    for id in ["", "iso/1", "iso 1", long.as_str()] {
        let mut l = launch();
        l.id = id.to_string();
        assert_eq!(
            refused(invocation(&spec(), &l)),
            "invalid jailer id",
            "id {id:?}"
        );
    }
}

#[test]
fn seccomp_cannot_be_turned_off() {
    let mut s = spec();
    s.seccomp = Seccomp::Disabled;
    assert_eq!(refused(invocation(&s, &launch())), "seccomp");
}

#[test]
fn the_argv_carries_the_netns_and_no_daemonize() {
    let inv = invocation(&spec(), &launch()).unwrap();
    for forbidden in ["--daemonize", "--no-seccomp", "--seccomp-filter"] {
        assert!(
            !inv.argv.iter().any(|a| a == forbidden),
            "{forbidden} has no place in an A1 invocation"
        );
    }
    assert!(inv.argv.iter().any(|a| a == "--new-pid-ns"));
    let netns = inv.argv.iter().position(|a| a == "--netns").unwrap();
    assert_eq!(inv.argv[netns + 1], "/var/run/netns/castellan-iso-1");
    // The netns is a jailer flag, before `--`, never a Firecracker argument.
    let dash = inv.argv.iter().position(|a| a == "--").unwrap();
    assert!(netns < dash);
}
