//! The jailer invocation: one hand-written golden, and one test per refusal.

use std::path::{Path, PathBuf};

use castellan_microvm::Refusal;
use castellan_microvm::jailer::{
    CGROUP_PARENT, Cgroup, ChrootEntry, ChrootPlan, EntryKind, HostIds, Invocation, JailerSpec,
    MAX_ID_LEN, ParentDir, PlanOwner, Seccomp, cgroup_path, check_cgroup_args, check_guest_args,
    invocation, isolate_root, valid_id,
};
use castellan_microvm::launch::{Artefact, LaunchSpec, MAX_MEM_MIB, Sha256, Vsock};

const ROOT: &str = "/srv/jailer/firecracker/iso-1/root";
const UID: u32 = 1_000_001;
const DEV: u64 = 64768;
const KERNEL_SHA: &str = "c7f899cbd24b856bca2a6db1736a48f90b4fe1f75cd3f53e775f36d8e8b00a40";
const ROOT_SHA: &str = "3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d";

/// `<base>/<exec>/<id>`, as the node's `mkdir` created it: root-owned and 0700.
fn parent() -> ParentDir {
    ParentDir {
        kind: EntryKind::Dir,
        uid: 0,
        gid: 0,
        mode: 0o040_700,
        dev: DEV,
    }
}

fn owner() -> PlanOwner {
    PlanOwner {
        uid: UID,
        gid: UID,
        host_uid: 1000,
    }
}

/// One chroot file, as `fstat` on the descriptor the node opened reports it.
fn file(name: &str, uid: u32, gid: u32) -> ChrootEntry {
    ChrootEntry {
        name: name.to_string(),
        kind: EntryKind::File,
        uid,
        gid,
        nlink: 1,
        dev: DEV,
        mode: 0o100_600,
    }
}

/// The chroot as the node populated it: exactly these three files, owned by the isolate id.
fn entries(uid: u32, gid: u32) -> Vec<ChrootEntry> {
    vec![
        file("config.json", uid, gid),
        file("vmlinux", uid, gid),
        file("root.raw", uid, gid),
    ]
}

/// A plan built the only way one can be built: the constructor runs the checks over the scan.
fn plan(entries: Vec<ChrootEntry>) -> Result<ChrootPlan, Refusal> {
    ChrootPlan::new(&owner(), parent(), entries)
}

fn plan_with(
    owner: &PlanOwner,
    parent: ParentDir,
    entries: Vec<ChrootEntry>,
) -> Result<ChrootPlan, Refusal> {
    ChrootPlan::new(owner, parent, entries)
}

fn chroot() -> ChrootPlan {
    plan(entries(UID, UID)).expect("the clean plan is accepted")
}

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
            uds: PathBuf::from(format!("{ROOT}/vsock-iso-1.sock")),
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

fn spec_with(chroot: ChrootPlan) -> JailerSpec {
    JailerSpec {
        jailer_path: PathBuf::from("/usr/local/bin/jailer"),
        uid: UID,
        gid: UID,
        host: HostIds {
            uid: 1000,
            gid: 1000,
        },
        cgroups: cgroups(),
        netns: Some(PathBuf::from("/var/run/netns/castellan-iso-1")),
        seccomp: Seccomp::Builtin,
        chroot,
    }
}

/// A spec whose plan was built for exactly these ids, so the identity guard is the only one that
/// can refuse it. Without this, the N15 owner check refuses a plan built for `UID` first and the
/// identity test passes for the wrong reason (review 4 N20).
fn spec_for(uid: u32, gid: u32, host: HostIds) -> JailerSpec {
    let owner = PlanOwner {
        uid,
        gid,
        host_uid: host.uid,
    };
    let chroot = plan_with(&owner, parent(), entries(uid, gid)).expect("the clean plan");
    let mut spec = spec_with(chroot);
    spec.uid = uid;
    spec.gid = gid;
    spec.host = host;
    spec
}

fn host_ids() -> HostIds {
    HostIds {
        uid: 1000,
        gid: 1000,
    }
}

fn spec() -> JailerSpec {
    spec_with(chroot())
}

fn refused(result: Result<Invocation, Refusal>) -> &'static str {
    match result {
        Ok(inv) => panic!("expected a refusal, got {:?}", inv.argv),
        Err(e) => e.rule,
    }
}

/// The rule a plan was refused for: the constructor is the only way in, so this is where the
/// chroot checks are proved.
fn refused_plan(result: Result<ChrootPlan, Refusal>) -> &'static str {
    match result {
        Ok(_) => panic!("expected the plan to be refused"),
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
fn the_cgroup_is_the_one_the_jailer_creates() {
    // N2/M5: the jailer appends the id to `--parent-cgroup`, so `/castellan/iso-1` is derivable
    // before the boot and the attestation is told to expect exactly that, from one constant.
    assert_eq!(cgroup_path("iso-1"), "/castellan/iso-1");
    let inv = invocation(&spec(), &launch()).unwrap();
    let at = inv
        .argv
        .iter()
        .position(|a| a == "--parent-cgroup")
        .expect("the argv carries --parent-cgroup");
    assert_eq!(inv.argv[at + 1], CGROUP_PARENT);
    assert!(
        !inv.argv[at + 1].starts_with('/'),
        "the v1.18 jailer refuses a parent with a root component"
    );
}

#[test]
fn every_cgroup_argument_is_two_parts() {
    // The check the jailer itself makes: `cg.split('=')` must yield exactly two non-empty parts.
    let inv = invocation(&spec(), &launch()).unwrap();
    check_cgroup_args(&inv.argv).unwrap();
    for pair in inv.argv.windows(2) {
        if pair[0] == "--cgroup" {
            assert_eq!(pair[1].split('=').count(), 2, "{}", pair[1]);
        }
    }
    let bad = args(&["jailer", "--cgroup", "io.max=8:0 rbps=104857600"]);
    assert_eq!(check_cgroup_args(&bad).unwrap_err().rule, "cgroup format");
    let bad = args(&["jailer", "--cgroup", "memory.max=1=2"]);
    assert_eq!(check_cgroup_args(&bad).unwrap_err().rule, "cgroup format");
    let bad = args(&["jailer", "--cgroup", "memory.max="]);
    assert_eq!(check_cgroup_args(&bad).unwrap_err().rule, "cgroup format");
    let bad = args(&["jailer", "--cgroup", "/home=1"]);
    assert_eq!(check_cgroup_args(&bad).unwrap_err().rule, "cgroup format");
}

#[test]
fn an_io_limit_is_refused() {
    // N2: the v1.18 jailer splits on `=`, so an `io.max` value is `CgroupFormat`, never a limit.
    let mut s = spec();
    s.cgroups.push(Cgroup {
        key: "io.max".into(),
        value: "8:0 rbps=104857600 wbps=52428800".into(),
    });
    assert_eq!(refused(invocation(&s, &launch())), "cgroup format");
}

#[test]
fn a_cgroup_value_with_an_equals_sign_is_refused() {
    let mut s = spec();
    s.cgroups[0].value = "200000 100000=1".into();
    assert_eq!(refused(invocation(&s, &launch())), "cgroup format");
}

#[test]
fn a_cgroup_key_that_is_a_path_is_refused() {
    let mut s = spec();
    s.cgroups.push(Cgroup {
        key: "memory/max".into(),
        value: "1".into(),
    });
    assert_eq!(refused(invocation(&s, &launch())), "cgroup format");
}

#[test]
fn a_root_uid_or_gid_is_refused() {
    // The plan is built for the same ids, so the identity guard is the only one that can refuse.
    assert_eq!(
        refused(invocation(&spec_for(0, 0, host_ids()), &launch())),
        "privileged id"
    );
    assert_eq!(
        refused(invocation(&spec_for(UID, 0, host_ids()), &launch())),
        "privileged id"
    );
}

#[test]
fn a_system_uid_is_refused() {
    // 65534 is shared by every nobody on the node; 1 is daemon.
    for id in [1, 999, 65_534] {
        assert_eq!(
            refused(invocation(&spec_for(id, id, host_ids()), &launch())),
            "privileged id",
            "{id}"
        );
    }
}

#[test]
fn the_hosts_own_uid_is_refused() {
    let mut host = host_ids();
    host.uid = UID;
    assert_eq!(
        refused(invocation(&spec_for(UID, UID, host), &launch())),
        "node's own id"
    );
    let mut host = host_ids();
    host.gid = UID;
    assert_eq!(
        refused(invocation(&spec_for(UID, UID, host), &launch())),
        "node's own id"
    );
}

#[test]
fn an_id_outside_the_isolate_range_is_refused() {
    assert_eq!(
        refused(invocation(&spec_for(2_000_001, UID, host_ids()), &launch())),
        "isolate id out of range"
    );
    assert_eq!(
        refused(invocation(&spec_for(UID, 2_000_001, host_ids()), &launch())),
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
    s.cgroups[2].value = "max".into();
    assert_eq!(refused(invocation(&s, &launch())), "swap enabled");
}

#[test]
fn an_unbounded_cgroup_is_refused() {
    // `+1` parses as a number but is not a plain digit; `max` and the empty string are not numbers.
    for (index, value) in [(3, "+1"), (3, "max"), (3, "")] {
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
    s.cgroups[1].value = (1024u64 * 1024 * 1024).to_string();
    assert_eq!(refused(invocation(&s, &launch())), "unbounded cgroup");
}

#[test]
fn a_memory_limit_above_the_ceiling_is_refused() {
    let mut s = spec();
    s.cgroups[1].value = ((u64::from(MAX_MEM_MIB) + 33) * 1024 * 1024).to_string();
    assert_eq!(refused(invocation(&s, &launch())), "unbounded cgroup");
}

#[test]
fn the_memory_bound_is_the_machines_ram() {
    // M11's residual: the bound comes from the LaunchSpec, not from a second free input, so a
    // memory.max that fits 1 GiB is refused for an 8 GiB launch.
    let mut l = launch();
    l.mem_mib = 8192;
    assert_eq!(refused(invocation(&spec(), &l)), "unbounded cgroup");
}

#[test]
fn the_cpu_bound_is_the_machines_vcpus() {
    let mut l = launch();
    l.vcpus = 1;
    assert_eq!(refused(invocation(&spec(), &l)), "unbounded cgroup");
}

#[test]
fn a_cpu_period_out_of_range_is_refused() {
    let mut s = spec();
    s.cgroups[0].value = "900 500".into();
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
        s.cgroups[3].value = value.into();
        assert_eq!(refused(invocation(&s, &launch())), "unbounded cgroup");
    }
}

#[test]
fn a_missing_chroot_file_is_refused() {
    let mut e = entries(UID, UID);
    e.retain(|entry| entry.name != "root.raw");
    assert_eq!(
        refused(invocation(&spec_with(plan(e).unwrap()), &launch())),
        "chroot content mismatch"
    );
}

#[test]
fn an_empty_chroot_plan_is_refused() {
    assert_eq!(
        refused(invocation(&spec_with(plan(Vec::new()).unwrap()), &launch())),
        "chroot content mismatch"
    );
}

#[test]
fn an_extra_file_in_the_chroot_is_refused() {
    let mut e = entries(UID, UID);
    e.push(file("authorized_keys", UID, UID));
    assert_eq!(
        refused(invocation(&spec_with(plan(e).unwrap()), &launch())),
        "chroot content mismatch"
    );
}

#[test]
fn a_duplicate_chroot_file_is_refused() {
    let mut e = entries(UID, UID);
    let duplicate = e[1].clone();
    e.push(duplicate);
    assert_eq!(
        refused(invocation(&spec_with(plan(e).unwrap()), &launch())),
        "chroot content mismatch"
    );
}

#[test]
fn a_chroot_file_not_owned_by_the_isolate_uid_is_refused() {
    let mut e = entries(UID, UID);
    e[1].uid = 0;
    assert_eq!(refused_plan(plan(e)), "chroot file owner");
}

#[test]
fn a_chroot_file_in_another_group_is_refused() {
    let mut e = entries(UID, UID);
    e[2].gid = 0;
    assert_eq!(refused_plan(plan(e)), "chroot file group");
}

#[test]
fn a_hard_linked_rootfs_is_refused() {
    // A writable rootfs with a second link shares its inode with another name — the base image,
    // or another isolate's root — so the guest writes into a shared file.
    let mut e = entries(UID, UID);
    e[2].nlink = 2;
    assert_eq!(refused_plan(plan(e)), "chroot file identity");
}

#[test]
fn a_bind_mounted_file_is_refused() {
    // A bind mount from another filesystem is a regular file with the right owner; only `st_dev`
    // against the parent's says it is not a file this directory holds.
    let mut e = entries(UID, UID);
    e[2].dev = DEV + 1;
    assert_eq!(refused_plan(plan(e)), "chroot file filesystem");
}

#[test]
fn a_group_writable_chroot_file_is_refused() {
    let mut e = entries(UID, UID);
    e[1].mode = 0o100_666;
    assert_eq!(refused_plan(plan(e)), "chroot file mode");
}

#[test]
fn a_setuid_chroot_file_is_refused() {
    let mut e = entries(UID, UID);
    e[1].mode = 0o104_755;
    assert_eq!(refused_plan(plan(e)), "chroot file mode");
}

#[test]
fn two_artefacts_with_one_file_name_are_refused() {
    // A kernel and a rootfs with the same name collapse into one chroot entry, so a plan holding
    // exactly that one file is indistinguishable from the plan the launch needs.
    let chroot = plan(vec![
        file("config.json", UID, UID),
        file("root.raw", UID, UID),
    ])
    .unwrap();
    let mut l = launch();
    l.kernel.path = PathBuf::from(format!("{ROOT}/root.raw"));
    assert_eq!(
        refused(invocation(&spec_with(chroot), &l)),
        "chroot content mismatch"
    );
}

#[test]
fn a_symlink_in_the_chroot_is_refused() {
    let mut e = entries(UID, UID);
    e[2].kind = EntryKind::Symlink;
    assert_eq!(
        refused_plan(plan(e)),
        "chroot content mismatch",
        "a symlink is not a file the node created"
    );
}

#[test]
fn a_fifo_in_the_chroot_is_refused() {
    let mut e = entries(UID, UID);
    e[1].kind = EntryKind::Fifo;
    assert_eq!(refused_plan(plan(e)), "chroot content mismatch");
}

#[test]
fn a_chroot_parent_that_is_not_a_directory_is_refused() {
    let parent = ParentDir {
        kind: EntryKind::File,
        ..parent()
    };
    assert_eq!(
        refused_plan(plan_with(&owner(), parent, entries(UID, UID))),
        "chroot parent"
    );
}

#[test]
fn a_writable_chroot_parent_is_refused() {
    // The parent's mode is what closes the check-to-launch window.
    let parent = ParentDir {
        mode: 0o040_777,
        ..parent()
    };
    assert_eq!(
        refused_plan(plan_with(&owner(), parent, entries(UID, UID))),
        "chroot parent"
    );
}

#[test]
fn a_chroot_parent_not_owned_by_the_node_is_refused() {
    // Neither the isolate nor a stranger may own the directory that closes the check-to-launch
    // window.
    for uid in [UID, 4321] {
        let parent = ParentDir { uid, ..parent() };
        assert_eq!(
            refused_plan(plan_with(&owner(), parent, entries(UID, UID))),
            "chroot parent",
            "{uid}"
        );
    }
}

#[test]
fn a_chroot_parent_owned_by_a_stranger_is_refused() {
    let parent = ParentDir {
        uid: 4321,
        ..parent()
    };
    assert_eq!(
        refused_plan(plan_with(&owner(), parent, entries(UID, UID))),
        "chroot parent"
    );
}

#[test]
fn a_plan_for_another_isolate_is_refused() {
    // A plan is only ever built by the validated scan, but the scan may be another isolate's:
    // the ids it checked must be the ones this invocation will run as.
    let other = PlanOwner {
        uid: UID + 1,
        gid: UID + 1,
        host_uid: 1000,
    };
    let chroot =
        ChrootPlan::new(&other, parent(), entries(UID + 1, UID + 1)).expect("a clean plan");
    assert_eq!(
        refused(invocation(&spec_with(chroot), &launch())),
        "chroot content mismatch"
    );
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
fn config_file_argument_forms_are_refused() {
    let root = Path::new(ROOT);
    // No value, no argument, and a second one: each is a launch that cannot mean one config.
    for (form, why) in [
        (
            vec!["--no-api", "--config-file"],
            "config outside the chroot",
        ),
        (vec!["--no-api"], "config outside the chroot"),
        (
            vec!["--no-api", "--config-file", CONFIG, "--config-file", CONFIG],
            "config outside the chroot",
        ),
    ] {
        assert_eq!(
            check_guest_args(&args(form.as_slice()), root)
                .unwrap_err()
                .rule,
            why,
            "{form:?}"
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
    let long = "x".repeat(MAX_ID_LEN + 1);
    for id in ["", "iso/1", "iso 1", long.as_str()] {
        assert!(!valid_id(id), "{id:?} must not be a jail id");
        let mut l = launch();
        l.id = id.to_string();
        assert_eq!(
            refused(invocation(&spec(), &l)),
            "invalid jailer id",
            "id {id:?}"
        );
    }
    assert!(valid_id("iso-1"));
    assert!(
        valid_id(&"x".repeat(MAX_ID_LEN)),
        "the bound itself is allowed"
    );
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
