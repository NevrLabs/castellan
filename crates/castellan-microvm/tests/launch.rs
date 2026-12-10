//! The launch config: one golden file, and one test per refusal.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use castellan_microvm::Refusal;
use castellan_microvm::jailer::MAX_ID_LEN;
use castellan_microvm::launch::{
    Artefact, LaunchSpec, NetworkIface, Observed, SUN_PATH_MAX, Sha256, Vsock, config_json,
    in_chroot, parse_config, vsock_uds,
};

/// The real pins from concept §8 row A0. `tests/launch.rs` never reads the files.
const KERNEL_SHA: &str = "c7f899cbd24b856bca2a6db1736a48f90b4fe1f75cd3f53e775f36d8e8b00a40";
const ROOT_SHA: &str = "3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d";
const ROOT: &str = "/srv/jailer/firecracker/iso-1/root";

fn kernel() -> PathBuf {
    PathBuf::from(format!("{ROOT}/vmlinux"))
}

fn rootfs() -> PathBuf {
    PathBuf::from(format!("{ROOT}/root.raw"))
}

fn spec() -> LaunchSpec {
    LaunchSpec {
        id: "iso-1".into(),
        exec_file: PathBuf::from("/usr/local/bin/firecracker"),
        chroot_base: PathBuf::from("/srv/jailer"),
        kernel: Artefact {
            path: kernel(),
            sha256: Sha256::parse(KERNEL_SHA).unwrap(),
        },
        rootfs: Artefact {
            path: rootfs(),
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

fn observed() -> Observed {
    Observed::new()
        .with(kernel(), Sha256::parse(KERNEL_SHA).unwrap())
        .with(rootfs(), Sha256::parse(ROOT_SHA).unwrap())
}

fn golden(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn refused(result: Result<String, Refusal>) -> &'static str {
    match result {
        Ok(json) => panic!("expected a refusal, got {json}"),
        Err(e) => e.rule,
    }
}

#[test]
fn the_golden_config_is_exactly_what_firecracker_reads() {
    let json = config_json(&spec(), &observed()).unwrap();
    assert_eq!(json, golden("config.json"));
}

#[test]
fn the_config_carries_no_network_interface_key() {
    let json = config_json(&spec(), &observed()).unwrap();
    let value = parse_config(&json).unwrap();
    assert!(
        value.get("network-interfaces").is_none(),
        "a NIC-less isolate must not have the key at all: {json}"
    );
    assert!(
        value.get("vsock").is_some(),
        "the channel is the only way in"
    );
    assert_eq!(
        value["drives"].as_array().map(Vec::len),
        Some(1),
        "one disk: the root filesystem (concept §5.1)"
    );
}

#[test]
fn a_spec_with_a_network_interface_is_refused() {
    let mut s = spec();
    s.network = Some(NetworkIface {
        host_dev: "tap0".into(),
        guest_mac: "06:00:ac:10:00:06".into(),
    });
    assert_eq!(
        refused(config_json(&s, &observed())),
        "network interface in an A1 spec"
    );
}

#[test]
fn a_second_vsock_is_refused() {
    let mut s = spec();
    s.vsocks.push(Vsock {
        guest_cid: 4,
        uds: PathBuf::from(format!("{ROOT}/second.sock")),
    });
    assert_eq!(refused(config_json(&s, &observed())), "vsock count");
}

#[test]
fn a_path_outside_the_chroot_is_refused() {
    let mut s = spec();
    s.kernel.path = PathBuf::from("/tmp/vmlinux");
    let obs = observed().with("/tmp/vmlinux", Sha256::parse(KERNEL_SHA).unwrap());
    assert_eq!(refused(config_json(&s, &obs)), "path outside the chroot");
}

#[test]
fn a_kernel_digest_that_was_never_measured_is_refused() {
    let obs = Observed::new().with(rootfs(), Sha256::parse(ROOT_SHA).unwrap());
    assert_eq!(refused(config_json(&spec(), &obs)), "digest missing");
}

#[test]
fn a_rootfs_digest_that_does_not_match_the_pin_is_refused() {
    let obs = Observed::new()
        .with(kernel(), Sha256::parse(KERNEL_SHA).unwrap())
        .with(rootfs(), Sha256::parse(KERNEL_SHA).unwrap());
    assert_eq!(refused(config_json(&spec(), &obs)), "digest mismatch");
}

#[test]
fn a_reserved_guest_cid_is_refused() {
    let mut s = spec();
    s.vsocks[0].guest_cid = 2; // the host side
    assert_eq!(refused(config_json(&s, &observed())), "reserved guest CID");
}

#[test]
fn the_any_cid_is_refused() {
    // `VMADDR_CID_ANY` is a wildcard, not an identity for one guest.
    let mut s = spec();
    s.vsocks[0].guest_cid = u32::MAX;
    assert_eq!(refused(config_json(&s, &observed())), "reserved guest CID");
}

#[test]
fn a_path_collision_is_refused() {
    // The socket-path case runs first: the name check and the digests both pass, so only the
    // collision is left to refuse. The kernel-path case follows with both artefacts measured
    // under one digest for the same reason. A spec with a digest left over from the other path
    // would be refused by `check_digests` once the collision guard is removed, which is how this
    // red stayed label-only (review 4 N20, delta check N25).
    let mut s = spec();
    s.rootfs.path = s.vsocks[0].uds.clone();
    let obs = Observed::new()
        .with(kernel(), Sha256::parse(KERNEL_SHA).unwrap())
        .with(s.rootfs.path.clone(), Sha256::parse(ROOT_SHA).unwrap());
    assert_eq!(refused(config_json(&s, &obs)), "path collision");
    let mut s = spec();
    s.rootfs.path = kernel();
    s.rootfs.sha256 = s.kernel.sha256;
    assert_eq!(refused(config_json(&s, &observed())), "path collision");
}

#[test]
fn zero_vcpus_and_zero_memory_are_refused() {
    let mut s = spec();
    s.vcpus = 0;
    assert_eq!(refused(config_json(&s, &observed())), "vcpus out of range");
    let mut s = spec();
    s.mem_mib = 0;
    assert_eq!(refused(config_json(&s, &observed())), "memory out of range");
}

#[test]
fn a_dot_dot_component_is_never_resolved() {
    let root = Path::new(ROOT);
    let rule = |result: Result<String, Refusal>| result.err().map(|e| e.rule);
    assert_eq!(
        rule(in_chroot(root, &root.join("../etc/shadow"))),
        Some("path outside the chroot")
    );
    assert_eq!(rule(in_chroot(root, root)), Some("path outside the chroot"));
    assert_eq!(
        rule(in_chroot(root, Path::new("/vmlinux"))),
        Some("path outside the chroot")
    );
}

#[test]
fn a_sibling_isolates_path_is_refused() {
    // Same depth, same shape, different isolate: the prefix check is what refuses it.
    let sibling = "/srv/jailer/firecracker/iso-2/root/root.raw";
    assert_eq!(
        in_chroot(Path::new(ROOT), Path::new(sibling))
            .err()
            .map(|e| e.rule),
        Some("path outside the chroot")
    );
}

#[test]
fn a_non_utf8_path_is_refused() {
    // Converting lossily would name a different file than the one the digest was measured on.
    let mut bytes = ROOT.as_bytes().to_vec();
    bytes.extend_from_slice(b"/\xff.raw");
    let path = PathBuf::from(OsString::from_vec(bytes));
    assert_eq!(
        in_chroot(Path::new(ROOT), &path).err().map(|e| e.rule),
        Some("path outside the chroot")
    );
}

#[test]
fn the_launch_config_names_a_file_inside_the_chroot() {
    let cfg = spec().launch_config(&observed()).unwrap();
    assert_eq!(cfg.config_path, Path::new(ROOT).join("config.json"));
    assert_eq!(cfg.json, golden("config.json"));
}

#[test]
fn a_digest_that_is_not_64_hex_characters_is_refused() {
    let rule = |hex: &str| Sha256::parse(hex).err().map(|e| e.rule);
    // Short, long, and a non-hex character: all three are refusals, none of them a panic.
    assert_eq!(rule("abc"), Some("digest is not a sha256"));
    assert_eq!(
        rule(&format!("{KERNEL_SHA}00")),
        Some("digest is not a sha256")
    );
    assert_eq!(
        rule(&KERNEL_SHA.replace('c', "z")),
        Some("digest is not a sha256")
    );
    assert_eq!(Sha256::parse(KERNEL_SHA).unwrap().to_hex(), KERNEL_SHA);
}

#[test]
fn the_vsock_socket_is_named_for_its_isolate() {
    // N11: the in-chroot name (and therefore the name the host's table shows) is per isolate, so
    // one isolate's accepted socket cannot be read as another's.
    assert_ne!(vsock_uds("iso-1"), vsock_uds("iso-2"));
    assert_eq!(vsock_uds("iso-1"), "/vsock-iso-1.sock");
    let s = spec();
    assert_eq!(
        s.vsock_path().unwrap(),
        Path::new(ROOT).join("vsock-iso-1.sock")
    );
    assert_eq!(s.vsock_uds(), vsock_uds("iso-1"));
    // The generator emits the same name it derives.
    let json = parse_config(&config_json(&s, &observed()).unwrap()).unwrap();
    assert_eq!(json["vsock"]["uds_path"], vsock_uds("iso-1"));
}

#[test]
fn a_shared_vsock_socket_name_is_refused() {
    // Two isolates binding one name is exactly the capture that cannot be attributed.
    let mut s = spec();
    s.vsocks[0].uds = PathBuf::from(format!("{ROOT}/vsock.sock"));
    assert_eq!(refused(config_json(&s, &observed())), "vsock socket name");
}

#[test]
fn an_id_that_is_not_a_path_component_is_refused() {
    // The socket name is derived from the id, so the id is bounded before it is used. Every
    // other path is built for the same id, so the name check cannot refuse first and hide the
    // id guard (review 4 N20/N23).
    for id in [
        "",
        "iso/1",
        "iso 1",
        "..",
        "x".repeat(MAX_ID_LEN + 1).as_str(),
    ] {
        let mut s = spec();
        s.id = id.to_string();
        let root = s.isolate_root().unwrap();
        s.kernel.path = root.join("vmlinux");
        s.rootfs.path = root.join("root.raw");
        s.vsocks[0].uds = root.join(format!("vsock-{id}.sock"));
        let obs = Observed::new()
            .with(s.kernel.path.clone(), Sha256::parse(KERNEL_SHA).unwrap())
            .with(s.rootfs.path.clone(), Sha256::parse(ROOT_SHA).unwrap());
        assert_eq!(
            refused(config_json(&s, &obs)),
            "invalid jailer id",
            "id {id:?}"
        );
    }
}

#[test]
fn a_socket_path_that_cannot_be_bound_is_refused() {
    // N23: the id appears twice in the host path, so a too-long id is refused at create...
    let mut s = spec();
    s.id = "x".repeat(MAX_ID_LEN + 1);
    assert_eq!(refused(config_json(&s, &observed())), "invalid jailer id");
    // ...and a short id under a long base still cannot be bound, which Firecracker's short
    // in-chroot name would hide.
    let mut s = spec();
    s.chroot_base = PathBuf::from(format!("/{}/firecracker", "b".repeat(80)));
    let root = s.isolate_root().unwrap();
    s.kernel.path = root.join("vmlinux");
    s.rootfs.path = root.join("root.raw");
    s.vsocks[0].uds = root.join("vsock-iso-1.sock");
    assert!(
        s.vsock_path().unwrap().as_os_str().len() >= SUN_PATH_MAX,
        "the fixture must actually exceed sun_path"
    );
    let obs = Observed::new()
        .with(s.kernel.path.clone(), Sha256::parse(KERNEL_SHA).unwrap())
        .with(s.rootfs.path.clone(), Sha256::parse(ROOT_SHA).unwrap());
    assert_eq!(refused(config_json(&s, &obs)), "vsock socket path too long");
}
