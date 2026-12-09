//! The NIC-less fence attestation: one clean capture, and one negative control per requirement.
//!
//! Each case directory holds only the probe it overrides; everything else comes from `ok/`. The
//! fixtures are hand-written expected text, not output of the decider under test (README).

use std::path::Path;

use castellan_microvm::attest::{Evidence, Expected, Fault, Verdict, decide};

const PID: u32 = 4242;
const START: u64 = 123_456;
const NETNS: u64 = 4_026_532_200;
const HOST_NETNS: u64 = 4_026_531_840;
const UID: u32 = 1_000_001;
const NOW: u64 = 1_765_300_200;
const CONFIGURED: u64 = 1_765_296_200;
const PORTS: [u32; 1] = [1024];
const PIDS: [u32; 1] = [5150];

struct Captured {
    fd: String,
    links: String,
    unix: String,
    peers: String,
    status: String,
    cgroup: String,
    netns: String,
}

impl Captured {
    fn load(case: &str) -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("attest");
        let read = |name: &str| {
            let own = dir.join(case).join(name);
            let path = if own.exists() {
                own
            } else {
                dir.join("ok").join(name)
            };
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        };
        Captured {
            fd: read("fd"),
            links: read("links"),
            unix: read("unix"),
            peers: read("peers"),
            status: read("status"),
            cgroup: read("cgroup"),
            netns: read("netns"),
        }
    }

    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            fd: &self.fd,
            links: &self.links,
            unix: &self.unix,
            peers: &self.peers,
            status: &self.status,
            cgroup: &self.cgroup,
            netns: &self.netns,
        }
    }
}

fn expected() -> Expected<'static> {
    Expected {
        isolate: "iso-1",
        pid: PID,
        start_ticks: START,
        netns_inode: NETNS,
        host_netns_inode: HOST_NETNS,
        uid: UID,
        gid: UID,
        host_uid: 1000,
        host_gid: 1000,
        cgroup_path: "/castellan/iso-1",
        vsock_uds: "/vsock.sock",
        vsock_ports: &PORTS,
        node_pids: &PIDS,
        min_threads: 3,
        now: NOW,
        configured_at: CONFIGURED,
        max_age: 300,
    }
}

fn verdict(case: &str) -> Verdict {
    decide(&Captured::load(case).evidence(), &expected())
}

/// The faults a refusal was made of, or a panic naming the case.
fn faults(case: &str) -> Vec<Fault> {
    match verdict(case) {
        Verdict::Fenced => panic!("{case} must be refused, not fenced"),
        Verdict::Refused(f) => f,
    }
}

/// The case is refused, and the fault that names the rule is among the faults.
#[track_caller]
fn refused_for(case: &str, want: Fault) {
    let found = faults(case);
    assert!(
        found.contains(&want),
        "{case} must be refused for {want:?}, got {found:?}"
    );
}

#[test]
fn a_clean_isolate_is_fenced() {
    assert_eq!(verdict("ok"), Verdict::Fenced);
    assert!(verdict("ok").is_fenced());
}

#[test]
fn a_tap_named_fc0_is_refused() {
    // M1's spoof: the name says nothing, the kind says `tun`. Accepting names would pass this.
    refused_for(
        "tap-spoof",
        Fault::HostLink {
            name: "fc0".into(),
            kind: "tun".into(),
        },
    );
}

#[test]
fn a_link_named_lo_that_is_not_the_loopback_is_refused() {
    // The allowlist is the loopback *kind*, not the string "lo".
    refused_for(
        "lo-tap",
        Fault::HostLink {
            name: "lo".into(),
            kind: "tun".into(),
        },
    );
}

#[test]
fn every_other_link_kind_is_refused() {
    for (case, kind) in [
        ("tap", "tun"),
        ("veth", "veth"),
        ("macvtap", "macvtap"),
        ("macvlan", "macvlan"),
        ("ipvlan", "ipvlan"),
        ("bridge", "bridge"),
        ("vxlan", "vxlan"),
        ("geneve", "geneve"),
        ("wireguard", "wireguard"),
        ("tun-kind", "tun"),
        ("unknown-kind", "foonet"),
    ] {
        let found = faults(case);
        assert!(
            found
                .iter()
                .any(|f| matches!(f, Fault::HostLink { kind: k, .. } if k == kind)),
            "{case} must be refused for a {kind} link, got {found:?}"
        );
    }
}

#[test]
fn an_entry_with_no_kind_is_malformed() {
    // Without `-d` there is no `linkinfo`; a non-loopback entry is then unattributable.
    refused_for(
        "no-kind",
        Fault::Malformed("an ip -d -j link entry with no kind"),
    );
}

#[test]
fn a_bridge_port_is_refused() {
    refused_for(
        "slave",
        Fault::HostLink {
            name: "eth1".into(),
            kind: "bridge".into(),
        },
    );
}

#[test]
fn a_bridge_port_without_a_kind_is_refused() {
    // `-d` may print only the slave kind for a port; that is still a network path, not Malformed.
    refused_for(
        "slave-only",
        Fault::HostLink {
            name: "eth2".into(),
            kind: "bridge".into(),
        },
    );
}

#[test]
fn an_open_tun_device_is_refused() {
    refused_for("fd-tun", Fault::TunFd("/dev/net/tun".into()));
}

#[test]
fn a_deleted_tun_node_is_refused() {
    // The node was unlinked, so the readlink text ends in " (deleted)". A deleted device node is
    // not a device this isolate owns, whatever its number was.
    refused_for(
        "fd-deleted-tun",
        Fault::DeletedFd("/dev/net/tun (deleted)".into()),
    );
}

#[test]
fn every_other_character_device_is_refused() {
    for (case, device) in [
        ("vhost-net", "character device 10:238"),
        ("vhost-vsock", "character device 10:241"),
        ("tap-char", "character device 36:7"),
    ] {
        let found = faults(case);
        assert!(
            found
                .iter()
                .any(|f| matches!(f, Fault::UnknownFd { what, .. } if what == device)),
            "{case} must be refused for {device}, got {found:?}"
        );
    }
}

#[test]
fn a_deleted_device_node_is_refused() {
    refused_for(
        "deleted-device",
        Fault::DeletedFd("/dev/vhost-net (deleted)".into()),
    );
}

#[test]
fn a_non_unix_socket_is_refused() {
    refused_for(
        "inet-socket",
        Fault::NonUnixSocket("socket:[999999]".into()),
    );
}

#[test]
fn a_socket_outside_the_vsock_path_is_refused() {
    refused_for("extra-uds", Fault::ExtraSocket("/tmp/evil.sock".into()));
}

#[test]
fn a_second_listener_is_refused() {
    let found = faults("second-listener");
    assert!(
        found
            .iter()
            .any(|f| matches!(f, Fault::ExtraSocket(t) if t.contains("second listener"))),
        "a second listener on the vsock path must be refused, got {found:?}"
    );
}

#[test]
fn a_port_that_was_not_configured_is_refused() {
    refused_for(
        "port-unallowed",
        Fault::ExtraSocket("/vsock.sock_5000".into()),
    );
}

#[test]
fn a_process_without_the_vsock_listener_is_refused() {
    refused_for("no-vsock-fd", Fault::Missing("the vsock listener"));
}

#[test]
fn a_process_without_dev_kvm_is_refused() {
    refused_for("no-kvm", Fault::Missing("the /dev/kvm descriptor"));
}

#[test]
fn a_peer_that_is_not_the_node_is_refused() {
    refused_for("second-peer", Fault::ExtraPeer(9999));
}

#[test]
fn a_peer_list_with_no_entries_is_refused() {
    // A header with no peer lines is a capture that saw no peer: after boot the node is connected.
    refused_for("no-peer", Fault::Missing("the vsock peers"));
}

#[test]
fn a_peer_on_another_socket_is_refused() {
    refused_for(
        "peer-other-path",
        Fault::ExtraSocket("/tmp/evil.sock".into()),
    );
}

#[test]
fn a_root_uid_is_refused() {
    refused_for("root-uid", Fault::PrivilegedUid(0));
}

#[test]
fn an_effective_uid_of_zero_is_refused() {
    // Only the real uid is 1000001; effective, saved and fs are 0.
    let found = faults("euid-zero");
    assert_eq!(
        found.len(),
        3,
        "three of the four Uid fields are 0: {found:?}"
    );
    refused_for("euid-zero", Fault::PrivilegedUid(0));
}

#[test]
fn a_root_gid_is_refused() {
    refused_for("gid-zero", Fault::PrivilegedGid(0));
}

#[test]
fn a_retained_capability_is_refused() {
    refused_for(
        "cap-eff",
        Fault::Capability {
            thread: PID,
            key: "CapEff",
            value: "0000000000000001".into(),
        },
    );
}

#[test]
fn no_new_privs_is_required() {
    refused_for(
        "no-new-privs",
        Fault::NoNewPrivs {
            thread: PID,
            value: "0".into(),
        },
    );
}

#[test]
fn a_thread_without_a_seccomp_filter_is_refused() {
    refused_for(
        "seccomp-off",
        Fault::NoSeccomp {
            thread: PID,
            value: "0".into(),
        },
    );
}

#[test]
fn a_status_with_one_thread_is_refused() {
    // The VMM thread alone says nothing about the vCPU threads, which is where the guest enters.
    refused_for("one-thread", Fault::Missing("the vCPU threads"));
}

#[test]
fn a_duplicate_status_key_is_malformed() {
    refused_for("dup-uid", Fault::Malformed("a duplicate status key"));
}

#[test]
fn a_cgroup_line_that_does_not_parse_is_malformed() {
    for case in ["cgroup-garbage", "cgroup-v1"] {
        refused_for(case, Fault::Malformed("a cgroup line"));
    }
}

#[test]
fn the_root_cgroup_is_refused() {
    // The jailer puts the isolate in a cgroup of its own; `/` is the host's.
    refused_for("cgroup-root", Fault::NoCgroup("/".into()));
}

#[test]
fn a_foreign_cgroup_is_refused() {
    refused_for(
        "cgroup-session",
        Fault::NoCgroup("/user.slice/user-1000.slice/session-3.scope".into()),
    );
}

#[test]
fn a_shared_network_namespace_is_refused() {
    refused_for("netns-shared", Fault::NetnsShared(HOST_NETNS));
}

#[test]
fn evidence_from_another_network_namespace_is_refused() {
    refused_for("netns-other", Fault::NetnsMismatch(4_026_532_999));
    // The header binds the probe to the netns, so a body from elsewhere is refused even if the
    // netns probe itself looks clean.
    refused_for(
        "header-netns",
        Fault::Unbound {
            probe: "fd",
            why: "it is another network namespace's capture".into(),
        },
    );
}

#[test]
fn evidence_older_than_the_bound_is_refused() {
    refused_for(
        "stale",
        Fault::Unbound {
            probe: "fd",
            why: "it is older than the bound".into(),
        },
    );
}

#[test]
fn evidence_captured_before_the_vm_was_configured_is_refused() {
    refused_for(
        "pre-config",
        Fault::Unbound {
            probe: "fd",
            why: "it predates the VM-configured marker".into(),
        },
    );
}

#[test]
fn evidence_with_a_future_capture_time_is_refused() {
    refused_for(
        "future",
        Fault::Unbound {
            probe: "fd",
            why: "it is from the future".into(),
        },
    );
}

#[test]
fn evidence_for_another_pid_is_refused() {
    refused_for(
        "wrong-pid",
        Fault::Unbound {
            probe: "fd",
            why: "it is another pid's capture".into(),
        },
    );
}

#[test]
fn evidence_from_a_recycled_pid_is_refused() {
    refused_for(
        "recycled-pid",
        Fault::Unbound {
            probe: "fd",
            why: "the pid was recycled: its start time differs".into(),
        },
    );
}

#[test]
fn evidence_for_another_isolate_is_refused() {
    refused_for(
        "other-isolate",
        Fault::Unbound {
            probe: "fd",
            why: "it is another isolate's capture".into(),
        },
    );
}

#[test]
fn a_body_without_a_header_is_refused() {
    refused_for("no-header", Fault::Malformed("the fd table"));
}

#[test]
fn a_probe_captured_for_another_probe_is_refused() {
    refused_for(
        "swapped-probe",
        Fault::Unbound {
            probe: "fd",
            why: "it is another probe's capture".into(),
        },
    );
}

#[test]
fn absent_evidence_is_never_fenced() {
    // Every probe that did not run is a fault of its own. Fail closed: nothing becomes Fenced
    // because a probe was skipped.
    let found = faults("absent");
    assert_eq!(found.len(), 7, "one fault per probe: {found:?}");
    assert!(
        found.iter().all(|f| matches!(f, Fault::Missing(_))),
        "{found:?}"
    );
    assert!(!verdict("absent").is_fenced());
}

#[test]
fn a_truncated_peer_list_is_a_fault_not_a_short_list() {
    // A truncated read is not an empty one: text that does not parse is Malformed.
    let mut captured = Captured::load("ok");
    captured.peers = format!(
        "# evidence isolate=iso-1 pid={PID} start={START} netns={NETNS} at={} probe=peers\n2\nno\n",
        NOW - 100
    );
    assert!(
        matches!(decide(&captured.evidence(), &expected()), Verdict::Refused(f)
            if f.contains(&Fault::Malformed("a vsock peer")))
    );
}

#[test]
fn the_expected_ids_themselves_are_checked() {
    // A capture cannot launder a privileged or node-owned uid/gid by being consistent with it.
    let captured = Captured::load("ok");
    for (uid, gid, host_uid, host_gid, want) in [
        (0, UID, 1000, 1000, Fault::PrivilegedUid(0)),
        (UID, 0, 1000, 1000, Fault::PrivilegedGid(0)),
        (999, UID, 1000, 1000, Fault::PrivilegedUid(999)),
        (UID, UID, UID, 1000, Fault::HostUid(UID)),
        (UID, UID, 1000, UID, Fault::HostGid(UID)),
    ] {
        let mut e = expected();
        e.uid = uid;
        e.gid = gid;
        e.host_uid = host_uid;
        e.host_gid = host_gid;
        assert!(
            matches!(decide(&captured.evidence(), &e), Verdict::Refused(f) if f.contains(&want)),
            "{want:?} must be refused by the expectation itself"
        );
    }
}
