//! The NIC-less fence attestation: one clean capture, and one negative control per requirement.
//!
//! Each case directory holds only the probe it overrides; everything else comes from `ok/`. The
//! fixtures are hand-written expected text, not output of the decider under test (README).

use std::path::Path;

use castellan_microvm::attest::{Evidence, Expected, Fault, Verdict, decide};
use castellan_microvm::jailer::cgroup_path;
use castellan_microvm::launch::vsock_uds;

const PID: u32 = 4242;
const START: u64 = 123_456;
const NETNS: u64 = 4_026_532_200;
const HOST_NETNS: u64 = 4_026_531_840;
const UID: u32 = 1_000_001;
const NOW: u64 = 1_765_300_200;
const CONFIGURED: u64 = 1_765_300_050;
const PROBE_AT: u64 = 1_765_300_100;
/// The inode of the node's own connected socket in `fixtures/attest/ok/unix`.
const NODE_SOCKET: u64 = 123_458;
/// The full-dump request every `peers` body answers: `NLM_F_REQUEST|NLM_F_DUMP`, all states, no
/// inode filter, `UDIAG_SHOW_PEER`, seq 1.
const REQUEST: &str =
    "2800000014000103010000000000000001000000ffffffff00000000040000000000000000000000";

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
        cgroup_path: Box::leak(cgroup_path("iso-1").into_boxed_str()),
        vsock_uds: Box::leak(vsock_uds("iso-1").into_boxed_str()),
        node_socket_inode: NODE_SOCKET,
        vcpus: 2,
        now: NOW,
        configured_at: CONFIGURED,
        max_age: 300,
    }
}

fn verdict_with(case: &str, expect: &Expected<'_>) -> Verdict {
    decide(&Captured::load(case).evidence(), expect)
}

fn verdict(case: &str) -> Verdict {
    verdict_with(case, &expected())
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

/// As [`refused_for`], for a case whose expectation is not the default one.
#[track_caller]
fn refused_for_with(case: &str, expect: &Expected<'_>, want: Fault) {
    let found = match verdict_with(case, expect) {
        Verdict::Fenced => panic!("{case} must be refused, not fenced"),
        Verdict::Refused(found) => found,
    };
    assert!(
        found.contains(&want),
        "{case} must be refused for {want:?}, got {found:?}"
    );
}

/// One probe section, written the way the node writes it: header, body, trailer.
fn probe(name: &str, body: &str, at: u64) -> String {
    format!(
        "# evidence isolate=iso-1 pid={PID} start={START} netns={NETNS} at={at} probe={name}\n{body}\n# end probe={name} lines={} bytes={}\n",
        body.split('\n').count(),
        body.len()
    )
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
fn a_loopback_that_is_not_ifindex_one_is_refused() {
    // `lo` is `ifindex` 1 in every namespace; a loopback-typed link with another index is a
    // network path wearing the type.
    refused_for(
        "lo-wrong-index",
        Fault::HostLink {
            name: "lo".into(),
            kind: "loopback".into(),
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
fn a_link_list_that_does_not_parse_is_malformed() {
    for case in ["malformed-links", "links-not-array"] {
        refused_for(case, Fault::Malformed("ip -d -j link"));
    }
    refused_for("links-empty", Fault::Missing("the host link list"));
    refused_for(
        "links-no-ifname",
        Fault::Malformed("an ip -d -j link entry"),
    );
}

#[test]
fn an_open_tun_device_is_refused() {
    refused_for("fd-tun", Fault::TunFd("/dev/net/tun".into()));
}

#[test]
fn a_deleted_tun_node_is_refused() {
    // The node was unlinked, so the readlink text ends in " (deleted)".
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
fn every_unknown_descriptor_type_is_refused() {
    // The catch-all: a directory is not a descriptor a jailed Firecracker holds, and an anonymous
    // inode whose name is not on the kernel list is not either. Both fail closed.
    refused_for(
        "unknown-type",
        Fault::UnknownFd {
            what: "file type".into(),
            target: "/workspace".into(),
        },
    );
    refused_for(
        "anon-unknown",
        Fault::UnknownFd {
            what: "anonymous inode".into(),
            target: "anon_inode:[io_uring]".into(),
        },
    );
}

#[test]
fn a_non_unix_socket_is_refused() {
    // In neither the isolate's table nor the host's, so not even AF_UNIX.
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
fn a_socket_in_the_isolates_table_that_it_does_not_hold_is_refused() {
    // M3: an accepted socket or a joined process in the isolate's namespace. The process does not
    // hold it, so it is a second channel into the namespace.
    refused_for(
        "isolate-unheld",
        Fault::ExtraSocket("/vsock-iso-1.sock_1024".into()),
    );
}

#[test]
fn a_second_listener_is_refused() {
    refused_for(
        "second-listener",
        Fault::ExtraSocket("/vsock-iso-1.sock".into()),
    );
}

#[test]
fn a_host_socket_on_the_vsock_name_that_the_process_does_not_hold_is_refused() {
    refused_for(
        "host-unheld",
        Fault::ExtraSocket("/vsock-iso-1.sock".into()),
    );
}

#[test]
fn a_held_socket_that_is_not_the_listener_is_refused() {
    // Firecracker connected outwards on its own UDS name (the `<uds>_<port>` form of a
    // guest-initiated connect): concept §9 forbids guest-initiated control.
    refused_for(
        "held-connecting",
        Fault::ExtraSocket("/vsock-iso-1.sock".into()),
    );
}

#[test]
fn a_process_without_the_vsock_listener_is_refused() {
    refused_for("no-vsock-fd", Fault::Missing("the vsock listener"));
}

#[test]
fn a_process_without_a_connection_to_the_listener_is_refused() {
    // The listener is there and no one has connected: the channel concept §9 requires is absent,
    // so the fence cannot be decided from a listener alone.
    refused_for(
        "no-connection",
        Fault::Missing("the node's vsock connection"),
    );
}

#[test]
fn a_process_without_dev_kvm_is_refused() {
    refused_for("no-kvm", Fault::Missing("the /dev/kvm descriptor"));
}

#[test]
fn a_second_process_connected_to_the_listener_is_refused() {
    // The negative control the model can see: a second connection is a second accepted socket in
    // the host's table, held by Firecracker.
    refused_for("second-peer", Fault::ExtraPeer(123_460));
}

#[test]
fn a_peer_that_is_not_the_node_is_refused() {
    // N10: the one accepted socket's peer is a stranger's inode. A host process can be the only
    // connector — before the node's first connect, after it drops, or when its connect failed —
    // and concept §9 allows no peer besides the node.
    refused_for("foreign-peer", Fault::ExtraPeer(999_999));
}

#[test]
fn a_second_isolate_on_the_node_is_not_this_isolates_channel() {
    // N11: every isolate binds its own UDS name. The other isolate's accepted socket is in the
    // host's table and in the dump, and neither it nor its pair belongs to this isolate, so
    // isolate A's evidence is unaffected by isolate B's connection.
    assert_eq!(verdict("two-isolates"), Verdict::Fenced);
}

#[test]
fn a_peer_list_with_no_entries_is_refused() {
    // A header with no peer lines is a capture that saw no peer: after boot the node is connected.
    refused_for("no-peer", Fault::Missing("the vsock peers"));
}

#[test]
fn a_peer_that_names_an_unknown_socket_is_refused() {
    // The peer is the inode the node reported, but that inode is in neither table: a socket the
    // node does not own cannot be the node, so the capture is not a channel.
    refused_for("peer-dangling", Fault::ExtraPeer(123_458));
}

#[test]
fn a_peer_on_the_listener_is_refused() {
    // Nothing connects "to" the listener inode; a pair naming it is not the node's channel.
    refused_for("peer-listener", Fault::ExtraPeer(123_456));
}

#[test]
fn a_peer_that_pairs_two_held_descriptors_is_refused() {
    // One process talking to itself is not a control channel.
    refused_for("peer-both-held", Fault::ExtraPeer(123_456));
}

#[test]
fn a_connection_with_two_peers_is_refused() {
    // One accepted socket, two edges: the capture cannot say which peer owns the connection.
    refused_for(
        "two-peers",
        Fault::Missing("the peer of a vsock connection"),
    );
}

#[test]
fn a_peer_connected_to_itself_is_malformed() {
    // The kernel never reports a socket as its own peer; a dump that does is not a dump.
    refused_for(
        "peer-self",
        Fault::Malformed("a vsock peer connected to itself"),
    );
}

#[test]
fn a_sock_diag_dump_that_does_not_finish_is_malformed() {
    // No `NLMSG_DONE`: the dump was cut off, so an absence of peers would mean nothing.
    let mut captured = Captured::load("ok");
    let one_socket =
        "280000001400020001000000000000000101010041e20100ffffffffffffffff0800020042e20100";
    captured.peers = probe(
        "peers",
        &format!("request {REQUEST}\n{one_socket}"),
        PROBE_AT,
    );
    assert!(
        matches!(decide(&captured.evidence(), &expected()), Verdict::Refused(f)
            if f.contains(&Fault::Malformed("an unfinished sock_diag dump")))
    );
}

#[test]
fn a_peer_list_in_text_is_not_a_sock_diag_dump() {
    // The old `peer <inode> <peer>` text is refused rather than parsed: text is what a socket
    // name can inject into, and the dump is read from the wire bytes only.
    let mut captured = Captured::load("ok");
    captured.peers = probe(
        "peers",
        &format!("request {REQUEST}\npeer 123457 123458"),
        PROBE_AT,
    );
    assert!(
        matches!(decide(&captured.evidence(), &expected()), Verdict::Refused(f)
            if f.contains(&Fault::Malformed("the sock_diag dump")))
    );
}

#[test]
fn a_narrowed_sock_diag_request_is_malformed() {
    // N22: a dump filtered to listening sockets only can omit a connected extra pair. The reply
    // still looks clean, so only the request the capture names can refuse it.
    refused_for(
        "peers-narrow",
        Fault::Malformed("a narrowed sock_diag request"),
    );
}

#[test]
fn a_request_that_is_not_a_dump_is_malformed() {
    // Without `NLM_F_DUMP` the reply is whatever the kernel decided to answer, not the table.
    refused_for(
        "peers-no-dump",
        Fault::Malformed("a sock_diag request that is not a full dump"),
    );
}

#[test]
fn a_peer_capture_that_does_not_name_its_request_is_malformed() {
    // N22: the capture must name the question it answers. The fixture is `ok`'s request bytes
    // without the `request ` marker, so only this check refuses it (N26).
    refused_for("peers-no-request", Fault::Malformed("a sock_diag request"));
}

#[test]
fn a_request_narrowed_by_one_field_is_malformed() {
    // N26: one fixture per request field, each `ok`'s dump under a single changed byte, so that
    // field alone refuses the capture. A narrowed request can omit a pair the full dump shows.
    for case in [
        "peers-request-show",
        "peers-request-family",
        "peers-request-ino",
        "peers-request-cookie-0",
        "peers-request-cookie-1",
    ] {
        refused_for(case, Fault::Malformed("a narrowed sock_diag request"));
    }
}

#[test]
fn a_request_that_is_not_the_full_dump_shape_is_malformed() {
    // N26: the header's length, `nlmsg_len` and type are checked before any field is read.
    for case in [
        "peers-request-type",
        "peers-request-nlmsg-len",
        "peers-request-long",
    ] {
        refused_for(case, Fault::Malformed("a sock_diag request"));
    }
}

#[test]
fn a_sock_diag_message_from_another_request_is_malformed() {
    // A message whose seq is not the request's belongs to another dump.
    refused_for(
        "peers-seq",
        Fault::Malformed("a sock_diag message from another request"),
    );
}

#[test]
fn a_sock_diag_answer_that_is_not_part_of_a_dump_is_malformed() {
    // N22: a multi-part dump sets `NLM_F_MULTI` on every part; a single answer is not the table.
    refused_for(
        "peers-multi",
        Fault::Malformed("a sock_diag message that is not part of a dump"),
    );
}

#[test]
fn a_sock_diag_dump_that_ended_with_an_error_is_malformed() {
    // N22: `NLMSG_DONE` carries an errno; a failed dump is short, and a short dump is not
    // evidence that no extra peer exists.
    refused_for(
        "peers-done-error",
        Fault::Malformed("the end of the sock_diag dump"),
    );
}

#[test]
fn a_sock_diag_message_that_is_not_a_unix_family_dump_is_malformed() {
    refused_for("peers-family", Fault::Malformed("a sock_diag socket"));
}

#[test]
fn a_sock_diag_message_that_runs_past_the_capture_is_malformed() {
    // `nlmsg_len` longer than the bytes the node captured: a truncated datagram is refused, never
    // read as a shorter message.
    refused_for("peers-past", Fault::Malformed("a sock_diag message"));
}

#[test]
fn a_sock_diag_attribute_that_runs_past_its_message_is_malformed() {
    // The peer attribute claims 8 bytes and the message holds 4: the decoder refuses rather than
    // reading a peer out of whatever follows.
    refused_for("peers-short", Fault::Malformed("a sock_diag socket"));
}

#[test]
fn a_vcpu_descriptor_without_an_id_is_refused() {
    // The kernel names a vCPU fd `kvm-vcpu:<id>`; the bare name is not a name it writes.
    refused_for(
        "vcpu-no-id",
        Fault::UnknownFd {
            what: "anonymous inode".into(),
            target: "anon_inode:kvm-vcpu".into(),
        },
    );
}

#[test]
fn a_vcpu_descriptor_above_the_machine_is_refused() {
    // A 2-vCPU machine has ids 0 and 1; 7 is a descriptor this machine cannot have.
    refused_for(
        "vcpu-out-of-range",
        Fault::UnknownFd {
            what: "a vCPU descriptor for vCPU 7 of 2".into(),
            target: "anon_inode:kvm-vcpu:7".into(),
        },
    );
}

#[test]
fn a_repeated_vcpu_descriptor_is_refused() {
    refused_for(
        "vcpu-dup",
        Fault::UnknownFd {
            what: "a second descriptor for vCPU 0".into(),
            target: "anon_inode:kvm-vcpu:0".into(),
        },
    );
}

#[test]
fn a_unix_name_with_a_control_byte_is_malformed() {
    // `/proc/net/unix` prints the name raw, so a `\\t` or `\\n` in a name is a fabricated column
    // or row. The parser refuses the name itself, before any socket is attributed.
    refused_for(
        "unix-control",
        Fault::Malformed("a unix socket name with a control byte"),
    );
}

#[test]
fn a_unix_name_with_a_trailing_carriage_return_is_malformed() {
    // N21: `str::lines` strips a trailing `\\r`, so a listener named `/vsock-iso-1.sock\\r`
    // would otherwise read as the isolate's own name and be fenced. The byte-level check refuses
    // it before any line is split.
    refused_for(
        "unix-cr",
        Fault::Malformed("a unix socket name with a control byte"),
    );
}

#[test]
fn a_unix_row_injected_through_a_newline_is_malformed() {
    // N21: a name carrying `\n` splits into a row and a tail. The tail is not a seven-column row,
    // so the section is malformed rather than read as a shorter table.
    refused_for("unix-newline", Fault::Malformed("a unix socket line"));
}

#[test]
fn a_unix_row_that_does_not_have_the_column_shape_is_malformed() {
    // N19: a `Flags` column that is not hex is not a row the kernel printed. A row that is
    // skipped rather than refused would silently drop a socket out of the table.
    refused_for("unix-columns", Fault::Malformed("a unix socket line"));
}

#[test]
fn a_unix_name_that_is_too_long_is_malformed() {
    // `sun_path` is 108 bytes: anything longer was not printed by the kernel.
    refused_for(
        "unix-long",
        Fault::Malformed("a unix socket name that is too long"),
    );
}

#[test]
fn a_repeated_socket_inode_is_malformed() {
    // Two rows for one inode make `find` decide which is real, and an injected duplicate could be
    // the one that wins.
    refused_for("unix-dup", Fault::Malformed("a repeated socket inode"));
}

#[test]
fn a_section_whose_trailer_names_another_probe_is_malformed() {
    // The trailer's own probe name is part of "this section is whole and is this probe".
    refused_for("trailer-probe", Fault::Malformed("the fd table"));
}

#[test]
fn a_status_line_before_any_thread_is_malformed() {
    refused_for(
        "status-before-thread",
        Fault::Malformed("a status line before any thread"),
    );
}

#[test]
fn a_thread_without_a_seccomp_field_is_refused() {
    refused_for("no-seccomp-field", Fault::Missing("the seccomp filter"));
}

#[test]
fn an_fd_mode_that_does_not_parse_is_malformed() {
    refused_for("fd-bad-mode", Fault::Malformed("an fd mode"));
}

#[test]
fn a_netns_line_that_does_not_parse_is_malformed() {
    refused_for("netns-garbage", Fault::Malformed("a netns line"));
}

#[test]
fn a_host_namespace_that_is_not_the_hosts_is_refused() {
    refused_for("netns-host-other", Fault::NetnsMismatch(4_026_532_999));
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
fn a_vcpu_thread_without_a_seccomp_filter_is_refused() {
    // The guest enters through the vCPU threads: every thread is read, not just the main one.
    refused_for(
        "seccomp-off",
        Fault::NoSeccomp {
            thread: 4243,
            value: "0".into(),
        },
    );
}

#[test]
fn a_main_thread_that_is_not_firecracker_is_refused() {
    refused_for(
        "wrong-name",
        Fault::WrongName {
            thread: PID,
            value: "jailer".into(),
        },
    );
}

#[test]
fn a_supplementary_group_is_refused() {
    refused_for(
        "groups",
        Fault::SupplementaryGroup {
            thread: PID,
            value: "27".into(),
        },
    );
}

#[test]
fn a_status_with_one_thread_is_refused() {
    // The VMM thread alone says nothing about the vCPU threads, which is where the guest enters.
    refused_for("one-thread", Fault::Missing("the vCPU threads"));
}

#[test]
fn a_repeated_thread_block_is_malformed() {
    // Counting blocks would let the main thread repeated three times satisfy the thread count.
    refused_for("repeated-thread", Fault::Malformed("a repeated thread id"));
}

#[test]
fn a_thread_count_that_does_not_match_the_blocks_is_malformed() {
    refused_for("threads-mismatch", Fault::Malformed("the thread count"));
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
fn an_isolate_given_the_hosts_namespace_is_refused() {
    // The node recorded the host's inode as the isolate's: only "must differ from the host" can
    // decide this, and it alone does.
    let mut e = expected();
    e.netns_inode = HOST_NETNS;
    match verdict_with("netns-is-host", &e) {
        Verdict::Refused(f) => assert_eq!(f, vec![Fault::NetnsShared(HOST_NETNS)]),
        Verdict::Fenced => panic!("the host's namespace must never be fenced as an isolate's"),
    }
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
    // The capture is inside the window's start (`at` is after `configured_at`) and outside its
    // age, so the age guard is the only one that can refuse it (N19: the old fixture also
    // predated `configured_at`, which made this a different fault).
    let mut e = expected();
    e.now = 1_765_300_400;
    refused_for_with(
        "stale",
        &e,
        Fault::Unbound {
            probe: "fd",
            why: "it is older than the bound".into(),
        },
    );
}

#[test]
fn evidence_captured_before_the_vm_was_configured_is_refused() {
    // Inside `max_age`, so only the configured-at guard can refuse this one.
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
fn a_section_that_is_truncated_at_a_line_boundary_is_malformed() {
    // The body lost its last descriptor (the newest one, a pipe here) while the trailer still
    // claims the whole section. A bounded read that cut at a line boundary looks exactly like
    // this, so it must not be read as a shorter clean list.
    refused_for("truncated", Fault::Malformed("the fd table"));
    refused_for("no-trailer", Fault::Malformed("the fd table"));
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
fn the_expected_ids_themselves_are_checked() {
    // A capture cannot launder a privileged or node-owned uid/gid by being consistent with it.
    let captured = Captured::load("ok");
    for (uid, gid, host_uid, host_gid, want) in [
        (0, UID, 1000, 1000, Fault::PrivilegedUid(0)),
        (UID, 0, 1000, 1000, Fault::PrivilegedGid(0)),
        (999, UID, 1000, 1000, Fault::PrivilegedUid(999)),
        (2_000_001, UID, 1000, 1000, Fault::PrivilegedUid(2_000_001)),
        (UID, 2_000_001, 1000, 1000, Fault::PrivilegedGid(2_000_001)),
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

#[test]
fn an_expectation_that_would_disable_a_binding_is_refused() {
    // `max_age = u64::MAX` would silently make every capture fresh; a zero pid would make the
    // header check vacuous; configured_at after now leaves no window at all.
    let captured = Captured::load("ok");
    let check = |e: &Expected<'_>, why: &str| {
        let found = match decide(&captured.evidence(), e) {
            Verdict::Fenced => panic!("{why} must be refused"),
            Verdict::Refused(f) => f,
        };
        assert!(
            found
                .iter()
                .any(|f| matches!(f, Fault::Expectation(_)) && f.to_string().contains(why)),
            "{why}: {found:?}"
        );
    };
    for max_age in [0, u64::MAX] {
        let mut e = expected();
        e.max_age = max_age;
        check(&e, "max_age");
    }
    let mut e = expected();
    e.configured_at = e.now + 1;
    check(&e, "configured_at");
    let mut e = expected();
    e.configured_at = 0;
    check(&e, "unset");
    let mut e = expected();
    e.pid = 0;
    check(&e, "process identity");
    let mut e = expected();
    e.start_ticks = 0;
    check(&e, "process identity");
    let mut e = expected();
    e.node_socket_inode = 0;
    check(&e, "socket identity");
    let mut e = expected();
    e.vcpus = 0;
    check(&e, "no vCPUs");
}
