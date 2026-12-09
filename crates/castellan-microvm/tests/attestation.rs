//! The NIC-less fence attestation: one clean fixture, and one negative control per requirement.
//!
//! Each case directory holds only the probe it overrides; everything else comes from `ok/`.

use std::path::{Path, PathBuf};

use castellan_microvm::attest::{Evidence, Fault, Verdict, decide};

struct Captured {
    isolate: String,
    fd: String,
    ip: String,
    vsock: String,
    status: String,
    cgroup: String,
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
            isolate: "iso-1".to_string(),
            fd: read("fd"),
            ip: read("ip.link"),
            vsock: read("vsock"),
            status: read("status"),
            cgroup: read("cgroup"),
        }
    }

    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            isolate: &self.isolate,
            fd_links: &self.fd,
            ip_link_json: &self.ip,
            vsock_peers: &self.vsock,
            proc_status: &self.status,
            cgroup: &self.cgroup,
        }
    }
}

fn verdict(case: &str) -> Verdict {
    decide(&Captured::load(case).evidence())
}

/// The faults a refusal was made of, or a panic naming the case.
fn faults(case: &str) -> Vec<Fault> {
    match verdict(case) {
        Verdict::Fenced => panic!("{case} must be refused, not fenced"),
        Verdict::Refused(f) => f,
    }
}

#[test]
fn a_clean_isolate_is_fenced() {
    assert_eq!(verdict("ok"), Verdict::Fenced);
    assert!(verdict("ok").is_fenced());
}

#[test]
fn an_isolate_given_a_tap_is_refused() {
    assert_eq!(faults("tap"), vec![Fault::HostLink("tap0".into())]);
}

#[test]
fn an_isolate_on_a_veth_is_refused() {
    assert_eq!(faults("veth"), vec![Fault::HostLink("veth3f2a1c".into())]);
}

#[test]
fn an_isolate_given_a_second_vsock_peer_is_refused() {
    assert_eq!(faults("second-vsock"), vec![Fault::ExtraVsockPeer(7)]);
}

#[test]
fn a_guest_local_connect_is_refused() {
    // CID 1 is a guest-local connect; only the node (CID 2) may appear as a peer.
    assert_eq!(faults("guest-cid"), vec![Fault::ExtraVsockPeer(1)]);
}

#[test]
fn a_root_uid_is_refused() {
    assert_eq!(faults("root-uid"), vec![Fault::PrivilegedUid(0)]);
}

#[test]
fn a_missing_seccomp_line_is_refused() {
    assert_eq!(
        faults("no-seccomp"),
        vec![Fault::Missing("the seccomp filter")]
    );
}

#[test]
fn a_seccomp_filter_that_is_not_mode_two_is_refused() {
    assert_eq!(faults("seccomp-off"), vec![Fault::NoSeccomp("0".into())]);
}

#[test]
fn malformed_ip_link_evidence_is_refused() {
    assert_eq!(faults("malformed-ip"), vec![Fault::Malformed("ip -j link")]);
}

#[test]
fn a_process_in_the_root_cgroup_is_refused() {
    assert_eq!(faults("root-cgroup"), vec![Fault::NoCgroup]);
}

#[test]
fn absent_evidence_is_never_fenced() {
    // Every probe that did not run is a fault of its own: fd table, host links, vsock peers, uid,
    // seccomp filter and cgroup. Fail closed: nothing becomes Fenced because a probe was skipped.
    let f = faults("absent");
    assert_eq!(f.len(), 6, "one fault per missing probe: {f:?}");
    assert!(f.iter().all(|x| matches!(x, Fault::Missing(_))), "{f:?}");
    assert!(!verdict("absent").is_fenced());
}

#[test]
fn a_truncated_peer_list_is_a_fault_not_a_short_list() {
    // A truncated read is not an empty one: text that does not parse is Malformed.
    let mut ev = Captured::load("ok");
    ev.vsock = "2\nno".to_string();
    assert_eq!(
        decide(&ev.evidence()),
        Verdict::Refused(vec![Fault::Malformed("a vsock peer")])
    );
}

#[test]
fn an_fd_table_without_a_tun_descriptor_reads_as_clean() {
    // The positive half of the tun check: a raw file and a socket are not /dev/net/tun.
    assert!(!faults_report("ok").contains(&Fault::TunFd));
}

fn faults_report(case: &str) -> Vec<Fault> {
    match verdict(case) {
        Verdict::Fenced => Vec::new(),
        Verdict::Refused(f) => f,
    }
}

#[test]
fn an_open_tun_descriptor_is_refused() {
    let mut ev = Captured::load("ok");
    ev.fd = "/dev/null\n/dev/net/tun\n".to_string();
    assert_eq!(decide(&ev.evidence()), Verdict::Refused(vec![Fault::TunFd]));
}

#[test]
fn a_written_config_is_not_evidence() {
    // The decider never reads the launch JSON: only the captured probes decide.
    let mut ev = Captured::load("tap");
    ev.ip = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/attest/ok/ip.link"),
    )
    .unwrap();
    assert_eq!(decide(&ev.evidence()), Verdict::Fenced);
}
