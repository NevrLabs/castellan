//! NIC-less fence attestation: a pure decider over captured host evidence (concept §8 A1, §9).
//!
//! In the A0–A4 window an isolate has no NIC, so there is no egress fence to verify. The lease's
//! fence result is instead a **host-side attestation of zero network devices**, taken from the
//! running process and the host namespace it lives in. Every input arrives as text that the node
//! captured; nothing here reads `/proc` or runs `ip`.
//!
//! Fail closed, in three rules:
//! - a probe that could not run is a `Missing` fault, never a pass;
//! - text that does not parse is a `Malformed` fault;
//! - `Fenced` requires every probe to have answered, and to have answered "clean".
//!
//! A written config is not evidence (concept §9), so this decider never looks at the JSON the
//! launch crate produced: it looks at what the kernel and the host namespace actually show.

use std::fmt;

use serde_json::Value;

/// CID 2 is the host side of Firecracker's hybrid-vsock channel; the guest is 3 or above.
pub const HOST_CID: u32 = 2;

/// Everything the node captured for one isolate. Every field is the raw text of one probe.
#[derive(Debug, Clone)]
pub struct Evidence<'a> {
    /// The isolate this evidence belongs to, for the record.
    pub isolate: &'a str,
    /// The link targets of `/proc/<pid>/fd/*`, one per line.
    pub fd_links: &'a str,
    /// `ip -j link` for the host namespace that owns the microVM.
    pub ip_link_json: &'a str,
    /// The Firecracker process's vsock peer list, one CID per line.
    pub vsock_peers: &'a str,
    /// `/proc/<pid>/status`.
    pub proc_status: &'a str,
    /// `/proc/<pid>/cgroup`.
    pub cgroup: &'a str,
}

/// One reason the evidence is not a fence. Every variant names what was seen, not what was hoped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// A `/dev/net/tun` descriptor is open in the isolate's process.
    TunFd,
    /// A tap or veth exists in the host namespace. A1 creates neither, and an unattributable one
    /// is treated as the isolate's: a host with an unrelated tap fails closed.
    HostLink(String),
    /// A vsock peer other than the node.
    ExtraVsockPeer(u32),
    /// A uid that can do anything: 0.
    PrivilegedUid(u32),
    /// No seccomp filter, or not mode 2.
    NoSeccomp(String),
    /// The process is not in a cgroup of its own.
    NoCgroup,
    /// A probe produced nothing. A probe that did not run is never a pass.
    Missing(&'static str),
    /// A probe produced something this decider cannot read.
    Malformed(&'static str),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::TunFd => write!(f, "an open /dev/net/tun descriptor"),
            Fault::HostLink(name) => write!(f, "host link {name} (tap or veth)"),
            Fault::ExtraVsockPeer(cid) => write!(f, "vsock peer {cid} besides the node"),
            Fault::PrivilegedUid(uid) => write!(f, "uid {uid}"),
            Fault::NoSeccomp(v) => write!(f, "seccomp {v:?}"),
            Fault::NoCgroup => write!(f, "no cgroup"),
            Fault::Missing(what) => write!(f, "{what} was not captured"),
            Fault::Malformed(what) => write!(f, "{what} could not be read"),
        }
    }
}

/// The lease's fence result. `Fenced` and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Fenced,
    Refused(Vec<Fault>),
}

impl Verdict {
    pub fn is_fenced(&self) -> bool {
        matches!(self, Verdict::Fenced)
    }
}

/// Decide the fence. `Fenced` only when every probe answered and none of them saw anything.
pub fn decide(ev: &Evidence<'_>) -> Verdict {
    let mut faults = Vec::new();
    faults.extend(fd_faults(ev.fd_links));
    faults.extend(link_faults(ev.ip_link_json));
    faults.extend(peer_faults(ev.vsock_peers));
    faults.extend(status_faults(ev.proc_status));
    faults.extend(cgroup_faults(ev.cgroup));
    if faults.is_empty() {
        Verdict::Fenced
    } else {
        Verdict::Refused(faults)
    }
}

fn fd_faults(text: &str) -> Vec<Fault> {
    let mut links = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if links.clone().next().is_none() {
        return vec![Fault::Missing("the fd table")];
    }
    if links.any(|l| l.ends_with("/dev/net/tun")) {
        vec![Fault::TunFd]
    } else {
        Vec::new()
    }
}

fn link_faults(text: &str) -> Vec<Fault> {
    // A probe that produced nothing was not captured; that is Missing, not Malformed.
    if text.trim().is_empty() {
        return vec![Fault::Missing("the host link list")];
    }
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return vec![Fault::Malformed("ip -j link")];
    };
    let Some(links) = value.as_array() else {
        return vec![Fault::Malformed("ip -j link")];
    };
    if links.is_empty() {
        return vec![Fault::Missing("the host link list")];
    }
    let mut faults = Vec::new();
    for link in links {
        let Some(name) = link.get("ifname").and_then(Value::as_str) else {
            faults.push(Fault::Malformed("an ip -j link entry"));
            continue;
        };
        // A1 creates no tap and no veth. Either one here is a network path that is not ours to
        // explain, so it is refused rather than attributed by guess.
        if name.starts_with("tap") || name.starts_with("veth") {
            faults.push(Fault::HostLink(name.to_string()));
        }
    }
    faults
}

fn peer_faults(text: &str) -> Vec<Fault> {
    let peers = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if peers.clone().next().is_none() {
        return vec![Fault::Missing("the vsock peer list")];
    }
    let mut faults = Vec::new();
    for line in peers {
        match line.parse::<u32>() {
            Ok(HOST_CID) => {}
            Ok(cid) => faults.push(Fault::ExtraVsockPeer(cid)),
            Err(_) => faults.push(Fault::Malformed("a vsock peer")),
        }
    }
    faults
}

fn status_faults(text: &str) -> Vec<Fault> {
    let mut faults = Vec::new();
    let (mut uid, mut seccomp) = (None, None);
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Uid:") {
            uid = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Seccomp:") {
            seccomp = Some(rest.trim().to_string());
        }
    }
    match uid {
        None => faults.push(Fault::Missing("the uid")),
        Some(0) => faults.push(Fault::PrivilegedUid(0)),
        Some(_) => {}
    }
    match seccomp {
        None => faults.push(Fault::Missing("the seccomp filter")),
        Some(v) if v == "2" => {}
        Some(v) => faults.push(Fault::NoSeccomp(v)),
    }
    faults
}

fn cgroup_faults(text: &str) -> Vec<Fault> {
    let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return vec![Fault::Missing("the cgroup")];
    };
    let path = line
        .split_once("::")
        .map_or(line, |(_hierarchy, path)| path.trim());
    if path.is_empty() || path == "/" {
        vec![Fault::NoCgroup]
    } else {
        Vec::new()
    }
}
