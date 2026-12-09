//! NIC-less fence attestation: a pure decider over captured host evidence (concept §8 A1, §9).
//!
//! An isolate in the A0–A4 window has no NIC, so the lease's fence result is a **host-side
//! attestation of zero network devices**, taken from the running process, from the network
//! namespace it was given and from the host that owns it. Every probe arrives as text the node
//! captured; nothing here reads `/proc` or runs `ip`, and a guest report is never an input
//! (concept §9: a tenant-controlled image can forge one).
//!
//! Fail closed:
//! - a probe that could not run is a `Missing` fault, never a pass;
//! - text that does not parse is a `Malformed` fault;
//! - evidence that is not bound to *this* isolate, pid, process start time, network namespace and
//!   capture window is refused before its body is read;
//! - `Fenced` requires every probe to have answered, and to have answered "clean".
//!
//! Every probe text starts with one header line:
//!
//! ```text
//! # evidence isolate=iso-1 pid=4242 start=123456 netns=4026532200 at=1765300100 probe=fd
//! ```
//!
//! The node writes that header from the same `/proc` read that produced the body, and reads
//! `/proc/<pid>/stat` **before and after** the probes: `start` is field 22, so a capture from the
//! previous holder of that pid (a recycled pid) carries a different start time and is refused.
//!
//! Probe bodies:
//!
//! | `probe` | body |
//! |---|---|
//! | `fd` | `<fd> <st_mode octal> <major:minor or -> <readlink target>`, one line per descriptor |
//! | `links` | `ip -d -j link` run **inside the isolate's netns**, verbatim |
//! | `unix` | `/proc/<pid>/net/unix`, verbatim |
//! | `peers` | `peer <uds path> <pid>`, one line per peer the node accepted (`SO_PEERCRED`) |
//! | `status` | `thread <tid>` then `/proc/<pid>/task/<tid>/status`, for **every** thread |
//! | `cgroup` | `/proc/<pid>/cgroup`, verbatim |
//! | `netns` | `pid net:[<inode>]` and `host net:[<inode>]` |
//!
//! Firecracker's vsock is a userspace hybrid backend, so the host side is a Unix socket: every
//! host-side connector appears to the guest as CID 2. The guest-side CID check (A0 open item O3)
//! is therefore supplementary; the fence is decided by the Unix sockets this process holds and by
//! the peers the node accepted on them.

use std::fmt;

use serde_json::Value;

/// Every probe, in the order faults are reported.
pub const PROBES: [&str; 7] = ["fd", "links", "unix", "peers", "status", "cgroup", "netns"];

/// First isolate uid/gid the node may use. Below this are system ids.
pub const FIRST_ISOLATE_ID: u32 = 1_000_000;

const HEADER_KEYS: [&str; 6] = ["isolate", "pid", "start", "netns", "at", "probe"];

const S_IFMT: u32 = 0o170_000;
const S_IFSOCK: u32 = 0o140_000;
const S_IFCHR: u32 = 0o020_000;
const S_IFIFO: u32 = 0o010_000;
const S_IFREG: u32 = 0o100_000;

/// `/dev/kvm`: the one device the VMM cannot run without.
const KVM_RDEV: (u32, u32) = (10, 232);
/// `/dev/net/tun`: a network path, refused by device number so an unlinked node still matches.
const TUN_RDEV: (u32, u32) = (10, 200);
/// Character devices a jailed Firecracker legitimately holds: null, zero, random, urandom, kvm.
const ALLOWED_CHAR: [(u32, u32); 5] = [(1, 3), (1, 5), (1, 8), (1, 9), KVM_RDEV];
/// `SO_ACCEPTCON` in `/proc/net/unix`'s `Flags` column.
const UNIX_LISTENING: u32 = 0x1_0000;

/// What the decider demands of the evidence before it reads any body.
#[derive(Debug, Clone)]
pub struct Expected<'a> {
    /// The isolate this lease is for.
    pub isolate: &'a str,
    /// The Firecracker process, from `<jail>/firecracker.pid`.
    pub pid: u32,
    /// Field 22 of `/proc/<pid>/stat`, read before and after the probes and required equal.
    pub start_ticks: u64,
    /// The inode of the isolate's network namespace (ADR 0009).
    pub netns_inode: u64,
    /// The inode of the host's network namespace: the isolate must not be in it.
    pub host_netns_inode: u64,
    /// The uid the jailer handed the isolate: all four `Uid:` fields must equal it.
    pub uid: u32,
    /// The gid the jailer handed the isolate: all four `Gid:` fields must equal it.
    pub gid: u32,
    /// The node agent's own uid: an isolate running as the node is not isolated.
    pub host_uid: u32,
    /// The node agent's own gid.
    pub host_gid: u32,
    /// The cgroup the jailer created, e.g. `/castellan/iso-1`.
    pub cgroup_path: &'a str,
    /// The vsock UDS path as the jailed Firecracker sees it (in-chroot, e.g. `/vsock.sock`).
    pub vsock_uds: &'a str,
    /// The vsock ports the node will serve; `<uds>_<port>` is allowed for these only.
    pub vsock_ports: &'a [u32],
    /// The node agent's own pids: the only peers allowed on the vsock socket.
    pub node_pids: &'a [u32],
    /// How many threads to demand at least: one VMM thread plus one per vCPU.
    pub min_threads: usize,
    /// The capture time of the decision.
    pub now: u64,
    /// The moment the VM was configured (`--no-api` means the device set cannot change after it).
    pub configured_at: u64,
    /// How old evidence may be and still count, in seconds.
    pub max_age: u64,
}

/// Everything the node captured for one isolate. Every field is one probe, header included.
#[derive(Debug, Clone)]
pub struct Evidence<'a> {
    pub fd: &'a str,
    pub links: &'a str,
    pub unix: &'a str,
    pub peers: &'a str,
    pub status: &'a str,
    pub cgroup: &'a str,
    pub netns: &'a str,
}

/// One reason the evidence is not a fence. Every variant names what was seen, not what was hoped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// A tun device descriptor is open, by device number, so an unlinked node still matches.
    TunFd(String),
    /// A descriptor whose node was unlinked. A deleted node is not a device this isolate owns.
    DeletedFd(String),
    /// A descriptor kind or device with no place in a jailed Firecracker.
    UnknownFd { what: String, target: String },
    /// A socket descriptor that is not AF_UNIX.
    NonUnixSocket(String),
    /// A Unix socket that is not the vsock listener: another peer's channel, or a second listener.
    ExtraSocket(String),
    /// A link in the isolate's netns that is not `lo`. Kinds, not names, decide this.
    HostLink { name: String, kind: String },
    /// A vsock peer the node did not accept.
    ExtraPeer(u32),
    /// A running id of 0, or one the jailer owed the isolate but did not use.
    PrivilegedUid(u32),
    /// A gid of 0.
    PrivilegedGid(u32),
    /// The process is running as the node agent's own uid.
    HostUid(u32),
    /// The process is running as the node agent's own gid.
    HostGid(u32),
    /// `Uid:`/`Gid:` in `/proc/<pid>/status` is not the jailer's id.
    WrongId {
        thread: u32,
        key: &'static str,
        value: u32,
    },
    /// A retained capability: `CapEff`, `CapPrm` or `CapAmb` is non-zero.
    Capability {
        thread: u32,
        key: &'static str,
        value: String,
    },
    /// `NoNewPrivs` is not 1.
    NoNewPrivs { thread: u32, value: String },
    /// No seccomp filter on this thread, or not filter mode 2.
    NoSeccomp { thread: u32, value: String },
    /// Not in the cgroup the jailer created.
    NoCgroup(String),
    /// The process shares the host's network namespace.
    NetnsShared(u64),
    /// The process is in a namespace other than the one the isolate was given.
    NetnsMismatch(u64),
    /// Evidence that is not bound to this isolate, pid, start time, netns or capture window.
    Unbound { probe: &'static str, why: String },
    /// A probe produced nothing. A probe that did not run is never a pass.
    Missing(&'static str),
    /// A probe produced something this decider cannot read.
    Malformed(&'static str),
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fault::TunFd(t) => write!(f, "an open tun device ({t})"),
            Fault::DeletedFd(t) => write!(f, "a deleted device node ({t})"),
            Fault::UnknownFd { what, target } => write!(f, "{what} descriptor {target}"),
            Fault::NonUnixSocket(t) => write!(f, "a non-Unix socket {t}"),
            Fault::ExtraSocket(t) => write!(f, "socket {t} is not the node's vsock listener"),
            Fault::HostLink { name, kind } => write!(f, "host link {name} of kind {kind}"),
            Fault::ExtraPeer(pid) => write!(f, "vsock peer pid {pid}, not the node"),
            Fault::PrivilegedUid(uid) => write!(f, "uid {uid}"),
            Fault::PrivilegedGid(gid) => write!(f, "gid {gid}"),
            Fault::HostUid(uid) => write!(f, "uid {uid} is the node's own"),
            Fault::HostGid(gid) => write!(f, "gid {gid} is the node's own"),
            Fault::WrongId { thread, key, value } => {
                write!(f, "thread {thread} {key} {value}")
            }
            Fault::Capability { thread, key, value } => {
                write!(f, "thread {thread} {key} {value}")
            }
            Fault::NoNewPrivs { thread, value } => {
                write!(f, "thread {thread} NoNewPrivs {value:?}")
            }
            Fault::NoSeccomp { thread, value } => {
                write!(f, "thread {thread} seccomp {value:?}")
            }
            Fault::NoCgroup(path) => write!(f, "cgroup {path}"),
            Fault::NetnsShared(ino) => write!(f, "the host network namespace {ino}"),
            Fault::NetnsMismatch(ino) => write!(f, "network namespace {ino}"),
            Fault::Unbound { probe, why } => write!(f, "the {probe} evidence: {why}"),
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

/// Decide the fence. `Fenced` only when every probe is bound, answered, and saw nothing.
pub fn decide(ev: &Evidence<'_>, expect: &Expected<'_>) -> Verdict {
    let mut faults = identity_faults(expect);
    macro_rules! take {
        ($name:expr, $text:expr) => {
            match bind($name, $text, expect) {
                Ok(body) => Some(body),
                Err(fault) => {
                    faults.push(fault);
                    None
                }
            }
        };
    }
    let fd = take!("fd", ev.fd);
    let links = take!("links", ev.links);
    let unix = take!("unix", ev.unix);
    let peers = take!("peers", ev.peers);
    let status = take!("status", ev.status);
    let cgroup = take!("cgroup", ev.cgroup);
    let netns = take!("netns", ev.netns);

    let scan = fd.map(fd_scan);
    if let Some(scan) = &scan {
        faults.extend(scan.faults.iter().cloned());
    }
    let table = unix.map(unix_scan);
    if let Some((entries, table_faults)) = &table {
        faults.extend(table_faults.iter().cloned());
        if let Some(scan) = &scan {
            faults.extend(socket_faults(scan, entries, expect));
        }
    }
    if let Some(body) = links {
        faults.extend(link_faults(body));
    }
    if let Some(body) = peers {
        faults.extend(peer_faults(body, expect));
    }
    if let Some(body) = status {
        faults.extend(status_faults(body, expect));
    }
    if let Some(body) = cgroup {
        faults.extend(cgroup_faults(body, expect));
    }
    if let Some(body) = netns {
        faults.extend(netns_faults(body, expect));
    }
    if faults.is_empty() {
        Verdict::Fenced
    } else {
        Verdict::Refused(faults)
    }
}

fn label(probe: &'static str) -> &'static str {
    match probe {
        "fd" => "the fd table",
        "links" => "the host link list",
        "unix" => "the unix socket table",
        "peers" => "the vsock peers",
        "status" => "the thread status",
        "cgroup" => "the cgroup",
        _ => "the network namespace",
    }
}

/// Parse the header and prove it is this isolate's, this process's, this netns's, and fresh.
fn bind<'a>(probe: &'static str, text: &'a str, e: &Expected<'_>) -> Result<&'a str, Fault> {
    if text.trim().is_empty() {
        return Err(Fault::Missing(label(probe)));
    }
    let (head, body) = match text.split_once('\n') {
        Some((head, body)) => (head, body),
        None => (text, ""),
    };
    let malformed = Fault::Malformed(label(probe));
    let mut it = head.split_whitespace();
    if it.next() != Some("#") || it.next() != Some("evidence") {
        return Err(malformed);
    }
    let mut values: [&str; 6] = [""; 6];
    let mut n = 0;
    for token in it {
        let Some((key, value)) = token.split_once('=') else {
            return Err(malformed);
        };
        if n >= HEADER_KEYS.len() || HEADER_KEYS[n] != key {
            return Err(malformed);
        }
        values[n] = value;
        n += 1;
    }
    if n != HEADER_KEYS.len() {
        return Err(malformed);
    }
    let number =
        |v: &str| -> Result<u64, Fault> { v.parse().map_err(|_| Fault::Malformed(label(probe))) };
    let pid = number(values[1])?;
    let start = number(values[2])?;
    let netns = number(values[3])?;
    let at = number(values[4])?;
    let unbound = |why: &str| Fault::Unbound {
        probe,
        why: why.to_string(),
    };
    if values[5] != probe {
        return Err(unbound("it is another probe's capture"));
    }
    if values[0] != e.isolate {
        return Err(unbound("it is another isolate's capture"));
    }
    if pid != u64::from(e.pid) {
        return Err(unbound("it is another pid's capture"));
    }
    if start != e.start_ticks {
        return Err(unbound("the pid was recycled: its start time differs"));
    }
    if netns != e.netns_inode {
        return Err(unbound("it is another network namespace's capture"));
    }
    if at < e.configured_at {
        return Err(unbound("it predates the VM-configured marker"));
    }
    if at > e.now {
        return Err(unbound("it is from the future"));
    }
    if e.now.saturating_sub(at) > e.max_age {
        return Err(unbound("it is older than the bound"));
    }
    Ok(body)
}

/// The ids themselves must be ones an isolate may hold, whatever `/proc` says.
fn identity_faults(e: &Expected<'_>) -> Vec<Fault> {
    let mut faults = Vec::new();
    if e.uid == 0 || e.uid < FIRST_ISOLATE_ID {
        faults.push(Fault::PrivilegedUid(e.uid));
    } else if e.uid == e.host_uid {
        faults.push(Fault::HostUid(e.uid));
    }
    if e.gid == 0 || e.gid < FIRST_ISOLATE_ID {
        faults.push(Fault::PrivilegedGid(e.gid));
    } else if e.gid == e.host_gid {
        faults.push(Fault::HostGid(e.gid));
    }
    faults
}

#[derive(Default)]
struct FdScan {
    /// `(inode, readlink target)` for every socket descriptor.
    sockets: Vec<(u64, String)>,
    kvm: bool,
    faults: Vec<Fault>,
}

struct FdLine<'a> {
    mode: u32,
    rdev: Option<(u32, u32)>,
    target: &'a str,
}

/// Classify by `st_mode` and `st_rdev`, never by readlink text: the text is not device identity.
fn fd_scan(body: &str) -> FdScan {
    let mut scan = FdScan::default();
    let mut any = false;
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        any = true;
        let mut parts = line.splitn(4, ' ');
        let (Some(_fd), Some(mode), Some(rdev), Some(target)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            scan.faults.push(Fault::Malformed("an fd line"));
            continue;
        };
        let Some(mode) = u32::from_str_radix(mode, 8).ok() else {
            scan.faults.push(Fault::Malformed("an fd mode"));
            continue;
        };
        let rdev = if rdev == "-" {
            None
        } else {
            match rdev.split_once(':') {
                Some((major, minor)) => match (major.parse(), minor.parse()) {
                    (Ok(major), Ok(minor)) => Some((major, minor)),
                    _ => None,
                },
                None => None,
            }
        };
        let line = FdLine {
            mode,
            rdev,
            target: target.trim(),
        };
        // A deleted node is not a device this isolate owns, whatever its number was.
        if line.target.ends_with(" (deleted)") && line.mode & S_IFMT != S_IFREG {
            scan.faults.push(Fault::DeletedFd(line.target.to_string()));
            continue;
        }
        match line.mode & S_IFMT {
            S_IFSOCK => match socket_inode(line.target) {
                Some(inode) => scan.sockets.push((inode, line.target.to_string())),
                None => scan.faults.push(Fault::Malformed("a socket fd")),
            },
            S_IFCHR => match line.rdev {
                Some(rdev) if rdev == TUN_RDEV => {
                    scan.faults.push(Fault::TunFd(line.target.to_string()))
                }
                Some(rdev) if rdev == KVM_RDEV => scan.kvm = true,
                Some(rdev) if ALLOWED_CHAR.contains(&rdev) => {}
                Some((major, minor)) => scan.faults.push(Fault::UnknownFd {
                    what: format!("character device {major}:{minor}"),
                    target: line.target.to_string(),
                }),
                None => scan.faults.push(Fault::Malformed("a character device fd")),
            },
            // Regular files (config, log, rootfs) and pipes (`pipe:[N]`, the inherited stdio).
            S_IFREG | S_IFIFO => {}
            _ => scan.faults.push(Fault::UnknownFd {
                what: "file type".to_string(),
                target: line.target.to_string(),
            }),
        }
    }
    if !any {
        scan.faults.push(Fault::Missing(label("fd")));
        return scan;
    }
    if !scan.kvm {
        scan.faults.push(Fault::Missing("the /dev/kvm descriptor"));
    }
    scan
}

fn socket_inode(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

struct UnixEntry {
    inode: u64,
    path: String,
    listening: bool,
}

/// `/proc/<pid>/net/unix`. With an empty netns (ADR 0009) this table is the isolate's alone.
fn unix_scan(body: &str) -> (Vec<UnixEntry>, Vec<Fault>) {
    let mut entries = Vec::new();
    let mut faults = Vec::new();
    let mut any = false;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("Num") {
            continue;
        }
        any = true;
        let cols: Vec<&str> = line.split_whitespace().collect();
        let (Some(inode), Some(flags)) = (
            cols.get(6).and_then(|c| c.parse::<u64>().ok()),
            cols.get(3).and_then(|c| u32::from_str_radix(c, 16).ok()),
        ) else {
            faults.push(Fault::Malformed("a unix socket line"));
            continue;
        };
        if cols.len() < 7 {
            faults.push(Fault::Malformed("a unix socket line"));
            continue;
        }
        entries.push(UnixEntry {
            inode,
            path: cols.get(7..).map(|p| p.join(" ")).unwrap_or_default(),
            listening: flags & UNIX_LISTENING != 0,
        });
    }
    if !any {
        faults.push(Fault::Missing(label("unix")));
    }
    (entries, faults)
}

fn allowed_uds(path: &str, e: &Expected<'_>) -> bool {
    match path.strip_prefix(e.vsock_uds) {
        Some("") => true,
        Some(rest) => rest
            .strip_prefix('_')
            .and_then(|port| port.parse::<u32>().ok())
            .is_some_and(|port| e.vsock_ports.contains(&port)),
        None => false,
    }
}

/// The sockets this process holds must be the vsock listener and nothing else.
fn socket_faults(scan: &FdScan, table: &[UnixEntry], e: &Expected<'_>) -> Vec<Fault> {
    let mut faults = Vec::new();
    let mut vsock = false;
    for (inode, target) in &scan.sockets {
        match table.iter().find(|u| u.inode == *inode) {
            None => faults.push(Fault::NonUnixSocket(target.clone())),
            Some(entry) => {
                if !allowed_uds(&entry.path, e) {
                    faults.push(Fault::ExtraSocket(entry.path.clone()));
                } else if entry.path == e.vsock_uds {
                    vsock = true;
                }
            }
        }
    }
    if !vsock {
        faults.push(Fault::Missing("the vsock listener"));
    }
    // One listener per path. Firecracker creates one listener on the configured UDS and one on
    // `<uds>_<port>` per active port, so several paths are normal; a second listener on the same
    // path is a second channel into the guest.
    let mut seen: Vec<&str> = Vec::new();
    for entry in table.iter().filter(|u| u.listening) {
        if !allowed_uds(&entry.path, e) {
            continue;
        }
        if seen.contains(&entry.path.as_str()) {
            faults.push(Fault::ExtraSocket(format!(
                "a second listener on {}",
                entry.path
            )));
            break;
        }
        seen.push(&entry.path);
    }
    faults
}

fn peer_faults(body: &str, e: &Expected<'_>) -> Vec<Fault> {
    let mut faults = Vec::new();
    let mut any = false;
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        any = true;
        let mut it = line.split_whitespace();
        let (Some("peer"), Some(path), Some(pid), None) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            faults.push(Fault::Malformed("a vsock peer"));
            continue;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            faults.push(Fault::Malformed("a vsock peer"));
            continue;
        };
        if !allowed_uds(path, e) {
            faults.push(Fault::ExtraSocket(path.to_string()));
        }
        if !e.node_pids.contains(&pid) {
            faults.push(Fault::ExtraPeer(pid));
        }
    }
    if !any {
        faults.push(Fault::Missing(label("peers")));
    }
    faults
}

/// One `thread <tid>` block per thread of the process; every thread must be clean.
fn status_faults(body: &str, e: &Expected<'_>) -> Vec<Fault> {
    let mut faults = Vec::new();
    let mut threads: Vec<(u32, Vec<(&str, &str)>)> = Vec::new();
    for line in body.lines() {
        if let Some(rest) = line.trim().strip_prefix("thread ") {
            match rest.trim().parse::<u32>() {
                Ok(tid) => threads.push((tid, Vec::new())),
                Err(_) => faults.push(Fault::Malformed("a thread header")),
            }
            continue;
        }
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            faults.push(Fault::Malformed("a status line"));
            continue;
        };
        match threads.last_mut() {
            Some((_, keys)) => keys.push((key, value.trim())),
            None => faults.push(Fault::Malformed("a status line before any thread")),
        }
    }
    if threads.is_empty() {
        faults.push(Fault::Missing(label("status")));
        return faults;
    }
    if threads.len() < e.min_threads {
        faults.push(Fault::Missing("the vCPU threads"));
    }
    for (tid, keys) in &threads {
        faults.extend(thread_faults(*tid, keys, e));
    }
    faults
}

fn field<'a>(keys: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    let mut hit = None;
    for (key, value) in keys {
        if *key == name {
            if hit.is_some() {
                return None;
            }
            hit = Some(*value);
        }
    }
    hit
}

fn thread_faults(tid: u32, keys: &[(&str, &str)], e: &Expected<'_>) -> Vec<Fault> {
    for (i, (key, _)) in keys.iter().enumerate() {
        if keys[i + 1..].iter().any(|(other, _)| other == key) {
            return vec![Fault::Malformed("a duplicate status key")];
        }
    }
    let mut faults = Vec::new();
    for (name, want, privileged) in [
        ("Uid", e.uid, Fault::PrivilegedUid as fn(u32) -> Fault),
        ("Gid", e.gid, Fault::PrivilegedGid as fn(u32) -> Fault),
    ] {
        let Some(raw) = field(keys, name) else {
            faults.push(Fault::Missing(if name == "Uid" {
                "the uid"
            } else {
                "the gid"
            }));
            continue;
        };
        let values: Vec<&str> = raw.split_whitespace().collect();
        if values.len() != 4 {
            faults.push(Fault::Malformed("a uid line"));
            continue;
        }
        for value in values {
            match value.parse::<u32>() {
                Ok(v) if v == want => {}
                Ok(0) => faults.push(privileged(0)),
                Ok(v) => faults.push(Fault::WrongId {
                    thread: tid,
                    key: if name == "Uid" { "Uid" } else { "Gid" },
                    value: v,
                }),
                Err(_) => faults.push(Fault::Malformed("a uid line")),
            }
        }
    }
    for key in ["CapEff", "CapPrm", "CapAmb"] {
        let Some(raw) = field(keys, key) else {
            faults.push(Fault::Missing("a capability set"));
            continue;
        };
        match u64::from_str_radix(raw, 16) {
            Ok(0) => {}
            Ok(_) => faults.push(Fault::Capability {
                thread: tid,
                key: match key {
                    "CapEff" => "CapEff",
                    "CapPrm" => "CapPrm",
                    _ => "CapAmb",
                },
                value: raw.to_string(),
            }),
            Err(_) => faults.push(Fault::Malformed("a capability set")),
        }
    }
    match field(keys, "NoNewPrivs") {
        None => faults.push(Fault::Missing("NoNewPrivs")),
        Some("1") => {}
        Some(value) => faults.push(Fault::NoNewPrivs {
            thread: tid,
            value: value.to_string(),
        }),
    }
    match field(keys, "Seccomp") {
        None => faults.push(Fault::Missing("the seccomp filter")),
        Some("2") => {}
        Some(value) => faults.push(Fault::NoSeccomp {
            thread: tid,
            value: value.to_string(),
        }),
    }
    faults
}

/// Exactly one `0::<path>` line, naming the cgroup the jailer created.
fn cgroup_faults(body: &str, e: &Expected<'_>) -> Vec<Fault> {
    let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(line) = lines.next() else {
        return vec![Fault::Missing(label("cgroup"))];
    };
    if lines.next().is_some() {
        return vec![Fault::Malformed("a cgroup line")];
    }
    let Some(path) = line.strip_prefix("0::") else {
        return vec![Fault::Malformed("a cgroup line")];
    };
    if path != e.cgroup_path {
        return vec![Fault::NoCgroup(path.to_string())];
    }
    Vec::new()
}

fn netns_faults(body: &str, e: &Expected<'_>) -> Vec<Fault> {
    let inode = |text: &str| {
        text.strip_prefix("net:[")
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|n| n.parse::<u64>().ok())
    };
    let (mut pid, mut host) = (None, None);
    let mut faults = Vec::new();
    let mut any = false;
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        any = true;
        let mut it = line.split_whitespace();
        match (it.next(), it.next(), it.next()) {
            (Some("pid"), Some(value), None) => pid = inode(value),
            (Some("host"), Some(value), None) => host = inode(value),
            _ => faults.push(Fault::Malformed("a netns line")),
        }
    }
    if !any {
        return vec![Fault::Missing(label("netns"))];
    }
    let (Some(pid), Some(host)) = (pid, host) else {
        faults.push(Fault::Malformed("a netns line"));
        return faults;
    };
    if pid == e.host_netns_inode || pid == host {
        faults.push(Fault::NetnsShared(host));
    }
    if pid != e.netns_inode {
        faults.push(Fault::NetnsMismatch(pid));
    }
    if host != e.host_netns_inode {
        faults.push(Fault::NetnsMismatch(host));
    }
    faults
}

/// The netns must hold exactly `lo`, decided by `link_type`/`linkinfo`, never by name.
fn link_faults(body: &str) -> Vec<Fault> {
    if body.trim().is_empty() {
        return vec![Fault::Missing(label("links"))];
    }
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return vec![Fault::Malformed("ip -d -j link")];
    };
    let Some(links) = value.as_array() else {
        return vec![Fault::Malformed("ip -d -j link")];
    };
    if links.is_empty() {
        return vec![Fault::Missing(label("links"))];
    }
    let mut faults = Vec::new();
    for link in links {
        let Some(name) = link.get("ifname").and_then(Value::as_str) else {
            faults.push(Fault::Malformed("an ip -d -j link entry"));
            continue;
        };
        let info = link.get("linkinfo");
        let kind = info
            .and_then(|i| i.get("info_kind"))
            .and_then(Value::as_str);
        // A port of a bridge, bond or veth pair names its master and its slave kind.
        let slave = info
            .and_then(|i| i.get("info_slave_kind"))
            .and_then(Value::as_str)
            .or_else(|| link.get("master").and_then(Value::as_str));
        let loopback = link.get("link_type").and_then(Value::as_str) == Some("loopback")
            && kind.is_none()
            && slave.is_none();
        // Exactly one link, and it is the loopback. Anything else is a network path.
        if loopback && links.len() == 1 {
            continue;
        }
        match kind.or(slave) {
            Some(kind) => faults.push(Fault::HostLink {
                name: name.to_string(),
                kind: kind.to_string(),
            }),
            // Without `-d` there is no kind at all, so the entry cannot be attributed.
            None => faults.push(Fault::Malformed("an ip -d -j link entry with no kind")),
        }
    }
    faults
}
