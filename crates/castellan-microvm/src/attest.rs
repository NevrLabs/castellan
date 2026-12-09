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
//! - a section that is truncated, unterminated or shorter than its own trailer is `Malformed`;
//! - evidence that is not bound to *this* isolate, pid, process start time, network namespace and
//!   capture window is refused before its body is read;
//! - `Fenced` requires every probe to have answered, and to have answered "clean".
//!
//! Every probe text is three parts: one header, a body, and one trailer.
//!
//! ```text
//! # evidence isolate=iso-1 pid=4242 start=123456 netns=4026532200 at=1765300100 probe=fd
//! 5 20600 1:3 /dev/null
//! 7 20600 10:232 /dev/kvm
//! # end probe=fd lines=2 bytes=45
//! ```
//!
//! The trailer is what makes a bounded read safe: a section cut at a line boundary no longer
//! agrees with its own `lines=`/`bytes=`, so a capture that lost its last descriptors (the newest
//! one, typically a tun) is `Malformed` rather than a shorter, clean-looking list. The node must
//! **refuse** an oversized capture, never truncate one, and it writes the trailer from the bytes
//! it actually assembled.
//!
//! The header's `netns` must be the inode the node read from `/proc/self/ns/net` **after** it
//! entered the namespace, not a value copied from the launch; the decider can only compare it with
//! `Expected`, so that read discipline is L3's. A JSON object with duplicate keys keeps the last
//! one (`serde_json`), which is why the link probe also requires a kind: a spoofed duplicate key
//! still has to name a neighbour kind to pass, and any kind is refused.
//!
//! Times (`at`, `now`, `configured_at`) are **`CLOCK_BOOTTIME` seconds**, the same clock as
//! `start_ticks`'s base, so a wall-clock step cannot move evidence into or out of the window. The
//! capture is reusable within `max_age` because it carries no nonce, which is sound only because
//! the capturer is the node; the verdict is point-in-time and the node re-attests on every lease
//! check while the isolate runs. `Expected` is itself sanity-checked: `max_age` is bounded by
//! [`MAX_AGE_SECS`] and `configured_at` may not be after `now`.
//!
//! Probe bodies:
//!
//! | `probe` | body |
//! |---|---|
//! | `fd` | `<fd> <st_mode octal> <major:minor or -> <readlink target>`, one line per descriptor |
//! | `links` | `ip -d -j link` run **inside the isolate's netns**, verbatim |
//! | `unix` | two `/proc/net/unix` tables: `table isolate` then `table host` |
//! | `peers` | `peer <inode> <peer inode>`, one line per connected Unix socket pair (`sock_diag`) |
//! | `status` | `thread <tid>` then `/proc/<pid>/task/<tid>/status`, for **every** thread |
//! | `cgroup` | `/proc/<pid>/cgroup`, verbatim |
//! | `netns` | `pid net:[<inode>]` and `host net:[<inode>]` |
//!
//! ## The vsock model, and what a host can actually observe
//!
//! Firecracker's vsock is a userspace hybrid backend, so the host side is a Unix socket. The node
//! **connects** to the listener Firecracker opens on the configured UDS; the guest-side CID check
//! (A0 open item O3) is supplementary.
//!
//! `SO_PEERCRED` cannot be used to name the node: on an accepting socket it returns the
//! *connector's* credentials, which is the node, but nothing in the process's own state says so,
//! and a second process connected to the same listener is invisible to it. So the peers are
//! modelled from what a host can enumerate:
//!
//! - the process's own descriptors are the authority for which socket inodes it holds;
//! - a socket's own netns table (`/proc/<pid>/net/unix`) holds the listener Firecracker opened and
//!   **every** socket created in that namespace. Anything there the process does not hold was
//!   made by a process that joined the namespace or accepted a guest-initiated connect — both are
//!   refused;
//! - the sockets Firecracker **accepts** are created in the *connector's* namespace
//!   (`unix_stream_connect` → `sock_net(connector)`), so they appear in the host's table
//!   (`/proc/net/unix`), not the isolate's, and they are held by Firecracker's own descriptor
//!   table. Exactly one is allowed: the single control channel of concept §9;
//! - each connected pair comes from `sock_diag` (`ss -xp`), reduced to inode pairs. Every accepted
//!   socket must have exactly one peer, that peer must be in the host's table and must not be held
//!   by the process. A second process connected to the same listener is therefore an extra
//!   accepted socket, and is refused;
//! - Firecracker never listens on `<uds>_<port>`: for guest-initiated connections it *connects*
//!   there (`docs/vsock.md`, `unix/muxer.rs`). Concept §9 forbids guest-initiated control, so no
//!   port allowance exists: a connecting socket held by the process is refused.

use std::fmt;

use serde_json::Value;

use crate::jailer::{FIRST_ISOLATE_ID, LAST_ISOLATE_ID};

/// Every probe, in the order faults are reported.
pub const PROBES: [&str; 7] = ["fd", "links", "unix", "peers", "status", "cgroup", "netns"];

/// The longest capture window the decider accepts: `max_age` above this is an unbound window.
pub const MAX_AGE_SECS: u64 = 300;

const HEADER_KEYS: [&str; 6] = ["isolate", "pid", "start", "netns", "at", "probe"];
const TRAILER_KEYS: [&str; 3] = ["probe", "lines", "bytes"];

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
/// Anonymous inodes have no `st_mode` type bits (`i_mode = S_IRUSR | S_IWUSR`), so they are
/// allowlisted **by the kernel-assigned name**, never by "no type bits". Every other anonymous or
/// untyped descriptor is refused.
const ANON_INODES: [&str; 5] = [
    "anon_inode:kvm-vm",
    "anon_inode:kvm-vcpu",
    "anon_inode:[eventfd]",
    "anon_inode:[eventpoll]",
    "anon_inode:[timerfd]",
];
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
    /// The cgroup the jailer creates, from [`crate::jailer::cgroup_path`], e.g. `/castellan/iso-1`.
    pub cgroup_path: &'a str,
    /// The vsock UDS path as the jailed Firecracker sees it (in-chroot, e.g. `/vsock.sock`).
    pub vsock_uds: &'a str,
    /// How many threads to demand at least: one VMM thread plus one per vCPU.
    pub min_threads: usize,
    /// The decision time, `CLOCK_BOOTTIME` seconds.
    pub now: u64,
    /// The moment the VM was configured (`--no-api` means the device set cannot change after it).
    pub configured_at: u64,
    /// How old evidence may be and still count, in seconds. Bounded by [`MAX_AGE_SECS`].
    pub max_age: u64,
}

/// Everything the node captured for one isolate. Every field is one probe, header and trailer
/// included.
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
    /// A socket descriptor that is in neither the isolate's nor the host's Unix-socket table.
    NonUnixSocket(String),
    /// A Unix socket, listener or entry that has no place in the declared channel.
    ExtraSocket(String),
    /// A link in the isolate's netns that is not `lo`. Kinds, not names, decide this.
    HostLink { name: String, kind: String },
    /// A connected vsock pair the launch does not declare, or an inode behind one.
    ExtraPeer(u64),
    /// A running id that is not one an isolate may hold.
    PrivilegedUid(u32),
    /// A gid that is not one an isolate may hold.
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
    /// A thread's supplementary groups are not empty and not the jail gid.
    SupplementaryGroup { thread: u32, value: String },
    /// The main thread's `Name:` is not Firecracker.
    WrongName { thread: u32, value: String },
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
    /// An expectation that would silently disable a binding.
    Expectation(String),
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
            Fault::ExtraSocket(t) => write!(f, "socket {t} has no place in the vsock channel"),
            Fault::HostLink { name, kind } => write!(f, "host link {name} of kind {kind}"),
            Fault::ExtraPeer(inode) => {
                write!(
                    f,
                    "vsock connection inode {inode}, not the node's one channel"
                )
            }
            Fault::PrivilegedUid(uid) => write!(f, "uid {uid}"),
            Fault::PrivilegedGid(gid) => write!(f, "gid {gid}"),
            Fault::HostUid(uid) => write!(f, "uid {uid} is the node's own"),
            Fault::HostGid(gid) => write!(f, "gid {gid} is the node's own"),
            Fault::WrongId { thread, key, value } => write!(f, "thread {thread} {key} {value}"),
            Fault::SupplementaryGroup { thread, value } => {
                write!(f, "thread {thread} Groups {value:?}")
            }
            Fault::WrongName { thread, value } => write!(f, "thread {thread} Name {value:?}"),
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
            Fault::Expectation(why) => write!(f, "the expectation itself: {why}"),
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
    if let Some((_, table_faults)) = &table {
        faults.extend(table_faults.iter().cloned());
    }
    let edges = peers.map(peer_scan);
    if let Some((_, peer_faults)) = &edges {
        faults.extend(peer_faults.iter().cloned());
    }
    if let (Some(scan), Some((table, table_faults))) = (&scan, &table) {
        // A table that could not be read is already a fault; do not read sockets out of it.
        if table_faults.is_empty() {
            let empty: &[(u64, u64)] = &[];
            let pairs = edges.as_ref().map(|(p, _)| p.as_slice()).unwrap_or(empty);
            faults.extend(socket_faults(scan, table, pairs, expect));
        }
    }
    if let Some(body) = links {
        faults.extend(link_faults(body));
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

/// Parse the header and the trailer, prove the section is this isolate's, this process's, this
/// netns's and fresh, and prove it is whole: the trailer's line and byte counts must match the
/// body between them.
fn bind<'a>(probe: &'static str, text: &'a str, e: &Expected<'_>) -> Result<&'a str, Fault> {
    if text.trim().is_empty() {
        return Err(Fault::Missing(label(probe)));
    }
    let malformed = Fault::Malformed(label(probe));
    let text = text.trim_end_matches(['\n', '\r']);
    let (head, rest) = text
        .split_once('\n')
        .ok_or(Fault::Malformed(label(probe)))?;
    let (body, trailer) = rest
        .rsplit_once('\n')
        .ok_or(Fault::Malformed(label(probe)))?;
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
    if at > e.now {
        return Err(unbound("it is from the future"));
    }
    if e.now.saturating_sub(at) > e.max_age {
        return Err(unbound("it is older than the bound"));
    }
    if at < e.configured_at {
        return Err(unbound("it predates the VM-configured marker"));
    }
    check_trailer(probe, body, trailer)?;
    Ok(body)
}

/// The trailer proves the section is whole: same probe, and the line and byte counts of the body
/// between the header and the trailer. A section cut at a line boundary fails here.
fn check_trailer(probe: &'static str, body: &str, trailer: &str) -> Result<(), Fault> {
    let malformed = || Fault::Malformed(label(probe));
    let mut it = trailer.split_whitespace();
    if it.next() != Some("#") || it.next() != Some("end") {
        return Err(malformed());
    }
    let mut values: [&str; 3] = [""; 3];
    let mut n = 0;
    for token in it {
        let Some((key, value)) = token.split_once('=') else {
            return Err(malformed());
        };
        if n >= TRAILER_KEYS.len() || TRAILER_KEYS[n] != key {
            return Err(malformed());
        }
        values[n] = value;
        n += 1;
    }
    if n != TRAILER_KEYS.len() || values[0] != probe {
        return Err(malformed());
    }
    let Ok(lines) = values[1].parse::<usize>() else {
        return Err(malformed());
    };
    let Ok(bytes) = values[2].parse::<usize>() else {
        return Err(malformed());
    };
    if body_bytes(body) != bytes || body_lines(body) != lines {
        return Err(malformed());
    }
    Ok(())
}

/// The bytes between the header and the trailer, not counting the newline that precedes the
/// trailer. An empty body is zero bytes.
fn body_bytes(body: &str) -> usize {
    body.len()
}

/// The lines between the header and the trailer, in the same convention: an empty body is zero
/// lines, otherwise one per `\n`-separated part.
fn body_lines(body: &str) -> usize {
    if body.is_empty() {
        0
    } else {
        body.split('\n').count()
    }
}

/// The ids themselves must be ones an isolate may hold, and the window must be a real one.
fn identity_faults(e: &Expected<'_>) -> Vec<Fault> {
    let mut faults = Vec::new();
    if e.uid == 0 || e.uid < FIRST_ISOLATE_ID || e.uid > LAST_ISOLATE_ID {
        faults.push(Fault::PrivilegedUid(e.uid));
    } else if e.uid == e.host_uid {
        faults.push(Fault::HostUid(e.uid));
    }
    if e.gid == 0 || e.gid < FIRST_ISOLATE_ID || e.gid > LAST_ISOLATE_ID {
        faults.push(Fault::PrivilegedGid(e.gid));
    } else if e.gid == e.host_gid {
        faults.push(Fault::HostGid(e.gid));
    }
    if e.max_age == 0 || e.max_age > MAX_AGE_SECS {
        faults.push(Fault::Expectation(format!(
            "max_age {} s is not in 1..={MAX_AGE_SECS}",
            e.max_age
        )));
    }
    if e.configured_at > e.now {
        faults.push(Fault::Expectation(
            "configured_at is after now, so no capture can be in the window".to_string(),
        ));
    }
    if e.pid == 0 || e.start_ticks == 0 {
        faults.push(Fault::Expectation(
            "the process identity is empty".to_string(),
        ));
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
/// One exception is an anonymous inode, which has no type bits at all; it is allowlisted by the
/// kernel-assigned name.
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
            // No type bits: only an anonymous inode looks like this, and only these are allowed.
            0 if ANON_INODES.contains(&line.target) => {}
            // The catch-all: a file type or an untyped descriptor with no place here fails closed.
            _ => scan.faults.push(Fault::UnknownFd {
                what: match line.mode & S_IFMT {
                    0 => "anonymous inode".to_string(),
                    _ => "file type".to_string(),
                },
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

#[derive(Debug, Clone)]
struct UnixEntry {
    inode: u64,
    path: String,
    listening: bool,
}

/// The two Unix-socket tables a host can read for one isolate.
#[derive(Debug, Default)]
struct Tables {
    isolate: Vec<UnixEntry>,
    host: Vec<UnixEntry>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Isolate,
    Host,
}

/// `table isolate` then `/proc/<pid>/net/unix`, `table host` then `/proc/net/unix`. Two tables
/// because an accepted socket lives in the *connector's* namespace, not the listener's.
fn unix_scan(body: &str) -> (Tables, Vec<Fault>) {
    let mut tables = Tables::default();
    let mut faults = Vec::new();
    let mut current: Option<Which> = None;
    let (mut isolate_tables, mut host_tables) = (0, 0);
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("table ") {
            match name.trim() {
                "isolate" => {
                    isolate_tables += 1;
                    current = Some(Which::Isolate);
                }
                "host" => {
                    host_tables += 1;
                    current = Some(Which::Host);
                }
                _ => {
                    faults.push(Fault::Malformed("a unix socket table name"));
                    current = None;
                }
            }
            continue;
        }
        if line.starts_with("Num") {
            continue;
        }
        let Some(which) = current else {
            faults.push(Fault::Malformed("a unix socket line before any table"));
            continue;
        };
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 7 {
            faults.push(Fault::Malformed("a unix socket line"));
            continue;
        }
        let (Some(inode), Some(flags)) = (
            cols.get(6).and_then(|c| c.parse::<u64>().ok()),
            cols.get(3).and_then(|c| u32::from_str_radix(c, 16).ok()),
        ) else {
            faults.push(Fault::Malformed("a unix socket line"));
            continue;
        };
        let entry = UnixEntry {
            inode,
            path: cols.get(7..).map(|p| p.join(" ")).unwrap_or_default(),
            listening: flags & UNIX_LISTENING != 0,
        };
        match which {
            Which::Isolate => tables.isolate.push(entry),
            Which::Host => tables.host.push(entry),
        }
    }
    if isolate_tables == 0 && host_tables == 0 {
        faults.push(Fault::Missing(label("unix")));
    } else if isolate_tables != 1 || host_tables != 1 {
        faults.push(Fault::Malformed("a unix socket table"));
    }
    (tables, faults)
}

/// `peer <inode> <peer inode>`: one line per connected pair, from `sock_diag`. Both directions of
/// a pair are one line; a duplicate is a fault at the check, not silently merged here.
fn peer_scan(body: &str) -> (Vec<(u64, u64)>, Vec<Fault>) {
    let mut pairs = Vec::new();
    let mut faults = Vec::new();
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut it = line.split_whitespace();
        let (Some("peer"), Some(a), Some(b), None) = (it.next(), it.next(), it.next(), it.next())
        else {
            faults.push(Fault::Malformed("a vsock peer"));
            continue;
        };
        let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) else {
            faults.push(Fault::Malformed("a vsock peer"));
            continue;
        };
        if a == b {
            faults.push(Fault::Malformed("a vsock peer connected to itself"));
            continue;
        }
        pairs.push((a, b));
    }
    if pairs.is_empty() {
        faults.push(Fault::Missing(label("peers")));
    }
    (pairs, faults)
}

fn describe(entry: &UnixEntry) -> String {
    if entry.path.is_empty() {
        format!("socket:[{}] is unbound", entry.inode)
    } else {
        entry.path.clone()
    }
}

/// The sockets the process holds, the two tables, and the connected pairs must describe exactly
/// one channel: one listener on the vsock UDS in the isolate's namespace, exactly one accepted
/// socket in the host's namespace (Firecracker's), and one peer for it that the process does not
/// hold. Anything else — a socket in the isolate's namespace the process does not hold, a second
/// accepted connection, a connecting socket, an edge that does not touch the process — is refused.
fn socket_faults(
    scan: &FdScan,
    tables: &Tables,
    pairs: &[(u64, u64)],
    e: &Expected<'_>,
) -> Vec<Fault> {
    let mut faults = Vec::new();
    let held: Vec<u64> = scan.sockets.iter().map(|(inode, _)| *inode).collect();
    let in_isolate = |inode: u64| tables.isolate.iter().find(|u| u.inode == inode);
    let in_host = |inode: u64| tables.host.iter().find(|u| u.inode == inode);
    let mut listeners = 0;
    let mut accepted: Vec<u64> = Vec::new();

    for (inode, target) in &scan.sockets {
        match (in_isolate(*inode), in_host(*inode)) {
            (Some(entry), _) => {
                if entry.path != e.vsock_uds {
                    faults.push(Fault::ExtraSocket(describe(entry)));
                } else if entry.listening {
                    listeners += 1;
                } else {
                    // Firecracker never listens on `<uds>_<port>`: it connects there. A connecting
                    // socket it holds is a guest-initiated channel, which concept §9 forbids.
                    faults.push(Fault::ExtraSocket(describe(entry)));
                }
            }
            (None, Some(entry)) => {
                if entry.path == e.vsock_uds && !entry.listening {
                    accepted.push(*inode);
                } else {
                    faults.push(Fault::ExtraSocket(describe(entry)));
                }
            }
            (None, None) => faults.push(Fault::NonUnixSocket(target.clone())),
        }
    }
    // Every socket in the isolate's namespace is one the process holds: anything else was made by
    // a process that joined the namespace, or accepted a guest-initiated connect here.
    for entry in &tables.isolate {
        if !held.contains(&entry.inode) {
            faults.push(Fault::ExtraSocket(describe(entry)));
        }
    }
    // Nothing else may present the vsock path in the host's namespace either.
    for entry in &tables.host {
        if entry.path == e.vsock_uds && !held.contains(&entry.inode) {
            faults.push(Fault::ExtraSocket(describe(entry)));
        }
    }
    match listeners {
        0 => faults.push(Fault::Missing("the vsock listener")),
        1 => {}
        _ => faults.push(Fault::ExtraSocket(format!(
            "a second listener on {}",
            e.vsock_uds
        ))),
    }
    // One control channel (concept §9). A second process connected to the listener adds exactly
    // one accepted socket here, which is the negative control the model can observe.
    if accepted.is_empty() {
        faults.push(Fault::Missing("the node's vsock connection"));
    }
    for extra in accepted.iter().skip(1) {
        faults.push(Fault::ExtraPeer(*extra));
    }
    for edge in pairs {
        let (a, b) = *edge;
        // A pair with no end held by the process is not a channel into it.
        if !held.contains(&a) && !held.contains(&b) {
            faults.push(Fault::ExtraPeer(a));
            continue;
        }
        // Two descriptors the process holds are one process talking to itself.
        if held.contains(&a) && held.contains(&b) {
            faults.push(Fault::ExtraPeer(a));
            continue;
        }
        // An edge into a held socket that is not an accepted connection is a channel that is not
        // declared: the listener itself, or a socket Firecracker opened outwards.
        let held_end = if held.contains(&a) {
            Some(a)
        } else if held.contains(&b) {
            Some(b)
        } else {
            None
        };
        if let Some(inode) = held_end {
            if !accepted.contains(&inode) {
                faults.push(Fault::ExtraPeer(inode));
            }
        }
    }
    for inode in &accepted {
        let peers: Vec<u64> = pairs
            .iter()
            .flat_map(|&(a, b)| {
                if a == *inode {
                    Some(b)
                } else if b == *inode {
                    Some(a)
                } else {
                    None
                }
            })
            .collect();
        match peers.as_slice() {
            [peer] => {
                if in_host(*peer).is_none() || held.contains(peer) {
                    faults.push(Fault::ExtraPeer(*peer));
                }
            }
            _ => faults.push(Fault::Missing("the peer of a vsock connection")),
        }
    }
    faults
}

/// One `thread <tid>` block per thread of the process, exactly the threads the process reports in
/// its own `Threads:` field, with the main thread present. Every thread must be clean, so the
/// vCPU threads — the guest-facing seccomp surface — are read, not counted.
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
    for (i, (tid, _)) in threads.iter().enumerate() {
        if threads[..i].iter().any(|(other, _)| other == tid) {
            // A repeated block is not a second thread; counting blocks would accept a capture that
            // never read the vCPU threads at all.
            faults.push(Fault::Malformed("a repeated thread id"));
            return faults;
        }
    }
    let Some((_, main)) = threads.iter().find(|(tid, _)| *tid == e.pid) else {
        faults.push(Fault::Missing("the main thread"));
        return faults;
    };
    match field(main, "Threads").and_then(|v| v.parse::<usize>().ok()) {
        Some(n) if n == threads.len() => {}
        _ => faults.push(Fault::Malformed("the thread count")),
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
    if tid == e.pid {
        match field(keys, "Name") {
            None => faults.push(Fault::Missing("the thread name")),
            Some("firecracker") => {}
            Some(value) => faults.push(Fault::WrongName {
                thread: tid,
                value: value.to_string(),
            }),
        }
    }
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
    // Supplementary groups are never part of the jail: the isolate gets one gid and no more.
    match field(keys, "Groups") {
        None => faults.push(Fault::Missing("the supplementary groups")),
        Some(raw) if raw.is_empty() || raw.split_whitespace().all(|g| g.parse() == Ok(e.gid)) => {}
        Some(raw) => faults.push(Fault::SupplementaryGroup {
            thread: tid,
            value: raw.to_string(),
        }),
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

/// The netns must hold exactly `lo`, decided by `link_type`, `linkinfo` and `ifindex`, never by
/// name.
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
        let link_type = link.get("link_type").and_then(Value::as_str);
        let index = link.get("ifindex").and_then(Value::as_u64);
        // The loopback is `ifindex` 1 in every network namespace, and it is a loopback by kind.
        let loopback =
            link_type == Some("loopback") && kind.is_none() && slave.is_none() && index == Some(1);
        // Exactly one link, and it is the loopback. Anything else is a network path.
        if loopback && links.len() == 1 {
            continue;
        }
        if link_type == Some("loopback") {
            // A loopback-typed entry that is not `ifindex` 1 or carries a kind is not the loopback
            // this namespace needs; it is a network path wearing the type.
            faults.push(Fault::HostLink {
                name: name.to_string(),
                kind: kind
                    .or(slave)
                    .map_or_else(|| "loopback".to_string(), str::to_string),
            });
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
