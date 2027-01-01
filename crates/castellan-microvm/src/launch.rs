//! The Firecracker `--config-file` for one isolate: a typed spec in, exact JSON out.
//!
//! A1 has **no network interface**: an isolate in the A0–A4 window has no NIC at all (concept
//! §8, §9), and the config generator refuses a spec that carries one rather than trusting the
//! caller to leave the field out. Every host path must sit inside the isolate's chroot and is
//! emitted chroot-relative, which is what a jailed Firecracker sees.
//!
//! Path containment here is textual: there is no filesystem. The chroot is created and populated
//! by the node before the jailer runs (README, "Launch order"), and [`crate::jailer::ChrootPlan`]
//! is the check that it holds exactly the expected files as regular files.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use crate::Refusal;
use crate::jailer::{MAX_ID_LEN, isolate_root};

/// Boot arguments measured on the P2 path: `p2_fc.py:45`, `fc_config()`'s `boot_args`, plus
/// `init=/init` (ADR 0017 decision 2) so the kernel runs the image's init, not `/sbin/init`.
pub const BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=1 init=/init";

pub const MAX_VCPUS: u8 = 32;
pub const MIN_MEM_MIB: u32 = 128;
pub const MAX_MEM_MIB: u32 = 65_536;
/// CIDs 0, 1 and 2 are reserved; 2 is the host side of the hybrid-vsock channel.
pub const MIN_GUEST_CID: u32 = 3;
/// One writable drive: the root filesystem. v1 has exactly one (concept §5.1).
pub const ROOT_DRIVE_ID: &str = "rootfs";

/// `sun_path` is 108 bytes **including** the terminating NUL, so a socket path must be shorter.
/// The host's vsock path embeds the isolate id twice (`.../<id>/root/vsock-<id>.sock`), which is
/// why the id is bounded (N23) and why the real path is checked before the config is written.
pub const SUN_PATH_MAX: usize = 108;

/// A sha256 digest, lowercase hex on the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha256([u8; 32]);

impl Sha256 {
    pub fn parse(hex: &str) -> Result<Self, Refusal> {
        let bytes = hex.as_bytes();
        if bytes.len() != 64 || !hex.is_ascii() {
            return Err(Refusal::new(
                "digest is not a sha256",
                format!("{} bytes, expected 64 hex characters", bytes.len()),
            ));
        }
        let mut out = [0u8; 32];
        // `chunks_exact` never yields a short pair, and `get_mut` never indexes past the digest,
        // so no input can panic here — a short or long string is a refusal, not a crash.
        for (i, pair) in bytes.chunks_exact(2).enumerate() {
            let Some(slot) = out.get_mut(i) else { break };
            *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Ok(Sha256(out))
    }

    pub fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn nibble(c: u8) -> Result<u8, Refusal> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(Refusal::new(
            "digest is not a sha256",
            format!("{:?} is not a hex digit", c as char),
        )),
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A file the microVM boots from, with the digest it must have.
#[derive(Debug, Clone)]
pub struct Artefact {
    pub path: PathBuf,
    pub sha256: Sha256,
}

/// The hybrid-vsock socket the node connects to and the CID the guest sees.
#[derive(Debug, Clone)]
pub struct Vsock {
    pub guest_cid: u32,
    pub uds: PathBuf,
}

/// A network interface. A1 never has one; the generator refuses it so the guard is real.
#[derive(Debug, Clone)]
pub struct NetworkIface {
    pub host_dev: String,
    pub guest_mac: String,
}

#[derive(Debug, Clone)]
pub struct LaunchSpec {
    /// The jail id; also the chroot directory name.
    pub id: String,
    /// The Firecracker binary, absolute and canonical; the jailer resolves it, not `PATH`.
    pub exec_file: PathBuf,
    /// Where the jailer will place `<exec>/<id>/root`.
    pub chroot_base: PathBuf,
    pub kernel: Artefact,
    pub rootfs: Artefact,
    pub vcpus: u8,
    pub mem_mib: u32,
    /// Exactly one. A second vsock would be a second control channel into the guest, so the
    /// generator refuses a spec that carries one rather than picking the first.
    pub vsocks: Vec<Vsock>,
    pub network: Option<NetworkIface>,
}

/// Digests measured on the host by the caller. The generator stays pure: it compares what the
/// caller saw with what the spec pinned, so "missing" and "mismatched" are both refusals here.
#[derive(Debug, Default, Clone)]
pub struct Observed(BTreeMap<PathBuf, Sha256>);

impl Observed {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, path: impl Into<PathBuf>, sha: Sha256) -> Self {
        self.0.insert(path.into(), sha);
        self
    }

    pub fn get(&self, path: &Path) -> Option<Sha256> {
        self.0.get(path).copied()
    }
}

/// The in-chroot name of an isolate's vsock UDS: one name per isolate, derived from the id, so a
/// node hosting two isolates can tell their accepted sockets apart (N11). Firecracker binds it
/// inside its chroot, so this string is also the socket name the host's table shows;
/// [`crate::attest::Expected::vsock_uds`] is this same function, one source.
pub fn vsock_uds(id: &str) -> String {
    format!("/vsock-{id}.sock")
}

/// The exact `--config-file` body for `spec`, as pretty JSON with a trailing newline.
pub fn config_json(spec: &LaunchSpec, observed: &Observed) -> Result<String, Refusal> {
    check_spec(spec)?;
    let root = spec.isolate_root()?;
    check_collisions(spec, &root)?;
    check_vsock_name(spec, &root)?;
    check_digests(spec, observed)?;

    let drives = vec![json!({
        "drive_id": ROOT_DRIVE_ID,
        "is_read_only": false,
        "is_root_device": true,
        "path_on_host": in_chroot(&root, &spec.rootfs.path)?,
    })];
    // v1 has one disk (concept §5.1): a second drive would be a second host path to keep owned,
    // measured and refused, and nothing asks for one.

    let config = json!({
        "boot-source": {
            "boot_args": BOOT_ARGS,
            "kernel_image_path": in_chroot(&root, &spec.kernel.path)?,
        },
        "drives": drives,
        "machine-config": {
            "mem_size_mib": spec.mem_mib,
            "vcpu_count": spec.vcpus,
        },
        "vsock": {
            "guest_cid": spec.vsocks[0].guest_cid,
            "uds_path": in_chroot(&root, &spec.vsocks[0].uds)?,
        },
    });
    let mut out = serde_json::to_string_pretty(&config)
        .map_err(|e| Refusal::new("config does not serialise", e.to_string()))?;
    out.push('\n');
    Ok(out)
}

fn check_spec(spec: &LaunchSpec) -> Result<(), Refusal> {
    // The id is a path component here (`vsock-<id>.sock`) and a cgroup and chroot component
    // later, so it is bounded to one character class before it is used.
    if !crate::jailer::valid_id(&spec.id) {
        return Err(Refusal::new(
            "invalid jailer id",
            format!("{:?} is not [A-Za-z0-9-]{{1,{MAX_ID_LEN}}}", spec.id),
        ));
    }
    if let Some(nic) = &spec.network {
        return Err(Refusal::new(
            "network interface in an A1 spec",
            format!(
                "{} ({}) has no place in a NIC-less isolate",
                nic.host_dev, nic.guest_mac
            ),
        ));
    }
    if spec.vcpus == 0 || spec.vcpus > MAX_VCPUS {
        return Err(Refusal::new(
            "vcpus out of range",
            format!("{} not in 1..={MAX_VCPUS}", spec.vcpus),
        ));
    }
    if !(MIN_MEM_MIB..=MAX_MEM_MIB).contains(&spec.mem_mib) {
        return Err(Refusal::new(
            "memory out of range",
            format!("{} MiB not in {MIN_MEM_MIB}..={MAX_MEM_MIB}", spec.mem_mib),
        ));
    }
    if spec.vsocks.len() != 1 {
        return Err(Refusal::new(
            "vsock count",
            format!(
                "{} vsocks in the spec, exactly one is allowed",
                spec.vsocks.len()
            ),
        ));
    }
    if spec.vsocks[0].guest_cid < MIN_GUEST_CID {
        return Err(Refusal::new(
            "reserved guest CID",
            format!("{} is below {MIN_GUEST_CID}", spec.vsocks[0].guest_cid),
        ));
    }
    // `VMADDR_CID_ANY` is a wildcard in the kernel's vsock, not an identity for one guest.
    if spec.vsocks[0].guest_cid == u32::MAX {
        return Err(Refusal::new(
            "reserved guest CID",
            format!("{} is VMADDR_CID_ANY", u32::MAX),
        ));
    }
    Ok(())
}

/// The socket is named for its isolate: `<root>/vsock-<id>.sock`, whose in-chroot form is
/// [`vsock_uds`]. A spec that names any other socket would be a channel the attestation cannot
/// attribute to this isolate on a node that runs several, so it is refused rather than renamed.
///
/// The id is embedded twice in this host path, so the path is checked against `sun_path` here:
/// an id bound ([`MAX_ID_LEN`]) covers the standard base, but `chroot_base` is the caller's, so a
/// long base would still make a socket the node cannot bind while Firecracker's short in-chroot
/// name succeeds — an accepted spec that can never be fenced (N23).
fn check_vsock_name(spec: &LaunchSpec, root: &Path) -> Result<(), Refusal> {
    let expected = root.join(format!("vsock-{}.sock", spec.id));
    let bytes = expected.as_os_str().len();
    if bytes >= SUN_PATH_MAX {
        return Err(Refusal::new(
            "vsock socket path too long",
            format!(
                "{} is {bytes} bytes; sun_path holds fewer than {SUN_PATH_MAX}",
                expected.display()
            ),
        ));
    }
    let named = &spec.vsocks[0].uds;
    if named != &expected {
        return Err(Refusal::new(
            "vsock socket name",
            format!(
                "{} is not the isolate's own socket {}",
                named.display(),
                vsock_uds(&spec.id)
            ),
        ));
    }
    Ok(())
}

/// No two host paths may collide: the config, the kernel, the rootfs and the vsock socket are four
/// different files, and a shared path is one of them silently overwriting another.
fn check_collisions(spec: &LaunchSpec, root: &Path) -> Result<(), Refusal> {
    let config = root.join(crate::jailer::CONFIG_NAME);
    let paths = [
        ("config", &config),
        ("kernel", &spec.kernel.path),
        ("rootfs", &spec.rootfs.path),
        ("vsock", &spec.vsocks[0].uds),
    ];
    for (i, (name, path)) in paths.iter().enumerate() {
        for (other, other_path) in &paths[i + 1..] {
            if path.as_path() == other_path.as_path() {
                return Err(Refusal::new(
                    "path collision",
                    format!("{name} and {other} are both {}", path.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Both artefacts must have been measured, and the measurement must match the pin.
fn check_digests(spec: &LaunchSpec, observed: &Observed) -> Result<(), Refusal> {
    let kernel = observed.get(&spec.kernel.path).ok_or_else(|| {
        Refusal::new(
            "digest missing",
            format!("kernel {} was not measured", spec.kernel.path.display()),
        )
    })?;
    if kernel != spec.kernel.sha256 {
        return Err(Refusal::new(
            "digest mismatch",
            format!(
                "kernel {} measured {}, pinned {}",
                spec.kernel.path.display(),
                kernel.to_hex(),
                spec.kernel.sha256.to_hex()
            ),
        ));
    }
    let rootfs = observed.get(&spec.rootfs.path).ok_or_else(|| {
        Refusal::new(
            "digest missing",
            format!("rootfs {} was not measured", spec.rootfs.path.display()),
        )
    })?;
    if rootfs != spec.rootfs.sha256 {
        return Err(Refusal::new(
            "digest mismatch",
            format!(
                "rootfs {} measured {}, pinned {}",
                spec.rootfs.path.display(),
                rootfs.to_hex(),
                spec.rootfs.sha256.to_hex()
            ),
        ));
    }
    Ok(())
}

/// The path as a jailed Firecracker sees it: absolute inside the chroot, no `..` anywhere.
pub fn in_chroot(root: &Path, path: &Path) -> Result<String, Refusal> {
    let outside = |why: &str| {
        Refusal::new(
            "path outside the chroot",
            format!("{}: {why}", path.display()),
        )
    };
    if !root.is_absolute() || !path.is_absolute() {
        return Err(outside("both paths must be absolute"));
    }
    let root_parts: Vec<Component> = root.components().collect();
    let path_parts: Vec<Component> = path.components().collect();
    if path_parts.len() <= root_parts.len()
        || !path_parts[..root_parts.len()]
            .iter()
            .zip(&root_parts)
            .all(|(a, b)| a == b)
    {
        return Err(outside("not under the isolate root"));
    }
    let mut rel = Vec::new();
    for c in &path_parts[root_parts.len()..] {
        match c {
            // A non-UTF-8 component cannot be named in JSON, and converting it lossily would
            // name a different file than the one the digest was measured on.
            Component::Normal(s) => match s.to_str() {
                Some(s) => rel.push(s.to_string()),
                None => return Err(outside("a component is not UTF-8")),
            },
            // `components()` keeps `..` and drops `.`, so this arm sees `..`. It is refused
            // rather than resolved: no path may climb out of the chroot.
            _ => return Err(outside("`..` is never resolved")),
        }
    }
    Ok(format!("/{}", rel.join("/")))
}

/// What the thin adapter hands Firecracker: the JSON body and the file it is written to.
/// The file itself is written by the caller inside the chroot, so this crate stays host-free.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchConfig {
    pub config_path: PathBuf,
    pub json: String,
}

impl LaunchSpec {
    /// The chroot root, from the jailer's own layout: one source, so the launch and the jailer
    /// cannot disagree about where the isolate lives.
    pub fn isolate_root(&self) -> Result<PathBuf, Refusal> {
        isolate_root(&self.chroot_base, &self.exec_file, &self.id)
    }

    /// The host path of this isolate's vsock socket: `<root>/vsock-<id>.sock`.
    pub fn vsock_path(&self) -> Result<PathBuf, Refusal> {
        Ok(self.isolate_root()?.join(format!("vsock-{}.sock", self.id)))
    }

    /// The socket name the jailed Firecracker sees, i.e. [`vsock_uds`] of this id.
    pub fn vsock_uds(&self) -> String {
        vsock_uds(&self.id)
    }

    /// The config path inside the chroot, and the body for it.
    pub fn launch_config(&self, observed: &Observed) -> Result<LaunchConfig, Refusal> {
        let json = config_json(self, observed)?;
        let root = self.isolate_root()?;
        let config_path = root.join(crate::jailer::CONFIG_NAME);
        // Proves the path is inside the chroot before anyone writes to it.
        in_chroot(&root, &config_path)?;
        Ok(LaunchConfig { config_path, json })
    }
}

/// Parse the body back, for callers that want the structure rather than the text.
pub fn parse_config(json: &str) -> Result<Value, Refusal> {
    serde_json::from_str(json).map_err(|e| Refusal::new("config is not JSON", e.to_string()))
}
