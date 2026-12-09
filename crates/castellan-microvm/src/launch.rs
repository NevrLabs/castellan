//! The Firecracker `--config-file` for one isolate: a typed spec in, exact JSON out.
//!
//! A1 has **no network interface**: an isolate in the A0–A4 window has no NIC at all (concept
//! §8, §9), and the config generator refuses a spec that carries one rather than trusting the
//! caller to leave the field out. Every host path must sit inside the isolate's chroot and is
//! emitted chroot-relative, which is what a jailed Firecracker sees.
//!
//! Path containment is textual: there is no filesystem here. The jailer creates the chroot root,
//! so nothing inside it can be a symlink that escapes unless the operator put one there.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};

use crate::Refusal;

/// Boot arguments measured on the P2 path (`docs/spikes/2026-11-19-p2-proxmox/p2_fc.py:45`).
pub const BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=1";

pub const MAX_VCPUS: u8 = 32;
pub const MIN_MEM_MIB: u32 = 128;
pub const MAX_MEM_MIB: u32 = 65_536;
/// CIDs 0, 1 and 2 are reserved; 2 is the host side of the hybrid-vsock channel.
pub const MIN_GUEST_CID: u32 = 3;
/// One writable drive: the root filesystem. v1 has exactly one (concept §5.1).
pub const ROOT_DRIVE_ID: &str = "rootfs";

/// A sha256 digest, lowercase hex on the wire.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sha256([u8; 32]);

impl Sha256 {
    pub fn parse(hex: &str) -> Result<Self, Refusal> {
        if hex.len() != 64 || !hex.is_ascii() {
            return Err(Refusal::new(
                "digest is not a sha256",
                format!("{} bytes, expected 64 hex characters", hex.len()),
            ));
        }
        let mut out = [0u8; 32];
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            let hi = nibble(pair[0])?;
            let lo = nibble(pair[1])?;
            out[i] = (hi << 4) | lo;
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

#[derive(Debug, Clone)]
pub struct Drive {
    pub id: String,
    pub path: PathBuf,
    pub read_only: bool,
}

/// A network interface. A1 never has one; the generator refuses it so the guard is real.
#[derive(Debug, Clone)]
pub struct NetworkIface {
    pub host_dev: String,
    pub guest_mac: String,
}

#[derive(Debug, Clone)]
pub struct LaunchSpec {
    pub kernel: Artefact,
    pub rootfs: Artefact,
    pub vcpus: u8,
    pub mem_mib: u32,
    /// Exactly one. A second vsock would be a second control channel into the guest, so the
    /// generator refuses a spec that carries one rather than picking the first.
    pub vsocks: Vec<Vsock>,
    pub extra_drives: Vec<Drive>,
    pub network: Option<NetworkIface>,
    /// The jailer's chroot root for this isolate, e.g. `/srv/jailer/firecracker/iso-1/root`.
    pub isolate_root: PathBuf,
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

/// The exact `--config-file` body for `spec`, as pretty JSON with a trailing newline.
pub fn config_json(spec: &LaunchSpec, observed: &Observed) -> Result<String, Refusal> {
    check_spec(spec)?;
    check_digests(spec, observed)?;
    let root = &spec.isolate_root;

    let mut drives = vec![json!({
        "drive_id": ROOT_DRIVE_ID,
        "is_read_only": false,
        "is_root_device": true,
        "path_on_host": in_chroot(root, &spec.rootfs.path)?,
    })];
    for d in &spec.extra_drives {
        drives.push(json!({
            "drive_id": d.id,
            "is_read_only": d.read_only,
            "is_root_device": false,
            "path_on_host": in_chroot(root, &d.path)?,
        }));
    }

    let config = json!({
        "boot-source": {
            "boot_args": BOOT_ARGS,
            "kernel_image_path": in_chroot(root, &spec.kernel.path)?,
        },
        "drives": drives,
        "machine-config": {
            "mem_size_mib": spec.mem_mib,
            "vcpu_count": spec.vcpus,
        },
        "vsock": {
            "guest_cid": spec.vsocks[0].guest_cid,
            "uds_path": in_chroot(root, &spec.vsocks[0].uds)?,
        },
    });
    let mut out = serde_json::to_string_pretty(&config)
        .map_err(|e| Refusal::new("config does not serialise", e.to_string()))?;
    out.push('\n');
    Ok(out)
}

fn check_spec(spec: &LaunchSpec) -> Result<(), Refusal> {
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
    for d in &spec.extra_drives {
        if !d.read_only {
            return Err(Refusal::new(
                "writable extra drive",
                format!("{} must be read-only: v1 has one writable root", d.id),
            ));
        }
        if d.id == ROOT_DRIVE_ID {
            return Err(Refusal::new(
                "duplicate root drive id",
                ROOT_DRIVE_ID.to_string(),
            ));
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
            Component::Normal(s) => rel.push(s.to_string_lossy().into_owned()),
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
    /// The config path inside the chroot, and the body for it.
    pub fn launch_config(&self, observed: &Observed) -> Result<LaunchConfig, Refusal> {
        let json = config_json(self, observed)?;
        let config_path = self.isolate_root.join("config.json");
        // Proves the path is inside the chroot before anyone writes to it.
        in_chroot(&self.isolate_root, &config_path)?;
        Ok(LaunchConfig { config_path, json })
    }
}

/// Parse the body back, for callers that want the structure rather than the text.
pub fn parse_config(json: &str) -> Result<Value, Refusal> {
    serde_json::from_str(json).map_err(|e| Refusal::new("config is not JSON", e.to_string()))
}
