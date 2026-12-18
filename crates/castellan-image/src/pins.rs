//! Upstream input pins and unmounted rootfs assembly plan (concept §8 rows A0 and A2).

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{Error, Result, hex_encode, valid_sha256};

/// An upstream input pinned by exact byte size and lowercase SHA-256 hex digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputPin<'a> {
    pub name: &'a str,
    pub size: u64,
    pub sha256: &'a str,
}

/// Pinned upstream Firecracker-CI Ubuntu 24.04 squashfs (concept §8 row A0/A2).
pub const UBUNTU_2404_SQUASHFS: InputPin<'static> = InputPin {
    name: "ubuntu-24.04.squashfs",
    size: 98_885_632,
    sha256: "3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d",
};

/// Pinned upstream Linux 6.1.188 vmlinux kernel (concept §8 row A0/A2).
pub const VMLINUX_6_1_188: InputPin<'static> = InputPin {
    name: "vmlinux-6.1.188",
    size: 45_188_080,
    sha256: "c7f899cbd24b856bca2a6db1736a48f90b4fe1f75cd3f53e775f36d8e8b00a40",
};

/// Verified file digest and exact byte length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFile {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

/// Stream-hash a regular file (never following a directory or special file) and return its exact
/// byte length and lowercase hex SHA-256.
pub fn digest_file(path: &Path) -> Result<VerifiedFile> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(Error::new(format!(
            "input {} is not a regular file (symlinks and special files refused)",
            path.display()
        )));
    }
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| Error::new("file size overflow"))?;
    }
    Ok(VerifiedFile {
        path: path.to_path_buf(),
        size: total,
        sha256: hex_encode(&hasher.finalize()),
    })
}

/// Verify that `path` matches `pin` in both exact byte size and SHA-256.
/// Refuses corrupted, truncated, oversized, non-regular, or missing files before any side effect.
pub fn verify_pin(path: &Path, pin: &InputPin<'_>) -> Result<VerifiedFile> {
    if !valid_sha256(pin.sha256) {
        return Err(Error::new(format!("pin {} has invalid sha256", pin.name)));
    }
    let got = digest_file(path)?;
    if got.size != pin.size {
        return Err(Error::new(format!(
            "pin mismatch for {}: size {} B != expected {} B",
            pin.name, got.size, pin.size
        )));
    }
    if got.sha256 != pin.sha256 {
        return Err(Error::new(format!(
            "pin mismatch for {}: sha256 {} != expected {}",
            pin.name, got.sha256, pin.sha256
        )));
    }
    Ok(got)
}

/// Specification for deriving the bootable ext4 rootfs from a pinned squashfs on a Linux host.
/// Concept §8 row A0/A2: `unsquashfs` + strip `sshd` & `/root/.ssh/authorized_keys` + install
/// `castellan-guest` + `mke2fs -d`, with no host mount.
#[derive(Debug, Clone)]
pub struct AssemblySpec {
    pub squashfs_path: PathBuf,
    pub guest_agent_binary: PathBuf,
    pub work_dir: PathBuf,
    pub output_ext4: PathBuf,
    pub rootfs_size_mib: u32,
}

/// Concrete command sequence for the unmounted Linux rootfs assembly step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssemblyPlan {
    pub commands: Vec<Vec<String>>,
    pub removed_paths: Vec<String>,
    pub installed_guest_agent: String,
}

/// Validate paths and emit the deterministic, unmounted assembly command plan.
/// Refuses relative paths, path traversal (`..`), or implausible filesystem sizes.
pub fn plan_rootfs_assembly(spec: &AssemblySpec) -> Result<AssemblyPlan> {
    for (label, p) in [
        ("squashfs_path", &spec.squashfs_path),
        ("guest_agent_binary", &spec.guest_agent_binary),
        ("work_dir", &spec.work_dir),
        ("output_ext4", &spec.output_ext4),
    ] {
        if !p.is_absolute() {
            return Err(Error::new(format!("{label} must be an absolute path")));
        }
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Error::new(format!("{label} must not contain '..'")));
        }
    }
    if !(256..=102_400).contains(&spec.rootfs_size_mib) {
        return Err(Error::new(
            "rootfs_size_mib must be within [256, 102400] MiB",
        ));
    }
    let tree = spec.work_dir.join("rootfs-tree");
    let tree_str = tree
        .to_str()
        .ok_or_else(|| Error::new("work_dir is not UTF-8"))?;
    let sq_str = spec
        .squashfs_path
        .to_str()
        .ok_or_else(|| Error::new("squashfs_path is not UTF-8"))?;
    let ga_str = spec
        .guest_agent_binary
        .to_str()
        .ok_or_else(|| Error::new("guest_agent_binary is not UTF-8"))?;
    let out_str = spec
        .output_ext4
        .to_str()
        .ok_or_else(|| Error::new("output_ext4 is not UTF-8"))?;

    let removed_paths = vec![
        "usr/sbin/sshd".to_string(),
        "sbin/sshd".to_string(),
        "usr/bin/sshd".to_string(),
        "etc/systemd/system/sshd.service".to_string(),
        "etc/systemd/system/multi-user.target.wants/ssh.service".to_string(),
        "root/.ssh/authorized_keys".to_string(),
    ];
    let installed_guest_agent = "/usr/local/bin/castellan-guest".to_string();

    let mut commands = Vec::new();
    commands.push(vec![
        "unsquashfs".into(),
        "-no-xattrs".into(),
        "-d".into(),
        tree_str.into(),
        sq_str.into(),
    ]);
    let mut rm_cmd = vec!["rm".into(), "-f".into()];
    for rel in &removed_paths {
        rm_cmd.push(format!("{tree_str}/{rel}"));
    }
    commands.push(rm_cmd);
    commands.push(vec![
        "install".into(),
        "-m".into(),
        "0755".into(),
        "-D".into(),
        ga_str.into(),
        format!("{tree_str}{installed_guest_agent}"),
    ]);
    commands.push(vec![
        "truncate".into(),
        "-s".into(),
        format!("{}M", spec.rootfs_size_mib),
        out_str.into(),
    ]);
    commands.push(vec![
        "mke2fs".into(),
        "-t".into(),
        "ext4".into(),
        "-d".into(),
        tree_str.into(),
        "-F".into(),
        out_str.into(),
    ]);

    Ok(AssemblyPlan {
        commands,
        removed_paths,
        installed_guest_agent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn upstream_pins_have_valid_format() {
        assert!(valid_sha256(UBUNTU_2404_SQUASHFS.sha256));
        assert!(valid_sha256(VMLINUX_6_1_188.sha256));
        assert_eq!(UBUNTU_2404_SQUASHFS.size, 98_885_632);
        assert_eq!(VMLINUX_6_1_188.size, 45_188_080);
    }

    #[test]
    fn verify_pin_accepts_exact_and_refuses_corrupt_or_truncated() {
        let dir = std::env::temp_dir().join(format!("cst-pin-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample.bin");
        let payload = b"castellan pinned test payload";
        std::fs::write(&file, payload).unwrap();
        let digest = digest_file(&file).unwrap();
        let pin = InputPin {
            name: "sample.bin",
            size: payload.len() as u64,
            sha256: &digest.sha256,
        };
        assert_eq!(verify_pin(&file, &pin).unwrap(), digest);

        // Corrupted byte (same size, wrong digest)
        let mut flipped = payload.to_vec();
        flipped[0] ^= 0xff;
        std::fs::write(&file, &flipped).unwrap();
        let err = verify_pin(&file, &pin).unwrap_err().to_string();
        assert!(err.contains("sha256"), "{err}");

        // Truncated (wrong size)
        let mut f = File::create(&file).unwrap();
        f.write_all(&payload[..5]).unwrap();
        let err = verify_pin(&file, &pin).unwrap_err().to_string();
        assert!(err.contains("size"), "{err}");

        // Symlink refused
        let link = dir.join("link.bin");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let err = verify_pin(&link, &pin).unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assembly_plan_strips_ssh_and_uses_no_mount() {
        let plan = plan_rootfs_assembly(&AssemblySpec {
            squashfs_path: PathBuf::from("/var/cache/castellan/ubuntu-24.04.squashfs"),
            guest_agent_binary: PathBuf::from("/var/cache/castellan/castellan-guest"),
            work_dir: PathBuf::from("/tmp/castellan-build"),
            output_ext4: PathBuf::from("/tmp/castellan-build/root.raw"),
            rootfs_size_mib: 2048,
        })
        .unwrap();
        assert!(plan.removed_paths.iter().any(|p| p == "usr/sbin/sshd"));
        assert!(
            plan.removed_paths
                .iter()
                .any(|p| p == "root/.ssh/authorized_keys")
        );
        assert!(
            !plan
                .commands
                .iter()
                .any(|c| c.first().is_some_and(|x| x == "mount"))
        );
        assert_eq!(plan.commands[0][0], "unsquashfs");
        assert_eq!(plan.commands.last().unwrap()[0], "mke2fs");
    }

    #[test]
    fn assembly_plan_refuses_relative_and_traversal_paths() {
        let bad = AssemblySpec {
            squashfs_path: PathBuf::from("relative/squashfs"),
            guest_agent_binary: PathBuf::from("/bin/ga"),
            work_dir: PathBuf::from("/tmp/w"),
            output_ext4: PathBuf::from("/tmp/w/root.raw"),
            rootfs_size_mib: 1024,
        };
        assert!(plan_rootfs_assembly(&bad).is_err());
        let bad2 = AssemblySpec {
            squashfs_path: PathBuf::from("/tmp/../etc/passwd"),
            ..bad
        };
        assert!(plan_rootfs_assembly(&bad2).is_err());
    }
}
