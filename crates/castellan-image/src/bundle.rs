//! Platform generation member: `platform.json` + pinned kernel bytes in a deterministic,
//! length-bounded binary envelope (concept §5.1, §5.3; ADR 0010 decision 3).
//!
//! Wire format:
//! - 8 bytes magic: `b"CSTPLAT1"`
//! - 4 bytes big-endian u32: `json_len` (1..=65_536)
//! - `json_len` bytes: UTF-8 JSON for [`PlatformMeta`]
//! - 8 bytes big-endian u64: `kernel_len` (1..=268_435_456)
//! - `kernel_len` bytes: raw kernel bytes
//! - EOF (any trailing bytes are refused)

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result, hex_encode, valid_name, valid_sha256};

pub const MAGIC: &[u8; 8] = b"CSTPLAT1";
pub const MAX_META_BYTES: usize = 64 * 1024;
pub const MAX_KERNEL_BYTES: u64 = 256 * 1024 * 1024;
pub const PLATFORM_SCHEMA_VERSION: u32 = 1;

/// Boot metadata stored inside the platform member (concept §5.1, §5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformMeta {
    pub version: u32,
    pub arch: String,
    pub boot_mode: String,
    pub kernel_name: String,
    pub kernel_sha256: String,
    pub kernel_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initrd: Option<String>,
    pub cmdline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

impl PlatformMeta {
    pub fn validate(&self) -> Result<()> {
        if self.version != PLATFORM_SCHEMA_VERSION {
            return Err(Error::new(format!(
                "unsupported platform.json version {}",
                self.version
            )));
        }
        if !matches!(self.arch.as_str(), "x86_64" | "aarch64") {
            return Err(Error::new(format!("unsupported arch {:?}", self.arch)));
        }
        if self.boot_mode != "direct-kernel" {
            return Err(Error::new(format!(
                "unsupported boot_mode {:?}",
                self.boot_mode
            )));
        }
        if !valid_name(&self.kernel_name)
            || matches!(
                self.kernel_name.as_str(),
                "root.raw" | "platform.json" | "branch-identity.json"
            )
        {
            return Err(Error::new("invalid or reserved kernel_name"));
        }
        if !valid_sha256(&self.kernel_sha256) {
            return Err(Error::new("invalid kernel_sha256"));
        }
        if self.kernel_size == 0 || self.kernel_size > MAX_KERNEL_BYTES {
            return Err(Error::new("kernel_size out of bounds"));
        }
        if self.cmdline.is_empty()
            || self.cmdline.len() > 2048
            || self.cmdline.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(Error::new("invalid cmdline"));
        }
        if let Some(ref initrd) = self.initrd
            && !valid_name(initrd)
        {
            return Err(Error::new("invalid initrd name"));
        }
        if let Some(ref mac) = self.mac
            && !valid_mac(mac)
        {
            return Err(Error::new("invalid MAC address"));
        }
        Ok(())
    }
}

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Pack `meta` and the kernel file at `kernel_path` into a new bundle file at `out_path`
/// (`O_CREAT | O_EXCL`, mode `0600` — never follows symlinks). Streams the kernel file and
/// verifies its exact size and SHA-256 against `meta`. Removes `out_path` on any error.
/// Returns the bundle's `(size, sha256)`.
pub fn pack_platform_bundle(
    meta: &PlatformMeta,
    kernel_path: &Path,
    out_path: &Path,
) -> Result<(u64, String)> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    meta.validate()?;
    let kmeta = std::fs::symlink_metadata(kernel_path)?;
    if !kmeta.file_type().is_file() {
        return Err(Error::new("kernel path is not a regular file"));
    }
    let json = serde_json::to_vec(meta)?;
    if json.is_empty() || json.len() > MAX_META_BYTES {
        return Err(Error::new("platform.json exceeds 64 KiB cap"));
    }

    let mut kf = File::open(kernel_path)?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out_path)?;

    let res = (|| -> Result<(u64, String)> {
        let mut bundle_hasher = Sha256::new();
        let mut kernel_hasher = Sha256::new();
        let mut total_written: u64 = 0;

        let mut write_chunk = |bytes: &[u8]| -> Result<()> {
            out.write_all(bytes)?;
            bundle_hasher.update(bytes);
            total_written = total_written
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| Error::new("bundle size overflow"))?;
            Ok(())
        };

        write_chunk(MAGIC)?;
        write_chunk(&(json.len() as u32).to_be_bytes())?;
        write_chunk(&json)?;
        write_chunk(&meta.kernel_size.to_be_bytes())?;

        let mut buf = vec![0u8; 256 * 1024];
        let mut kernel_read: u64 = 0;
        loop {
            let n = kf.read(&mut buf)?;
            if n == 0 {
                break;
            }
            kernel_read = kernel_read
                .checked_add(n as u64)
                .ok_or_else(|| Error::new("kernel size overflow"))?;
            if kernel_read > MAX_KERNEL_BYTES {
                return Err(Error::new("kernel exceeds MAX_KERNEL_BYTES"));
            }
            kernel_hasher.update(&buf[..n]);
            write_chunk(&buf[..n])?;
        }
        if kernel_read != meta.kernel_size {
            return Err(Error::new(format!(
                "kernel file size {kernel_read} != metadata kernel_size {}",
                meta.kernel_size
            )));
        }
        let ksha = hex_encode(&kernel_hasher.finalize());
        if ksha != meta.kernel_sha256 {
            return Err(Error::new(format!(
                "kernel sha256 {ksha} != metadata kernel_sha256 {}",
                meta.kernel_sha256
            )));
        }
        out.sync_all()?;
        Ok((total_written, hex_encode(&bundle_hasher.finalize())))
    })();

    if res.is_err() {
        drop(out);
        let _ = std::fs::remove_file(out_path);
    }
    res
}

/// Unpack a platform bundle at `bundle_path`, verifying bounds, magic, metadata, exact kernel
/// length, exact kernel SHA-256, and absence of trailing bytes. Writes `platform.json` and the
/// kernel file into `dest_dir` (which must already exist).
pub fn unpack_platform_bundle(bundle_path: &Path, dest_dir: &Path) -> Result<PlatformMeta> {
    let mut f = File::open(bundle_path)?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .map_err(|_| Error::new("platform bundle truncated before magic"))?;
    if &magic != MAGIC {
        return Err(Error::new("invalid platform bundle magic"));
    }

    let mut len_buf = [0u8; 4];
    f.read_exact(&mut len_buf)
        .map_err(|_| Error::new("platform bundle truncated before metadata length"))?;
    let json_len = u32::from_be_bytes(len_buf) as usize;
    if json_len == 0 || json_len > MAX_META_BYTES {
        return Err(Error::new(format!(
            "platform.json length {json_len} out of bounds [1, {MAX_META_BYTES}]"
        )));
    }
    let mut json = vec![0u8; json_len];
    f.read_exact(&mut json)
        .map_err(|_| Error::new("platform bundle truncated inside platform.json"))?;
    let meta: PlatformMeta = serde_json::from_slice(&json)?;
    meta.validate()?;

    let mut klen_buf = [0u8; 8];
    f.read_exact(&mut klen_buf)
        .map_err(|_| Error::new("platform bundle truncated before kernel length"))?;
    let kernel_len = u64::from_be_bytes(klen_buf);
    if kernel_len != meta.kernel_size || kernel_len == 0 || kernel_len > MAX_KERNEL_BYTES {
        return Err(Error::new(format!(
            "bundle kernel_len {kernel_len} disagrees with metadata kernel_size {}",
            meta.kernel_size
        )));
    }

    let kernel_out = dest_dir.join(&meta.kernel_name);
    let mut kf = File::create(&kernel_out)?;
    let mut hasher = Sha256::new();
    let mut remaining = kernel_len;
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            let _ = std::fs::remove_file(&kernel_out);
            return Err(Error::new("platform bundle truncated inside kernel bytes"));
        }
        hasher.update(&buf[..n]);
        kf.write_all(&buf[..n])?;
        remaining -= n as u64;
    }

    // Refuse any trailing bytes so a tampered bundle cannot smuggle extra data.
    let mut extra = [0u8; 1];
    if f.read(&mut extra)? != 0 {
        let _ = std::fs::remove_file(&kernel_out);
        return Err(Error::new("platform bundle has unexpected trailing bytes"));
    }

    let got_sha = hex_encode(&hasher.finalize());
    if got_sha != meta.kernel_sha256 {
        let _ = std::fs::remove_file(&kernel_out);
        return Err(Error::new(format!(
            "unpacked kernel sha256 {got_sha} != expected {}",
            meta.kernel_sha256
        )));
    }
    kf.sync_all()?;

    let meta_out = dest_dir.join("platform.json");
    let mut mf = File::create(&meta_out)?;
    mf.write_all(&json)?;
    mf.sync_all()?;
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pins::digest_file;

    fn sample_meta(kernel_path: &Path) -> PlatformMeta {
        let d = digest_file(kernel_path).unwrap();
        PlatformMeta {
            version: PLATFORM_SCHEMA_VERSION,
            arch: "x86_64".into(),
            boot_mode: "direct-kernel".into(),
            kernel_name: "vmlinux-6.1.188".into(),
            kernel_sha256: d.sha256,
            kernel_size: d.size,
            initrd: None,
            cmdline: "console=ttyS0 reboot=k panic=1".into(),
            mac: None,
        }
    }

    #[test]
    fn pack_and_unpack_round_trip_and_reject_tamper() {
        let dir = std::env::temp_dir().join(format!("cst-bundle-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let kernel = dir.join("vmlinux-6.1.188");
        let kbytes = b"synthetic-kernel-bytes-for-a2-unit-test";
        std::fs::write(&kernel, kbytes).unwrap();
        let meta = sample_meta(&kernel);

        let bundle = dir.join("platform.bin");
        let (sz, bsha) = pack_platform_bundle(&meta, &kernel, &bundle).unwrap();
        assert!(sz > kbytes.len() as u64);
        assert!(valid_sha256(&bsha));

        let out = dir.join("unpacked");
        std::fs::create_dir_all(&out).unwrap();
        let unpacked = unpack_platform_bundle(&bundle, &out).unwrap();
        assert_eq!(unpacked, meta);
        assert_eq!(std::fs::read(out.join("vmlinux-6.1.188")).unwrap(), kbytes);

        // Corrupt a kernel byte inside the bundle -> must fail and leave no kernel file.
        let mut raw = std::fs::read(&bundle).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let bad_bundle = dir.join("bad.bin");
        std::fs::write(&bad_bundle, &raw).unwrap();
        let out2 = dir.join("unpacked2");
        std::fs::create_dir_all(&out2).unwrap();
        assert!(unpack_platform_bundle(&bad_bundle, &out2).is_err());
        assert!(!out2.join("vmlinux-6.1.188").exists());

        // Trailing bytes -> must fail.
        let mut trailing = std::fs::read(&bundle).unwrap();
        trailing.push(0x42);
        let trailing_bundle = dir.join("trailing.bin");
        std::fs::write(&trailing_bundle, &trailing).unwrap();
        let out3 = dir.join("unpacked3");
        std::fs::create_dir_all(&out3).unwrap();
        let err = unpack_platform_bundle(&trailing_bundle, &out3)
            .unwrap_err()
            .to_string();
        assert!(err.contains("trailing"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
