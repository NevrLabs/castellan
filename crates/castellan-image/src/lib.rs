//! Castellan A2 image build, platform bundle, interim file catalog, S-01 process custody,
//! and atomic generation upload/restore over [`castellan_store::Store`].
//!
//! Offline half of slice A2 (concept §5.1, §5.5, §8, §9; ADR 0010):
//! - [`custody`] enforces S-01 at the consuming process: a non-payload-leaking panic hook and
//!   a permanent `reqsign*` info log cap installed before loading credentials.
//! - [`pins`] verifies upstream base squashfs and kernel inputs by exact byte size and SHA-256
//!   before any build or upload, and emits the unmounted Linux rootfs assembly plan.
//! - [`bundle`] encodes and decodes the `platform` generation member (`platform.json` + kernel)
//!   using a deterministic, size-bounded binary envelope with digest verification on unpack.
//! - [`interim`] persists the schema-versioned interim file catalog atomically (`0600` temp file,
//!   `fsync`, atomic rename, parent directory `fsync`) and refuses publication without a recorded
//!   human approval reference and retained-secrets warning acknowledgment.
//! - [`pipeline`] uploads `root.raw` + `platform.bin` as one atomic generation, tracks orphans
//!   on partial upload failure, reconciles orphans by exact ID, and stages restores in a private
//!   temp directory so a failed or corrupted restore leaves no partial file at the final path.

pub mod bundle;
pub mod custody;
pub mod interim;
pub mod pins;
pub mod pipeline;

use std::fmt;
use std::io;

#[derive(Debug)]
pub struct Error(pub String);

impl Error {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<castellan_store::Error> for Error {
    fn from(e: castellan_store::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Self(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Validate an identifier (tenant, image, generation, approval): printable ASCII without
/// path separators or whitespace, 1..=128 bytes, never `.` or `..`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\' && b != b',')
}

/// Validate a 64-character lowercase hex SHA-256 string.
pub fn valid_sha256(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
