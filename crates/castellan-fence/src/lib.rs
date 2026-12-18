//! Castellan A5 egress fence, **offline half** (concept §8 row A5, §9, ADR 0012).
//!
//! Pure, host-free components of the isolate egress fence:
//! - [`nft`]: per-isolate deny-all and proxy-only `nftables` rule generator, structural JSON
//!   verifier (`nft -j list table`), and host link-state parser (`ip -d -j link`).
//! - [`policy`]: per-tenant egress proxy allow-list and private-range / DNS-rebinding refusal
//!   engine.
//! - [`verify`]: host-side `fence_verify` evidence decider (guest probes are supplementary only
//!   and can never grant pass) and the branch quarantine ordering state machine.
//!
//! Nothing in this crate executes `nft`, `ip`, or opens a network socket; live kernel
//! enforcement and live tap traffic proofs remain in the A5 live half.

use std::fmt;

pub mod nft;
pub mod policy;
pub mod verify;

/// Named rule refusal. Every fallible check returns a `Refusal` naming the violated invariant so
/// callers and negative-control tests can pin exact failure reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub rule: &'static str,
    pub detail: String,
}

impl Refusal {
    pub fn new(rule: &'static str, detail: impl Into<String>) -> Self {
        Self {
            rule,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.rule, self.detail)
    }
}

impl std::error::Error for Refusal {}

/// Strict ASCII identifier (`[A-Za-z0-9_-]`, 1..=64 bytes, never `.` or `..`).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Strict Linux network interface name (`IFNAMSIZ - 1` = 15 bytes max, `[A-Za-z0-9_-]`, starts
/// with ASCII letter so it can never be mistaken for an option or numeric index).
pub fn valid_iface(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Lowercase hex SHA-256 digest (64 hex chars).
pub fn valid_sha256(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Unicast, locally-administered MAC address in lowercase colon-hex (`xx:xx:xx:xx:xx:xx`).
pub fn valid_local_unicast_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return false;
    }
    if !parts.iter().all(|p| {
        p.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        return false;
    }
    let Ok(first) = u8::from_str_radix(parts[0], 16) else {
        return false;
    };
    (first & 0x01) == 0 && (first & 0x02) != 0
}
