//! Castellan microVM adapter, **offline half** (slice A1).
//!
//! Pure, host-free pieces of the Firecracker adapter: the launch config, the jailer invocation,
//! the NIC-less fence attestation and the adapter's admission limiter. Nothing here boots a
//! microVM, reads `/proc`, calls the jailer or touches a host: every input that only a live host
//! can produce is passed in as text or as a recorded observation, so each decision is testable
//! offline and fails closed when the evidence is missing.
//!
//! **Not implemented here:** the `castellan-api` `Adapter` trait. That trait is still being
//! corrected in A4a, and the thin glue that calls these builders is the next slice step
//! (`docs/plan/BUILD-MAP.md`, A1). Nothing in this crate is a safety decision on its own: the
//! concept's rules (§8 A1, §9) are the contract, and the thin adapter is what records a verdict
//! on a lease.

use std::fmt;

pub mod admit;
pub mod attest;
pub mod escape;
pub mod jailer;
pub mod launch;
pub mod mem_admit;

/// The node side of one isolate's channel. The launch config names the vsock socket the thin
/// adapter connects this client to; re-exported so a node has one import for one isolate.
pub use castellan_guest::{Client, Limits, Transport};
pub use launch::{BOOT_ARGS, LaunchSpec, Observed, Sha256};

/// A refusal: the rule that said no, and the detail that makes it readable. Every fallible
/// function in this crate returns one of these rather than a bool, so a test can name the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub rule: &'static str,
    pub detail: String,
}

impl Refusal {
    pub fn new(rule: &'static str, detail: impl Into<String>) -> Self {
        Refusal {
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
