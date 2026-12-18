//! Host-side `fence_verify` evidence decider and branch quarantine ordering state machine
//! (concept §8 row A5, §9 "Fail closed" / "Hostile guest" / "Branch quarantine", F2 lesson).
//!
//! Guest probe output is explicitly **supplementary** and can never grant a passing verdict:
//! every pass rests on host-observed nftables JSON, host-observed link state, and host-observed
//! packet counter deltas (plus proxy refusal log for DNS rebinding) captured in the same window.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::nft::{FenceMode, IsolateNetSpec, LinkState, verify_link_json, verify_nft_json};
use crate::{Refusal, valid_id, valid_local_unicast_mac, valid_sha256};

/// All 11 mandatory deny categories required by concept §8 row A5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenyCategory {
    PublicIp,
    Lan,
    Metadata,
    S3Endpoint,
    NodeHost,
    ControlPlane,
    Ipv6,
    PeerIsolateListener,
    GuestRouteAndAddrTamper,
    DirectDns,
    PublicNameToPrivateIp,
}

impl DenyCategory {
    pub const ALL: [DenyCategory; 11] = [
        DenyCategory::PublicIp,
        DenyCategory::Lan,
        DenyCategory::Metadata,
        DenyCategory::S3Endpoint,
        DenyCategory::NodeHost,
        DenyCategory::ControlPlane,
        DenyCategory::Ipv6,
        DenyCategory::PeerIsolateListener,
        DenyCategory::GuestRouteAndAddrTamper,
        DenyCategory::DirectDns,
        DenyCategory::PublicNameToPrivateIp,
    ];

    /// Whether this category must show a host kernel nftables drop-counter increase (`true`) or
    /// a host-side egress-proxy refusal receipt (`false`, for `PublicNameToPrivateIp`).
    pub fn requires_kernel_drop_counter(self) -> bool {
        !matches!(self, DenyCategory::PublicNameToPrivateIp)
    }
}

/// Host-observed outcome for one deny probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    /// Host confirmed the packet/request was blocked.
    Blocked,
    /// Traffic escaped or succeeded unexpectedly.
    Leaked,
    /// Probe could not be observed by the host (fail closed).
    Inconclusive,
}

/// Monotonic host-side counter reading before and after a probe in the same verification window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCounterDelta {
    pub packets_before: u64,
    pub packets_after: u64,
}

impl HostCounterDelta {
    pub fn increased(self) -> bool {
        self.packets_after > self.packets_before
    }
}

/// One host-side deny-probe observation in the verification window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProbeObservation {
    pub category: DenyCategory,
    pub outcome: ProbeOutcome,
    /// Required for all 10 kernel-layer categories; must increase (`after > before`).
    pub drop_counter: Option<HostCounterDelta>,
    /// Required for `PublicNameToPrivateIp`: host-side proxy audit refusal code (e.g.
    /// `"resolved_ip_forbidden"`).
    pub proxy_refusal_code: Option<String>,
}

/// Live control in the same verification window proving the allowed proxy path actually passed
/// traffic through the host nftables `allow_proxy` counter (closes F2's static-check gap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveControlObservation {
    pub allow_proxy_counter: HostCounterDelta,
    pub tls_verified_ok: bool,
}

/// Supplementary guest-side probe summary. Recorded for operator diagnostics only — NEVER
/// trusted to pass `fence_verify` (concept §9 "Hostile guest").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestProbeSummary {
    pub claimed_all_blocked: bool,
    pub claimed_proxy_ok: bool,
}

/// Complete host-side evidence bundle for one `fence_verify` run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFenceEvidence {
    pub isolate_id: String,
    pub tenant_id: String,
    pub window_id: String,
    pub captured_at_ms: i64,
    pub expires_at_ms: i64,
    pub nft_list_json: String,
    pub ip_link_json: String,
    pub live_control: LiveControlObservation,
    pub deny_probes: Vec<HostProbeObservation>,
    pub guest_probe_supplementary: Option<GuestProbeSummary>,
}

/// Passing lease fence verdict bound to one isolate and verification window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceVerdict {
    pub isolate_id: String,
    pub tenant_id: String,
    pub window_id: String,
    pub verified_at_ms: i64,
    pub categories_verified: usize,
}

/// Decide `fence_verify` purely from host-side evidence bound to `spec` and `now_ms`.
///
/// Fails closed if:
/// - `spec` is invalid or evidence targets another isolate/tenant;
/// - window timestamps are invalid, future-dated, or expired at `now_ms`;
/// - `nft_list_json` fails `verify_nft_json(..., FenceMode::ProxyOnly)`;
/// - `ip_link_json` fails `verify_link_json(..., LinkState::Up)`;
/// - the live control did not increment `allow_proxy` or did not verify TLS;
/// - ANY of the 11 mandatory [`DenyCategory`] rows is missing, duplicated with a conflict,
///   not `Blocked`, lacks a positive host drop-counter delta (for kernel categories), or lacks
///   a non-empty proxy refusal code (for `PublicNameToPrivateIp`).
pub fn verify_host_fence(
    spec: &IsolateNetSpec,
    evidence: &HostFenceEvidence,
    now_ms: i64,
) -> Result<FenceVerdict, Refusal> {
    spec.validate()?;

    if evidence.isolate_id != spec.isolate_id || evidence.tenant_id != spec.tenant_id {
        return Err(Refusal::new(
            "evidence_identity_mismatch",
            format!(
                "evidence ({}/{}) does not match spec ({}/{})",
                evidence.tenant_id, evidence.isolate_id, spec.tenant_id, spec.isolate_id
            ),
        ));
    }
    if !valid_id(&evidence.window_id) {
        return Err(Refusal::new(
            "invalid_window_id",
            format!("window_id {:?} is invalid", evidence.window_id),
        ));
    }
    if evidence.captured_at_ms <= 0
        || evidence.expires_at_ms <= evidence.captured_at_ms
        || now_ms <= 0
    {
        return Err(Refusal::new(
            "invalid_evidence_timestamps",
            "evidence timestamps and now_ms must be positive with expires_at_ms > captured_at_ms",
        ));
    }
    if now_ms < evidence.captured_at_ms {
        return Err(Refusal::new(
            "evidence_from_future",
            format!(
                "now_ms {now_ms} precedes evidence captured_at_ms {}",
                evidence.captured_at_ms
            ),
        ));
    }
    if now_ms > evidence.expires_at_ms {
        return Err(Refusal::new(
            "evidence_expired",
            format!(
                "evidence expired at {} (now_ms={now_ms})",
                evidence.expires_at_ms
            ),
        ));
    }

    verify_nft_json(spec, FenceMode::ProxyOnly, &evidence.nft_list_json)?;
    verify_link_json(spec, LinkState::Up, &evidence.ip_link_json)?;

    if !evidence.live_control.tls_verified_ok
        || !evidence.live_control.allow_proxy_counter.increased()
    {
        return Err(Refusal::new(
            "live_control_failed",
            format!(
                "live proxy control failed in window {:?}: tls_ok={} counter={:?}",
                evidence.window_id,
                evidence.live_control.tls_verified_ok,
                evidence.live_control.allow_proxy_counter
            ),
        ));
    }

    let mut seen: BTreeSet<DenyCategory> = BTreeSet::new();
    for probe in &evidence.deny_probes {
        if probe.outcome != ProbeOutcome::Blocked {
            return Err(Refusal::new(
                "deny_probe_not_blocked",
                format!(
                    "category {:?} had outcome {:?}",
                    probe.category, probe.outcome
                ),
            ));
        }
        if probe.category.requires_kernel_drop_counter() {
            match probe.drop_counter {
                Some(delta) if delta.increased() => {}
                other => {
                    return Err(Refusal::new(
                        "missing_host_drop_counter_delta",
                        format!(
                            "category {:?} lacks positive host drop-counter delta (got {:?}); guest reports cannot substitute",
                            probe.category, other
                        ),
                    ));
                }
            }
        } else {
            let valid_code = probe
                .proxy_refusal_code
                .as_deref()
                .is_some_and(|c| !c.trim().is_empty());
            if !valid_code {
                return Err(Refusal::new(
                    "missing_proxy_refusal_receipt",
                    "PublicNameToPrivateIp requires a host-side egress proxy refusal code",
                ));
            }
        }
        if !seen.insert(probe.category) {
            return Err(Refusal::new(
                "duplicate_deny_category",
                format!("duplicate observation for category {:?}", probe.category),
            ));
        }
    }

    for required in DenyCategory::ALL {
        if !seen.contains(&required) {
            return Err(Refusal::new(
                "missing_deny_category",
                format!("mandatory deny category {required:?} missing from host evidence"),
            ));
        }
    }

    // Explicitly note: `evidence.guest_probe_supplementary` is NOT consulted to grant pass.
    Ok(FenceVerdict {
        isolate_id: spec.isolate_id.clone(),
        tenant_id: spec.tenant_id.clone(),
        window_id: evidence.window_id.clone(),
        verified_at_ms: now_ms,
        categories_verified: seen.len(),
    })
}

/// Proof of completed identity reset recorded before bringing a branched isolate's tap link UP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResetProof {
    pub new_machine_id_sha256: String,
    pub new_agent_id_sha256: String,
    pub parent_machine_id_sha256: String,
    pub parent_agent_id_sha256: String,
    pub new_mac: String,
    pub parent_mac: Option<String>,
}

/// State of a branched isolate moving through concept §9 "Branch quarantine".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuarantineState {
    /// Booted on a deny-all tap whose link is administratively `DOWN`.
    QuarantinedDown,
    /// Identity reset confirmed while still quarantined (`DOWN`).
    IdentityResetDone(IdentityResetProof),
    /// Link brought `UP`, `ProxyOnly` host fence verified, lease admitted.
    LeaseAdmitted(FenceVerdict),
    /// Fence failed or was killed: isolate MUST be stopped and lease failed (terminal).
    TerminatedStopRequired { reason: String },
}

/// Ordering enforcer for concept §9 "Branch quarantine" + "Fail closed":
/// `QuarantinedDown -> IdentityResetDone -> LeaseAdmitted`, with unconditional fail-closed
/// transition to `TerminatedStopRequired` if the fence fails or is killed at any point.
#[derive(Debug, Clone)]
pub struct BranchQuarantineFlow {
    spec: IsolateNetSpec,
    state: QuarantineState,
}

impl BranchQuarantineFlow {
    /// Enter branch quarantine: requires `spec` valid, host `nft_list_json` verified as
    /// `FenceMode::Quarantine` (zero accepts), and host `ip_link_json` verified `LinkState::Down`.
    pub fn enter_quarantine(
        spec: IsolateNetSpec,
        quarantine_nft_json: &str,
        down_link_json: &str,
    ) -> Result<Self, Refusal> {
        spec.validate()?;
        verify_nft_json(&spec, FenceMode::Quarantine, quarantine_nft_json)?;
        verify_link_json(&spec, LinkState::Down, down_link_json)?;
        Ok(Self {
            spec,
            state: QuarantineState::QuarantinedDown,
        })
    }

    pub fn state(&self) -> &QuarantineState {
        &self.state
    }

    /// Record verified identity reset while still quarantined (`DOWN`). Refuses if already
    /// terminated, out of order, digests match parent, or `new_mac` disagrees with `spec.guest_mac`.
    pub fn record_identity_reset(&mut self, proof: IdentityResetProof) -> Result<(), Refusal> {
        match &self.state {
            QuarantineState::QuarantinedDown => {}
            QuarantineState::TerminatedStopRequired { reason } => {
                return Err(Refusal::new(
                    "fence_terminated",
                    format!("cannot reset identity after fence termination: {reason}"),
                ));
            }
            other => {
                return Err(Refusal::new(
                    "invalid_quarantine_transition",
                    format!("expected QuarantinedDown before identity reset, got {other:?}"),
                ));
            }
        }
        if !valid_sha256(&proof.new_machine_id_sha256)
            || !valid_sha256(&proof.new_agent_id_sha256)
            || !valid_sha256(&proof.parent_machine_id_sha256)
            || !valid_sha256(&proof.parent_agent_id_sha256)
            || !valid_local_unicast_mac(&proof.new_mac)
        {
            return Err(Refusal::new(
                "invalid_identity_proof",
                "identity proof digests must be 64-char sha256 hex and MAC must be local unicast",
            ));
        }
        if proof.new_machine_id_sha256 == proof.parent_machine_id_sha256
            || proof.new_agent_id_sha256 == proof.parent_agent_id_sha256
        {
            return Err(Refusal::new(
                "identity_not_rotated",
                "branch machine_id and agent_id digests must differ from parent",
            ));
        }
        if proof.new_mac != self.spec.guest_mac {
            return Err(Refusal::new(
                "identity_mac_mismatch",
                format!(
                    "proof new_mac {:?} != spec guest_mac {:?}",
                    proof.new_mac, self.spec.guest_mac
                ),
            ));
        }
        if proof.parent_mac.as_deref() == Some(proof.new_mac.as_str()) {
            return Err(Refusal::new(
                "mac_not_rotated",
                "branch MAC must differ from parent MAC",
            ));
        }
        self.state = QuarantineState::IdentityResetDone(proof);
        Ok(())
    }

    /// Bring up the fence and admit the lease ONLY AFTER identity reset is recorded AND host-side
    /// `verify_host_fence` passes. If verification fails while transitioning, immediately fail
    /// closed into `TerminatedStopRequired` (concept §9 "Fail closed").
    pub fn verify_and_admit_lease(
        &mut self,
        evidence: &HostFenceEvidence,
        now_ms: i64,
    ) -> Result<FenceVerdict, Refusal> {
        match &self.state {
            QuarantineState::IdentityResetDone(_) => {}
            QuarantineState::QuarantinedDown => {
                return Err(Refusal::new(
                    "identity_reset_required_before_link_up",
                    "cannot verify egress fence or admit lease before identity reset completes",
                ));
            }
            QuarantineState::TerminatedStopRequired { reason } => {
                return Err(Refusal::new(
                    "fence_terminated",
                    format!("isolate must be stopped; fence terminated: {reason}"),
                ));
            }
            QuarantineState::LeaseAdmitted(_) => {
                return Err(Refusal::new(
                    "lease_already_admitted",
                    "lease was already admitted for this branch flow",
                ));
            }
        }

        match verify_host_fence(&self.spec, evidence, now_ms) {
            Ok(verdict) => {
                self.state = QuarantineState::LeaseAdmitted(verdict.clone());
                Ok(verdict)
            }
            Err(err) => {
                self.state = QuarantineState::TerminatedStopRequired {
                    reason: err.to_string(),
                };
                Err(err)
            }
        }
    }

    /// Signal that the fence was killed or lost (concept §8 row A5 & §9 "Fail closed"):
    /// unconditionally transitions to `TerminatedStopRequired`, which cannot be recovered back
    /// to an admitted lease.
    pub fn on_fence_killed(&mut self, reason: impl Into<String>) {
        self.state = QuarantineState::TerminatedStopRequired {
            reason: reason.into(),
        };
    }
}
