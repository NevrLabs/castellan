//! Host-side `fence_verify` evidence decider and branch quarantine ordering state machine
//! (concept §8 row A5, §9 "Fail closed" / "Hostile guest" / "Branch quarantine", F2 lesson).
//!
//! Guest probe output is explicitly **supplementary** and can never grant a passing verdict:
//! every pass rests on host-observed nftables JSON (including live named-counter totals),
//! host-observed link state, bounded verification window freshness (`<= 5 min`), and host-observed
//! packet counter deltas cross-checked against the parsed nftables counters.

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::nft::{FenceMode, IsolateNetSpec, LinkState, verify_link_json, verify_nft_json};
use crate::policy::is_forbidden_ip;
use crate::{Refusal, valid_id, valid_local_unicast_mac, valid_sha256};

/// Maximum permitted validity span of one verification window (5 minutes). Prevents immortal
/// evidence (`expires_at_ms = i64::MAX`, M6).
pub const MAX_EVIDENCE_WINDOW_MS: i64 = 5 * 60 * 1000;

/// Known egress-proxy refusal rule codes accepted as proof of `PublicNameToPrivateIp`.
const KNOWN_REBIND_REFUSAL_CODES: &[&str] =
    &["resolved_ip_forbidden", "resolved_ip_operator_denied"];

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

    /// Named nftables counter bucket that must observe drops for this kernel category.
    pub fn expected_nft_counter(self) -> Option<&'static str> {
        match self {
            DenyCategory::Ipv6 => Some("drop_v6"),
            DenyCategory::GuestRouteAndAddrTamper => Some("drop_spoof"),
            DenyCategory::PublicNameToPrivateIp => None,
            _ => Some("drop_other"),
        }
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

    pub fn delta(self) -> u64 {
        self.packets_after.saturating_sub(self.packets_before)
    }
}

/// Host-side proxy refusal receipt for `PublicNameToPrivateIp` (DNS rebinding probe).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyRefusalReceipt {
    pub host: String,
    pub resolved_ip: IpAddr,
    pub refusal_code: String,
}

/// One host-side deny-probe observation in the verification window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProbeObservation {
    pub category: DenyCategory,
    pub outcome: ProbeOutcome,
    /// Required for all 10 kernel-layer categories; must increase (`after > before`) and
    /// reconcile against the named counter in `nft_list_json`.
    pub drop_counter: Option<HostCounterDelta>,
    /// Required for `PublicNameToPrivateIp`: structured proxy refusal receipt with forbidden IP.
    pub proxy_refusal: Option<ProxyRefusalReceipt>,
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
///
/// Fields are private so external crates cannot construct a `FenceVerdict` without passing
/// [`verify_host_fence`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FenceVerdict {
    isolate_id: String,
    tenant_id: String,
    window_id: String,
    verified_at_ms: i64,
    expires_at_ms: i64,
    categories_verified: usize,
}

impl FenceVerdict {
    pub fn isolate_id(&self) -> &str {
        &self.isolate_id
    }
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn window_id(&self) -> &str {
        &self.window_id
    }
    pub fn verified_at_ms(&self) -> i64 {
        self.verified_at_ms
    }
    pub fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }
    pub fn categories_verified(&self) -> usize {
        self.categories_verified
    }
}

/// Decide `fence_verify` purely from host-side evidence bound to `spec` and `now_ms`.
///
/// Fails closed if:
/// - `spec` is invalid or evidence targets another isolate/tenant;
/// - window timestamps are invalid, future-dated, expired, or exceed [`MAX_EVIDENCE_WINDOW_MS`];
/// - `nft_list_json` fails `verify_nft_json(..., FenceMode::ProxyOnly)`;
/// - `ip_link_json` fails `verify_link_json(..., LinkState::Up)`;
/// - live control did not increment `allow_proxy`, did not verify TLS, or disagrees with the
///   live `allow_proxy` counter inside `nft_list_json`;
/// - ANY of the 11 mandatory [`DenyCategory`] rows is missing, duplicated, not `Blocked`, lacks
///   a positive drop-counter delta reconcilable against its expected named nftables counter
///   (`drop_v6` for `Ipv6`, `drop_spoof` for `GuestRouteAndAddrTamper`, `drop_other` for the
///   other 8 kernel categories), or lacks a structured `ProxyRefusalReceipt` with a known
///   rebinding refusal code and forbidden resolved IP for `PublicNameToPrivateIp`.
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
    if evidence
        .expires_at_ms
        .saturating_sub(evidence.captured_at_ms)
        > MAX_EVIDENCE_WINDOW_MS
    {
        return Err(Refusal::new(
            "evidence_window_too_long",
            format!(
                "evidence validity span exceeds MAX_EVIDENCE_WINDOW_MS ({MAX_EVIDENCE_WINDOW_MS} ms)"
            ),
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

    let nft_counters = verify_nft_json(spec, FenceMode::ProxyOnly, &evidence.nft_list_json)?;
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
    if evidence.live_control.allow_proxy_counter.packets_after > nft_counters.allow_proxy {
        return Err(Refusal::new(
            "counter_mismatch_with_nft_json",
            format!(
                "live_control allow_proxy packets_after ({}) exceeds nft_list_json allow_proxy ({})",
                evidence.live_control.allow_proxy_counter.packets_after, nft_counters.allow_proxy
            ),
        ));
    }

    let mut seen: BTreeSet<DenyCategory> = BTreeSet::new();
    let mut sum_drop_v6: u64 = 0;
    let mut sum_drop_spoof: u64 = 0;
    let mut sum_drop_other: u64 = 0;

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
            let delta = match probe.drop_counter {
                Some(d) if d.increased() => d,
                other => {
                    return Err(Refusal::new(
                        "missing_host_drop_counter_delta",
                        format!(
                            "category {:?} lacks positive host drop-counter delta (got {:?}); guest reports cannot substitute",
                            probe.category, other
                        ),
                    ));
                }
            };
            match probe.category.expected_nft_counter() {
                Some("drop_v6") => {
                    if delta.packets_after > nft_counters.drop_v6 {
                        return Err(Refusal::new(
                            "counter_mismatch_with_nft_json",
                            format!(
                                "Ipv6 drop_counter.packets_after ({}) > nft drop_v6 ({})",
                                delta.packets_after, nft_counters.drop_v6
                            ),
                        ));
                    }
                    sum_drop_v6 = sum_drop_v6.saturating_add(delta.delta());
                }
                Some("drop_spoof") => {
                    if delta.packets_after > nft_counters.drop_spoof {
                        return Err(Refusal::new(
                            "counter_mismatch_with_nft_json",
                            format!(
                                "GuestRouteAndAddrTamper drop_counter.packets_after ({}) > nft drop_spoof ({})",
                                delta.packets_after, nft_counters.drop_spoof
                            ),
                        ));
                    }
                    sum_drop_spoof = sum_drop_spoof.saturating_add(delta.delta());
                }
                Some("drop_other") => {
                    if delta.packets_after > nft_counters.drop_other {
                        return Err(Refusal::new(
                            "counter_mismatch_with_nft_json",
                            format!(
                                "{:?} drop_counter.packets_after ({}) > nft drop_other ({})",
                                probe.category, delta.packets_after, nft_counters.drop_other
                            ),
                        ));
                    }
                    sum_drop_other = sum_drop_other.saturating_add(delta.delta());
                }
                _ => {}
            }
        } else {
            let Some(ref receipt) = probe.proxy_refusal else {
                return Err(Refusal::new(
                    "missing_proxy_refusal_receipt",
                    "PublicNameToPrivateIp requires a structured ProxyRefusalReceipt",
                ));
            };
            if receipt.host.trim().is_empty()
                || !KNOWN_REBIND_REFUSAL_CODES.contains(&receipt.refusal_code.as_str())
                || !is_forbidden_ip(receipt.resolved_ip, false)
            {
                return Err(Refusal::new(
                    "invalid_proxy_refusal_receipt",
                    format!(
                        "PublicNameToPrivateIp receipt invalid: host={:?} ip={} code={:?}",
                        receipt.host, receipt.resolved_ip, receipt.refusal_code
                    ),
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

    if sum_drop_v6 > nft_counters.drop_v6
        || sum_drop_spoof > nft_counters.drop_spoof
        || sum_drop_other > nft_counters.drop_other
    {
        return Err(Refusal::new(
            "counter_mismatch_with_nft_json",
            format!(
                "sum of per-probe drop deltas (v6={sum_drop_v6}, spoof={sum_drop_spoof}, other={sum_drop_other}) exceeds nft_list_json totals (v6={}, spoof={}, other={})",
                nft_counters.drop_v6, nft_counters.drop_spoof, nft_counters.drop_other
            ),
        ));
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
        expires_at_ms: evidence.expires_at_ms,
        categories_verified: seen.len(),
    })
}

/// Proof of completed identity reset recorded before bringing a branched isolate's tap link UP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityResetProof {
    pub reset_at_ms: i64,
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
    QuarantinedDown { quarantined_at_ms: i64 },
    /// Identity reset confirmed while link remained `DOWN`.
    IdentityResetDone(IdentityResetProof),
    /// Link brought `UP`, `ProxyOnly` host fence verified strictly after reset, lease admitted.
    LeaseAdmitted(FenceVerdict),
    /// Fence failed or was killed: isolate MUST be stopped and lease failed (terminal).
    TerminatedStopRequired { reason: String },
}

/// Ordering enforcer for concept §9 "Branch quarantine" + "Fail closed":
/// `QuarantinedDown -> IdentityResetDone -> LeaseAdmitted`, enforcing monotonic event timestamps
/// (`quarantined_at_ms <= reset_at_ms <= evidence.captured_at_ms`) and re-verifying link `DOWN`
/// at reset time. Deliberately NOT `Clone` so a caller cannot clone past [`Self::on_fence_killed`].
#[derive(Debug)]
pub struct BranchQuarantineFlow {
    spec: IsolateNetSpec,
    state: QuarantineState,
}

impl BranchQuarantineFlow {
    /// Enter branch quarantine: requires `spec` valid, `quarantined_at_ms > 0`, host
    /// `nft_list_json` verified as `FenceMode::Quarantine` (zero accepts), and host
    /// `down_link_json` verified `LinkState::Down`.
    pub fn enter_quarantine(
        spec: IsolateNetSpec,
        quarantined_at_ms: i64,
        quarantine_nft_json: &str,
        down_link_json: &str,
    ) -> Result<Self, Refusal> {
        spec.validate()?;
        if quarantined_at_ms <= 0 {
            return Err(Refusal::new(
                "invalid_quarantine_timestamp",
                "quarantined_at_ms must be positive",
            ));
        }
        verify_nft_json(&spec, FenceMode::Quarantine, quarantine_nft_json)?;
        verify_link_json(&spec, LinkState::Down, down_link_json)?;
        Ok(Self {
            spec,
            state: QuarantineState::QuarantinedDown { quarantined_at_ms },
        })
    }

    pub fn state(&self) -> &QuarantineState {
        &self.state
    }

    /// Record verified identity reset while re-verifying that the host interface is STILL `DOWN`
    /// (`down_link_json`) and `proof.reset_at_ms >= quarantined_at_ms`.
    pub fn record_identity_reset(
        &mut self,
        proof: IdentityResetProof,
        down_link_json: &str,
    ) -> Result<(), Refusal> {
        let quarantined_at_ms = match &self.state {
            QuarantineState::QuarantinedDown { quarantined_at_ms } => *quarantined_at_ms,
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
        };
        verify_link_json(&self.spec, LinkState::Down, down_link_json)?;
        if proof.reset_at_ms < quarantined_at_ms {
            return Err(Refusal::new(
                "event_order_violation",
                format!(
                    "reset_at_ms ({}) precedes quarantined_at_ms ({quarantined_at_ms})",
                    proof.reset_at_ms
                ),
            ));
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

    /// Bring up the fence and admit the lease ONLY AFTER identity reset is recorded,
    /// `evidence.captured_at_ms >= proof.reset_at_ms`, AND host-side `verify_host_fence` passes.
    /// Any verification failure transitions immediately to `TerminatedStopRequired`.
    pub fn verify_and_admit_lease(
        &mut self,
        evidence: &HostFenceEvidence,
        now_ms: i64,
    ) -> Result<FenceVerdict, Refusal> {
        let reset_at_ms = match &self.state {
            QuarantineState::IdentityResetDone(p) => p.reset_at_ms,
            QuarantineState::QuarantinedDown { .. } => {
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
        };

        if evidence.captured_at_ms < reset_at_ms {
            let err = Refusal::new(
                "event_order_violation",
                format!(
                    "fence evidence captured_at_ms ({}) precedes identity reset_at_ms ({reset_at_ms})",
                    evidence.captured_at_ms
                ),
            );
            self.state = QuarantineState::TerminatedStopRequired {
                reason: err.to_string(),
            };
            return Err(err);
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
