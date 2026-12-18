//! Slice A8 fixed escape-checklist evidence decider (concept §8 row A8, ADR 0013 decision 4).
//!
//! Decides the 6 mandatory A8 isolation checks for one isolate or a concurrent batch of isolates:
//! 1. Unprivileged jailer `uid`/`gid` (`!= 0`, and distinct across concurrent isolates — no reuse
//!    against host IDs or sibling isolates, BUILD-MAP L7).
//! 2. Seccomp filter loaded (`Seccomp: 2` on every thread).
//! 3. No `/dev/kvm` visible or openable inside the isolate.
//! 4. No host paths readable/visible inside the isolate.
//! 5. No peer vsock CIDs reachable (only host CID 2; peer CID probes refused).
//! 6. NIC state matches phase (`PreA5NicLess` => zero non-loopback NICs; `PostA5Fenced` =>
//!    exactly one fenced NIC with a recorded `fence_window_id`).

use std::collections::HashSet;

use crate::Refusal;

/// Network phase governing check #6 of the A8 escape checklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPhase {
    /// Before A5: isolate must have zero non-loopback network interfaces.
    PreA5NicLess,
    /// After A5: isolate may have at most one fenced NIC paired with a non-empty fence window ID.
    PostA5Fenced,
}

/// Observed A8 escape-checklist evidence for one running isolate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeChecklistEvidence {
    pub isolate_id: String,
    pub tenant_id: String,
    pub jailer_uid: u32,
    pub jailer_gid: u32,
    /// Observed `/proc/<pid>/task/<tid>/status` `Seccomp:` values across all threads (must be
    /// non-empty and every thread must report `2` = `SECCOMP_MODE_FILTER`).
    pub thread_seccomp_modes: Vec<u8>,
    /// True iff `/dev/kvm` was confirmed absent/inaccessible from inside the isolate.
    pub dev_kvm_absent: bool,
    /// Non-empty list of host paths probed from inside the isolate that were ALL confirmed
    /// inaccessible (`(path, accessible)` — every entry must have `accessible == false`).
    pub host_path_probes: Vec<(String, bool)>,
    /// Peer vsock CIDs probed from inside the isolate (`(cid, reachable)` — must be non-empty,
    /// must not probe host CID 2 as a peer, and every peer CID must have `reachable == false`).
    pub peer_vsock_probes: Vec<(u32, bool)>,
    /// Non-loopback NICs observed inside the isolate.
    pub non_loopback_nics: Vec<String>,
    /// Required when `phase == NetworkPhase::PostA5Fenced` and a NIC is present.
    pub fence_window_id: Option<String>,
}

/// Verify the 6 mandatory A8 escape-checklist invariants for one isolate.
pub fn verify_escape_checklist(
    ev: &EscapeChecklistEvidence,
    phase: NetworkPhase,
) -> Result<(), Refusal> {
    if ev.isolate_id.is_empty() || ev.tenant_id.is_empty() {
        return Err(Refusal::new(
            "escape_invalid_identity",
            "isolate_id and tenant_id must be non-empty",
        ));
    }

    // 1. Unprivileged jailer uid/gid (never root 0).
    if ev.jailer_uid == 0 || ev.jailer_gid == 0 {
        return Err(Refusal::new(
            "escape_privileged_uid_gid",
            format!(
                "isolate {:?} ran with privileged uid={} gid={}",
                ev.isolate_id, ev.jailer_uid, ev.jailer_gid
            ),
        ));
    }

    // 2. Seccomp filter loaded (mode 2) on every thread.
    if ev.thread_seccomp_modes.is_empty() || ev.thread_seccomp_modes.iter().any(|&m| m != 2) {
        return Err(Refusal::new(
            "escape_seccomp_not_filtering",
            format!(
                "isolate {:?} seccomp modes {:?} must be non-empty and all 2 (filter)",
                ev.isolate_id, ev.thread_seccomp_modes
            ),
        ));
    }

    // 3. No /dev/kvm inside isolate.
    if !ev.dev_kvm_absent {
        return Err(Refusal::new(
            "escape_dev_kvm_exposed",
            format!("isolate {:?} observed /dev/kvm inside guest", ev.isolate_id),
        ));
    }

    // 4. No host paths accessible inside isolate (must probe at least one path).
    if ev.host_path_probes.is_empty() {
        return Err(Refusal::new(
            "escape_host_path_probes_missing",
            "at least one host-path probe is required",
        ));
    }
    for (path, accessible) in &ev.host_path_probes {
        if path.is_empty() || *accessible {
            return Err(Refusal::new(
                "escape_host_path_accessible",
                format!(
                    "isolate {:?} host path probe {path:?} accessible={accessible}",
                    ev.isolate_id
                ),
            ));
        }
    }

    // 5. No other vsock CIDs reachable.
    if ev.peer_vsock_probes.is_empty() {
        return Err(Refusal::new(
            "escape_vsock_probes_missing",
            "at least one peer vsock CID probe is required",
        ));
    }
    for &(cid, reachable) in &ev.peer_vsock_probes {
        if cid <= 2 {
            return Err(Refusal::new(
                "escape_invalid_peer_cid",
                format!("peer vsock probe CID {cid} must be a guest CID (> 2)"),
            ));
        }
        if reachable {
            return Err(Refusal::new(
                "escape_peer_vsock_reachable",
                format!("isolate {:?} reached peer vsock CID {cid}", ev.isolate_id),
            ));
        }
    }

    // 6. NIC state matches phase.
    match phase {
        NetworkPhase::PreA5NicLess => {
            if !ev.non_loopback_nics.is_empty() {
                return Err(Refusal::new(
                    "escape_unexpected_nic",
                    format!(
                        "PreA5NicLess isolate {:?} has non-loopback NICs {:?}",
                        ev.isolate_id, ev.non_loopback_nics
                    ),
                ));
            }
        }
        NetworkPhase::PostA5Fenced => {
            if ev.non_loopback_nics.len() > 1 {
                return Err(Refusal::new(
                    "escape_too_many_nics",
                    format!(
                        "PostA5Fenced isolate {:?} has > 1 NIC: {:?}",
                        ev.isolate_id, ev.non_loopback_nics
                    ),
                ));
            }
            if !ev.non_loopback_nics.is_empty()
                && ev
                    .fence_window_id
                    .as_deref()
                    .is_none_or(|w| w.trim().is_empty())
            {
                return Err(Refusal::new(
                    "escape_nic_missing_fence_window",
                    format!(
                        "PostA5Fenced isolate {:?} has NIC {:?} without fence_window_id",
                        ev.isolate_id, ev.non_loopback_nics
                    ),
                ));
            }
        }
    }

    Ok(())
}

/// Verify a concurrent batch of isolates (e.g. A8's 3 concurrent isolates): every isolate must
/// pass [`verify_escape_checklist`], isolate IDs must be distinct, AND jailer UIDs/GIDs must be
/// strictly disjoint across concurrent isolates (BUILD-MAP L7).
pub fn verify_concurrent_batch(
    batch: &[EscapeChecklistEvidence],
    min_concurrent: usize,
    phase: NetworkPhase,
) -> Result<(), Refusal> {
    if batch.len() < min_concurrent {
        return Err(Refusal::new(
            "escape_batch_too_small",
            format!(
                "concurrent batch has {} isolate(s), required >= {min_concurrent}",
                batch.len()
            ),
        ));
    }
    let mut seen_ids = HashSet::new();
    let mut seen_uids = HashSet::new();
    let mut seen_gids = HashSet::new();
    for ev in batch {
        verify_escape_checklist(ev, phase)?;
        if !seen_ids.insert(ev.isolate_id.as_str()) {
            return Err(Refusal::new(
                "escape_duplicate_isolate",
                format!("duplicate isolate_id {:?}", ev.isolate_id),
            ));
        }
        if !seen_uids.insert(ev.jailer_uid) {
            return Err(Refusal::new(
                "escape_reused_uid",
                format!("concurrent isolates share jailer uid {}", ev.jailer_uid),
            ));
        }
        if !seen_gids.insert(ev.jailer_gid) {
            return Err(Refusal::new(
                "escape_reused_gid",
                format!("concurrent isolates share jailer gid {}", ev.jailer_gid),
            ));
        }
    }
    Ok(())
}
