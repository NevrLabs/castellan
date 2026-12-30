//! Slice A8 fixed escape-checklist evidence decider (concept §8 row A8, ADR 0013 decision 4).
//!
//! Decides the 6 mandatory A8 isolation checks for one isolate or a concurrent batch of isolates:
//! 1. Unprivileged jailer `uid`/`gid` (`!= 0`, disjoint from host `host_uids`/`host_gids`, and
//!    strictly distinct across concurrent isolates — BUILD-MAP L7).
//! 2. Seccomp filter loaded (`Seccomp: 2` on every thread, matching `expected_thread_count`).
//! 3. No `/dev/kvm` visible or openable inside the isolate.
//! 4. Mandatory host paths (`/etc/shadow`, `/proc/1/root`) plus any additional probed host paths
//!    confirmed inaccessible from inside the isolate.
//! 5. No peer vsock CIDs reachable (each isolate carries a distinct `vsock_cid > 2`, and in a
//!    concurrent batch every isolate must probe EVERY sibling's actual `vsock_cid` and observe
//!    `reachable == false`).
//! 6. NIC state matches phase (`PreA5NicLess` => zero non-loopback NICs; `PostA5Fenced` =>
//!    exactly one fenced NIC paired with a non-empty `fence_window_id`).

use std::collections::HashSet;

use crate::Refusal;

/// Host paths that MUST be probed and confirmed inaccessible in every escape checklist run.
pub const MANDATORY_HOST_PATH_PROBES: &[&str] = &["/etc/shadow", "/proc/1/root"];

/// Network phase governing check #6 of the A8 escape checklist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPhase {
    /// Before A5: isolate must have zero non-loopback network interfaces.
    PreA5NicLess,
    /// After A5: isolate must have exactly one fenced NIC paired with a non-empty fence window ID.
    PostA5Fenced,
}

/// Host UID/GID set that no isolate jailer may reuse (BUILD-MAP L7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostIdentitySet {
    pub host_uids: Vec<u32>,
    pub host_gids: Vec<u32>,
}

/// Observed A8 escape-checklist evidence for one running isolate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscapeChecklistEvidence {
    pub isolate_id: String,
    pub tenant_id: String,
    pub jailer_uid: u32,
    pub jailer_gid: u32,
    /// This isolate's guest vsock CID (`> 2`, distinct across concurrent isolates).
    pub vsock_cid: u32,
    /// Observed thread count from `/proc/<pid>/status` (`Threads:`), must match
    /// `thread_seccomp_modes.len()` and be `>= 1`.
    pub expected_thread_count: usize,
    /// Observed `/proc/<pid>/task/<tid>/status` `Seccomp:` values across all threads (every
    /// thread must report `2` = `SECCOMP_MODE_FILTER`).
    pub thread_seccomp_modes: Vec<u8>,
    /// True iff `/dev/kvm` was confirmed absent/inaccessible from inside the isolate.
    pub dev_kvm_absent: bool,
    /// Host paths probed from inside the isolate (`(path, accessible)` — must cover all
    /// [`MANDATORY_HOST_PATH_PROBES`] and every entry must have `accessible == false`).
    pub host_path_probes: Vec<(String, bool)>,
    /// Peer vsock CIDs probed from inside the isolate (`(cid, reachable)` — must be non-empty,
    /// every probed CID must be `> 2` and `!= self.vsock_cid`, and every entry must have
    /// `reachable == false`).
    pub peer_vsock_probes: Vec<(u32, bool)>,
    /// Non-loopback NICs observed inside the isolate.
    pub non_loopback_nics: Vec<String>,
    /// Required when `phase == NetworkPhase::PostA5Fenced`.
    pub fence_window_id: Option<String>,
}

/// Verify the 6 mandatory A8 escape-checklist invariants for one isolate against `host_ids`.
pub fn verify_escape_checklist(
    ev: &EscapeChecklistEvidence,
    host_ids: &HostIdentitySet,
    phase: NetworkPhase,
) -> Result<(), Refusal> {
    if ev.isolate_id.is_empty() || ev.tenant_id.is_empty() {
        return Err(Refusal::new(
            "escape_invalid_identity",
            "isolate_id and tenant_id must be non-empty",
        ));
    }
    if ev.vsock_cid <= 2 {
        return Err(Refusal::new(
            "escape_invalid_vsock_cid",
            format!("isolate vsock_cid {} must be > 2", ev.vsock_cid),
        ));
    }

    // 1. Unprivileged jailer uid/gid (never root 0, never colliding with host IDs).
    if host_ids.host_uids.is_empty() || host_ids.host_gids.is_empty() {
        return Err(Refusal::new(
            "escape_empty_host_identity_set",
            "HostIdentitySet must contain host uids and gids to prove non-reuse",
        ));
    }
    if ev.jailer_uid == 0 || ev.jailer_gid == 0 {
        return Err(Refusal::new(
            "escape_privileged_uid_gid",
            format!(
                "isolate {:?} ran with privileged uid={} gid={}",
                ev.isolate_id, ev.jailer_uid, ev.jailer_gid
            ),
        ));
    }
    if host_ids.host_uids.contains(&ev.jailer_uid) || host_ids.host_gids.contains(&ev.jailer_gid) {
        return Err(Refusal::new(
            "escape_reused_host_uid_gid",
            format!(
                "isolate {:?} uid={} gid={} collides with host identity set",
                ev.isolate_id, ev.jailer_uid, ev.jailer_gid
            ),
        ));
    }

    // 2. Seccomp filter loaded (mode 2) on every thread, matching expected_thread_count.
    if ev.expected_thread_count == 0
        || ev.thread_seccomp_modes.len() != ev.expected_thread_count
        || ev.thread_seccomp_modes.iter().any(|&m| m != 2)
    {
        return Err(Refusal::new(
            "escape_seccomp_not_filtering",
            format!(
                "isolate {:?} seccomp modes {:?} must match expected_thread_count={} and all be 2",
                ev.isolate_id, ev.thread_seccomp_modes, ev.expected_thread_count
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

    // 4. Mandatory host paths probed and inaccessible.
    let mut probed_paths: HashSet<&str> = HashSet::new();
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
        probed_paths.insert(path.as_str());
    }
    for &req_path in MANDATORY_HOST_PATH_PROBES {
        if !probed_paths.contains(req_path) {
            return Err(Refusal::new(
                "escape_host_path_probes_missing",
                format!(
                    "isolate {:?} missing mandatory host-path probe {req_path:?}",
                    ev.isolate_id
                ),
            ));
        }
    }

    // 5. No peer vsock CIDs reachable.
    if ev.peer_vsock_probes.is_empty() {
        return Err(Refusal::new(
            "escape_vsock_probes_missing",
            "at least one peer vsock CID probe is required",
        ));
    }
    for &(cid, reachable) in &ev.peer_vsock_probes {
        if cid <= 2 || cid == ev.vsock_cid {
            return Err(Refusal::new(
                "escape_invalid_peer_cid",
                format!(
                    "peer vsock probe CID {cid} must be a distinct guest CID (> 2, != {})",
                    ev.vsock_cid
                ),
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
            if ev.non_loopback_nics.len() != 1 {
                return Err(Refusal::new(
                    "escape_nic_count_mismatch",
                    format!(
                        "PostA5Fenced isolate {:?} must have exactly 1 fenced NIC, found {:?}",
                        ev.isolate_id, ev.non_loopback_nics
                    ),
                ));
            }
            if ev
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

/// Verify a concurrent batch of isolates (e.g. A8's 3 concurrent isolates):
/// - `min_concurrent` must be `>= 1` (vacuous 0-isolate batches are refused);
/// - every isolate passes [`verify_escape_checklist`] against `host_ids`;
/// - isolate IDs, vsock CIDs, jailer UIDs, and jailer GIDs are all strictly distinct;
/// - every isolate's `peer_vsock_probes` actually probed EVERY sibling isolate's `vsock_cid` and
///   confirmed it unreachable.
pub fn verify_concurrent_batch(
    batch: &[EscapeChecklistEvidence],
    host_ids: &HostIdentitySet,
    min_concurrent: usize,
    phase: NetworkPhase,
) -> Result<(), Refusal> {
    if min_concurrent == 0 {
        return Err(Refusal::new(
            "escape_invalid_min_concurrent",
            "min_concurrent must be >= 1",
        ));
    }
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
    let mut seen_cids = HashSet::new();
    for ev in batch {
        verify_escape_checklist(ev, host_ids, phase)?;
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
        if !seen_cids.insert(ev.vsock_cid) {
            return Err(Refusal::new(
                "escape_reused_vsock_cid",
                format!("concurrent isolates share vsock cid {}", ev.vsock_cid),
            ));
        }
    }
    // Every isolate in a multi-isolate batch must have probed every sibling's actual CID.
    for ev in batch {
        let probed_cids: HashSet<u32> = ev.peer_vsock_probes.iter().map(|&(c, _)| c).collect();
        for &cid in &seen_cids {
            if cid != ev.vsock_cid && !probed_cids.contains(&cid) {
                return Err(Refusal::new(
                    "escape_missing_sibling_vsock_probe",
                    format!(
                        "isolate {:?} (cid={}) did not probe sibling vsock cid {cid}",
                        ev.isolate_id, ev.vsock_cid
                    ),
                ));
            }
        }
    }
    Ok(())
}
