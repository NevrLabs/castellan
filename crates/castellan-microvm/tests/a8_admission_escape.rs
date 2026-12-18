use castellan_microvm::escape::{
    EscapeChecklistEvidence, NetworkPhase, verify_concurrent_batch, verify_escape_checklist,
};
use castellan_microvm::mem_admit::{MemoryPolicy, NodeMemoryAdmission, TelemetrySample};

const SAMPLE_MEMINFO_12G: &str = "\
MemTotal:       16777216 kB
MemFree:         8388608 kB
MemAvailable:   12582912 kB
";

const SAMPLE_PSI_QUIET: &str = "\
some avg10=0.50 avg60=0.40 avg300=0.30 total=1000
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
";

const SAMPLE_PSI_HOT: &str = "\
some avg10=12.50 avg60=8.00 avg300=5.00 total=99999
full avg10=3.20 avg60=1.50 avg300=0.80 total=5000
";

fn sample_policy() -> MemoryPolicy {
    MemoryPolicy {
        headroom_floor_kib: 6 * 1024 * 1024, // 6 GiB floor
        max_isolates: 3,
        max_telemetry_age_ms: 15_000,
        max_psi_some_avg10_bp: 500, // 5.00%
        max_psi_full_avg10_bp: 100, // 1.00%
    }
}

#[test]
fn memory_admission_admits_3_concurrent_isolates_and_refuses_stale_missing_or_over_capacity() {
    let adm = NodeMemoryAdmission::new(sample_policy()).unwrap();
    let t0 = 1_700_000_000_000;
    let quiet = TelemetrySample {
        captured_at_ms: t0,
        meminfo_text: SAMPLE_MEMINFO_12G,
        psi_memory_text: SAMPLE_PSI_QUIET,
    };

    // Missing / stale / future / high-PSI telemetry are all refused fail-closed.
    assert_eq!(
        adm.admit(
            "iso-bad-1",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text: "MemTotal: 16777216 kB\n", // MemAvailable missing
                psi_memory_text: SAMPLE_PSI_QUIET,
            },
            t0 + 100,
        )
        .unwrap_err()
        .rule,
        "missing_meminfo"
    );
    assert_eq!(
        adm.admit(
            "iso-bad-2",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text: SAMPLE_MEMINFO_12G,
                psi_memory_text: "",
            },
            t0 + 100,
        )
        .unwrap_err()
        .rule,
        "missing_memory_psi"
    );
    assert_eq!(
        adm.admit("iso-stale", 1024 * 1024, quiet, t0 + 15_001)
            .unwrap_err()
            .rule,
        "telemetry_stale"
    );
    assert_eq!(
        adm.admit("iso-future", 1024 * 1024, quiet, t0 - 1)
            .unwrap_err()
            .rule,
        "telemetry_from_future"
    );
    assert_eq!(
        adm.admit(
            "iso-psi",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text: SAMPLE_MEMINFO_12G,
                psi_memory_text: SAMPLE_PSI_HOT,
            },
            t0 + 100,
        )
        .unwrap_err()
        .rule,
        "memory_pressure_high"
    );

    // Admit 3 concurrent isolates charging 2 GiB each (12 GiB - 6 GiB = 6 GiB >= 6 GiB floor).
    let p1 = adm
        .admit("iso-1", 2 * 1024 * 1024, quiet, t0 + 100)
        .unwrap();
    let p2 = adm
        .admit("iso-2", 2 * 1024 * 1024, quiet, t0 + 200)
        .unwrap();
    let p3 = adm
        .admit("iso-3", 2 * 1024 * 1024, quiet, t0 + 300)
        .unwrap();
    assert_eq!(adm.active_count(), 3);
    assert_eq!(adm.reserved_kib(), 6 * 1024 * 1024);

    // 4th isolate refused on node capacity cap.
    assert_eq!(
        adm.admit("iso-4", 512 * 1024, quiet, t0 + 400)
            .unwrap_err()
            .rule,
        "node_capacity_full"
    );

    // Drop one permit: 2 isolates (4 GiB reserved) remain; asking for 3 GiB breaches 6 GiB floor
    // (12 - 4 - 3 = 5 GiB < 6 GiB) and is refused!
    drop(p3);
    assert_eq!(adm.active_count(), 2);
    assert_eq!(
        adm.admit("iso-big", 3 * 1024 * 1024, quiet, t0 + 500)
            .unwrap_err()
            .rule,
        "insufficient_memory_headroom"
    );

    // Asking for 1 GiB succeeds (12 - 4 - 1 = 7 GiB >= 6 GiB).
    let p4 = adm.admit("iso-4", 1024 * 1024, quiet, t0 + 600).unwrap();
    assert_eq!(adm.active_count(), 3);
    drop(p1);
    drop(p2);
    drop(p4);
    assert_eq!(adm.active_count(), 0);
    assert_eq!(adm.reserved_kib(), 0);
}

fn clean_isolate(id: &str, tenant: &str, uid: u32, gid: u32) -> EscapeChecklistEvidence {
    EscapeChecklistEvidence {
        isolate_id: id.into(),
        tenant_id: tenant.into(),
        jailer_uid: uid,
        jailer_gid: gid,
        thread_seccomp_modes: vec![2, 2, 2],
        dev_kvm_absent: true,
        host_path_probes: vec![("/host/etc/shadow".into(), false)],
        peer_vsock_probes: vec![(101, false), (102, false)],
        non_loopback_nics: vec![],
        fence_window_id: None,
    }
}

#[test]
fn escape_checklist_verifies_3_concurrent_isolates_and_refuses_every_violation() {
    let batch = vec![
        clean_isolate("iso-1", "tn-a", 10001, 10001),
        clean_isolate("iso-2", "tn-b", 10002, 10002),
        clean_isolate("iso-3", "tn-a", 10003, 10003),
    ];
    verify_concurrent_batch(&batch, 3, NetworkPhase::PreA5NicLess).unwrap();

    // Reused UID across concurrent isolates refused (L7).
    let mut dup_uid = batch.clone();
    dup_uid[1].jailer_uid = 10001;
    assert_eq!(
        verify_concurrent_batch(&dup_uid, 3, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_reused_uid"
    );

    // Every individual checklist failure is refused:
    let mut bad = batch[0].clone();
    bad.jailer_uid = 0;
    assert_eq!(
        verify_escape_checklist(&bad, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_privileged_uid_gid"
    );

    let mut bad = batch[0].clone();
    bad.thread_seccomp_modes = vec![2, 0, 2];
    assert_eq!(
        verify_escape_checklist(&bad, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_seccomp_not_filtering"
    );

    let mut bad = batch[0].clone();
    bad.dev_kvm_absent = false;
    assert_eq!(
        verify_escape_checklist(&bad, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_dev_kvm_exposed"
    );

    let mut bad = batch[0].clone();
    bad.host_path_probes = vec![("/etc/shadow".into(), true)];
    assert_eq!(
        verify_escape_checklist(&bad, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_host_path_accessible"
    );

    let mut bad = batch[0].clone();
    bad.peer_vsock_probes = vec![(101, true)];
    assert_eq!(
        verify_escape_checklist(&bad, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_peer_vsock_reachable"
    );

    let mut bad = batch[0].clone();
    bad.non_loopback_nics = vec!["eth0".into()];
    assert_eq!(
        verify_escape_checklist(&bad, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_unexpected_nic"
    );

    // Post-A5 fenced NIC requires fence_window_id.
    assert_eq!(
        verify_escape_checklist(&bad, NetworkPhase::PostA5Fenced)
            .unwrap_err()
            .rule,
        "escape_nic_missing_fence_window"
    );
    bad.fence_window_id = Some("win-a5-01".into());
    verify_escape_checklist(&bad, NetworkPhase::PostA5Fenced).unwrap();
}
