use castellan_microvm::escape::{
    EscapeChecklistEvidence, HostIdentitySet, NetworkPhase, verify_concurrent_batch,
    verify_escape_checklist,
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

fn sample_host_ids() -> HostIdentitySet {
    HostIdentitySet {
        host_uids: vec![0, 1000, 1001],
        host_gids: vec![0, 1000, 1001],
    }
}

#[test]
fn memory_admission_admits_3_concurrent_isolates_and_refuses_stale_missing_or_over_capacity() {
    // Policy with PSI ceiling > 10000 bp is refused.
    let mut bad_pol = sample_policy();
    bad_pol.max_psi_some_avg10_bp = 10_001;
    assert_eq!(
        NodeMemoryAdmission::new(bad_pol).unwrap_err().rule,
        "invalid_memory_policy"
    );

    let adm = NodeMemoryAdmission::new(sample_policy()).unwrap();
    let t0 = 1_700_000_000_000;
    let quiet = TelemetrySample {
        captured_at_ms: t0,
        meminfo_text: SAMPLE_MEMINFO_12G,
        psi_memory_text: SAMPLE_PSI_QUIET,
    };

    // Missing / duplicate / signed PSI / stale / future / high-PSI telemetry are refused.
    assert_eq!(
        adm.admit(
            "iso-bad-1",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text: "MemTotal: 16777216 kB\n",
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
            "iso-bad-dup",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text: "MemTotal: 16777216 kB\nMemAvailable: 12582912 kB\nMemAvailable: bad\n",
                psi_memory_text: SAMPLE_PSI_QUIET,
            },
            t0 + 100,
        )
        .unwrap_err()
        .rule,
        "invalid_meminfo"
    );
    // Two valid MemAvailable lines must ALSO be refused as duplicate (MINOR-3).
    assert_eq!(
        adm.admit(
            "iso-bad-dup-valid",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text:
                    "MemTotal: 16777216 kB\nMemAvailable: 12582912 kB\nMemAvailable: 12582912 kB\n",
                psi_memory_text: SAMPLE_PSI_QUIET,
            },
            t0 + 100,
        )
        .unwrap_err()
        .rule,
        "invalid_meminfo"
    );
    for record in ["some", "full"] {
        for field in ["avg10", "avg60", "avg300"] {
            let dup = format!("{record} {field}=99.00");
            let bad = SAMPLE_PSI_QUIET.replace(record, &dup);
            let parsed = castellan_microvm::mem_admit::parse_memory_psi(&bad);
            let err = parsed.expect_err("duplicate PSI average accepted");
            assert_eq!(err.rule, "missing_memory_psi");
        }
    }
    // Duplicate PSI `some` line must be refused (MINOR-4).
    assert_eq!(
        adm.admit(
            "iso-bad-dup-psi",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text: SAMPLE_MEMINFO_12G,
                psi_memory_text: "some avg10=0.50 avg60=0.40 avg300=0.30 total=1000\nsome avg10=0.10 avg60=0.10 avg300=0.10 total=100\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
            },
            t0 + 100,
        )
        .unwrap_err()
        .rule,
        "invalid_memory_psi"
    );
    assert_eq!(
        adm.admit(
            "iso-bad-psi-sign",
            1024 * 1024,
            TelemetrySample {
                captured_at_ms: t0,
                meminfo_text: SAMPLE_MEMINFO_12G,
                psi_memory_text: "some avg10=+0.50 avg60=0.40 avg300=0.30 total=1000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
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

    // Drop one permit: 2 isolates (4 GiB reserved) remain; asking for 3 GiB breaches 6 GiB floor.
    drop(p3);
    assert_eq!(adm.active_count(), 2);
    assert_eq!(
        adm.admit("iso-big", 3 * 1024 * 1024, quiet, t0 + 500)
            .unwrap_err()
            .rule,
        "insufficient_memory_headroom"
    );

    let p4 = adm.admit("iso-4", 1024 * 1024, quiet, t0 + 600).unwrap();
    assert_eq!(adm.active_count(), 3);
    drop(p1);
    drop(p2);
    drop(p4);
    assert_eq!(adm.active_count(), 0);
    assert_eq!(adm.reserved_kib(), 0);
}

fn clean_isolate(
    id: &str,
    tenant: &str,
    uid: u32,
    gid: u32,
    cid: u32,
    peer_cids: &[u32],
) -> EscapeChecklistEvidence {
    EscapeChecklistEvidence {
        isolate_id: id.into(),
        tenant_id: tenant.into(),
        jailer_uid: uid,
        jailer_gid: gid,
        vsock_cid: cid,
        expected_thread_count: 3,
        thread_seccomp_modes: vec![2, 2, 2],
        dev_kvm_absent: true,
        host_path_probes: vec![
            ("/etc/shadow".into(), false),
            ("/proc/1/root".into(), false),
        ],
        peer_vsock_probes: peer_cids.iter().map(|&c| (c, false)).collect(),
        non_loopback_nics: vec![],
        fence_window_id: None,
    }
}

#[test]
fn escape_checklist_verifies_3_concurrent_isolates_and_refuses_every_violation() {
    let host = sample_host_ids();
    let batch = vec![
        clean_isolate("iso-1", "tn-a", 10001, 10001, 101, &[102, 103]),
        clean_isolate("iso-2", "tn-b", 10002, 10002, 102, &[101, 103]),
        clean_isolate("iso-3", "tn-a", 10003, 10003, 103, &[101, 102]),
    ];
    verify_concurrent_batch(&batch, &host, 3, NetworkPhase::PreA5NicLess).unwrap();

    // MINOR-5: empty HostIdentitySet cannot make the host-ID check vacuous.
    assert_eq!(
        verify_concurrent_batch(
            &batch,
            &HostIdentitySet {
                host_uids: vec![],
                host_gids: vec![],
            },
            3,
            NetworkPhase::PreA5NicLess,
        )
        .unwrap_err()
        .rule,
        "escape_empty_host_identity_set"
    );

    // M6: vacuous min_concurrent == 0 refused.
    assert_eq!(
        verify_concurrent_batch(&[], &host, 0, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_invalid_min_concurrent"
    );

    // M6: host UID reuse refused.
    let mut host_uid = batch[0].clone();
    host_uid.jailer_uid = 1000;
    assert_eq!(
        verify_escape_checklist(&host_uid, &host, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_reused_host_uid_gid"
    );

    let mut host_gid = batch[0].clone();
    host_gid.jailer_gid = 1001;
    assert_eq!(
        verify_escape_checklist(&host_gid, &host, NetworkPhase::PreA5NicLess)
            .expect_err("host GID accepted")
            .rule,
        "escape_reused_host_uid_gid"
    );

    // M6: missing sibling CID probe refused.
    let mut missing_sibling = batch.clone();
    missing_sibling[0].peer_vsock_probes = vec![(102, false)]; // omitted 103
    assert_eq!(
        verify_concurrent_batch(&missing_sibling, &host, 3, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_missing_sibling_vsock_probe"
    );

    // M6: missing mandatory host path (/proc/1/root) refused.
    let mut vacuous_path = batch[0].clone();
    vacuous_path.host_path_probes = vec![("/nonexistent".into(), false)];
    assert_eq!(
        verify_escape_checklist(&vacuous_path, &host, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_host_path_probes_missing"
    );

    // M6: seccomp thread count mismatch refused.
    let mut short_seccomp = batch[0].clone();
    short_seccomp.thread_seccomp_modes = vec![2]; // expected_thread_count = 3
    assert_eq!(
        verify_escape_checklist(&short_seccomp, &host, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_seccomp_not_filtering"
    );

    // Reused UID across concurrent isolates refused.
    let mut dup_uid = batch.clone();
    dup_uid[1].jailer_uid = 10001;
    assert_eq!(
        verify_concurrent_batch(&dup_uid, &host, 3, NetworkPhase::PreA5NicLess)
            .unwrap_err()
            .rule,
        "escape_reused_uid"
    );

    // Post-A5 requires EXACTLY 1 NIC with fence_window_id (zero NICs refused).
    assert_eq!(
        verify_escape_checklist(&batch[0], &host, NetworkPhase::PostA5Fenced)
            .unwrap_err()
            .rule,
        "escape_nic_count_mismatch"
    );
    let mut post_a5 = batch[0].clone();
    post_a5.non_loopback_nics = vec!["eth0".into()];
    assert_eq!(
        verify_escape_checklist(&post_a5, &host, NetworkPhase::PostA5Fenced)
            .unwrap_err()
            .rule,
        "escape_nic_missing_fence_window"
    );
    post_a5.fence_window_id = Some("win-a5-01".into());
    verify_escape_checklist(&post_a5, &host, NetworkPhase::PostA5Fenced).unwrap();
}
