//! A3 offline integration test against real loopback SeaweedFS 4.54 (`gate.sh`):
//! - Base image publish -> stopped isolate workspace modification -> atomic snapshot (`stopped`)
//! - Destroy local isolate files -> branch from snapshot -> assert rootfs byte-identical BEFORE
//!   boot + kernel byte-identical + fresh regenerated branch identity (`machine_id`, `agent_id`,
//!   distinct MAC, `nic_enabled = false`)
//! - Second branch from same snapshot gets a second distinct identity
//! - Partial snapshot upload failure (`Fault::FailPlatformUpload`) -> nothing published, local
//!   rootfs untouched, uploaded orphans reconciled by exact ID without touching committed snapshots
//! - Corrupt/tampered restore during branch leaves zero partial files at final destination.

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;

use castellan_image::custody::{custody_active, install_custody};
use castellan_image::interim::InterimCatalog;
use castellan_image::pins::{InputPin, digest_file};
use castellan_image::pipeline::{
    BranchRequest, CaptureRequest, Fault, IsolatePowerState, SnapshotCaptureRequest,
    branch_from_snapshot, capture_image_generation, capture_isolate_snapshot, reconcile_orphans,
};
use castellan_store::{Store, StoreConfig};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn env(k: &str) -> Res<String> {
    let key = format!("CASTELLAN_A2_TEST_{k}");
    std::env::var(&key).map_err(|_| format!("missing env {key}").into())
}

fn write_pattern(path: &std::path::Path, size_bytes: usize, seed: u8) -> Res<()> {
    let mut f = File::create(path)?;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut remaining = size_bytes;
    let mut block: u32 = 0;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        for (i, b) in chunk[..n].iter_mut().enumerate() {
            *b = seed
                .wrapping_add((i as u8).wrapping_mul(29))
                .wrapping_add((block & 0xff) as u8);
        }
        f.write_all(&chunk[..n])?;
        remaining -= n;
        block = block.wrapping_add(1);
    }
    f.sync_all()?;
    Ok(())
}

#[test]
#[ignore = "needs the loopback SeaweedFS that gate.sh starts"]
fn a3_stopped_snapshot_branch_identity_and_orphan_reconcile() -> Res<()> {
    install_custody(log::LevelFilter::Trace)?;
    assert!(custody_active());
    log::set_max_level(log::LevelFilter::Warn);

    let endpoint = env("ENDPOINT")?;
    let work = PathBuf::from(env("WORK")?).join("a3");
    std::fs::create_dir_all(&work)?;

    let cfg_node = StoreConfig {
        endpoint,
        region: "us-east-1".into(),
        bucket: env("BUCKET_A")?,
        root: "/repo-a3".into(),
        access_key_id: env("NODE_A_KEY")?,
        secret_access_key: env("NODE_A_SECRET")?,
        password: env("PASS_A")?,
    };
    let cfg_maint = StoreConfig {
        access_key_id: env("MAINT_A_KEY")?,
        secret_access_key: env("MAINT_A_SECRET")?,
        ..cfg_node.clone()
    };

    let store_node = Store::init(&cfg_node)?;
    let store_maint = Store::open(&cfg_maint)?;

    let build_dir = work.join("build");
    std::fs::create_dir_all(&build_dir)?;
    let sq_path = build_dir.join("ubuntu-24.04.squashfs");
    let kernel_path = build_dir.join("vmlinux-6.1.188");
    let base_root = build_dir.join("base-root.raw");
    write_pattern(&sq_path, 128 * 1024, 0x10)?;
    write_pattern(&kernel_path, 256 * 1024, 0x20)?;
    write_pattern(&base_root, 2 * 1024 * 1024, 0x30)?;

    let sq_d = digest_file(&sq_path)?;
    let kernel_d = digest_file(&kernel_path)?;
    let sq_pin = InputPin {
        name: "ubuntu-24.04.squashfs",
        size: sq_d.size,
        sha256: &sq_d.sha256,
    };
    let kernel_pin = InputPin {
        name: "vmlinux-6.1.188",
        size: kernel_d.size,
        sha256: &kernel_d.sha256,
    };

    let cat_path = work.join("a3-catalog.json");
    let mut cat = InterimCatalog::new("tenant-a")?;
    cat.save_atomic(&cat_path)?;

    capture_image_generation(
        &store_node,
        &mut cat,
        &cat_path,
        &work,
        &CaptureRequest {
            image_name: "ubuntu-24.04-agent",
            generation_id: "gen-img-1",
            rootfs_path: &base_root,
            kernel_path: &kernel_path,
            kernel_pin: &kernel_pin,
            squashfs_path: &sq_path,
            squashfs_pin: &sq_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            operator_confirmation: "op-a3-base",
            published_by: "pr-human-1",
            secrets_warning_acknowledged: true,
            now_ms: 1_700_000_000_000,
        },
        Fault::None,
    )?;

    println!("\n=== A3-1 capture stopped isolate snapshot, destroy local state, branch");
    let iso_dir = work.join("isolate-1-local");
    std::fs::create_dir_all(&iso_dir)?;
    let iso_root = iso_dir.join("root.raw");
    // Simulate workspace changes on the stopped isolate's rootfs.
    write_pattern(&iso_root, 2 * 1024 * 1024, 0x77)?;
    let iso_root_digest = digest_file(&iso_root)?;
    let parent_mac = "02:11:22:33:44:55";

    let snap = capture_isolate_snapshot(
        &store_node,
        &mut cat,
        &cat_path,
        &work,
        &SnapshotCaptureRequest {
            snapshot_id: "sn-a3-1",
            isolate_id: "iso-a3-1",
            snapshot_name: "before-refactor",
            generation_id: "gen-snap-1",
            parent_image_name: "ubuntu-24.04-agent",
            power_state: IsolatePowerState::Stopped,
            rootfs_path: &iso_root,
            kernel_path: &kernel_path,
            kernel_pin: &kernel_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            mac: Some(parent_mac),
            created_by: "pr-human-1",
            now_ms: 1_700_000_000_100,
        },
        Fault::None,
    )?;
    assert_eq!(snap.consistency, "stopped");
    assert_eq!(store_node.list()?.len(), 4);

    // Destroy ALL local isolate state before branching from S3 alone.
    std::fs::remove_dir_all(&iso_dir)?;
    assert!(!iso_dir.exists());

    let br1_dir = work.join("branch-1");
    let br1 = branch_from_snapshot(
        &store_node,
        &mut cat,
        &cat_path,
        &BranchRequest {
            branch_id: "br-a3-1",
            source_snapshot_id: "sn-a3-1",
            new_isolate_id: "iso-a3-br1",
            now_ms: 1_700_000_000_200,
        },
        &br1_dir,
    )?;
    // Pre-boot byte-equality check for rootfs + kernel.
    let br1_root = digest_file(&br1.rootfs_path)?;
    let br1_kernel = digest_file(&br1.kernel_path)?;
    assert_eq!(br1_root.size, iso_root_digest.size);
    assert_eq!(br1_root.sha256, iso_root_digest.sha256);
    assert_eq!(br1_kernel.sha256, kernel_d.sha256);
    // Branch identity is regenerated and distinct from parent MAC; NIC disabled before A5.
    assert_ne!(br1.identity.mac, parent_mac);
    assert_eq!(br1.meta.mac.as_deref(), Some(br1.identity.mac.as_str()));
    assert!(!br1.identity.nic_enabled);
    assert_eq!(br1.identity.machine_id.len(), 32);
    assert_eq!(br1.identity.agent_id.len(), 64);
    assert!(br1.identity_json_path.is_file());

    // A second branch from the same snapshot gets a second distinct identity.
    let br2_dir = work.join("branch-2");
    let br2 = branch_from_snapshot(
        &store_node,
        &mut cat,
        &cat_path,
        &BranchRequest {
            branch_id: "br-a3-2",
            source_snapshot_id: "sn-a3-1",
            new_isolate_id: "iso-a3-br2",
            now_ms: 1_700_000_000_300,
        },
        &br2_dir,
    )?;
    assert_ne!(br1.identity.machine_id, br2.identity.machine_id);
    assert_ne!(br1.identity.agent_id, br2.identity.agent_id);
    assert_ne!(br1.identity.mac, br2.identity.mac);
    println!(
        "ASSERT PASS: stopped snapshot restored byte-identical before boot; branches received distinct fresh identities"
    );

    println!(
        "\n=== A3-2 partial snapshot upload -> nothing published, local kept, orphan reconciled"
    );
    let err = capture_isolate_snapshot(
        &store_node,
        &mut cat,
        &cat_path,
        &work,
        &SnapshotCaptureRequest {
            snapshot_id: "sn-a3-partial",
            isolate_id: "iso-a3-br1",
            snapshot_name: "interrupted",
            generation_id: "gen-snap-partial",
            parent_image_name: "ubuntu-24.04-agent",
            power_state: IsolatePowerState::Stopped,
            rootfs_path: &br1.rootfs_path,
            kernel_path: &br1.kernel_path,
            kernel_pin: &kernel_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            mac: Some(&br1.identity.mac),
            created_by: "pr-human-1",
            now_ms: 1_700_000_000_400,
        },
        Fault::FailPlatformUpload,
    )
    .unwrap_err();
    assert!(err.to_string().contains("recorded as orphan"), "{err}");
    assert!(!cat.snapshots.contains_key("sn-a3-partial"));
    assert!(!cat.generations.contains_key("gen-snap-partial"));
    // Local rootfs is untouched.
    assert_eq!(
        digest_file(&br1.rootfs_path)?.sha256,
        iso_root_digest.sha256
    );
    assert!(!cat.orphans.is_empty());

    let forgotten = reconcile_orphans(&store_maint, &mut cat, &cat_path)?;
    assert!(!forgotten.is_empty());
    assert!(cat.orphans.is_empty());
    assert_eq!(store_maint.list()?.len(), 4);
    println!(
        "ASSERT PASS: partial snapshot upload left local intact and reconciled orphans cleanly"
    );

    println!("\n=== A3-3 corrupt/tampered branch restore leaves zero partial files at final path");
    let mut bad_cat = cat.clone();
    bad_cat
        .generations
        .get_mut("gen-snap-1")
        .unwrap()
        .root
        .sha256 = "0".repeat(64);
    let bad_cat_path = work.join("a3-bad-catalog.json");
    bad_cat.save_atomic(&bad_cat_path)?;
    let bad_dest = work.join("branch-must-not-exist");
    let err = branch_from_snapshot(
        &store_node,
        &mut bad_cat,
        &bad_cat_path,
        &BranchRequest {
            branch_id: "br-a3-bad",
            source_snapshot_id: "sn-a3-1",
            new_isolate_id: "iso-a3-bad",
            now_ms: 1_700_000_000_500,
        },
        &bad_dest,
    )
    .unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "{err}");
    assert!(!bad_dest.exists());
    assert!(!bad_cat.branches.contains_key("br-a3-bad"));
    // Verify no `.branch-stage-*` or `.restore-stage-*` staging directories leaked in `work`.
    for entry in std::fs::read_dir(&work)? {
        let name = entry?.file_name();
        let s = name.to_string_lossy();
        assert!(
            !s.starts_with(".branch-stage-") && !s.starts_with(".restore-stage-"),
            "leaked staging directory: {s}"
        );
    }
    println!("ASSERT PASS: failed branch restore left zero partial files or staging directories");

    println!("\n=== A3-4 CrashFallback snapshot records consistency='crash'");
    let crash_snap = capture_isolate_snapshot(
        &store_node,
        &mut cat,
        &cat_path,
        &work,
        &SnapshotCaptureRequest {
            snapshot_id: "sn-a3-crash",
            isolate_id: "iso-a3-br1",
            snapshot_name: "crash-fallback",
            generation_id: "gen-snap-crash",
            parent_image_name: "ubuntu-24.04-agent",
            power_state: IsolatePowerState::CrashFallback,
            rootfs_path: &br1.rootfs_path,
            kernel_path: &br1.kernel_path,
            kernel_pin: &kernel_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            mac: Some(&br1.identity.mac),
            created_by: "pr-human-1",
            now_ms: 1_700_000_000_600,
        },
        Fault::None,
    )?;
    assert_eq!(crash_snap.consistency, "crash");
    assert_eq!(cat.generations["gen-snap-crash"].consistency, "crash");
    println!("ASSERT PASS: CrashFallback recorded consistency='crash'");

    std::fs::remove_dir_all(&work)?;
    Ok(())
}
