//! A2 offline integration tests:
//! 1. S-01 subprocess panic (worker + main thread, `RUST_BACKTRACE=1`) + `reqsign_core::api`
//!    debug-log custody (runs always, no S3 needed).
//! 2. Real loopback SeaweedFS test (`#[ignore]`, run by `gate.sh`):
//!    - Corrupted upstream squashfs/kernel download refused before build or store write
//!    - Atomic generation upload -> publish -> wipe local -> restore from S3 alone -> byte-identical
//!    - Partial generation failure -> nothing published -> exact-ID orphan reconcile (preserves
//!      unlisted in-flight snapshots!)
//!    - Corrupt restore leaves zero partial files at the final path
//!    - Real SeaweedFS tenant-scoped credential isolation: wrong-tenant bucket open/init/DELETE,
//!      wrong-prefix open/init/list/direct-DELETE, plus honest measurement of SeaweedFS same-tenant
//!      Write vs DeleteObject behavior (M2).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

use castellan_image::custody::{custody_active, install_custody};
use castellan_image::interim::InterimCatalog;
use castellan_image::pins::{InputPin, digest_file};
use castellan_image::pipeline::{
    CaptureRequest, Fault, capture_image_generation, reconcile_orphans, restore_image_generation,
};
use castellan_store::{Member, Store, StoreConfig};
use rustic_core::{FileType, Id, ReadBackend, WriteBackend};

type Res<T> = Result<T, Box<dyn std::error::Error>>;

fn env(k: &str) -> Res<String> {
    let key = format!("CASTELLAN_A2_TEST_{k}");
    std::env::var(&key).map_err(|_| format!("missing env {key}").into())
}

fn raw_s3_backend(
    endpoint: &str,
    bucket: &str,
    root: &str,
    access_key_id: &str,
    secret_access_key: &str,
) -> Res<rustic_core::RepositoryBackends> {
    let opts: BTreeMap<String, String> = [
        ("bucket", bucket),
        ("root", root),
        ("endpoint", endpoint),
        ("region", "us-east-1"),
        ("access_key_id", access_key_id),
        ("secret_access_key", secret_access_key),
        ("enable_virtual_host_style", "false"),
        ("disable_config_load", "true"),
        ("disable_ec2_metadata", "true"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    Ok(rustic_backend::BackendOptions::default()
        .repository("opendal:s3")
        .options(opts)
        .to_backends()?)
}

/// S-01 consuming-process proof: spawn the real `custody_probe` binary with `RUST_BACKTRACE=1`
/// and a disposable secret marker, trigger `reqsign_core::api` DEBUG/TRACE logs plus panics on
/// both a worker thread and the main thread carrying the marker, and assert the marker appears
/// nowhere on stdout or stderr.
#[test]
fn s01_subprocess_custody_redacts_panic_and_blocks_reqsign_debug() {
    let bin = env!("CARGO_BIN_EXE_custody_probe");
    let secret = "DISPOSABLE_S01_SECRET_MARKER_9f8e7d6c5b4a";
    let out = Command::new(bin)
        .env("CASTELLAN_PROBE_SECRET", secret)
        .env("RUST_BACKTRACE", "1")
        .output()
        .expect("failed to spawn custody_probe");
    assert!(
        !out.status.success(),
        "custody_probe was expected to panic and exit nonzero"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("custody_probe_ready"),
        "expected info log on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("panic in thread s01-worker"),
        "expected worker thread S-01 panic hook line on stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("panic in thread main"),
        "expected main thread S-01 panic hook line on stderr, got: {stderr}"
    );
    assert!(
        !stdout.contains(secret) && !stderr.contains(secret),
        "S-01 FAILURE: secret marker leaked to child output"
    );
}

fn write_deterministic_file(path: &std::path::Path, size_bytes: usize, seed: u8) -> Res<()> {
    let mut f = File::create(path)?;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut remaining = size_bytes;
    let mut block: u32 = 0;
    while remaining > 0 {
        let n = remaining.min(chunk.len());
        for (i, b) in chunk[..n].iter_mut().enumerate() {
            *b = seed
                .wrapping_add((i as u8).wrapping_mul(31))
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
#[ignore = "needs the loopback multi-tenant SeaweedFS that gate.sh starts"]
fn a2_image_pipeline_and_tenant_isolation() -> Res<()> {
    install_custody(log::LevelFilter::Trace)?;
    assert!(
        custody_active(),
        "S-01 custody must be active even when max_level is Trace"
    );
    log::set_max_level(log::LevelFilter::Warn);

    let endpoint = env("ENDPOINT")?;
    let work = PathBuf::from(env("WORK")?).join("a2");
    std::fs::create_dir_all(&work)?;

    let cfg_a_node = StoreConfig {
        endpoint: endpoint.clone(),
        region: "us-east-1".into(),
        bucket: env("BUCKET_A")?,
        root: "/repo".into(),
        access_key_id: env("NODE_A_KEY")?,
        secret_access_key: env("NODE_A_SECRET")?,
        password: env("PASS_A")?,
    };
    let cfg_a_maint = StoreConfig {
        access_key_id: env("MAINT_A_KEY")?,
        secret_access_key: env("MAINT_A_SECRET")?,
        ..cfg_a_node.clone()
    };
    let cfg_b_node = StoreConfig {
        endpoint: endpoint.clone(),
        region: "us-east-1".into(),
        bucket: env("BUCKET_B")?,
        root: "/repo".into(),
        access_key_id: env("NODE_B_KEY")?,
        secret_access_key: env("NODE_B_SECRET")?,
        password: env("PASS_B")?,
    };

    println!("\n=== A2-0 init tenant-a and tenant-b repositories");
    let store_a_node = Store::init(&cfg_a_node)?;
    let store_a_maint = Store::open(&cfg_a_maint)?;
    let store_b_node = Store::init(&cfg_b_node)?;

    // Prepare synthetic inputs (3 MiB rootfs, 512 KiB kernel, 256 KiB squashfs).
    let build_dir = work.join("build-local");
    std::fs::create_dir_all(&build_dir)?;
    let sq_path = build_dir.join("ubuntu-24.04.squashfs");
    let kernel_path = build_dir.join("vmlinux-6.1.188");
    let rootfs_path = build_dir.join("root.raw");
    write_deterministic_file(&sq_path, 256 * 1024, 0x11)?;
    write_deterministic_file(&kernel_path, 512 * 1024, 0x22)?;
    write_deterministic_file(&rootfs_path, 3 * 1024 * 1024, 0x33)?;

    let sq_good = digest_file(&sq_path)?;
    let kernel_good = digest_file(&kernel_path)?;
    let rootfs_good = digest_file(&rootfs_path)?;

    let sq_pin = InputPin {
        name: "ubuntu-24.04.squashfs",
        size: sq_good.size,
        sha256: &sq_good.sha256,
    };
    let kernel_pin = InputPin {
        name: "vmlinux-6.1.188",
        size: kernel_good.size,
        sha256: &kernel_good.sha256,
    };

    let cat_path = work.join("tenant-a-catalog.json");
    let mut cat = InterimCatalog::new("tenant-a")?;
    cat.save_atomic(&cat_path)?;

    println!("\n=== A2-1 corrupted download refused before build or store write");
    let bad_sq = build_dir.join("bad.squashfs");
    let mut bad_bytes = std::fs::read(&sq_path)?;
    bad_bytes[17] ^= 0x80;
    std::fs::write(&bad_sq, &bad_bytes)?;

    let err = capture_image_generation(
        &store_a_node,
        &mut cat,
        &cat_path,
        &work,
        &CaptureRequest {
            image_name: "ubuntu-24.04-agent",
            generation_id: "gen-bad-sq",
            rootfs_path: &rootfs_path,
            kernel_path: &kernel_path,
            kernel_pin: &kernel_pin,
            squashfs_path: &bad_sq,
            squashfs_pin: &sq_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            operator_confirmation: "op-confirm-1",
            published_by: "pr-human-1",
            secrets_warning_acknowledged: true,
            now_ms: 1_700_000_000_000,
        },
        Fault::None,
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("pin mismatch"),
        "expected pin mismatch error, got: {err}"
    );
    assert!(
        store_a_node.list()?.is_empty(),
        "corrupted squashfs must leave S3 repo empty"
    );
    assert!(cat.images.is_empty() && cat.generations.is_empty());
    println!("ASSERT PASS: corrupted squashfs refused before store write");

    let bad_kernel = build_dir.join("bad.vmlinux");
    let mut bad_kbytes = std::fs::read(&kernel_path)?;
    bad_kbytes[0] ^= 0x01;
    std::fs::write(&bad_kernel, &bad_kbytes)?;
    let err = capture_image_generation(
        &store_a_node,
        &mut cat,
        &cat_path,
        &work,
        &CaptureRequest {
            image_name: "ubuntu-24.04-agent",
            generation_id: "gen-bad-k",
            rootfs_path: &rootfs_path,
            kernel_path: &bad_kernel,
            kernel_pin: &kernel_pin,
            squashfs_path: &sq_path,
            squashfs_pin: &sq_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            operator_confirmation: "op-confirm-1",
            published_by: "pr-human-1",
            secrets_warning_acknowledged: true,
            now_ms: 1_700_000_000_000,
        },
        Fault::None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("pin mismatch"), "{err}");
    assert!(store_a_node.list()?.is_empty());
    println!("ASSERT PASS: corrupted kernel refused before store write");

    println!("\n=== A2-2 capture, publish, wipe local state, restore from S3 alone");
    // N1: load a second handle BEFORE capture so it becomes stale once capture commits.
    let mut stale_cat = InterimCatalog::load(&cat_path)?;
    let published = capture_image_generation(
        &store_a_node,
        &mut cat,
        &cat_path,
        &work,
        &CaptureRequest {
            image_name: "ubuntu-24.04-agent",
            generation_id: "gen-001",
            rootfs_path: &rootfs_path,
            kernel_path: &kernel_path,
            kernel_pin: &kernel_pin,
            squashfs_path: &sq_path,
            squashfs_pin: &sq_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            operator_confirmation: "op-confirm-001",
            published_by: "pr-human-1",
            secrets_warning_acknowledged: true,
            now_ms: 1_700_000_000_001,
        },
        Fault::None,
    )?;
    assert_eq!(published.name, "ubuntu-24.04-agent");
    assert_eq!(published.base_squashfs_sha256, sq_good.sha256);
    assert_eq!(published.kernel_sha256, kernel_good.sha256);
    assert_eq!(store_a_node.list()?.len(), 2);

    // N1: both capture and reconcile MUST refuse a stale catalog handle, leaving the on-disk
    // committed image intact and adding zero snapshots to S3.
    let stale_cap_err = capture_image_generation(
        &store_a_node,
        &mut stale_cat,
        &cat_path,
        &work,
        &CaptureRequest {
            image_name: "ubuntu-24.04-stale",
            generation_id: "gen-stale",
            rootfs_path: &rootfs_path,
            kernel_path: &kernel_path,
            kernel_pin: &kernel_pin,
            squashfs_path: &sq_path,
            squashfs_pin: &sq_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            operator_confirmation: "op-confirm-stale",
            published_by: "pr-human-1",
            secrets_warning_acknowledged: true,
            now_ms: 1_700_000_000_001,
        },
        Fault::None,
    )
    .unwrap_err();
    assert!(
        stale_cap_err.to_string().contains("changed since loaded"),
        "{stale_cap_err}"
    );
    let stale_rec_err = reconcile_orphans(&store_a_maint, &mut stale_cat, &cat_path).unwrap_err();
    assert!(
        stale_rec_err.to_string().contains("changed since loaded"),
        "{stale_rec_err}"
    );
    assert!(
        InterimCatalog::load(&cat_path)?
            .images
            .contains_key("ubuntu-24.04-agent"),
        "stale handle must not overwrite committed image on disk"
    );
    assert_eq!(store_a_node.list()?.len(), 2);
    println!("ASSERT PASS: stale catalog handle refused on capture and reconcile; disk intact");

    // Keep a separate copy of the pinned squashfs outside build_dir for A2-3, then wipe ALL local
    // build files before restoring from S3 + catalog alone.
    let sq_for_a23 = work.join("ubuntu-24.04.squashfs.pin");
    std::fs::copy(&sq_path, &sq_for_a23)?;
    std::fs::remove_dir_all(&build_dir)?;
    assert!(!build_dir.exists());

    let reloaded = InterimCatalog::load(&cat_path)?;
    let restored_dir = work.join("restored-from-s3");
    let restored = restore_image_generation(
        &store_a_node,
        &reloaded,
        "ubuntu-24.04-agent",
        &restored_dir,
    )?;
    let restored_root = digest_file(&restored.rootfs_path)?;
    let restored_kernel = digest_file(&restored.kernel_path)?;
    assert_eq!(restored_root.size, rootfs_good.size);
    assert_eq!(restored_root.sha256, rootfs_good.sha256);
    assert_eq!(restored_kernel.size, kernel_good.size);
    assert_eq!(restored_kernel.sha256, kernel_good.sha256);
    assert!(restored.platform_json_path.is_file());
    println!("ASSERT PASS: wiped local build dir and restored byte-identical image from S3");

    println!(
        "\n=== A2-3 partial failure -> recorded orphans only reconciled (in-flight preserved)"
    );
    // Upload an unlisted snapshot simulating another in-flight job BEFORE reconciling (M1).
    let inflight = store_a_node.backup_stream(
        std::io::Cursor::new(b"in-flight-job-member".to_vec()),
        &Member {
            name: "root.raw",
            host: "img-inflight-root",
            tags: &["inflight=1"],
        },
    )?;

    let err = capture_image_generation(
        &store_a_node,
        &mut cat,
        &cat_path,
        &work,
        &CaptureRequest {
            image_name: "ubuntu-24.04-partial",
            generation_id: "gen-002",
            rootfs_path: &restored.rootfs_path,
            kernel_path: &restored.kernel_path,
            kernel_pin: &kernel_pin,
            squashfs_path: &sq_for_a23,
            squashfs_pin: &sq_pin,
            arch: "x86_64",
            cmdline: "console=ttyS0 reboot=k panic=1",
            operator_confirmation: "op-confirm-002",
            published_by: "pr-human-1",
            secrets_warning_acknowledged: true,
            now_ms: 1_700_000_000_002,
        },
        Fault::FailPlatformUpload,
    )
    .unwrap_err();
    assert!(err.to_string().contains("recorded as orphan"), "{err}");
    assert!(!cat.images.contains_key("ubuntu-24.04-partial"));
    assert!(!cat.generations.contains_key("gen-002"));
    // Both the root snapshot and the failed platform stream's orphan snapshot are recorded.
    assert!(
        !cat.orphans.is_empty(),
        "expected recorded orphans from partial upload"
    );

    let forgotten = reconcile_orphans(&store_a_maint, &mut cat, &cat_path)?;
    assert!(!forgotten.is_empty());
    assert!(cat.orphans.is_empty());
    let live_ids: Vec<_> = store_a_maint.list()?.into_iter().map(|s| s.id).collect();
    assert!(
        live_ids.contains(&inflight.id),
        "M1: reconcile_orphans must NOT delete unlisted in-flight snapshots"
    );
    assert_eq!(
        live_ids.len(),
        3,
        "expected 2 committed image members + 1 preserved in-flight snapshot, got {}",
        live_ids.len()
    );
    // Clean up our scratch in-flight snapshot via maintenance owner and verify published image.
    store_a_maint.forget(&[inflight.id])?;
    assert_eq!(store_a_maint.list()?.len(), 2);
    let restored2 = restore_image_generation(
        &store_a_node,
        &cat,
        "ubuntu-24.04-agent",
        &work.join("restored-after-reconcile"),
    )?;
    assert_eq!(
        digest_file(&restored2.rootfs_path)?.sha256,
        rootfs_good.sha256
    );
    println!(
        "ASSERT PASS: partial failure published nothing; only recorded orphans reconciled; in-flight preserved"
    );

    println!("\n=== A2-4 corrupt/tampered restore leaves no partial file at final path");
    let mut tampered_cat = cat.clone();
    tampered_cat
        .generations
        .get_mut("gen-001")
        .unwrap()
        .root
        .sha256 = "0".repeat(64);
    let bad_dest = work.join("must-not-exist");
    let err = restore_image_generation(
        &store_a_node,
        &tampered_cat,
        "ubuntu-24.04-agent",
        &bad_dest,
    )
    .unwrap_err();
    assert!(err.to_string().contains("digest mismatch"), "{err}");
    assert!(
        !bad_dest.exists(),
        "failed restore must leave zero files at final destination"
    );
    println!("ASSERT PASS: failed restore cleaned up staging and left no partial target");

    println!("\n=== A2-5 multi-tenant S3 credential isolation (real SeaweedFS)");
    // M2 measurement: probe whether SeaweedFS 4.54 `Write:tenant-a` allows same-tenant
    // DeleteObject on a scratch snapshot. Report the observed fact honestly (ADR 0010 §6).
    let scratch_a = store_a_node.backup_stream(
        std::io::Cursor::new(b"same-tenant-delete-probe".to_vec()),
        &Member {
            name: "probe.raw",
            host: "probe-delete",
            tags: &["probe=m2"],
        },
    )?;
    let same_tenant_delete = store_a_node.forget(&[scratch_a.id]);
    println!(
        "MEASURED (M2, SeaweedFS 4.54): node-a Write:tenant-a same-tenant forget => {}",
        if same_tenant_delete.is_ok() {
            "PERMITTED (SeaweedFS bundles DeleteObject under Write; same-tenant delete separation requires R2/IAM split)"
        } else {
            "REFUSED"
        }
    );
    if same_tenant_delete.is_err() {
        store_a_maint.forget(&[scratch_a.id])?;
    }

    // Seed tenant-b with its own member snapshot using node-b.
    let b_snap = store_b_node.backup_stream(
        std::io::Cursor::new(b"tenant-b-private-data".to_vec()),
        &Member {
            name: "root.raw",
            host: "img-b-root",
            tags: &["tenant=b"],
        },
    )?;
    assert_eq!(store_b_node.list()?.len(), 1);

    // Wrong-tenant credential: node-b's S3 credential trying to open tenant-a's bucket MUST fail.
    let wrong_cred_on_a = StoreConfig {
        access_key_id: cfg_b_node.access_key_id.clone(),
        secret_access_key: cfg_b_node.secret_access_key.clone(),
        ..cfg_a_node.clone()
    };
    assert!(
        Store::open(&wrong_cred_on_a).is_err(),
        "tenant-b S3 credential must be refused on tenant-a bucket"
    );
    println!("ASSERT PASS: wrong-tenant S3 credential refused on open");

    // Node-a credential pointed at tenant-b's bucket MUST be refused on open, init, list, and
    // direct S3 DeleteObject against tenant-b's exact snapshot ID (m7).
    let node_a_on_b = StoreConfig {
        access_key_id: cfg_a_node.access_key_id.clone(),
        secret_access_key: cfg_a_node.secret_access_key.clone(),
        ..cfg_b_node.clone()
    };
    assert!(
        Store::open(&node_a_on_b).is_err(),
        "node-a credential must be refused on tenant-b bucket"
    );
    assert!(
        Store::init(&StoreConfig {
            root: "/sneaky".into(),
            ..node_a_on_b
        })
        .is_err(),
        "node-a credential must be refused writing into tenant-b bucket"
    );
    let be_a_on_b = raw_s3_backend(
        &cfg_b_node.endpoint,
        &cfg_b_node.bucket,
        &cfg_b_node.root,
        &cfg_a_node.access_key_id,
        &cfg_a_node.secret_access_key,
    )?;
    let b_raw_id: Id = b_snap.id.to_string().parse()?;
    assert!(
        be_a_on_b
            .repository()
            .remove(FileType::Snapshot, &b_raw_id, false)
            .is_err(),
        "direct S3 DELETE from node-a credential on tenant-b snapshot MUST be refused"
    );
    let b_left = store_b_node.list()?;
    assert_eq!(b_left.len(), 1);
    assert_eq!(b_left[0].id, b_snap.id);
    println!("ASSERT PASS: node-a credential refused open/init/direct-DELETE on tenant-b bucket");

    // Prefix-scoped credential inside a shared bucket: prove SeaweedFS refuses wrong-prefix
    // open, init, direct list, and direct S3 DeleteObject outside the tenant prefix.
    let shared_bucket = env("BUCKET_SHARED")?;
    let cfg_pfx_a = StoreConfig {
        endpoint: endpoint.clone(),
        region: "us-east-1".into(),
        bucket: shared_bucket.clone(),
        root: "/tenant-a".into(),
        access_key_id: env("PFX_A_KEY")?,
        secret_access_key: env("PFX_A_SECRET")?,
        password: env("PASS_A")?,
    };
    let cfg_pfx_b = StoreConfig {
        endpoint: endpoint.clone(),
        region: "us-east-1".into(),
        bucket: shared_bucket,
        root: "/tenant-b".into(),
        access_key_id: env("PFX_B_KEY")?,
        secret_access_key: env("PFX_B_SECRET")?,
        password: env("PASS_B")?,
    };
    let sp_a = Store::init(&cfg_pfx_a)?;
    let sp_b = Store::init(&cfg_pfx_b)?;
    let pfx_b_snap = sp_b.backup_stream(
        std::io::Cursor::new(b"prefix-b-secret-bytes".to_vec()),
        &Member {
            name: "root.raw",
            host: "img-pfx-b",
            tags: &["prefix=b"],
        },
    )?;
    let pfx_a_on_b = StoreConfig {
        access_key_id: cfg_pfx_a.access_key_id.clone(),
        secret_access_key: cfg_pfx_a.secret_access_key.clone(),
        ..cfg_pfx_b.clone()
    };
    assert!(
        Store::open(&pfx_a_on_b).is_err(),
        "prefix-a S3 credential must be refused on /tenant-b prefix"
    );
    assert!(
        Store::init(&StoreConfig {
            root: "/tenant-b/sub".into(),
            ..pfx_a_on_b
        })
        .is_err(),
        "prefix-a S3 credential must be refused writing into /tenant-b prefix"
    );
    let be_pfx_a_on_b = raw_s3_backend(
        &cfg_pfx_b.endpoint,
        &cfg_pfx_b.bucket,
        &cfg_pfx_b.root,
        &cfg_pfx_a.access_key_id,
        &cfg_pfx_a.secret_access_key,
    )?;
    let pfx_b_raw_id: Id = pfx_b_snap.id.to_string().parse()?;
    // Direct S3 GetObject from prefix-a credential on /tenant-b snapshot MUST return Err (HTTP 403).
    assert!(
        be_pfx_a_on_b
            .repository()
            .read_full(FileType::Snapshot, &pfx_b_raw_id)
            .is_err(),
        "direct S3 GET from prefix-a credential on /tenant-b snapshot MUST be refused"
    );
    // Direct S3 ListObjectsV2 returns HTTP 403 from SeaweedFS; note rustic_backend 0.8.0 logs the
    // error and returns Ok(vec![]) rather than Err, so assert either Err or zero visible IDs.
    match be_pfx_a_on_b.repository().list(FileType::Snapshot) {
        Err(_) => {}
        Ok(ids) => assert!(
            ids.is_empty(),
            "prefix-a credential listed {} snapshot(s) in /tenant-b",
            ids.len()
        ),
    }
    assert!(
        be_pfx_a_on_b
            .repository()
            .remove(FileType::Snapshot, &pfx_b_raw_id, false)
            .is_err(),
        "direct S3 DELETE from prefix-a credential on /tenant-b snapshot MUST be refused"
    );
    assert_eq!(sp_a.list()?.len(), 0);
    let pb_left = sp_b.list()?;
    assert_eq!(pb_left.len(), 1);
    assert_eq!(pb_left[0].id, pfx_b_snap.id);
    println!(
        "ASSERT PASS: wrong-prefix S3 credential refused open/init/direct-GET/list/direct-DELETE outside tenant prefix"
    );

    std::fs::remove_dir_all(&work)?;
    Ok(())
}
