//! Atomic image generation upload, exact-ID orphan reconciliation, and staged restore over
//! [`castellan_store::Store`] (concept §5.1, §5.5, §8 A2/A3; ADR 0010 decision 5).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use castellan_store::{Member, SnapshotId, Store};
use sha2::{Digest, Sha256};

use crate::bundle::{PlatformMeta, pack_platform_bundle, unpack_platform_bundle};
use crate::interim::{
    BranchRecord, CatalogLock, GenerationRecord, ImageRecord, InterimCatalog, SnapshotRecord,
    StoredMember, rand_hex, valid_local_unicast_mac,
};
use crate::pins::{InputPin, digest_file, verify_pin};
use crate::{Error, Result, hex_encode, valid_name, valid_sha256};

/// Backend-observed power state of an isolate at snapshot time (concept §5.4).
/// The guest can never supply or raise this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolatePowerState {
    /// Confirmed stopped by the backend before capture (`consistency = "stopped"`).
    Stopped,
    /// Fallback capture without quiesce (`consistency = "crash"`).
    CrashFallback,
}

impl IsolatePowerState {
    pub fn consistency(self) -> &'static str {
        match self {
            IsolatePowerState::Stopped => "stopped",
            IsolatePowerState::CrashFallback => "crash",
        }
    }
}

/// Inputs to capture an atomic snapshot generation (`root.raw` + `platform.bin`) of a stopped
/// isolate into a tenant repository and the interim catalog (slice A3).
pub struct SnapshotCaptureRequest<'a> {
    pub snapshot_id: &'a str,
    pub isolate_id: &'a str,
    pub snapshot_name: &'a str,
    pub generation_id: &'a str,
    pub parent_image_name: &'a str,
    pub power_state: IsolatePowerState,
    pub rootfs_path: &'a Path,
    pub kernel_path: &'a Path,
    pub kernel_pin: &'a InputPin<'a>,
    pub arch: &'a str,
    pub cmdline: &'a str,
    pub mac: Option<&'a str>,
    pub created_by: &'a str,
    pub now_ms: i64,
}

/// Fresh identity generated for a branched isolate before any lease or network attachment
/// (concept §3, §8 row A3, §9 "Branch quarantine").
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchIdentity {
    pub isolate_id: String,
    pub machine_id: String,
    pub agent_id: String,
    pub mac: String,
    /// Always false before A5; branches boot with no NIC until the egress fence slice.
    pub nic_enabled: bool,
}

/// Inputs to branch a new isolate from a committed snapshot in the interim catalog.
pub struct BranchRequest<'a> {
    pub branch_id: &'a str,
    pub source_snapshot_id: &'a str,
    pub new_isolate_id: &'a str,
    pub now_ms: i64,
}

/// Verified branch artefacts placed at `dest` after pre-boot digest verification and fresh
/// identity generation.
#[derive(Debug, Clone)]
pub struct BranchedIsolate {
    pub record: BranchRecord,
    pub identity: BranchIdentity,
    pub rootfs_path: PathBuf,
    pub kernel_path: PathBuf,
    pub platform_json_path: PathBuf,
    pub identity_json_path: PathBuf,
    pub meta: PlatformMeta,
}

/// Inputs to publish an image generation into a tenant repository and local interim catalog.
/// Upstream squashfs and kernel pins are REQUIRED; provenance digests in the catalog are always
/// derived from the verified pinned inputs, never taken on faith from the caller (M4).
pub struct CaptureRequest<'a> {
    pub image_name: &'a str,
    pub generation_id: &'a str,
    pub rootfs_path: &'a Path,
    pub kernel_path: &'a Path,
    pub kernel_pin: &'a InputPin<'a>,
    pub squashfs_path: &'a Path,
    pub squashfs_pin: &'a InputPin<'a>,
    pub arch: &'a str,
    pub cmdline: &'a str,
    pub operator_confirmation: &'a str,
    pub published_by: &'a str,
    pub secrets_warning_acknowledged: bool,
    pub now_ms: i64,
}

/// Fault injection hook for offline negative tests. Production callers pass [`Fault::None`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    /// Fail the platform upload mid-stream after the root member has already been uploaded.
    FailPlatformUpload,
}

struct FailingReader;
impl Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(
            "injected platform member upload failure",
        ))
    }
}

/// Removes a temporary staging file on drop so early `?` returns never leak it.
struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Hashes every byte read during `store.backup_stream` so the recorded digest and size match
/// the exact bytes uploaded to S3 without a check-then-reopen TOCTOU gap (m4).
struct HashingReader {
    inner: File,
    state: Arc<Mutex<(Sha256, u64)>>,
}

impl Read for HashingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let mut st = self
                .state
                .lock()
                .map_err(|_| std::io::Error::other("hasher lock poisoned"))?;
            st.0.update(&buf[..n]);
            st.1 =
                st.1.checked_add(n as u64)
                    .ok_or_else(|| std::io::Error::other("stream size overflow"))?;
        }
        Ok(n)
    }
}

/// Extract an orphan snapshot ID from a `castellan-store` incomplete-backup error if present:
/// `"... snapshot <64-hex> is an orphan"`.
fn extract_orphan_id(err_text: &str) -> Option<String> {
    let marker = "snapshot ";
    let idx = err_text.find(marker)?;
    let rest = &err_text[idx + marker.len()..];
    let token = rest.split_whitespace().next()?;
    if valid_sha256(token) {
        Some(token.to_string())
    } else {
        None
    }
}

/// Acquire the interim catalog lock, verify the caller's catalog matches the on-disk file
/// (refusing stale writes, N1), verify pinned inputs, pack the platform bundle, upload
/// `root.raw` and `platform.bin` to `store`, and publish atomically into `catalog`.
///
/// If either member upload or catalog publication fails after an upload succeeded, NO generation
/// or image is added to `catalog`; every uploaded member ID (including any orphan named in a
/// failed-stream error) is recorded in `catalog.orphans` for exact-ID reconciliation, and any
/// failure to persist those orphan IDs is reported explicitly in the returned error (N2, N3).
pub fn capture_image_generation(
    store: &Store,
    catalog: &mut InterimCatalog,
    catalog_path: &Path,
    work_dir: &Path,
    req: &CaptureRequest<'_>,
    fault: Fault,
) -> Result<ImageRecord> {
    let _lock = CatalogLock::try_acquire(catalog_path)?;
    // N1: fail closed if another operation updated the catalog on disk since the caller loaded it.
    let on_disk = InterimCatalog::load(catalog_path)?;
    if &on_disk != catalog {
        return Err(Error::new(
            "interim catalog on disk changed since loaded; reload and retry",
        ));
    }

    // 1. Validate all metadata and pre-conditions BEFORE any store write or staging file.
    if !valid_name(req.image_name) || !valid_name(req.generation_id) {
        return Err(Error::new("invalid image_name or generation_id"));
    }
    if !valid_name(req.published_by) {
        return Err(Error::new("invalid published_by"));
    }
    if !req.secrets_warning_acknowledged || !valid_name(req.operator_confirmation) {
        return Err(Error::new(
            "image publication requires recorded operator confirmation and retained-secrets acknowledgment",
        ));
    }
    if catalog.images.contains_key(req.image_name) {
        return Err(Error::new(format!(
            "image {:?} already exists in catalog",
            req.image_name
        )));
    }
    if catalog.generations.contains_key(req.generation_id) {
        return Err(Error::new(format!(
            "generation {:?} already exists in catalog",
            req.generation_id
        )));
    }

    // 2. Verify REQUIRED upstream pins BEFORE any store write or catalog mutation (M4).
    let squashfs = verify_pin(req.squashfs_path, req.squashfs_pin)?;
    let kernel = verify_pin(req.kernel_path, req.kernel_pin)?;

    let root_meta = std::fs::symlink_metadata(req.rootfs_path)?;
    if !root_meta.file_type().is_file() || root_meta.len() == 0 {
        return Err(Error::new("rootfs image must be a non-empty regular file"));
    }

    // 3. Pack the platform member (platform.json + kernel) into a private temp file guarded by
    //    TempFileGuard so every error path removes it (m3).
    let kernel_name = req
        .kernel_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::new("kernel_path has no UTF-8 filename"))?;
    let meta = PlatformMeta {
        version: crate::bundle::PLATFORM_SCHEMA_VERSION,
        arch: req.arch.to_string(),
        boot_mode: "direct-kernel".to_string(),
        kernel_name: kernel_name.to_string(),
        kernel_sha256: kernel.sha256.clone(),
        kernel_size: kernel.size,
        initrd: None,
        cmdline: req.cmdline.to_string(),
        mac: None,
    };
    let bundle_path = work_dir.join(format!("platform-{}.bin", rand_hex(6)?));
    let (bundle_size, bundle_sha) = pack_platform_bundle(&meta, req.kernel_path, &bundle_path)?;
    let _bundle_guard = TempFileGuard(bundle_path.clone());

    // 4. Open both files before starting uploads, and hash root.raw during upload (m4).
    let root_file = File::open(req.rootfs_path)?;
    let bundle_file = File::open(&bundle_path)?;

    let root_host = format!("img-{}-root", req.image_name);
    let plat_host = format!("img-{}-platform", req.image_name);
    let img_tag = format!("image={}", req.image_name);
    let gen_tag = format!("gen={}", req.generation_id);
    let root_tags = [img_tag.as_str(), gen_tag.as_str(), "member=root"];
    let plat_tags = [img_tag.as_str(), gen_tag.as_str(), "member=platform"];

    let root_hash_state = Arc::new(Mutex::new((Sha256::new(), 0u64)));
    let root_reader = HashingReader {
        inner: root_file,
        state: Arc::clone(&root_hash_state),
    };
    let root_snap = match store.backup_stream(
        root_reader,
        &Member {
            name: "root.raw",
            host: &root_host,
            tags: &root_tags,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            if let Some(oid) = extract_orphan_id(&e.to_string()) {
                let save_note = persist_orphans(
                    catalog,
                    catalog_path,
                    &[(
                        oid.clone(),
                        format!("generation {} root upload failed", req.generation_id),
                    )],
                    req.now_ms,
                );
                return Err(Error::new(format!(
                    "root member upload failed (orphan {oid}; {save_note}): {e}"
                )));
            }
            return Err(e.into());
        }
    };
    let (root_sha, root_size) = {
        let mut st = root_hash_state
            .lock()
            .map_err(|_| Error::new("hasher lock poisoned"))?;
        let hasher = std::mem::replace(&mut st.0, Sha256::new());
        (hex_encode(&hasher.finalize()), st.1)
    };
    if root_size == 0 || root_size != root_snap.bytes {
        let save_note = persist_orphans(
            catalog,
            catalog_path,
            &[(
                root_snap.id.to_string(),
                format!("generation {} root byte count mismatch", req.generation_id),
            )],
            req.now_ms,
        );
        return Err(Error::new(format!(
            "root upload byte count {root_size} != store summary {} (orphan {}; {save_note})",
            root_snap.bytes, root_snap.id
        )));
    }

    let plat_member = Member {
        name: "platform.bin",
        host: &plat_host,
        tags: &plat_tags,
    };
    let plat_res = match fault {
        Fault::None => store.backup_stream(bundle_file, &plat_member),
        Fault::FailPlatformUpload => store.backup_stream(FailingReader, &plat_member),
    };

    let plat_snap = match plat_res {
        Ok(s) => s,
        Err(e) => {
            // Atomic generation rule (§5.5): never publish a partial generation.
            // Record the uploaded root member AND any failed-stream orphan ID named by rustic.
            catalog.record_orphan(
                root_snap.id.to_string(),
                format!("generation {} platform upload failed", req.generation_id),
                req.now_ms,
            )?;
            if let Some(oid) = extract_orphan_id(&e.to_string()) {
                catalog.record_orphan(
                    oid,
                    format!(
                        "generation {} failed platform stream orphan",
                        req.generation_id
                    ),
                    req.now_ms,
                )?;
            }
            catalog.save_atomic(catalog_path)?;
            return Err(Error::new(format!(
                "platform member upload failed (root {} recorded as orphan): {e}",
                root_snap.id
            )));
        }
    };

    let gen_rec = GenerationRecord {
        id: req.generation_id.to_string(),
        consistency: "stopped".to_string(),
        root: StoredMember {
            snapshot_id: root_snap.id.to_string(),
            sha256: root_sha,
            size: root_size,
        },
        platform: StoredMember {
            snapshot_id: plat_snap.id.to_string(),
            sha256: bundle_sha,
            size: bundle_size,
        },
        created_at_ms: req.now_ms,
    };
    let img_rec = ImageRecord {
        name: req.image_name.to_string(),
        generation_id: req.generation_id.to_string(),
        base_squashfs_sha256: squashfs.sha256,
        kernel_sha256: kernel.sha256,
        operator_confirmation: req.operator_confirmation.to_string(),
        published_by: req.published_by.to_string(),
        published_at_ms: req.now_ms,
        secrets_warning_acknowledged: req.secrets_warning_acknowledged,
    };
    // N2: stage publication on a clone so a failed save_atomic never leaves the failed
    // generation committed in memory alongside orphan entries for the same IDs.
    let mut candidate = catalog.clone();
    let publish_res = candidate
        .publish_image(gen_rec, img_rec.clone())
        .and_then(|()| candidate.save_atomic(catalog_path));
    match publish_res {
        Ok(()) => {
            *catalog = candidate;
            Ok(img_rec)
        }
        Err(e) => {
            let save_note = persist_orphans(
                catalog,
                catalog_path,
                &[
                    (
                        root_snap.id.to_string(),
                        format!("generation {} catalog publish failed", req.generation_id),
                    ),
                    (
                        plat_snap.id.to_string(),
                        format!("generation {} catalog publish failed", req.generation_id),
                    ),
                ],
                req.now_ms,
            );
            Err(Error::new(format!(
                "catalog publish failed (orphans root={}, platform={}; {save_note}): {e}",
                root_snap.id, plat_snap.id
            )))
        }
    }
}

/// Record orphan IDs on a clone, persist atomically, and update `catalog` only if the save
/// succeeds. Returns a human-readable status note (never silently discards a save failure, N3).
fn persist_orphans(
    catalog: &mut InterimCatalog,
    catalog_path: &Path,
    entries: &[(String, String)],
    now_ms: i64,
) -> String {
    let mut next = catalog.clone();
    for (id, reason) in entries {
        if let Err(e) = next.record_orphan(id.clone(), reason.clone(), now_ms) {
            return format!("orphan record failed: {e}");
        }
    }
    match next.save_atomic(catalog_path) {
        Ok(()) => {
            *catalog = next;
            "orphans persisted to catalog".to_string()
        }
        Err(e) => format!("FAILED to persist orphans to catalog: {e}"),
    }
}

/// Restored artefacts placed at `dest` after full digest verification.
#[derive(Debug, Clone)]
pub struct RestoredImage {
    pub rootfs_path: PathBuf,
    pub kernel_path: PathBuf,
    pub platform_json_path: PathBuf,
    pub meta: PlatformMeta,
}

/// Restore a published image from `store` using only `catalog` and S3 bytes.
///
/// Stages into a private (`0700`) sibling directory, verifies exact SHA-256 of `root.raw`,
/// `platform.bin`, and unpacked kernel, fsyncs restored files, and atomically moves into `dest`
/// followed by a parent directory fsync. Refuses if `dest` (including a dangling symlink) already
/// exists; callers must ensure no concurrent actor creates an empty directory at `dest`.
/// Any failure removes the staging directory so no partial file ever lands at `dest`.
pub fn restore_image_generation(
    store: &Store,
    catalog: &InterimCatalog,
    image_name: &str,
    dest: &Path,
) -> Result<RestoredImage> {
    if dest.symlink_metadata().is_ok() {
        return Err(Error::new(format!(
            "restore destination {} already exists",
            dest.display()
        )));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::new("restore destination must have a parent directory"))?;
    let img = catalog
        .images
        .get(image_name)
        .ok_or_else(|| Error::new(format!("image {image_name:?} not found in catalog")))?;
    let gen_rec = catalog
        .generations
        .get(&img.generation_id)
        .ok_or_else(|| Error::new(format!("generation {:?} missing", img.generation_id)))?;

    let root_id: SnapshotId = gen_rec.root.snapshot_id.parse()?;
    let plat_id: SnapshotId = gen_rec.platform.snapshot_id.parse()?;

    let stage = parent.join(format!(
        ".restore-stage-{}-{}",
        std::process::id(),
        rand_hex(6)?
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&stage)?;

    let outcome = (|| -> Result<PlatformMeta> {
        let root_file = store.restore(&root_id, &stage.join("root-dl"))?;
        let root_got = digest_file(&root_file)?;
        if root_got.size != gen_rec.root.size || root_got.sha256 != gen_rec.root.sha256 {
            return Err(Error::new(format!(
                "restored root digest mismatch: got {} ({} B), expected {} ({} B)",
                root_got.sha256, root_got.size, gen_rec.root.sha256, gen_rec.root.size
            )));
        }

        let plat_file = store.restore(&plat_id, &stage.join("plat-dl"))?;
        let plat_got = digest_file(&plat_file)?;
        if plat_got.size != gen_rec.platform.size || plat_got.sha256 != gen_rec.platform.sha256 {
            return Err(Error::new(format!(
                "restored platform bundle digest mismatch: got {}, expected {}",
                plat_got.sha256, gen_rec.platform.sha256
            )));
        }

        let final_stage = stage.join("ready");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&final_stage)?;
        let staged_root = final_stage.join("root.raw");
        std::fs::rename(&root_file, &staged_root)?;
        File::open(&staged_root)?.sync_all()?;
        let meta = unpack_platform_bundle(&plat_file, &final_stage)?;
        if meta.kernel_sha256 != img.kernel_sha256 {
            return Err(Error::new(format!(
                "unpacked kernel sha256 {} != catalog image kernel_sha256 {}",
                meta.kernel_sha256, img.kernel_sha256
            )));
        }
        File::open(&final_stage)?.sync_all()?;
        std::fs::rename(&final_stage, dest)?;
        File::open(parent)?.sync_all()?;
        Ok(meta)
    })();

    let _ = std::fs::remove_dir_all(&stage);
    let meta = outcome?;
    Ok(RestoredImage {
        rootfs_path: dest.join("root.raw"),
        kernel_path: dest.join(&meta.kernel_name),
        platform_json_path: dest.join("platform.json"),
        meta,
    })
}

/// Reconcile **only** the exact snapshot IDs recorded in `catalog.orphans` (M1), holding
/// [`CatalogLock`] and verifying the caller's catalog matches the on-disk file (N1). Never
/// forgets unlisted repository snapshots that may belong to in-flight work, and never forgets
/// an ID referenced by a committed generation.
pub fn reconcile_orphans(
    store: &Store,
    catalog: &mut InterimCatalog,
    catalog_path: &Path,
) -> Result<Vec<SnapshotId>> {
    let _lock = CatalogLock::try_acquire(catalog_path)?;
    // N1: fail closed if another operation updated the catalog on disk since the caller loaded it.
    let on_disk = InterimCatalog::load(catalog_path)?;
    if &on_disk != catalog {
        return Err(Error::new(
            "interim catalog on disk changed since loaded; reload and retry",
        ));
    }

    let mut keep: BTreeSet<String> = BTreeSet::new();
    for gen_rec in catalog.generations.values() {
        keep.insert(gen_rec.root.snapshot_id.clone());
        keep.insert(gen_rec.platform.snapshot_id.clone());
    }
    let repo_ids: BTreeSet<String> = store
        .list()?
        .into_iter()
        .map(|s| s.id.to_string())
        .collect();

    let mut to_forget: Vec<SnapshotId> = Vec::new();
    for orphan in &catalog.orphans {
        if keep.contains(&orphan.snapshot_id) {
            return Err(Error::new(format!(
                "refusing to reconcile orphan {} because it is referenced by a committed generation",
                orphan.snapshot_id
            )));
        }
        if repo_ids.contains(&orphan.snapshot_id) {
            to_forget.push(orphan.snapshot_id.parse()?);
        }
    }
    if !to_forget.is_empty() {
        store.forget(&to_forget)?;
    }
    let live_now: BTreeSet<String> = store
        .list()?
        .into_iter()
        .map(|s| s.id.to_string())
        .collect();
    catalog
        .orphans
        .retain(|o| live_now.contains(&o.snapshot_id));
    catalog.save_atomic(catalog_path)?;
    Ok(to_forget)
}

/// Generate a fresh locally-administered unicast MAC address from `/dev/urandom`, distinct
/// from every MAC in `avoid` (parent MAC plus every already-recorded branch MAC).
fn generate_fresh_mac(avoid: &BTreeSet<String>) -> Result<String> {
    for _ in 0..32 {
        let mut raw = [0u8; 6];
        File::open("/dev/urandom")?.read_exact(&mut raw)?;
        // Set locally administered bit (0x02), clear multicast bit (0x01).
        raw[0] = (raw[0] & 0xfe) | 0x02;
        let mac = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]
        );
        if valid_local_unicast_mac(&mac) && !avoid.contains(&mac) {
            return Ok(mac);
        }
    }
    Err(Error::new(
        "failed to generate distinct locally-administered MAC",
    ))
}

fn sha256_str(s: &str) -> String {
    hex_encode(&Sha256::digest(s.as_bytes()))
}

/// Capture an atomic snapshot generation (`root.raw` + `platform.bin` with verified pinned kernel)
/// of a stopped isolate into `store` and commit it in `catalog` under [`CatalogLock`] (slice A3).
///
/// Requires `catalog_path` to already exist on disk matching `catalog` (N1). On any upload or
/// catalog-save failure, publishes nothing, leaves `rootfs_path` untouched on disk, and persists
/// uploaded member orphan IDs via `persist_orphans`.
pub fn capture_isolate_snapshot(
    store: &Store,
    catalog: &mut InterimCatalog,
    catalog_path: &Path,
    work_dir: &Path,
    req: &SnapshotCaptureRequest<'_>,
    fault: Fault,
) -> Result<SnapshotRecord> {
    let _lock = CatalogLock::try_acquire(catalog_path)?;
    let on_disk = InterimCatalog::load(catalog_path)?;
    if &on_disk != catalog {
        return Err(Error::new(
            "interim catalog on disk changed since loaded; reload and retry",
        ));
    }

    if !valid_name(req.snapshot_id)
        || !valid_name(req.isolate_id)
        || !valid_name(req.snapshot_name)
        || !valid_name(req.generation_id)
        || !valid_name(req.created_by)
        || req.now_ms <= 0
    {
        return Err(Error::new(
            "invalid snapshot capture identifiers or timestamp",
        ));
    }
    let parent_img = catalog.images.get(req.parent_image_name).ok_or_else(|| {
        Error::new(format!(
            "parent image {:?} not found in catalog",
            req.parent_image_name
        ))
    })?;
    if catalog.snapshots.contains_key(req.snapshot_id) {
        return Err(Error::new(format!(
            "snapshot {:?} already exists in catalog",
            req.snapshot_id
        )));
    }
    if catalog.generations.contains_key(req.generation_id) {
        return Err(Error::new(format!(
            "generation {:?} already exists in catalog",
            req.generation_id
        )));
    }

    let kernel = verify_pin(req.kernel_path, req.kernel_pin)?;
    if kernel.sha256 != parent_img.kernel_sha256 {
        return Err(Error::new(format!(
            "snapshot kernel sha256 {} != parent image {:?} kernel_sha256 {}",
            kernel.sha256, req.parent_image_name, parent_img.kernel_sha256
        )));
    }
    let root_meta = std::fs::symlink_metadata(req.rootfs_path)?;
    if !root_meta.file_type().is_file() || root_meta.len() == 0 {
        return Err(Error::new("rootfs image must be a non-empty regular file"));
    }

    let kernel_name = req
        .kernel_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::new("kernel_path has no UTF-8 filename"))?;
    let meta = PlatformMeta {
        version: crate::bundle::PLATFORM_SCHEMA_VERSION,
        arch: req.arch.to_string(),
        boot_mode: "direct-kernel".to_string(),
        kernel_name: kernel_name.to_string(),
        kernel_sha256: kernel.sha256.clone(),
        kernel_size: kernel.size,
        initrd: None,
        cmdline: req.cmdline.to_string(),
        mac: req.mac.map(str::to_string),
    };
    let bundle_path = work_dir.join(format!("snap-platform-{}.bin", rand_hex(6)?));
    let (bundle_size, bundle_sha) = pack_platform_bundle(&meta, req.kernel_path, &bundle_path)?;
    let _bundle_guard = TempFileGuard(bundle_path.clone());

    let root_file = File::open(req.rootfs_path)?;
    let bundle_file = File::open(&bundle_path)?;

    let root_host = format!("iso-{}-root", req.isolate_id);
    let plat_host = format!("iso-{}-platform", req.isolate_id);
    let iso_tag = format!("isolate={}", req.isolate_id);
    let gen_tag = format!("gen={}", req.generation_id);
    let root_tags = [iso_tag.as_str(), gen_tag.as_str(), "member=root"];
    let plat_tags = [iso_tag.as_str(), gen_tag.as_str(), "member=platform"];

    let root_hash_state = Arc::new(Mutex::new((Sha256::new(), 0u64)));
    let root_reader = HashingReader {
        inner: root_file,
        state: Arc::clone(&root_hash_state),
    };
    let root_snap = match store.backup_stream(
        root_reader,
        &Member {
            name: "root.raw",
            host: &root_host,
            tags: &root_tags,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            if let Some(oid) = extract_orphan_id(&e.to_string()) {
                let save_note = persist_orphans(
                    catalog,
                    catalog_path,
                    &[(
                        oid.clone(),
                        format!("snapshot {} root upload failed", req.snapshot_id),
                    )],
                    req.now_ms,
                );
                return Err(Error::new(format!(
                    "snapshot root upload failed (orphan {oid}; {save_note}): {e}"
                )));
            }
            return Err(e.into());
        }
    };
    let (root_sha, root_size) = {
        let mut st = root_hash_state
            .lock()
            .map_err(|_| Error::new("hasher lock poisoned"))?;
        let hasher = std::mem::replace(&mut st.0, Sha256::new());
        (hex_encode(&hasher.finalize()), st.1)
    };
    if root_size == 0 || root_size != root_snap.bytes {
        let save_note = persist_orphans(
            catalog,
            catalog_path,
            &[(
                root_snap.id.to_string(),
                format!("snapshot {} root byte count mismatch", req.snapshot_id),
            )],
            req.now_ms,
        );
        return Err(Error::new(format!(
            "snapshot root byte count {root_size} != store summary {} (orphan {}; {save_note})",
            root_snap.bytes, root_snap.id
        )));
    }

    let plat_member = Member {
        name: "platform.bin",
        host: &plat_host,
        tags: &plat_tags,
    };
    let plat_res = match fault {
        Fault::None => store.backup_stream(bundle_file, &plat_member),
        Fault::FailPlatformUpload => store.backup_stream(FailingReader, &plat_member),
    };
    let plat_snap = match plat_res {
        Ok(s) => s,
        Err(e) => {
            let mut entries = vec![(
                root_snap.id.to_string(),
                format!("snapshot {} platform upload failed", req.snapshot_id),
            )];
            if let Some(oid) = extract_orphan_id(&e.to_string()) {
                entries.push((
                    oid,
                    format!("snapshot {} failed platform stream orphan", req.snapshot_id),
                ));
            }
            let save_note = persist_orphans(catalog, catalog_path, &entries, req.now_ms);
            return Err(Error::new(format!(
                "snapshot platform upload failed (root {} recorded as orphan; {save_note}): {e}",
                root_snap.id
            )));
        }
    };

    let consistency = req.power_state.consistency().to_string();
    let gen_rec = GenerationRecord {
        id: req.generation_id.to_string(),
        consistency: consistency.clone(),
        root: StoredMember {
            snapshot_id: root_snap.id.to_string(),
            sha256: root_sha,
            size: root_size,
        },
        platform: StoredMember {
            snapshot_id: plat_snap.id.to_string(),
            sha256: bundle_sha,
            size: bundle_size,
        },
        created_at_ms: req.now_ms,
    };
    let snap_rec = SnapshotRecord {
        id: req.snapshot_id.to_string(),
        isolate_id: req.isolate_id.to_string(),
        name: req.snapshot_name.to_string(),
        generation_id: req.generation_id.to_string(),
        parent_image_name: req.parent_image_name.to_string(),
        consistency,
        created_by: req.created_by.to_string(),
        created_at_ms: req.now_ms,
    };

    let mut candidate = catalog.clone();
    let res = candidate
        .record_snapshot(gen_rec, snap_rec.clone())
        .and_then(|()| candidate.save_atomic(catalog_path));
    match res {
        Ok(()) => {
            *catalog = candidate;
            Ok(snap_rec)
        }
        Err(e) => {
            let save_note = persist_orphans(
                catalog,
                catalog_path,
                &[
                    (
                        root_snap.id.to_string(),
                        format!("snapshot {} catalog commit failed", req.snapshot_id),
                    ),
                    (
                        plat_snap.id.to_string(),
                        format!("snapshot {} catalog commit failed", req.snapshot_id),
                    ),
                ],
                req.now_ms,
            );
            Err(Error::new(format!(
                "snapshot catalog commit failed (orphans root={}, platform={}; {save_note}): {e}",
                root_snap.id, plat_snap.id
            )))
        }
    }
}

/// Restore a committed snapshot from S3 into `dest`, verify exact pre-boot SHA-256 digests of
/// `root.raw` and `vmlinux`, generate a fresh branch identity (`machine_id`, `agent_id`, distinct
/// locally-administered unicast `mac`, `nic_enabled: false`), and record the branch in `catalog`
/// under [`CatalogLock`] (concept §3, §8 row A3, §9 "Branch quarantine").
///
/// Any failure removes the staging directory (and `dest` if catalog commit fails) so no partial
/// branch artefacts remain at `dest`.
pub fn branch_from_snapshot(
    store: &Store,
    catalog: &mut InterimCatalog,
    catalog_path: &Path,
    req: &BranchRequest<'_>,
    dest: &Path,
) -> Result<BranchedIsolate> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let _lock = CatalogLock::try_acquire(catalog_path)?;
    let on_disk = InterimCatalog::load(catalog_path)?;
    if &on_disk != catalog {
        return Err(Error::new(
            "interim catalog on disk changed since loaded; reload and retry",
        ));
    }
    if dest.symlink_metadata().is_ok() {
        return Err(Error::new(format!(
            "branch destination {} already exists",
            dest.display()
        )));
    }
    if !valid_name(req.branch_id) || !valid_name(req.new_isolate_id) || req.now_ms <= 0 {
        return Err(Error::new(
            "invalid branch_id, new_isolate_id, or timestamp",
        ));
    }
    if catalog.branches.contains_key(req.branch_id) {
        return Err(Error::new(format!(
            "branch {:?} already exists in catalog",
            req.branch_id
        )));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::new("branch destination must have a parent directory"))?;
    let snap = catalog
        .snapshots
        .get(req.source_snapshot_id)
        .ok_or_else(|| {
            Error::new(format!(
                "snapshot {:?} not found in catalog",
                req.source_snapshot_id
            ))
        })?;
    let gen_rec = catalog
        .generations
        .get(&snap.generation_id)
        .ok_or_else(|| Error::new(format!("generation {:?} missing", snap.generation_id)))?;
    let parent_img = catalog.images.get(&snap.parent_image_name).ok_or_else(|| {
        Error::new(format!(
            "parent image {:?} missing for snapshot {:?}",
            snap.parent_image_name, snap.id
        ))
    })?;

    let root_id: SnapshotId = gen_rec.root.snapshot_id.parse()?;
    let plat_id: SnapshotId = gen_rec.platform.snapshot_id.parse()?;

    let stage = parent.join(format!(
        ".branch-stage-{}-{}",
        std::process::id(),
        rand_hex(6)?
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&stage)?;

    let outcome = (|| -> Result<(PlatformMeta, BranchIdentity)> {
        let root_file = store.restore(&root_id, &stage.join("root-dl"))?;
        let root_got = digest_file(&root_file)?;
        if root_got.size != gen_rec.root.size || root_got.sha256 != gen_rec.root.sha256 {
            return Err(Error::new(format!(
                "branched root digest mismatch: got {} ({} B), expected {} ({} B)",
                root_got.sha256, root_got.size, gen_rec.root.sha256, gen_rec.root.size
            )));
        }

        let plat_file = store.restore(&plat_id, &stage.join("plat-dl"))?;
        let plat_got = digest_file(&plat_file)?;
        if plat_got.size != gen_rec.platform.size || plat_got.sha256 != gen_rec.platform.sha256 {
            return Err(Error::new(format!(
                "branched platform bundle digest mismatch: got {}, expected {}",
                plat_got.sha256, gen_rec.platform.sha256
            )));
        }

        let final_stage = stage.join("ready");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&final_stage)?;
        let staged_root = final_stage.join("root.raw");
        std::fs::rename(&root_file, &staged_root)?;
        File::open(&staged_root)?.sync_all()?;

        let mut meta = unpack_platform_bundle(&plat_file, &final_stage)?;
        if meta.kernel_sha256 != parent_img.kernel_sha256 {
            return Err(Error::new(format!(
                "branched kernel sha256 {} != parent image kernel_sha256 {}",
                meta.kernel_sha256, parent_img.kernel_sha256
            )));
        }
        // Regenerate host-staged branch identity: fresh locally-administered unicast MAC enforced
        // directly in `platform.json` (distinct from parent and every recorded branch), plus
        // host-staged 128-bit `machine_id` and 256-bit `agent_id` in `branch-identity.json`.
        // `root.raw` is never host-mounted or mutated (concept §4.2 / ADR 0011 Scope limits).
        let mut avoid_macs: BTreeSet<String> =
            catalog.branches.values().map(|b| b.mac.clone()).collect();
        if let Some(ref pmac) = meta.mac {
            avoid_macs.insert(pmac.clone());
        }
        let fresh_mac = generate_fresh_mac(&avoid_macs)?;
        meta.mac = Some(fresh_mac.clone());
        meta.validate()?;

        let updated_meta_json = serde_json::to_vec_pretty(&meta)?;
        let mut mf = File::create(final_stage.join("platform.json"))?;
        mf.write_all(&updated_meta_json)?;
        mf.sync_all()?;

        let identity = BranchIdentity {
            isolate_id: req.new_isolate_id.to_string(),
            machine_id: rand_hex(16)?,
            agent_id: rand_hex(32)?,
            mac: fresh_mac,
            nic_enabled: false,
        };
        let id_bytes = serde_json::to_vec_pretty(&identity)?;
        let mut idf = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(final_stage.join("branch-identity.json"))?;
        idf.write_all(&id_bytes)?;
        idf.sync_all()?;

        File::open(&final_stage)?.sync_all()?;
        std::fs::rename(&final_stage, dest)?;
        if let Err(e) = File::open(parent).and_then(|d| d.sync_all()) {
            let _ = std::fs::remove_dir_all(dest);
            return Err(e.into());
        }
        Ok((meta, identity))
    })();

    let _ = std::fs::remove_dir_all(&stage);
    let (meta, identity) = outcome?;

    let br_rec = BranchRecord {
        id: req.branch_id.to_string(),
        source_snapshot_id: req.source_snapshot_id.to_string(),
        isolate_id: req.new_isolate_id.to_string(),
        machine_id_sha256: sha256_str(&identity.machine_id),
        agent_id_sha256: sha256_str(&identity.agent_id),
        mac: identity.mac.clone(),
        created_at_ms: req.now_ms,
    };
    let mut candidate = catalog.clone();
    if let Err(e) = candidate
        .record_branch(br_rec.clone())
        .and_then(|()| candidate.save_atomic(catalog_path))
    {
        let _ = std::fs::remove_dir_all(dest);
        return Err(e);
    }
    *catalog = candidate;

    Ok(BranchedIsolate {
        record: br_rec,
        identity,
        rootfs_path: dest.join("root.raw"),
        kernel_path: dest.join(&meta.kernel_name),
        platform_json_path: dest.join("platform.json"),
        identity_json_path: dest.join("branch-identity.json"),
        meta,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_orphan_id_matches_castellan_store_error_format() {
        let hex = "a1b2c3d4e5f60718".repeat(4);
        let msg = format!(
            "backup incomplete: 1 read error(s), 0 file(s) stored; snapshot {hex} is an orphan"
        );
        assert_eq!(extract_orphan_id(&msg).as_deref(), Some(hex.as_str()));
        assert_eq!(extract_orphan_id("snapshot tooshort is an orphan"), None);
        assert_eq!(extract_orphan_id("unrelated backend error"), None);
    }
}
