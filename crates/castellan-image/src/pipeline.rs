//! Atomic image generation upload, orphan reconciliation, and staged restore over
//! [`castellan_store::Store`] (concept §5.1, §5.5, §8 A2/A3; ADR 0010 decision 5).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use castellan_store::{Member, SnapshotId, Store};

use crate::bundle::{PlatformMeta, pack_platform_bundle, unpack_platform_bundle};
use crate::interim::{GenerationRecord, ImageRecord, InterimCatalog, StoredMember, rand_hex};
use crate::pins::{InputPin, digest_file, verify_pin};
use crate::{Error, Result, valid_name, valid_sha256};

/// Inputs to publish an image generation into a tenant repository and interim catalog.
pub struct CaptureRequest<'a> {
    pub image_name: &'a str,
    pub generation_id: &'a str,
    pub rootfs_path: &'a Path,
    pub kernel_path: &'a Path,
    pub kernel_pin: Option<&'a InputPin<'a>>,
    pub squashfs_path: Option<&'a Path>,
    pub squashfs_pin: Option<&'a InputPin<'a>>,
    pub base_squashfs_sha256: &'a str,
    pub arch: &'a str,
    pub cmdline: &'a str,
    pub publication_approval_id: &'a str,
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

/// Verify pinned inputs, pack the platform bundle, upload `root.raw` and `platform.bin` to
/// `store`, and publish atomically into `catalog`.
///
/// If either member upload fails, NO generation or image is added to `catalog`; any member
/// already uploaded is recorded in `catalog.orphans` for exact-ID reconciliation.
pub fn capture_image_generation(
    store: &Store,
    catalog: &mut InterimCatalog,
    catalog_path: &Path,
    work_dir: &Path,
    req: &CaptureRequest<'_>,
    fault: Fault,
) -> Result<ImageRecord> {
    if !valid_name(req.image_name) || !valid_name(req.generation_id) {
        return Err(Error::new("invalid image_name or generation_id"));
    }
    if !req.secrets_warning_acknowledged || !valid_name(req.publication_approval_id) {
        return Err(Error::new(
            "image publication requires a recorded approval id and retained-secrets acknowledgment",
        ));
    }
    if catalog.images.contains_key(req.image_name) {
        return Err(Error::new(format!(
            "image {:?} already exists in catalog",
            req.image_name
        )));
    }

    // 1. Verify upstream pins BEFORE any store write or catalog mutation.
    if let (Some(sq_path), Some(sq_pin)) = (req.squashfs_path, req.squashfs_pin) {
        verify_pin(sq_path, sq_pin)?;
    }
    let kernel = if let Some(kpin) = req.kernel_pin {
        verify_pin(req.kernel_path, kpin)?
    } else {
        digest_file(req.kernel_path)?
    };
    if !valid_sha256(req.base_squashfs_sha256) {
        return Err(Error::new("invalid base_squashfs_sha256"));
    }
    let root = digest_file(req.rootfs_path)?;
    if root.size == 0 {
        return Err(Error::new("rootfs image must not be empty"));
    }

    // 2. Pack the platform member (platform.json + kernel) in a private staging file.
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

    // 3. Upload root member, then platform member.
    let root_host = format!("img-{}-root", req.image_name);
    let plat_host = format!("img-{}-platform", req.image_name);
    let img_tag = format!("image={}", req.image_name);
    let gen_tag = format!("gen={}", req.generation_id);
    let root_tags = [img_tag.as_str(), gen_tag.as_str(), "member=root"];
    let plat_tags = [img_tag.as_str(), gen_tag.as_str(), "member=platform"];

    let root_snap = match store.backup_stream(
        File::open(req.rootfs_path)?,
        &Member {
            name: "root.raw",
            host: &root_host,
            tags: &root_tags,
        },
    ) {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_file(&bundle_path);
            return Err(e.into());
        }
    };

    let plat_member = Member {
        name: "platform.bin",
        host: &plat_host,
        tags: &plat_tags,
    };
    let plat_res = match fault {
        Fault::None => store.backup_stream(File::open(&bundle_path)?, &plat_member),
        Fault::FailPlatformUpload => store.backup_stream(FailingReader, &plat_member),
    };
    let _ = std::fs::remove_file(&bundle_path);

    let plat_snap = match plat_res {
        Ok(s) => s,
        Err(e) => {
            // Atomic generation rule (§5.5): never publish a partial generation.
            // Record the already-uploaded root member as an orphan for reconciliation.
            catalog.record_orphan(
                root_snap.id.to_string(),
                format!("generation {} platform upload failed", req.generation_id),
                req.now_ms,
            )?;
            // If rustic left an orphan snapshot for the failed stream, the error text names it;
            // reconciliation also checks store.list() against catalog references.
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
            sha256: root.sha256,
            size: root.size,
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
        base_squashfs_sha256: req.base_squashfs_sha256.to_string(),
        kernel_sha256: kernel.sha256,
        publication_approval_id: req.publication_approval_id.to_string(),
        published_by: req.published_by.to_string(),
        published_at_ms: req.now_ms,
        secrets_warning_acknowledged: req.secrets_warning_acknowledged,
    };
    catalog.publish_image(gen_rec, img_rec.clone())?;
    catalog.save_atomic(catalog_path)?;
    Ok(img_rec)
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
/// `platform.bin`, and unpacked kernel, and atomically moves into `dest`. Any failure removes
/// the staging directory so no partial file ever lands at `dest`.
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
        std::fs::rename(&root_file, final_stage.join("root.raw"))?;
        let meta = unpack_platform_bundle(&plat_file, &final_stage)?;
        if meta.kernel_sha256 != img.kernel_sha256 {
            return Err(Error::new(format!(
                "unpacked kernel sha256 {} != catalog image kernel_sha256 {}",
                meta.kernel_sha256, img.kernel_sha256
            )));
        }
        std::fs::rename(&final_stage, dest)?;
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

/// Reconcile every snapshot in `store` that is NOT referenced by any committed generation in
/// `catalog` by calling `store.forget` with exact IDs (maintenance-owner only; concept §5.5).
pub fn reconcile_orphans(
    store: &Store,
    catalog: &mut InterimCatalog,
    catalog_path: &Path,
) -> Result<Vec<SnapshotId>> {
    let mut keep: BTreeSet<String> = BTreeSet::new();
    for gen_rec in catalog.generations.values() {
        keep.insert(gen_rec.root.snapshot_id.clone());
        keep.insert(gen_rec.platform.snapshot_id.clone());
    }
    let repo_snaps = store.list()?;
    let to_forget: Vec<SnapshotId> = repo_snaps
        .into_iter()
        .filter(|s| !keep.contains(&s.id.to_string()))
        .map(|s| s.id)
        .collect();
    if !to_forget.is_empty() {
        store.forget(&to_forget)?;
    }
    let forgotten_hex: BTreeSet<String> = to_forget.iter().map(ToString::to_string).collect();
    let live_now: BTreeSet<String> = store
        .list()?
        .into_iter()
        .map(|s| s.id.to_string())
        .collect();
    catalog
        .orphans
        .retain(|o| !forgotten_hex.contains(&o.snapshot_id) && live_now.contains(&o.snapshot_id));
    catalog.save_atomic(catalog_path)?;
    Ok(to_forget)
}
