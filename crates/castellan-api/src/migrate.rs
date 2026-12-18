//! Interim file catalog → Postgres catalog migration (BUILD-MAP M11, ADR 0011 decision 5).
//!
//! Acquires the same exclusive nonblocking `<catalog_path>.lock` sidecar lock used by
//! `crates/castellan-image::interim::CatalogLock`, opens the populated v2 `InterimCatalog` JSON
//! file read-only with `O_NOFOLLOW` (never writing, renaming, or deleting the interim file on
//! either success or failure), validates schema version, digests, MACs, referential integrity,
//! non-emptiness, and zero unresolved orphans, and commits:
//! - tenant, operator human principal + API token, and distinct historical creator principals,
//! - base `image` rows plus full `image_provenance` (generation ID, root/platform repo snapshot
//!   IDs, SHA-256 digests, sizes, squashfs/kernel pins, operator confirmation, secrets ack),
//! - historical `destroyed` isolate rows (backed by revoked migration approvals so
//!   `sandbox.approval_id NOT NULL` holds structurally without granting live creates),
//! - committed `snapshot` rows (preserving `consistency` and original `created_by` creator name)
//!   plus full `snapshot_member` rows (`root` + `platform` repo snapshot IDs, SHA-256s, sizes),
//! - `branch` provenance edges linking source snapshots to branched isolates.
//!
//! All inserts commit inside ONE Postgres transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::catalog::Db;
use crate::{Consistency, Error, Result, auth};

pub const EXPECTED_INTERIM_VERSION: u32 = 2;
const MAX_INTERIM_FILE_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(target_os = "macos")]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(target_os = "linux")]
const O_NOFOLLOW_FLAG: i32 = 0x20000;

/// Summary returned by a committed migration.
#[derive(Debug, Clone)]
pub struct MigrationReport {
    pub tenant_id: String,
    pub operator_principal_id: String,
    pub operator_token: String,
    pub images_migrated: usize,
    pub snapshots_migrated: usize,
    pub members_migrated: usize,
    pub branches_migrated: usize,
}

pub(crate) struct MigratedImage {
    pub id: String,
    pub name: String,
    pub published_at_ms: i64,
    pub generation_id: String,
    pub root_repo_snapshot_id: String,
    pub root_sha256: String,
    pub root_size_bytes: i64,
    pub platform_repo_snapshot_id: String,
    pub platform_sha256: String,
    pub platform_size_bytes: i64,
    pub base_squashfs_sha256: String,
    pub kernel_sha256: String,
    pub operator_confirmation: String,
    pub published_by_name: String,
    pub secrets_warning_acknowledged: bool,
}

pub(crate) struct MigratedSnapshot {
    pub id: String,
    pub isolate_id: String,
    pub name: String,
    pub consistency: String,
    pub created_by_name: String,
    pub created_at_ms: i64,
    pub root_repo_snapshot_id: String,
    pub root_sha256: String,
    pub root_size_bytes: i64,
    pub platform_repo_snapshot_id: String,
    pub platform_sha256: String,
    pub platform_size_bytes: i64,
}

pub(crate) struct MigratedBranch {
    pub id: String,
    pub source_snapshot_id: String,
    pub isolate_id: String,
    pub created_at_ms: i64,
}

pub(crate) struct MigrationPayload {
    pub tenant_id: String,
    pub tenant_name: String,
    pub operator_id: String,
    pub operator_name: String,
    pub token_id: String,
    pub token_hash: String,
    pub creator_names: BTreeSet<String>,
    pub images: Vec<MigratedImage>,
    pub image_id_by_name: BTreeMap<String, String>,
    pub needed_approval_images: BTreeSet<String>,
    pub isolate_image: BTreeMap<String, String>,
    pub snapshots: Vec<MigratedSnapshot>,
    pub branches: Vec<MigratedBranch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InterimCatalog {
    version: u32,
    tenant_id: String,
    generations: BTreeMap<String, GenerationRecord>,
    images: BTreeMap<String, ImageRecord>,
    snapshots: BTreeMap<String, SnapshotRecord>,
    branches: BTreeMap<String, BranchRecord>,
    orphans: Vec<OrphanMember>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredMember {
    snapshot_id: String,
    sha256: String,
    size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationRecord {
    id: String,
    consistency: String,
    root: StoredMember,
    platform: StoredMember,
    created_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageRecord {
    name: String,
    generation_id: String,
    base_squashfs_sha256: String,
    kernel_sha256: String,
    operator_confirmation: String,
    published_by: String,
    published_at_ms: i64,
    secrets_warning_acknowledged: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotRecord {
    id: String,
    isolate_id: String,
    name: String,
    generation_id: String,
    parent_image_name: String,
    consistency: String,
    created_by: String,
    created_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BranchRecord {
    id: String,
    source_snapshot_id: String,
    isolate_id: String,
    machine_id_sha256: String,
    agent_id_sha256: String,
    mac: String,
    created_at_ms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrphanMember {
    #[allow(dead_code)]
    snapshot_id: String,
    #[allow(dead_code)]
    reason: String,
    #[allow(dead_code)]
    recorded_at_ms: i64,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\' && b != b',')
}

fn valid_sha256(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_local_unicast_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return false;
    }
    let Ok(first) = u8::from_str_radix(parts[0], 16) else {
        return false;
    };
    if !parts
        .iter()
        .all(|p| p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    (first & 0x01) == 0 && (first & 0x02) != 0
}

fn validate_member(m: &StoredMember) -> Result<()> {
    if !valid_sha256(&m.snapshot_id)
        || !valid_sha256(&m.sha256)
        || m.size == 0
        || i64::try_from(m.size).is_err()
    {
        return Err(Error::BadRequest("interim_catalog_invalid"));
    }
    Ok(())
}

fn validate_interim(cat: &InterimCatalog) -> Result<()> {
    if cat.version != EXPECTED_INTERIM_VERSION {
        return Err(Error::BadRequest("interim_catalog_version_unsupported"));
    }
    if !valid_name(&cat.tenant_id) {
        return Err(Error::BadRequest("interim_catalog_invalid"));
    }
    if !cat.orphans.is_empty() {
        return Err(Error::Conflict("interim_catalog_has_orphans"));
    }
    if cat.images.is_empty() && cat.snapshots.is_empty() {
        return Err(Error::BadRequest("interim_catalog_empty"));
    }
    for (gid, g) in &cat.generations {
        if gid != &g.id || !valid_name(gid) || g.created_at_ms <= 0 {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        }
        if !matches!(g.consistency.as_str(), "stopped" | "crash") {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        }
        validate_member(&g.root)?;
        validate_member(&g.platform)?;
    }
    for (name, img) in &cat.images {
        if name != &img.name
            || !valid_name(name)
            || !cat.generations.contains_key(&img.generation_id)
            || !valid_sha256(&img.base_squashfs_sha256)
            || !valid_sha256(&img.kernel_sha256)
            || !valid_name(&img.operator_confirmation)
            || !valid_name(&img.published_by)
            || !img.secrets_warning_acknowledged
            || img.published_at_ms <= 0
        {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        }
    }
    for (sid, snap) in &cat.snapshots {
        if sid != &snap.id
            || !valid_name(sid)
            || !valid_name(&snap.isolate_id)
            || !valid_name(&snap.name)
            || !valid_name(&snap.created_by)
            || snap.created_at_ms <= 0
        {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        }
        let Some(g) = cat.generations.get(&snap.generation_id) else {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        };
        if !cat.images.contains_key(&snap.parent_image_name) || snap.consistency != g.consistency {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        }
        if Consistency::parse(&snap.consistency).is_none() {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        }
    }
    for (bid, br) in &cat.branches {
        if bid != &br.id
            || !valid_name(bid)
            || !valid_name(&br.isolate_id)
            || !cat.snapshots.contains_key(&br.source_snapshot_id)
            || !valid_sha256(&br.machine_id_sha256)
            || !valid_sha256(&br.agent_id_sha256)
            || !valid_local_unicast_mac(&br.mac)
            || br.created_at_ms <= 0
        {
            return Err(Error::BadRequest("interim_catalog_invalid"));
        }
    }
    Ok(())
}

fn lock_path_for(catalog_path: &Path) -> Result<PathBuf> {
    let parent = catalog_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
    let fname = catalog_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
    Ok(parent.join(format!("{fname}.lock")))
}

fn acquire_interim_lock(catalog_path: &Path) -> Result<File> {
    let lock_path = lock_path_for(catalog_path)?;
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|_| Error::BadRequest("interim_catalog_unreadable"))?;
    lock_file
        .try_lock()
        .map_err(|_| Error::Conflict("interim_catalog_locked"))?;
    Ok(lock_file)
}

fn read_regular_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(path)
        .map_err(|_| Error::BadRequest("interim_catalog_unreadable"))?;
    let meta = f
        .metadata()
        .map_err(|_| Error::BadRequest("interim_catalog_unreadable"))?;
    if !meta.file_type().is_file() || meta.len() > MAX_INTERIM_FILE_BYTES {
        return Err(Error::BadRequest("interim_catalog_invalid"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    (&mut f)
        .take(MAX_INTERIM_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| Error::BadRequest("interim_catalog_unreadable"))?;
    if buf.len() as u64 > MAX_INTERIM_FILE_BYTES {
        return Err(Error::BadRequest("interim_catalog_invalid"));
    }
    Ok(buf)
}

/// Migrate a populated interim file catalog into Postgres inside one transaction.
///
/// Acquires `<catalog_path>.lock` (the same exclusive advisory lock used by
/// `crates/castellan-image::interim::CatalogLock`) for the duration of the migration so no
/// concurrent capture or branch can commit behind the reader. Opens `catalog_path` read-only with
/// `O_NOFOLLOW` and never modifies or deletes it — on failure, Postgres rolls back completely and
/// the interim file stays byte-for-byte intact (BUILD-MAP M11).
pub async fn migrate_interim_catalog(
    db: &Db,
    catalog_path: &Path,
    tenant_name: &str,
    operator_name: &str,
) -> Result<MigrationReport> {
    if !valid_name(tenant_name) || !valid_name(operator_name) {
        return Err(Error::BadRequest("invalid_migration_names"));
    }
    let _lock = acquire_interim_lock(catalog_path)?;
    let bytes = read_regular_nofollow(catalog_path)?;
    let cat: InterimCatalog =
        serde_json::from_slice(&bytes).map_err(|_| Error::BadRequest("interim_catalog_invalid"))?;
    validate_interim(&cat)?;

    let now = db.now()?;
    let operator_id = format!("pr-mig-{}", crate::random_hex(8));
    let (token_id, secret, operator_token) = auth::mint();
    let token_hash = auth::hash(&secret);

    // Collect distinct isolate -> parent_image_name mappings across both snapshots and branches;
    // refuse conflicting parent images for the same isolate id.
    let mut isolate_image: BTreeMap<String, String> = BTreeMap::new();
    for snap in cat.snapshots.values() {
        if let Some(prev) = isolate_image.get(&snap.isolate_id) {
            if prev != &snap.parent_image_name {
                return Err(Error::BadRequest("interim_catalog_invalid"));
            }
        } else {
            isolate_image.insert(snap.isolate_id.clone(), snap.parent_image_name.clone());
        }
    }
    for br in cat.branches.values() {
        let src_snap = cat
            .snapshots
            .get(&br.source_snapshot_id)
            .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
        if let Some(prev) = isolate_image.get(&br.isolate_id) {
            if prev != &src_snap.parent_image_name {
                return Err(Error::BadRequest("interim_catalog_invalid"));
            }
        } else {
            isolate_image.insert(br.isolate_id.clone(), src_snap.parent_image_name.clone());
        }
    }

    let mut images: Vec<MigratedImage> = Vec::with_capacity(cat.images.len());
    let mut image_id_by_name: BTreeMap<String, String> = BTreeMap::new();
    for img in cat.images.values() {
        let g = cat
            .generations
            .get(&img.generation_id)
            .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
        let id = format!("img-mig-{}", crate::random_hex(6));
        image_id_by_name.insert(img.name.clone(), id.clone());
        images.push(MigratedImage {
            id,
            name: img.name.clone(),
            published_at_ms: img.published_at_ms,
            generation_id: img.generation_id.clone(),
            root_repo_snapshot_id: g.root.snapshot_id.clone(),
            root_sha256: g.root.sha256.clone(),
            root_size_bytes: i64::try_from(g.root.size)
                .map_err(|_| Error::BadRequest("interim_catalog_invalid"))?,
            platform_repo_snapshot_id: g.platform.snapshot_id.clone(),
            platform_sha256: g.platform.sha256.clone(),
            platform_size_bytes: i64::try_from(g.platform.size)
                .map_err(|_| Error::BadRequest("interim_catalog_invalid"))?,
            base_squashfs_sha256: img.base_squashfs_sha256.clone(),
            kernel_sha256: img.kernel_sha256.clone(),
            operator_confirmation: img.operator_confirmation.clone(),
            published_by_name: img.published_by.clone(),
            secrets_warning_acknowledged: img.secrets_warning_acknowledged,
        });
    }

    let needed_approval_images: BTreeSet<String> = isolate_image.values().cloned().collect();

    let mut creator_names: BTreeSet<String> = BTreeSet::new();
    let mut snapshots: Vec<MigratedSnapshot> = Vec::with_capacity(cat.snapshots.len());
    for s in cat.snapshots.values() {
        let g = cat
            .generations
            .get(&s.generation_id)
            .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
        creator_names.insert(s.created_by.clone());
        snapshots.push(MigratedSnapshot {
            id: s.id.clone(),
            isolate_id: s.isolate_id.clone(),
            name: s.name.clone(),
            consistency: s.consistency.clone(),
            created_by_name: s.created_by.clone(),
            created_at_ms: s.created_at_ms,
            root_repo_snapshot_id: g.root.snapshot_id.clone(),
            root_sha256: g.root.sha256.clone(),
            root_size_bytes: i64::try_from(g.root.size)
                .map_err(|_| Error::BadRequest("interim_catalog_invalid"))?,
            platform_repo_snapshot_id: g.platform.snapshot_id.clone(),
            platform_sha256: g.platform.sha256.clone(),
            platform_size_bytes: i64::try_from(g.platform.size)
                .map_err(|_| Error::BadRequest("interim_catalog_invalid"))?,
        });
    }

    let branches: Vec<MigratedBranch> = cat
        .branches
        .values()
        .map(|b| MigratedBranch {
            id: b.id.clone(),
            source_snapshot_id: b.source_snapshot_id.clone(),
            isolate_id: b.isolate_id.clone(),
            created_at_ms: b.created_at_ms,
        })
        .collect();

    let payload = MigrationPayload {
        tenant_id: cat.tenant_id.clone(),
        tenant_name: tenant_name.to_string(),
        operator_id: operator_id.clone(),
        operator_name: operator_name.to_string(),
        token_id,
        token_hash,
        creator_names,
        images,
        image_id_by_name,
        needed_approval_images,
        isolate_image,
        snapshots,
        branches,
    };

    let (images_migrated, snapshots_migrated, members_migrated, branches_migrated) =
        db.apply_interim_migration(&payload, now).await?;

    Ok(MigrationReport {
        tenant_id: cat.tenant_id,
        operator_principal_id: operator_id,
        operator_token,
        images_migrated,
        snapshots_migrated,
        members_migrated,
        branches_migrated,
    })
}
