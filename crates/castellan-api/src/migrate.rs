//! Interim file catalog → Postgres catalog migration (BUILD-MAP M11, ADR 0011 decision 5).
//!
//! Reads a populated v2 `InterimCatalog` JSON file written by `crates/castellan-image` read-only
//! (never writing, renaming, or deleting the interim file on either success or failure),
//! validates schema version, digests, referential integrity, non-emptiness, and zero unresolved
//! orphans, and commits the tenant, human operator principal + API token, base images,
//! historical `destroyed` isolate rows (backed by revoked historical migration approvals so
//! `sandbox.approval_id NOT NULL` holds structurally without granting live creates), and
//! committed snapshots (preserving their `consistency` level) inside ONE Postgres transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;

use crate::catalog::Db;
use crate::{Consistency, Error, Result, auth};

pub const EXPECTED_INTERIM_VERSION: u32 = 2;

/// Summary returned by a committed migration.
#[derive(Debug, Clone)]
pub struct MigrationReport {
    pub tenant_id: String,
    pub operator_principal_id: String,
    pub operator_token: String,
    pub images_migrated: usize,
    pub snapshots_migrated: usize,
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
    if !valid_sha256(&m.snapshot_id) || !valid_sha256(&m.sha256) || m.size == 0 {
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

/// Migrate a populated interim file catalog into Postgres inside one transaction.
///
/// The interim file is opened read-only and never modified or removed — on failure, Postgres
/// rolls back completely and the interim file stays byte-for-byte intact (BUILD-MAP M11).
pub async fn migrate_interim_catalog(
    db: &Db,
    catalog_path: &Path,
    tenant_name: &str,
    operator_name: &str,
) -> Result<MigrationReport> {
    if !valid_name(tenant_name) || !valid_name(operator_name) {
        return Err(Error::BadRequest("invalid_migration_names"));
    }
    let meta = std::fs::symlink_metadata(catalog_path)
        .map_err(|_| Error::BadRequest("interim_catalog_unreadable"))?;
    if !meta.file_type().is_file() || meta.len() > 16 * 1024 * 1024 {
        return Err(Error::BadRequest("interim_catalog_invalid"));
    }
    let bytes =
        std::fs::read(catalog_path).map_err(|_| Error::BadRequest("interim_catalog_unreadable"))?;
    let cat: InterimCatalog =
        serde_json::from_slice(&bytes).map_err(|_| Error::BadRequest("interim_catalog_invalid"))?;
    validate_interim(&cat)?;

    let now = db.now()?;
    let operator_id = format!("pr-mig-{}", crate::random_hex(8));
    let (token_id, secret, operator_token) = auth::mint();
    let token_hash = auth::hash(&secret);

    // Collect distinct isolate -> parent_image_name mappings; refuse conflicting parent images
    // for the same isolate id.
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

    let images: Vec<(String, String, i64)> = cat
        .images
        .values()
        .map(|img| {
            (
                format!("img-mig-{}", crate::random_hex(6)),
                img.name.clone(),
                img.published_at_ms,
            )
        })
        .collect();
    let image_id_by_name: BTreeMap<String, String> = images
        .iter()
        .map(|(id, name, _)| (name.clone(), id.clone()))
        .collect();

    let mut needed_approval_images: BTreeSet<String> = BTreeSet::new();
    for img_name in isolate_image.values() {
        needed_approval_images.insert(img_name.clone());
    }

    let snapshots: Vec<(String, String, String, String, i64)> = cat
        .snapshots
        .values()
        .map(|s| {
            (
                s.id.clone(),
                s.isolate_id.clone(),
                s.name.clone(),
                s.consistency.clone(),
                s.created_at_ms,
            )
        })
        .collect();

    let report = db
        .apply_interim_migration(
            &cat.tenant_id,
            tenant_name,
            &operator_id,
            operator_name,
            &token_id,
            &token_hash,
            &images,
            &image_id_by_name,
            &needed_approval_images,
            &isolate_image,
            &snapshots,
            now,
        )
        .await?;

    Ok(MigrationReport {
        tenant_id: cat.tenant_id,
        operator_principal_id: operator_id,
        operator_token,
        images_migrated: report.0,
        snapshots_migrated: report.1,
    })
}
