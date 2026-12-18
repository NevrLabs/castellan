//! Interim file catalog for slices A2 and A3 (concept §5.5, §8 A2/A3; BUILD-MAP M11).
//!
//! Persisted as schema-versioned JSON (`version: 1`) with `0600` temp file + `sync_all` +
//! atomic rename + parent directory `sync_all`, serialized by an exclusive nonblocking
//! [`CatalogLock`] (`<catalog_path>.lock`).
//!
//! **Scope boundary (ADR 0010 decision 4):** this interim file catalog is the pre-migration
//! local store/bootstrap record for A2/A3. It records an explicit `operator_confirmation` string
//! and `secrets_warning_acknowledged` flag; control-plane publication approval enforcement
//! against the Postgres approval store lives in `castellan-api` (`POST /v1/images/publish`).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Error, Result, valid_name, valid_sha256};

pub const INTERIM_SCHEMA_VERSION: u32 = 1;

/// Exclusive nonblocking advisory lock on `<catalog_path>.lock` serializing local catalog writes
/// and orphan reconciliation on one host.
pub struct CatalogLock {
    _file: File,
}

impl CatalogLock {
    pub fn try_acquire(catalog_path: &Path) -> Result<Self> {
        let lock_path = lock_path_for(catalog_path)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)?;
        file.try_lock().map_err(|e| {
            Error::new(format!(
                "interim catalog lock {} is held by another operation: {e}",
                lock_path.display()
            ))
        })?;
        Ok(Self { _file: file })
    }
}

fn lock_path_for(catalog_path: &Path) -> Result<PathBuf> {
    let parent = catalog_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| Error::new("catalog path must have a parent directory"))?;
    let fname = catalog_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::new("catalog path must have a UTF-8 file name"))?;
    Ok(parent.join(format!("{fname}.lock")))
}

/// One member stored in `castellan-store`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredMember {
    pub snapshot_id: String,
    pub sha256: String,
    pub size: u64,
}

impl StoredMember {
    pub fn validate(&self) -> Result<()> {
        if !valid_sha256(&self.snapshot_id) {
            return Err(Error::new("member snapshot_id must be 64 lowercase hex"));
        }
        if !valid_sha256(&self.sha256) {
            return Err(Error::new("member sha256 must be 64 lowercase hex"));
        }
        if self.size == 0 {
            return Err(Error::new("member size must be positive"));
        }
        Ok(())
    }
}

/// One atomic generation (root + platform) recorded in the interim catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRecord {
    pub id: String,
    pub consistency: String,
    pub root: StoredMember,
    pub platform: StoredMember,
    pub created_at_ms: i64,
}

/// One published base image recorded in the interim local catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageRecord {
    pub name: String,
    pub generation_id: String,
    pub base_squashfs_sha256: String,
    pub kernel_sha256: String,
    /// Explicit recorded operator confirmation for local/bootstrap publication (concept §8 A2).
    /// Control-plane Postgres publication approvals are enforced by `castellan-api`.
    pub operator_confirmation: String,
    pub published_by: String,
    pub published_at_ms: i64,
    pub secrets_warning_acknowledged: bool,
}

/// An orphan member snapshot ID left by a failed multi-member upload, awaiting exact-ID forget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanMember {
    pub snapshot_id: String,
    pub reason: String,
    pub recorded_at_ms: i64,
}

/// Interim file catalog persisted on disk until A4a migration (BUILD-MAP M11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterimCatalog {
    pub version: u32,
    pub tenant_id: String,
    pub generations: BTreeMap<String, GenerationRecord>,
    pub images: BTreeMap<String, ImageRecord>,
    pub orphans: Vec<OrphanMember>,
}

impl InterimCatalog {
    pub fn new(tenant_id: impl Into<String>) -> Result<Self> {
        let tenant_id = tenant_id.into();
        if !valid_name(&tenant_id) {
            return Err(Error::new("invalid tenant_id"));
        }
        Ok(Self {
            version: INTERIM_SCHEMA_VERSION,
            tenant_id,
            generations: BTreeMap::new(),
            images: BTreeMap::new(),
            orphans: Vec::new(),
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != INTERIM_SCHEMA_VERSION {
            return Err(Error::new(format!(
                "interim catalog schema version {}, expected {INTERIM_SCHEMA_VERSION}; refusing",
                self.version
            )));
        }
        if !valid_name(&self.tenant_id) {
            return Err(Error::new("invalid tenant_id in interim catalog"));
        }
        let mut committed_ids = std::collections::BTreeSet::new();
        for (gid, gen_rec) in &self.generations {
            if gid != &gen_rec.id || !valid_name(gid) {
                return Err(Error::new("mismatched or invalid generation_id"));
            }
            if gen_rec.consistency != "stopped" {
                return Err(Error::new(format!(
                    "unsupported consistency level {:?}",
                    gen_rec.consistency
                )));
            }
            gen_rec.root.validate()?;
            gen_rec.platform.validate()?;
            committed_ids.insert(gen_rec.root.snapshot_id.as_str());
            committed_ids.insert(gen_rec.platform.snapshot_id.as_str());
        }
        for (name, img) in &self.images {
            if name != &img.name || !valid_name(name) {
                return Err(Error::new("mismatched or invalid image name"));
            }
            if !self.generations.contains_key(&img.generation_id) {
                return Err(Error::new(format!(
                    "image {name} references missing generation {}",
                    img.generation_id
                )));
            }
            if !valid_sha256(&img.base_squashfs_sha256) || !valid_sha256(&img.kernel_sha256) {
                return Err(Error::new(format!("image {name} has invalid pin digest")));
            }
            if !valid_name(&img.operator_confirmation) || !valid_name(&img.published_by) {
                return Err(Error::new(format!(
                    "image {name} missing recorded operator confirmation or publisher"
                )));
            }
            if !img.secrets_warning_acknowledged {
                return Err(Error::new(format!(
                    "image {name} missing retained-secrets warning acknowledgment"
                )));
            }
        }
        for orphan in &self.orphans {
            if !valid_sha256(&orphan.snapshot_id) {
                return Err(Error::new("invalid orphan snapshot_id"));
            }
            if committed_ids.contains(orphan.snapshot_id.as_str()) {
                return Err(Error::new(format!(
                    "catalog invariant violated: orphan {} is also referenced by a committed generation",
                    orphan.snapshot_id
                )));
            }
        }
        Ok(())
    }

    /// Load and validate an existing interim catalog. Fail closed on corrupt JSON or wrong schema.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(Error::new("interim catalog exceeds 16 MiB cap"));
        }
        let cat: Self = serde_json::from_slice(&bytes)?;
        cat.validate()?;
        Ok(cat)
    }

    /// Persist atomically: mode `0600` temp file in the same directory -> `sync_all` -> rename ->
    /// parent directory `sync_all`. Callers mutating shared catalogs should hold [`CatalogLock`].
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| Error::new("catalog path must have a parent directory"))?;
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Error::new("catalog path must have a UTF-8 file name"))?;
        let bytes = serde_json::to_vec_pretty(self)?;
        let tmp = parent.join(format!(
            ".{fname}.tmp-{}-{}",
            std::process::id(),
            rand_hex(8)?
        ));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        if let Err(e) = f.write_all(&bytes).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        drop(f);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        let dir = File::open(parent)?;
        dir.sync_all()?;
        Ok(())
    }

    /// Publish an atomic generation as a named image. Refuses duplicate names/generations or
    /// missing operator confirmation / retained-secrets acknowledgment.
    pub fn publish_image(&mut self, gen_rec: GenerationRecord, img: ImageRecord) -> Result<()> {
        if self.images.contains_key(&img.name) {
            return Err(Error::new(format!("image {:?} already exists", img.name)));
        }
        if self.generations.contains_key(&gen_rec.id) {
            return Err(Error::new(format!(
                "generation {:?} already exists",
                gen_rec.id
            )));
        }
        if img.generation_id != gen_rec.id {
            return Err(Error::new("image generation_id does not match generation"));
        }
        if !img.secrets_warning_acknowledged {
            return Err(Error::new(
                "publishing requires explicit retained-secrets warning acknowledgment",
            ));
        }
        if !valid_name(&img.operator_confirmation) {
            return Err(Error::new(
                "publishing requires a recorded operator confirmation",
            ));
        }
        let mut next = self.clone();
        next.generations.insert(gen_rec.id.clone(), gen_rec);
        next.images.insert(img.name.clone(), img);
        next.validate()?;
        *self = next;
        Ok(())
    }

    pub fn record_orphan(
        &mut self,
        snapshot_id: String,
        reason: String,
        recorded_at_ms: i64,
    ) -> Result<()> {
        if !valid_sha256(&snapshot_id) {
            return Err(Error::new("invalid orphan snapshot_id"));
        }
        if !self.orphans.iter().any(|o| o.snapshot_id == snapshot_id) {
            self.orphans.push(OrphanMember {
                snapshot_id,
                reason,
                recorded_at_ms,
            });
        }
        Ok(())
    }
}

pub(crate) fn rand_hex(bytes: usize) -> Result<String> {
    use std::io::Read;
    let mut buf = vec![0u8; bytes];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(crate::hex_encode(&buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gen() -> GenerationRecord {
        GenerationRecord {
            id: "gen-1".into(),
            consistency: "stopped".into(),
            root: StoredMember {
                snapshot_id: "a".repeat(64),
                sha256: "b".repeat(64),
                size: 4096,
            },
            platform: StoredMember {
                snapshot_id: "c".repeat(64),
                sha256: "d".repeat(64),
                size: 1024,
            },
            created_at_ms: 1_700_000_000_000,
        }
    }

    fn sample_img() -> ImageRecord {
        ImageRecord {
            name: "ubuntu-24.04-agent".into(),
            generation_id: "gen-1".into(),
            base_squashfs_sha256: "1".repeat(64),
            kernel_sha256: "2".repeat(64),
            operator_confirmation: "op-confirm-1".into(),
            published_by: "pr-human-1".into(),
            published_at_ms: 1_700_000_000_000,
            secrets_warning_acknowledged: true,
        }
    }

    #[test]
    fn refuses_unconfirmed_or_unacknowledged_publish_and_roundtrips_atomically() {
        let dir = std::env::temp_dir().join(format!("cst-interim-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog.json");

        let mut cat = InterimCatalog::new("tenant-a").unwrap();
        let mut no_ack = sample_img();
        no_ack.secrets_warning_acknowledged = false;
        assert!(cat.publish_image(sample_gen(), no_ack).is_err());
        assert!(cat.images.is_empty());

        let mut no_conf = sample_img();
        no_conf.operator_confirmation = String::new();
        assert!(cat.publish_image(sample_gen(), no_conf).is_err());
        assert!(cat.images.is_empty());

        cat.publish_image(sample_gen(), sample_img()).unwrap();
        assert!(cat.publish_image(sample_gen(), sample_img()).is_err());

        // N2: an orphan ID that overlaps a committed generation must fail validate().
        let mut overlapping = cat.clone();
        overlapping
            .record_orphan("a".repeat(64), "overlap".into(), 1)
            .unwrap();
        let err = overlapping.validate().unwrap_err().to_string();
        assert!(err.contains("committed generation"), "{err}");

        let _lock = CatalogLock::try_acquire(&path).unwrap();
        // Contention refused while held.
        assert!(CatalogLock::try_acquire(&path).is_err());

        cat.save_atomic(&path).unwrap();
        let loaded = InterimCatalog::load(&path).unwrap();
        assert_eq!(loaded, cat);

        // Wrong schema version refused
        let mut v99: serde_json::Value = serde_json::to_value(&cat).unwrap();
        v99["version"] = serde_json::json!(99);
        std::fs::write(&path, serde_json::to_vec(&v99).unwrap()).unwrap();
        let err = InterimCatalog::load(&path).unwrap_err().to_string();
        assert!(err.contains("schema version"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
