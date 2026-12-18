//! Interim file catalog for slices A2 and A3 (concept §5.5, §8 A2/A3; BUILD-MAP M11).
//!
//! Persisted as schema-versioned JSON (`version: 1`) with `0600` temp file + `sync_all` +
//! atomic rename + parent directory `sync_all`. Refuses unknown versions, malformed JSON,
//! duplicate image names, or publishing without a recorded approval reference and
//! retained-secrets warning acknowledgment.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Error, Result, valid_name, valid_sha256};

pub const INTERIM_SCHEMA_VERSION: u32 = 1;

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

/// One published image pinned to a committed generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageRecord {
    pub name: String,
    pub generation_id: String,
    pub base_squashfs_sha256: String,
    pub kernel_sha256: String,
    pub publication_approval_id: String,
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
            if !valid_name(&img.publication_approval_id) || !valid_name(&img.published_by) {
                return Err(Error::new(format!(
                    "image {name} missing recorded publication approval or publisher"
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
    /// parent directory `sync_all`.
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

    /// Publish an atomic generation as a named image. Refuses duplicate names or missing
    /// confirmation/approval metadata.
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
        if !valid_name(&img.publication_approval_id) {
            return Err(Error::new(
                "publishing requires a recorded publication approval id",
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
        self.orphans.push(OrphanMember {
            snapshot_id,
            reason,
            recorded_at_ms,
        });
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
            publication_approval_id: "pub-apr-1".into(),
            published_by: "pr-human-1".into(),
            published_at_ms: 1_700_000_000_000,
            secrets_warning_acknowledged: true,
        }
    }

    #[test]
    fn refuses_unapproved_or_unacknowledged_publish_and_roundtrips_atomically() {
        let dir = std::env::temp_dir().join(format!("cst-interim-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("catalog.json");

        let mut cat = InterimCatalog::new("tenant-a").unwrap();
        let mut no_ack = sample_img();
        no_ack.secrets_warning_acknowledged = false;
        assert!(cat.publish_image(sample_gen(), no_ack).is_err());
        assert!(cat.images.is_empty());

        let mut no_apr = sample_img();
        no_apr.publication_approval_id = String::new();
        assert!(cat.publish_image(sample_gen(), no_apr).is_err());
        assert!(cat.images.is_empty());

        cat.publish_image(sample_gen(), sample_img()).unwrap();
        assert!(cat.publish_image(sample_gen(), sample_img()).is_err());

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
