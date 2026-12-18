//! Castellan tenant repository: member snapshots over `rustic_core` 0.14.0 on S3.
//!
//! One [`Store`] is one tenant repository (`s3://<bucket>/<root>/`) with fixed 1 MiB chunks and fixed
//! 32 MiB data packs ([`LAYOUT`], concept §5.1, ADR 0001). The node agent calls it; the catalog decides
//! which snapshots form a machine generation, so this crate knows only **member snapshots**: one file
//! (a disk image, or the platform bundle as opaque bytes) stored under a host field and tags.
//!
//! Rules a caller must know:
//! - Every call opens the repository afresh and reads the current index: other nodes write to it.
//! - No client cache is used; nothing of the repository is kept on local disk.
//! - A failed backup returns an error and never an ID. The engine may still have written a snapshot
//!   (it counts a read error and carries on); that snapshot is an orphan for reconciliation
//!   ([`Store::list`], [`Store::forget`]). This crate does not delete it: nodes do not delete.
//! - [`Store::prune`] is the only call that removes pack files, and only packs marked by an earlier
//!   run at least `keep_marked` ago. Instant delete is not offered.
//! - Guarded errors redact literal occurrences of the configured S3 secret and repository password;
//!   [`StoreConfig`]'s `Debug` omits those fields. This is not a process-wide output filter.
//! - The consuming process must cap `reqsign_core` at info and install a panic hook that does not
//!   emit the payload before loading credentials. Guarded engine calls refuse signer debug logging
//!   at entry and catch unwinding panics, but the panic hook runs before the catch.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    io::Read,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    str::FromStr,
    sync::Mutex,
    time::{Duration, SystemTime},
};

use bytesize::ByteSize;
use rustic_backend::BackendOptions;
use rustic_core::{
    BackupOptions, CheckOptions, ConfigOptions, Credentials, IndexedFullStatus, KeyOptions,
    LocalDestination, LsOptions, OpenStatus, ParentOptions, PathList, PruneOptions, ReadSource,
    ReadSourceEntry, Repository, RepositoryBackends, RepositoryOptions, RestoreOptions,
    RusticError, RusticResult, SnapshotOptions,
    jiff::Span,
    repofile::{
        self, BlobType, Chunker, ConfigFile, IndexFile, Metadata, Node, NodeType, PackId,
        SnapshotFile,
    },
    vfs::OpenFile,
};

type Res<T> = Result<T, Error>;

/// Chunking and packing of a repository. Fixed chunks keep 1 MiB-aligned partitions in whole chunks;
/// a pack growfactor of 0 keeps pack size from growing with the repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub fixed_chunks: bool,
    pub chunk_size: u64,
    pub pack_size: u64,
    pub pack_growfactor: u32,
}

/// The only layout Castellan creates or accepts.
pub const LAYOUT: Layout = Layout {
    fixed_chunks: true,
    chunk_size: 1 << 20,
    pack_size: 32 << 20,
    pack_growfactor: 0,
};

/// A storage failure, as one line of text.
#[derive(Debug)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<Box<RusticError>> for Error {
    fn from(e: Box<RusticError>) -> Self {
        Self(e.display_log())
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self(e.to_string())
    }
}

impl From<String> for Error {
    fn from(e: String) -> Self {
        Self(e)
    }
}

impl From<&str> for Error {
    fn from(e: &str) -> Self {
        Self(e.to_string())
    }
}

/// Where a tenant repository lives and how to open it. `Debug` leaves out both secrets.
#[derive(Clone)]
pub struct StoreConfig {
    /// S3 endpoint URL. Path-style addressing is used.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Prefix of this tenant's repository inside the bucket.
    pub root: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Password of the tenant repository key.
    pub password: String,
}

impl fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreConfig")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("root", &self.root)
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

/// ID of a member snapshot: 64 hex characters, always shown in full. Prefixes and `latest` do not parse.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotId(repofile::SnapshotId);

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.to_hex().as_str())
    }
}

impl fmt::Debug for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for SnapshotId {
    type Err = Error;

    fn from_str(s: &str) -> Res<Self> {
        Ok(Self(s.parse()?))
    }
}

/// How one member is stored. `host` is the stable per-disk field (`disk-<disk-id>`), never a node name.
#[derive(Clone, Copy, Debug)]
pub struct Member<'a> {
    /// One path component, for example `disk.raw`. A stream is stored as a file of this name. A file
    /// backup keeps the source's base name and uses this as the snapshot path, which together with
    /// `host` selects the previous snapshot to compare against.
    pub name: &'a str,
    pub host: &'a str,
    /// Each tag is non-empty and holds no comma or newline.
    pub tags: &'a [&'a str],
}

impl Member<'_> {
    fn check(&self) -> Res<()> {
        if matches!(self.name, "" | "." | "..") || self.name.contains('/') {
            return Err("member name must be one path component".into());
        }
        if self.host.is_empty() {
            return Err("member host field must not be empty".into());
        }
        if self
            .tags
            .iter()
            .any(|t| t.is_empty() || t.contains([',', '\n']))
        {
            return Err("a tag must be non-empty and hold no comma or newline".into());
        }
        Ok(())
    }

    fn snapshot(&self) -> Res<SnapshotFile> {
        // The default command is the process's argument list; a constant keeps it out of the repository.
        let mut opts = SnapshotOptions::default()
            .host(self.host.to_string())
            .command("castellan-store".to_string());
        for tag in self.tags {
            opts = opts.add_tags(tag)?;
        }
        Ok(opts.to_snapshot()?)
    }
}

/// Result of a backup that stored exactly one file without a read error.
#[derive(Clone, Debug)]
pub struct BackupSummary {
    pub id: SnapshotId,
    /// Previous snapshot of the same host field and name that rustic compared against (file backups only).
    pub parent: Option<SnapshotId>,
    /// Bytes of the member.
    pub bytes: u64,
    pub data_blobs: u64,
    /// Bytes this snapshot added to the repository, after compression and encryption.
    pub data_added_packed: u64,
}

/// A member snapshot as listed from the repository.
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub id: SnapshotId,
    pub host: String,
    /// Sorted.
    pub tags: Vec<String>,
    pub time: SystemTime,
}

/// Index totals of a repository.
#[derive(Clone, Copy, Debug)]
pub struct Usage {
    /// Packed bytes of every blob the index holds as live (data and tree).
    pub live_packed_bytes: u64,
    pub data_packs: u64,
    pub largest_data_pack: u64,
}

/// What one prune run did. Pack IDs are hex.
#[derive(Clone, Debug)]
pub struct PruneReport {
    /// Packs marked for deletion and still present after this run.
    pub marked: BTreeSet<String>,
    /// Pack files this run removed.
    pub deleted: BTreeSet<String>,
    /// Pack files this run wrote by repacking. A run that deletes can also repack (measured in the
    /// P1 receipt): the packs it replaced are in `marked` and go in a later run.
    pub written: BTreeSet<String>,
    /// Pack files present after this run.
    pub pack_files: usize,
    /// Pack files no index referenced before this run (for example from a killed upload).
    pub unreferenced: u64,
}

/// One tenant repository.
pub struct Store {
    backends: RepositoryBackends,
    creds: Credentials,
    secrets: [String; 2],
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").finish_non_exhaustive()
    }
}

impl Store {
    /// Create the repository with [`LAYOUT`]. Fails if `root` already holds one.
    pub fn init(cfg: &StoreConfig) -> Result<Self, Error> {
        let store = Self::new(cfg)?;
        store.guard(|| {
            let layout = ConfigOptions::default()
                .set_chunker(Chunker::FixedSize)
                .set_chunk_size(ByteSize::b(LAYOUT.chunk_size))
                .set_datapack_size(ByteSize::b(LAYOUT.pack_size))
                .set_datapack_growfactor(LAYOUT.pack_growfactor);
            let repo = store
                .base()?
                .init(&store.creds, &KeyOptions::default(), &layout)?;
            accept(layout_of(repo.config()))
        })?;
        Ok(store)
    }

    /// Open an existing repository. Fails on a wrong password and on any layout other than [`LAYOUT`].
    pub fn open(cfg: &StoreConfig) -> Result<Self, Error> {
        let store = Self::new(cfg)?;
        accept(store.layout()?)?;
        Ok(store)
    }

    /// The layout stored in the repository's own config file.
    pub fn layout(&self) -> Result<Layout, Error> {
        self.guard(|| Ok(layout_of(self.repo()?.config())))
    }

    /// Back up a regular file. A file whose size, mtime, ctime and inode equal those recorded in the
    /// previous snapshot of this host field and name is **not read again** (the engine's parent
    /// detection, concept §5.1). To read every byte regardless, pass the opened file to
    /// [`Store::backup_stream`], which is also the call for block devices.
    pub fn backup_file(&self, path: &Path, member: &Member) -> Result<BackupSummary, Error> {
        self.guard(|| {
            member.check()?;
            let path = std::fs::canonicalize(path)?;
            if !std::fs::metadata(&path)?.is_file() {
                return Err(format!("{} is not a regular file", path.display()).into());
            }
            let source = PathList::from_string(path.to_str().ok_or("path is not UTF-8")?)?;
            let opts = BackupOptions::default().as_path(PathBuf::from(member.name));
            let repo = self.repo()?.to_indexed_ids()?;
            summary(repo.backup(&opts, &source, member.snapshot()?)?)
        })
    }

    /// Back up everything `reader` yields (a block device, a pipe, bytes in memory) as `member.name`.
    /// Every byte is read; no previous snapshot is consulted.
    pub fn backup_stream(
        &self,
        reader: impl Read + Send + 'static,
        member: &Member,
    ) -> Result<BackupSummary, Error> {
        self.guard(|| {
            member.check()?;
            let name = PathBuf::from(member.name);
            let source = Stream {
                name: name.clone(),
                reader: Mutex::new(Some(reader)),
            };
            // A stream has no metadata to compare, so the engine would take an earlier stream of the
            // same host field and name for "unchanged" and store its content without reading this one.
            let opts = BackupOptions::default().parent_opts(ParentOptions::default().force(true));
            let repo = self.repo()?.to_indexed_ids()?;
            summary(repo.archive(&opts, &source, member.snapshot()?, &[name])?)
        })
    }

    /// Restore a member into the new directory `dest` (mode 0700; its parent must exist and `dest`
    /// must not). Zero chunks are left as holes. Returns the restored file; on failure `dest` is removed.
    pub fn restore(&self, id: &SnapshotId, dest: &Path) -> Result<PathBuf, Error> {
        let mut created = false;
        let out = self.guard(|| {
            let repo = self.repo()?.to_indexed()?;
            let (root, path, _) = member_node(&repo, id)?;
            std::fs::DirBuilder::new().mode(0o700).create(dest)?;
            created = true;
            let dir = format!("{}/", dest.to_str().ok_or("destination is not UTF-8")?);
            let target = LocalDestination::new(&dir, false, false)?;
            // The restored file belongs to the caller, not to whoever owned the source on its node.
            let mut opts = RestoreOptions::default().no_ownership(true);
            // `SparseRestore` cannot be named: rustic_core 0.14.0 does not re-export it (spike P1, F-P1-1).
            opts.sparse =
                Some(serde_json::from_str("\"ByContent\"").map_err(|e| Error(e.to_string()))?);
            let nodes = repo.ls(&root, &LsOptions::default())?;
            let plan = repo.prepare_restore(&opts, nodes.clone(), &target, false)?;
            repo.restore(plan, &opts, nodes, &target)?;
            let file = dest.join(path);
            if !file.is_file() {
                return Err(format!("restore of {id} left no file").into());
            }
            Ok(file)
        });
        if out.is_err() && created {
            let _ = std::fs::remove_dir_all(dest);
        }
        out
    }

    /// Open a member for byte-range reads without restoring it.
    pub fn reader(&self, id: &SnapshotId) -> Result<Reader, Error> {
        self.guard(|| {
            let repo = self.repo()?.to_indexed()?;
            let (_, _, node) = member_node(&repo, id)?;
            let file = repo.open_file(&node)?;
            // A member stored from a stream has no size in its metadata, so add up its chunks.
            let mut size = 0;
            for chunk in node.content.iter().flatten() {
                size += u64::from(repo.get_index_entry(chunk)?.data_length());
            }
            Ok(Reader {
                repo,
                file,
                size,
                secrets: self.secrets.clone(),
            })
        })
    }

    /// Every snapshot in the repository.
    pub fn list(&self) -> Result<Vec<Snapshot>, Error> {
        self.guard(|| {
            let all = self.repo()?.get_all_snapshots()?;
            Ok(all
                .into_iter()
                .map(|s| Snapshot {
                    id: SnapshotId(s.id),
                    host: s.hostname,
                    tags: s.tags.formatln().lines().map(String::from).collect(),
                    time: SystemTime::from(&s.time),
                })
                .collect())
        })
    }

    /// Remove exactly these snapshots. Refuse before deleting if the preflight list lacks any ID.
    /// Deletion is not transactional: reconcile the remaining IDs after a backend error.
    /// No pack is touched: space returns through [`Store::prune`].
    pub fn forget(&self, ids: &[SnapshotId]) -> Result<(), Error> {
        self.guard(|| {
            let repo = self.repo()?;
            let have: BTreeSet<repofile::SnapshotId> = repo.list()?.collect();
            if let Some(missing) = ids.iter().find(|id| !have.contains(&id.0)) {
                return Err(format!(
                    "snapshot {missing} is not in the repository; nothing forgotten"
                )
                .into());
            }
            let ids: Vec<_> = ids.iter().map(|id| id.0).collect();
            Ok(repo.delete_snapshots(&ids)?)
        })
    }

    /// One prune run: mark packs no snapshot uses, and delete packs that an earlier run marked at
    /// least `keep_marked` ago. Two runs make the two phases. `keep_marked` must exceed the longest
    /// job that can still be using the repository (concept §5.6); zero is only for a repository
    /// nothing else can touch.
    pub fn prune(&self, keep_marked: Duration) -> Result<PruneReport, Error> {
        self.guard(|| {
            let grace = Span::try_from(keep_marked).map_err(|e| Error(e.to_string()))?;
            let opts = PruneOptions::default().keep_marked(grace);
            let repo = self.repo()?;
            // ponytail: two extra pack listings per run to report exact deletions; drop if LIST cost matters.
            let before: BTreeSet<PackId> = repo.list()?.collect();
            let plan = repo.prune_plan(&opts)?;
            let unreferenced = plan.stats.packs_unref;
            repo.prune(&opts, plan)?;
            let after: BTreeSet<PackId> = repo.list()?.collect();
            let mut marked = BTreeSet::new();
            for file in repo.stream_files::<IndexFile>()? {
                marked.extend(file?.1.packs_to_delete.iter().map(|p| hex(p.id)));
            }
            Ok(PruneReport {
                marked,
                deleted: before.difference(&after).map(|p| hex(*p)).collect(),
                written: after.difference(&before).map(|p| hex(*p)).collect(),
                pack_files: after.len(),
                unreferenced,
            })
        })
    }

    /// Check the repository and read every pack. Returns the warnings (for example packs no index
    /// references); any error-level finding fails the call.
    pub fn check(&self) -> Result<Vec<String>, Error> {
        self.guard(|| {
            let results = self
                .repo()?
                .check(CheckOptions::default().read_data(true))?;
            let findings: Vec<String> = results
                .0
                .iter()
                .map(|(level, finding)| format!("{level:?}: {finding}"))
                .collect();
            if results.is_ok().is_err() {
                return Err(format!("check found errors: {}", findings.join("; ")).into());
            }
            Ok(findings)
        })
    }

    /// Index totals.
    pub fn usage(&self) -> Result<Usage, Error> {
        self.guard(|| {
            let info = self.repo()?.infos_index()?;
            let data = info.packs.iter().find(|p| p.blob_type == BlobType::Data);
            Ok(Usage {
                live_packed_bytes: info.blobs.iter().map(|b| b.size).sum(),
                data_packs: data.map_or(0, |p| p.count),
                largest_data_pack: data.and_then(|p| p.max_size).unwrap_or(0),
            })
        })
    }

    fn new(cfg: &StoreConfig) -> Res<Self> {
        let secrets = [cfg.secret_access_key.clone(), cfg.password.clone()];
        if secrets.iter().any(String::is_empty) {
            return Err("S3 secret access key and repository password must not be empty".into());
        }
        let backends = guard(&secrets, || {
            let opts: BTreeMap<String, String> = [
                ("bucket", cfg.bucket.as_str()),
                ("root", cfg.root.as_str()),
                ("endpoint", cfg.endpoint.as_str()),
                ("region", cfg.region.as_str()),
                ("access_key_id", cfg.access_key_id.as_str()),
                ("secret_access_key", cfg.secret_access_key.as_str()),
                ("enable_virtual_host_style", "false"),
                // Only the credentials given here: no environment, profile files or instance metadata.
                ("disable_config_load", "true"),
                ("disable_ec2_metadata", "true"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
            Ok(BackendOptions::default()
                .repository("opendal:s3")
                .options(opts)
                .to_backends()?)
        })?;
        Ok(Self {
            backends,
            creds: Credentials::Password(cfg.password.clone()),
            secrets,
        })
    }

    fn base(&self) -> Res<Repository<()>> {
        let opts = RepositoryOptions::default().no_cache(true);
        Ok(Repository::new(&opts, &self.backends)?)
    }

    fn repo(&self) -> Res<Repository<OpenStatus>> {
        Ok(self.base()?.open(&self.creds)?)
    }

    fn guard<T>(&self, f: impl FnOnce() -> Res<T>) -> Res<T> {
        guard(&self.secrets, f)
    }
}

/// Byte-range access to one member. It reads through the index as it was when opened: once a prune
/// has removed or repacked its packs, reads fail, so a reader must not outlive the job deadline.
pub struct Reader {
    repo: Repository<IndexedFullStatus>,
    file: OpenFile,
    size: u64,
    secrets: [String; 2],
}

impl Reader {
    /// Size of the member in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Up to `len` bytes at `offset`, clipped to the end of the member.
    /// Requests larger than 8 MiB are rejected before clipping, even at or past EOF.
    pub fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, Error> {
        if len > 8 << 20 {
            return Err("range read exceeds 8 MiB".into());
        }
        let remaining = self.size.saturating_sub(offset);
        if len == 0 || remaining == 0 {
            return Ok(Vec::new());
        }
        let len = len.min(usize::try_from(remaining).unwrap_or(usize::MAX));
        guard(&self.secrets, || {
            let offset = usize::try_from(offset).map_err(|e| Error(e.to_string()))?;
            Ok(self.repo.read_file_at(&self.file, offset, len)?.to_vec())
        })
    }
}

/// A reader as a rustic backup source of one file.
struct Stream<R> {
    name: PathBuf,
    reader: Mutex<Option<R>>,
}

impl<R: Read + Send + 'static> ReadSource for Stream<R> {
    type Open = R;
    type Iter = std::iter::Once<RusticResult<ReadSourceEntry<R>>>;

    fn size(&self) -> RusticResult<Option<u64>> {
        Ok(None)
    }

    fn entries(&self) -> Self::Iter {
        std::iter::once(Ok(ReadSourceEntry {
            path: self.name.clone(),
            node: Node::new_node(self.name.as_os_str(), NodeType::File, Metadata::default()),
            open: self.reader.lock().unwrap().take(),
        }))
    }
}

/// Every call into the storage engine goes through here: refuse while the signer would log the S3
/// secret, turn an engine panic into an error, and strip both secrets from any error text.
fn guard<T>(secrets: &[String; 2], f: impl FnOnce() -> Res<T>) -> Res<T> {
    if log::log_enabled!(target: "reqsign_core::api", log::Level::Debug) {
        return Err(
            "refused: debug logging is enabled for reqsign_core, which prints S3 credentials; \
             cap log target `reqsign_core` at info"
                .into(),
        );
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|panic| {
            let text = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            Err(Error(format!("storage engine panicked: {text}")))
        })
        .map_err(|Error(text)| {
            Error(
                secrets
                    .iter()
                    .fold(text, |t, s| t.replace(s.as_str(), "<redacted>")),
            )
        })
}

fn layout_of(config: &ConfigFile) -> Layout {
    let (pack_size, pack_growfactor, _) = config.packsize(BlobType::Data);
    Layout {
        fixed_chunks: config.chunker() == Chunker::FixedSize,
        chunk_size: config.chunk_size() as u64,
        pack_size: u64::from(pack_size),
        pack_growfactor,
    }
}

fn accept(found: Layout) -> Res<()> {
    if found != LAYOUT {
        return Err(format!("repository layout is {found:?}, not {LAYOUT:?}").into());
    }
    Ok(())
}

fn summary(snapshot: SnapshotFile) -> Res<BackupSummary> {
    let s = snapshot.summary.as_ref().ok_or("snapshot has no summary")?;
    // The engine counts a source error, drops the file and still saves the snapshot.
    if s.error_count != 0 || s.total_files_processed != 1 {
        return Err(format!(
            "backup incomplete: {} read error(s), {} file(s) stored; snapshot {} is an orphan",
            s.error_count,
            s.total_files_processed,
            SnapshotId(snapshot.id)
        )
        .into());
    }
    Ok(BackupSummary {
        id: SnapshotId(snapshot.id),
        parent: snapshot.parent.map(SnapshotId),
        bytes: s.total_bytes_processed,
        data_blobs: s.data_blobs,
        data_added_packed: s.data_added_packed,
    })
}

/// The snapshot's root, and the path and node of the one file a member snapshot holds.
fn member_node(
    repo: &Repository<IndexedFullStatus>,
    id: &SnapshotId,
) -> Res<(Node, PathBuf, Node)> {
    let root = repo.node_from_snapshot_path(&id.to_string(), |_| true)?;
    let mut nodes = repo
        .ls(&root, &LsOptions::default())?
        .collect::<RusticResult<Vec<_>>>()?;
    match (nodes.pop(), nodes.is_empty()) {
        (Some((path, node)), true) if node.is_file() => Ok((root, path, node)),
        _ => Err(format!("snapshot {id} does not hold exactly one file").into()),
    }
}

fn hex(id: PackId) -> String {
    id.to_hex().as_str().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> StoreConfig {
        StoreConfig {
            endpoint: "http://127.0.0.1:1".into(),
            region: "r".into(),
            bucket: "b".into(),
            root: "/t".into(),
            access_key_id: "AKID".into(),
            secret_access_key: "s3-secret-value".into(),
            password: "repo-password-value".into(),
        }
    }

    #[test]
    fn debug_and_errors_never_show_secrets() {
        let c = cfg();
        let shown = format!("{c:?}");
        assert!(shown.contains("AKID"));
        assert!(!shown.contains("s3-secret-value") && !shown.contains("repo-password-value"));
        let secrets = [c.secret_access_key.clone(), c.password.clone()];
        let e = guard::<()>(&secrets, || {
            Err("PUT failed with s3-secret-value and repo-password-value".into())
        });
        assert_eq!(
            e.unwrap_err().to_string(),
            "PUT failed with <redacted> and <redacted>"
        );
    }

    #[test]
    fn an_engine_panic_becomes_an_error() {
        let secrets = ["s3-secret-value".to_string(), "pw-value".to_string()];
        let e = guard::<()>(&secrets, || panic!("boom pw-value"));
        assert_eq!(
            e.unwrap_err().to_string(),
            "storage engine panicked: boom <redacted>"
        );
    }

    #[test]
    fn empty_secrets_are_refused_before_any_request() {
        for c in [
            StoreConfig {
                secret_access_key: String::new(),
                ..cfg()
            },
            StoreConfig {
                password: String::new(),
                ..cfg()
            },
        ] {
            let e = Store::open(&c).unwrap_err().to_string();
            assert!(e.contains("empty"), "{e}");
        }
    }

    #[test]
    fn snapshot_id_is_full_hex() {
        let hex = "0123456789abcdef".repeat(4);
        let id: SnapshotId = hex.parse().unwrap();
        assert_eq!(id.to_string(), hex);
        assert_eq!(format!("{id:?}"), hex);
        for bad in [
            "",
            "latest",
            &hex[..8],
            &format!("{hex}00"),
            &"g".repeat(64),
        ] {
            assert!(bad.parse::<SnapshotId>().is_err(), "{bad}");
        }
    }

    #[test]
    fn member_names_hosts_and_tags_are_validated() {
        let ok = Member {
            name: "disk.raw",
            host: "disk-1",
            tags: &["machine=m1", "gen=1"],
        };
        assert!(ok.check().is_ok());
        for name in ["", ".", "..", "a/b", "/abs", "a/"] {
            assert!(Member { name, ..ok }.check().is_err(), "name {name:?}");
        }
        assert!(Member { host: "", ..ok }.check().is_err());
        for tag in ["", "a,b", "a\nb"] {
            let tags = &[tag];
            assert!(Member { tags, ..ok }.check().is_err(), "tag {tag:?}");
        }
    }
}
