//! Castellan spike P1: drive rustic_core 0.14 / rustic_backend 0.8 as a library (no CLI).
//!
//! Pass criteria (concept §9 P1):
//! - init with fixed 1 MiB chunks and fixed 32 MiB packs (growfactor 0), read back from the repo config;
//! - backup, then restore without a client cache: SHA-256 equal to the source;
//! - exact-ID forget, then two-phase prune checked on exact pack-ID sets;
//! - range reads that cross chunk and GPT partition boundaries equal the source bytes.
//!
//! Every check is an `ensure!`; the first failure exits non-zero. Credentials come from the environment
//! (throwaway values for a loopback-only SeaweedFS).
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

use anyhow::{Context, Result, ensure};
use bytesize::ByteSize;
use rustic_backend::BackendOptions;
use rustic_core::{
    BackupOptions, CheckOptions, ConfigOptions, Credentials, KeyOptions, LocalDestination,
    LsOptions, PathList, PruneOptions, Repository, RepositoryBackends, RepositoryOptions,
    RestoreOptions, SnapshotOptions,
    jiff::Span,
    repofile::{BlobType, Chunker, IndexFile, PackId, SnapshotFile, SnapshotId},
};
use sha2::{Digest, Sha256};

const MIB: u64 = 1 << 20;

fn pass(msg: impl AsRef<str>) {
    println!("ASSERT PASS: {}", msg.as_ref());
}

fn env(k: &str) -> Result<String> {
    std::env::var(k).with_context(|| format!("missing env {k}"))
}

struct Ctx {
    endpoint: String,
    bucket: String,
    key: String,
    secret: String,
    creds: Credentials,
}

impl Ctx {
    fn backends(&self, root: &str) -> Result<RepositoryBackends> {
        let opts: BTreeMap<String, String> = [
            ("bucket", self.bucket.as_str()),
            ("root", root),
            ("endpoint", self.endpoint.as_str()),
            ("region", "us-east-1"),
            ("access_key_id", self.key.as_str()),
            ("secret_access_key", self.secret.as_str()),
            ("enable_virtual_host_style", "false"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        Ok(BackendOptions::default()
            .repository("opendal:s3")
            .options(opts)
            .to_backends()?)
    }

    /// A repository handle with the client cache disabled, so every read goes to S3.
    fn repo(&self, root: &str) -> Result<Repository<rustic_core::OpenStatus>> {
        let ropts = RepositoryOptions::default().no_cache(true);
        Ok(Repository::new(&ropts, &self.backends(root)?)?.open(&self.creds)?)
    }
}

fn sha256(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

fn alloc_kib(path: &Path) -> Result<u64> {
    Ok(std::fs::metadata(path)?.blocks() * 512 / 1024)
}

/// APFS clone (`cp -c`) keeps the copy sparse and costs no space.
fn clone_file(src: &Path, dst: &Path) -> Result<()> {
    let st = Command::new("cp").arg("-c").arg(src).arg(dst).status()?;
    ensure!(
        st.success(),
        "cp -c {} {} failed",
        src.display(),
        dst.display()
    );
    Ok(())
}

/// Overwrite `len` bytes at `off` with /dev/urandom (incompressible change).
fn write_random(path: &Path, off: u64, len: u64) -> Result<()> {
    let mut rnd = File::open("/dev/urandom")?;
    let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
    f.seek(SeekFrom::Start(off))?;
    let mut buf = vec![0u8; MIB as usize];
    for _ in 0..len / MIB {
        rnd.read_exact(&mut buf)?;
        f.write_all(&buf)?;
    }
    f.sync_all()?;
    Ok(())
}

fn backup(ctx: &Ctx, root: &str, path: &Path, host: &str, tag: &str) -> Result<SnapshotFile> {
    let repo = ctx.repo(root)?.to_indexed_ids()?;
    let snap = SnapshotOptions::default()
        .host(host.to_string())
        .add_tags(tag)?
        .to_snapshot()?;
    let src = PathList::from_string(path.to_str().context("non-utf8 path")?)?.sanitize()?;
    // Stable stored path "disk.raw": the parent is found by host + path, as in concept §5.1.
    let opts = BackupOptions::default().as_path(PathBuf::from("disk.raw"));
    let t = Instant::now();
    let s = repo.backup(&opts, &src, snap)?;
    let sum = s.summary.as_ref().context("no summary")?;
    println!(
        "backup {tag} host={host} id={} data_blobs={} data_added={} data_added_packed={} wall_s={:.2}",
        s.id.to_hex().as_str(),
        sum.data_blobs,
        sum.data_added,
        sum.data_added_packed,
        t.elapsed().as_secs_f64()
    );
    Ok(s)
}

/// Restore one snapshot without client cache, sparse by content, into `dir`; returns the restored file.
fn restore(ctx: &Ctx, root: &str, id: &SnapshotId, dir: &Path) -> Result<PathBuf> {
    let _ = std::fs::remove_dir_all(dir);
    let repo = ctx.repo(root)?.to_indexed()?;
    let node = repo.node_from_snapshot_path(id.to_hex().as_str(), |_| true)?;
    let ls = repo.ls(&node, &LsOptions::default())?;
    let dest = LocalDestination::new(&format!("{}/", dir.display()), true, !node.is_dir())?;
    let mut ro = RestoreOptions::default();
    // `SparseRestore` is not re-exported by rustic_core 0.14 (its module is pub(crate)), so a library
    // user cannot name it. It derives Deserialize, so the value is built through serde (finding F-P1-1).
    ro.sparse = Some(serde_json::from_str("\"ByContent\"")?);
    let t = Instant::now();
    let plan = repo.prepare_restore(&ro, ls.clone(), &dest, false)?;
    repo.restore(plan, &ro, ls, &dest)?;
    println!(
        "restore {} wall_s={:.2}",
        id.to_hex().as_str(),
        t.elapsed().as_secs_f64()
    );
    // Exactly one regular file must come out of a one-disk snapshot; report where rustic put it.
    let mut files = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let ft = e.file_type()?;
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                files.push(e.path());
            }
        }
    }
    ensure!(
        files.len() == 1,
        "expected one restored file, found {files:?}"
    );
    let out = files.remove(0);
    println!("restored file {}", out.strip_prefix(dir)?.display());
    Ok(out)
}

fn packs(repo: &Repository<rustic_core::OpenStatus>) -> Result<BTreeSet<PackId>> {
    Ok(repo.list::<PackId>()?.collect())
}

fn marked(repo: &Repository<rustic_core::OpenStatus>) -> Result<(BTreeSet<PackId>, usize)> {
    let mut m = BTreeSet::new();
    let mut recover = 0;
    for r in repo.stream_files::<IndexFile>()? {
        let (_, f) = r?;
        m.extend(f.packs_to_delete.iter().map(|p| p.id));
        recover += f.packs_to_recover.len();
    }
    Ok((m, recover))
}

fn live_bytes(repo: &Repository<rustic_core::OpenStatus>) -> Result<u64> {
    Ok(repo.infos_index()?.blobs.iter().map(|b| b.size).sum())
}

/// GPT partitions (first LBA, last LBA) from a 512-byte-sector disk; partition bounds are untrusted
/// input (concept §5.3), so they are checked against the disk size.
fn gpt_partitions(f: &File, size: u64) -> Result<Vec<(u64, u64)>> {
    let mut hdr = [0u8; 92];
    f.read_exact_at(&mut hdr, 512)?;
    ensure!(&hdr[..8] == b"EFI PART", "no GPT header at LBA 1");
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into()?);
    let n = u32::from_le_bytes(hdr[80..84].try_into()?) as u64;
    let esz = u32::from_le_bytes(hdr[84..88].try_into()?) as u64;
    ensure!(esz >= 128 && n <= 256, "implausible GPT entry table");
    let mut out = vec![];
    for i in 0..n {
        let mut e = vec![0u8; esz as usize];
        f.read_exact_at(&mut e, entries_lba * 512 + i * esz)?;
        if e[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64::from_le_bytes(e[32..40].try_into()?);
        let last = u64::from_le_bytes(e[40..48].try_into()?);
        ensure!(
            first <= last && (last + 1) * 512 <= size,
            "partition {i} out of bounds"
        );
        out.push((first, last));
    }
    ensure!(!out.is_empty(), "no partitions");
    Ok(out)
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let args: Vec<String> = std::env::args().collect();
    ensure!(args.len() == 3, "usage: castellan-p1 <disk.raw> <workdir>");
    let img = PathBuf::from(&args[1]);
    let work = PathBuf::from(&args[2]);
    // The work root must not exist: everything deleted later lives under it, so the run owns it.
    std::fs::create_dir(&work)
        .with_context(|| format!("work root {} must not exist", work.display()))?;
    let ctx = Ctx {
        endpoint: env("P1_ENDPOINT")?,
        bucket: env("P1_BUCKET")?,
        key: env("P1_S3_KEY")?,
        secret: env("P1_S3_SECRET")?,
        creds: Credentials::Password(env("P1_PASSWORD")?),
    };
    let size = std::fs::metadata(&img)?.len();
    let img_hash = sha256(&img)?;
    println!(
        "image {} sha256={img_hash} apparent={size} alloc_kib={}",
        img.display(),
        alloc_kib(&img)?
    );

    // --- P1-1 init with fixed chunks and fixed packs, verified from the stored config.
    println!("\n=== P1-1 init");
    let main = "/p1/main";
    let cfg_opts = ConfigOptions::default()
        .set_chunker(Chunker::FixedSize)
        .set_chunk_size(ByteSize::mib(1))
        .set_datapack_size(ByteSize::mib(32))
        .set_datapack_growfactor(0u32);
    let init = |root: &str| -> Result<()> {
        let ropts = RepositoryOptions::default().no_cache(true);
        Repository::new(&ropts, &ctx.backends(root)?)?.init(
            &ctx.creds,
            &KeyOptions::default(),
            &cfg_opts,
        )?;
        Ok(())
    };
    init(main)?;
    {
        let repo = ctx.repo(main)?;
        let c = repo.config();
        let (dsize, dgrow, _) = c.packsize(BlobType::Data);
        println!(
            "config: chunker={} chunk_size={} datapack_size={dsize} datapack_growfactor={dgrow}",
            c.chunker(),
            c.chunk_size()
        );
        ensure!(
            c.chunker() == Chunker::FixedSize,
            "chunker is {}",
            c.chunker()
        );
        ensure!(
            c.chunk_size() == MIB as usize,
            "chunk size {}",
            c.chunk_size()
        );
        ensure!(
            dsize == 32 * MIB as u32 && dgrow == 0,
            "datapack {dsize}/{dgrow}"
        );
        pass("repo config read back: fixed_size, 1 MiB chunks, 32 MiB data packs, growfactor 0");
    }

    // --- P1-2 backups: gen1 (pristine), gen2 (+200 MiB), branch (gen1 + 100 MiB on another disk).
    println!("\n=== P1-2 backups");
    let a = work.join("a.raw");
    let b = work.join("b.raw");
    for p in [&a, &b] {
        let _ = std::fs::remove_file(p);
    }
    clone_file(&img, &a)?;
    let gen1 = backup(&ctx, main, &a, "disk-a", "gen=1")?;
    let g1h = sha256(&a)?;
    ensure!(g1h == img_hash, "gen1 source differs from image");
    let p1 = gen1.summary.as_ref().unwrap().data_added_packed;
    ensure!(p1 < 400_000_000, "gen1 packed {p1}");
    pass(format!("gen1 packed {p1} B < 400,000,000 B"));

    for off in [500, 900, 1500, 2500] {
        write_random(&a, off * MIB, 50 * MIB)?;
    }
    let g2h = sha256(&a)?;
    let gen2 = backup(&ctx, main, &a, "disk-a", "gen=2")?;
    let p2 = gen2.summary.as_ref().unwrap().data_added_packed;
    ensure!((200 * MIB..=215 * MIB).contains(&p2), "gen2 packed {p2}");
    ensure!(gen2.parent == Some(gen1.id), "gen2 parent is not gen1");
    pass(format!(
        "gen2 packed {p2} B within [200,215] MiB; parent = gen1"
    ));

    clone_file(&img, &b)?;
    write_random(&b, 1200 * MIB, 100 * MIB)?;
    let brh = sha256(&b)?;
    let branch = backup(&ctx, main, &b, "disk-b", "branch")?;
    let pb = branch.summary.as_ref().unwrap().data_added_packed;
    ensure!((100 * MIB..=108 * MIB).contains(&pb), "branch packed {pb}");
    pass(format!(
        "branch packed {pb} B within [100,108] MiB (shares gen1's unchanged chunks)"
    ));

    {
        let repo = ctx.repo(main)?;
        let ii = repo.infos_index()?;
        for p in &ii.packs {
            println!(
                "packs {:?}: count={} min={:?} max={:?}",
                p.blob_type, p.count, p.min_size, p.max_size
            );
        }
        let data = ii
            .packs
            .iter()
            .find(|p| p.blob_type == BlobType::Data)
            .context("no data packs")?;
        let max = data.max_size.unwrap_or(0);
        ensure!(
            max <= 36 * MIB,
            "data pack {max} B exceeds 36 MiB: pack size is not fixed"
        );
        pass(format!(
            "largest data pack {max} B <= 36 MiB with growfactor 0 (target 32 MiB)"
        ));
        println!("live index payload {} B", live_bytes(&repo)?);
    }

    // --- P1-3 restore without client cache, byte-identical and sparse.
    println!("\n=== P1-3 restore");
    let r = restore(&ctx, main, &gen2.id, &work.join("rs"))?;
    let rh = sha256(&r)?;
    let ra = alloc_kib(&r)?;
    println!("restored sha256={rh} alloc_kib={ra}");
    ensure!(rh == g2h, "gen2 restore hash mismatch");
    pass("gen2 restore byte-identical");
    ensure!(ra < 1_700_000, "restore not sparse: {ra} KiB");
    pass(format!("sparse restore allocates {ra} KiB < 1,700,000 KiB"));

    // --- P1-4 range reads across chunk and partition boundaries (no restore).
    println!("\n=== P1-4 range reads");
    {
        let repo = ctx.repo(main)?.to_indexed()?;
        let root = repo.node_from_snapshot_path(gen2.id.to_hex().as_str(), |_| true)?;
        let node = repo
            .ls(&root, &LsOptions::default())?
            .filter_map(Result::ok)
            .map(|(_, n)| n)
            .find(|n| n.is_file())
            .context("no file node in gen2")?;
        let of = repo.open_file(&node)?;
        let src = File::open(&a)?;
        let mut cases: Vec<(u64, u64, &str)> = vec![
            (0, 4096, "protective MBR + GPT header"),
            (MIB - 100, 200, "first chunk boundary"),
            (500 * MIB - 512, 1024, "into a changed region"),
            (550 * MIB - 10, 20, "out of a changed region"),
            (777 * MIB + 123, 3 * MIB + MIB / 2, "spans 4 chunks"),
            (size - 100, 1000, "clamped at end of file"),
            (size + 10, 10, "past end of file"),
        ];
        let parts = gpt_partitions(&src, size)?;
        let mut owned = vec![];
        for (i, (f, l)) in parts.iter().enumerate() {
            owned.push((
                f * 512 - 2048,
                4096,
                format!("partition {i} start (LBA {f})"),
            ));
            owned.push((
                (l + 1) * 512 - 2048,
                4096,
                format!("partition {i} end (LBA {l})"),
            ));
        }
        for (o, l, n) in &owned {
            cases.push((*o, *l, n.as_str()));
        }
        for (off, len, name) in cases {
            let got = repo.read_file_at(&of, off as usize, len as usize)?;
            let want_len = len.min(size.saturating_sub(off)) as usize;
            let mut want = vec![0u8; want_len];
            if want_len > 0 {
                src.read_exact_at(&mut want, off)?;
            }
            ensure!(
                got.as_ref() == want.as_slice(),
                "range read mismatch at {off}+{len} ({name})"
            );
            pass(format!(
                "range read {off}+{len} = {} B equals source ({name})",
                got.len()
            ));
        }
    }

    // --- P1-5 exact-ID forget, then two-phase prune on exact pack-ID sets.
    println!("\n=== P1-5 forget + two-phase prune");
    let repo = ctx.repo(main)?;
    let lb0 = live_bytes(&repo)?;
    let p0 = packs(&repo)?;
    repo.delete_snapshots(&[branch.id])?;
    let ids: BTreeSet<SnapshotId> = repo
        .get_all_snapshots()?
        .into_iter()
        .map(|s| s.id)
        .collect();
    ensure!(
        !ids.contains(&branch.id),
        "branch still listed after forget"
    );
    ensure!(
        ids.contains(&gen1.id) && ids.contains(&gen2.id),
        "kept snapshots missing"
    );
    pass(format!(
        "branch {} forgotten by exact ID; gen1 and gen2 kept",
        branch.id.to_hex().as_str()
    ));

    let opts1 = PruneOptions::default(); // keep_marked 23 h
    let plan = repo.prune_plan(&opts1)?;
    println!(
        "phase 1 plan: packs_to_delete={:?} size_to_delete={:?}",
        plan.stats.packs_to_delete, plan.stats.size_to_delete
    );
    repo.prune(&opts1, plan)?;
    let p1s = packs(&repo)?;
    let (m1, _) = marked(&repo)?;
    ensure!(!m1.is_empty(), "phase 1 marked nothing");
    ensure!(
        p0.is_subset(&p1s),
        "phase 1 deleted pack files: {:?}",
        p0.difference(&p1s).collect::<Vec<_>>()
    );
    ensure!(m1.is_subset(&p1s), "marked packs missing after phase 1");
    pass(format!(
        "phase 1: {} pack(s) marked, all {} pack files kept",
        m1.len(),
        p0.len()
    ));

    let opts2 = PruneOptions::default().keep_marked(Span::new()); // grace 0: only with no concurrent access
    let plan = repo.prune_plan(&opts2)?;
    println!(
        "phase 2 plan: packs_to_delete={:?} size_to_delete={:?}",
        plan.stats.packs_to_delete, plan.stats.size_to_delete
    );
    repo.prune(&opts2, plan)?;
    let p2s = packs(&repo)?;
    let deleted: BTreeSet<PackId> = p1s.difference(&p2s).copied().collect();
    ensure!(
        deleted == m1,
        "phase 2 deleted {} packs, marked were {}",
        deleted.len(),
        m1.len()
    );
    pass(format!(
        "phase 2 deleted exactly the {} marked pack(s); {} pack files remain",
        m1.len(),
        p2s.len()
    ));
    let lb2 = live_bytes(&repo)?;
    let freed = lb0 - lb2;
    println!("live payload {lb0} -> {lb2}: freed {freed} B; branch added {pb} B");
    ensure!(
        freed + MIB >= pb && freed <= pb + 8 * MIB,
        "freed {freed} not within branch range"
    );
    pass("freed live payload within [branch - 1 MiB, branch + 8 MiB]");

    repo.check(CheckOptions::default().read_data(true))?
        .is_ok()?;
    pass("check --read-data equivalent: no errors");
    for (s, want) in [(&gen1, &g1h), (&gen2, &g2h)] {
        let r = restore(&ctx, main, &s.id, &work.join("rs"))?;
        ensure!(
            &sha256(&r)? == want,
            "{} hash after purge",
            s.id.to_hex().as_str()
        );
        pass(format!(
            "{} still byte-identical after purge",
            s.id.to_hex().as_str()
        ));
    }
    let _ = brh; // branch hash was only needed while the branch existed

    // --- P1-6 observation for spike limit L12: back up the pristine image into two fresh repos.
    println!("\n=== P1-6 determinism of a first backup (observation, L12)");
    let mut seen = vec![(
        gen1.summary.as_ref().unwrap().data_blobs,
        gen1.summary.as_ref().unwrap().data_added,
        p1,
    )];
    for root in ["/p1/det1", "/p1/det2"] {
        init(root)?;
        let s = backup(&ctx, root, &img, "disk-d", "det")?;
        let sum = s.summary.as_ref().unwrap();
        seen.push((sum.data_blobs, sum.data_added, sum.data_added_packed));
        // Explain the variation: count data-blob entries in the index against distinct blob IDs.
        let repo = ctx.repo(root)?;
        let (mut entries, mut ids) = (0usize, BTreeSet::new());
        for r in repo.stream_files::<IndexFile>()? {
            let (_, f) = r?;
            for p in &f.packs {
                for b in p.blobs.iter().filter(|b| b.tpe == BlobType::Data) {
                    entries += 1;
                    ids.insert(b.id);
                }
            }
        }
        println!(
            "{root}: index data-blob entries={entries} distinct={} duplicates={}",
            ids.len(),
            entries - ids.len()
        );
    }
    println!(
        "first backups of the same image (data_blobs, data_added, data_added_packed): {seen:?}"
    );
    if seen.iter().all(|x| x == &seen[0]) {
        println!("OBSERVE: identical across 3 fresh repositories");
    } else {
        println!("OBSERVE: first backups of an identical image differ across fresh repositories");
    }

    for p in [&a, &b] {
        std::fs::remove_file(p)?;
    }
    let _ = std::fs::remove_dir_all(work.join("rs"));
    println!("\n=== DONE all P1 assertions passed");
    Ok(())
}
