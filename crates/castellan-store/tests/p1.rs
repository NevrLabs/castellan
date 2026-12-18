//! Concept §9 P1 through the public interface of `castellan-store`, against a loopback S3 store.
//!
//! Ignored by default: `verify.sh` starts a fresh SeaweedFS and passes it in through
//! `CASTELLAN_STORE_TEST_*`. Every check is recorded and the run continues, so one execution lists every
//! failure; the test fails at the end if any check failed. Secrets are never printed: a leaking log
//! record is reported by level and target only.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use castellan_store::{LAYOUT, Member, SnapshotId, Store, StoreConfig};
use rustic_core::{
    Credentials, ReadBackend, Repository, RepositoryOptions,
    repofile::{BlobType, IndexFile},
};
use sha2::{Digest, Sha256};

const MIB: u64 = 1 << 20;
type Res<T> = Result<T, Box<dyn std::error::Error>>;

static SECRETS: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// "level target" of every log record that contained a secret.
static LEAKS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static RECORDS: AtomicU64 = AtomicU64::new(0);
static REQSIGN_DEBUG: AtomicBool = AtomicBool::new(false);

/// Everything at trace level, except that `reqsign*` is capped at info unless the switch is on:
/// the configuration the crate demands of its host process.
struct Capture;

impl log::Log for Capture {
    fn enabled(&self, m: &log::Metadata) -> bool {
        REQSIGN_DEBUG.load(Ordering::Relaxed)
            || !(m.target().starts_with("reqsign") && m.level() > log::Level::Info)
    }

    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        RECORDS.fetch_add(1, Ordering::Relaxed);
        if !clean(&r.args().to_string()) {
            LEAKS
                .lock()
                .unwrap()
                .push(format!("{} {}", r.level(), r.target()));
        }
    }

    fn flush(&self) {}
}

fn clean(text: &str) -> bool {
    !SECRETS
        .lock()
        .unwrap()
        .iter()
        .any(|s| text.contains(s.as_str()))
}

struct Checks(Vec<String>);

impl Checks {
    fn check(&mut self, ok: bool, what: impl AsRef<str>) {
        let what = what.as_ref();
        println!("ASSERT {}: {what}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            self.0.push(what.to_string());
        }
    }
}

fn env(k: &str) -> Res<String> {
    let k = format!("CASTELLAN_STORE_TEST_{k}");
    std::env::var(&k).map_err(|_| format!("missing env {k}").into())
}

fn sha256(path: &Path) -> Res<String> {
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

fn alloc_kib(path: &Path) -> Res<u64> {
    Ok(std::fs::metadata(path)?.blocks() * 512 / 1024)
}

/// Overwrite `len` bytes at `off` with /dev/urandom (incompressible change).
fn write_random(path: &Path, off: u64, len: u64) -> Res<()> {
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

/// GPT partitions (first LBA, last LBA) of a 512-byte-sector disk, bounds checked against its size.
fn gpt_partitions(f: &File, size: u64) -> Res<Vec<(u64, u64)>> {
    let mut hdr = [0u8; 92];
    f.read_exact_at(&mut hdr, 512)?;
    if &hdr[..8] != b"EFI PART" {
        return Err("no GPT header at LBA 1".into());
    }
    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into()?);
    let n = u32::from_le_bytes(hdr[80..84].try_into()?) as u64;
    let esz = u32::from_le_bytes(hdr[84..88].try_into()?) as u64;
    if esz < 128 || n > 256 {
        return Err("implausible GPT entry table".into());
    }
    let mut out = vec![];
    for i in 0..n {
        let mut e = vec![0u8; esz as usize];
        f.read_exact_at(&mut e, entries_lba * 512 + i * esz)?;
        if e[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64::from_le_bytes(e[32..40].try_into()?);
        let last = u64::from_le_bytes(e[40..48].try_into()?);
        if first > last || (last + 1) * 512 > size {
            return Err(format!("partition {i} out of bounds").into());
        }
        out.push((first, last));
    }
    if out.is_empty() {
        return Err("no partitions".into());
    }
    Ok(out)
}

/// Yields `0` bytes of 0xA5, then an I/O error: a source that dies mid-upload.
struct Failing(u64);

impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::Error::other("injected source failure"));
        }
        let n = (buf.len() as u64).min(self.0) as usize;
        buf[..n].fill(0xA5);
        self.0 -= n as u64;
        Ok(n)
    }
}

/// Compare `ranges` read from a stored member with the same ranges of its source file.
fn range_reads(
    c: &mut Checks,
    store: &Store,
    id: &SnapshotId,
    src: &Path,
    ranges: &[(u64, u64, String)],
) -> Res<()> {
    let reader = store.reader(id)?;
    let f = File::open(src)?;
    let size = f.metadata()?.len();
    for (off, len, name) in ranges {
        let got = reader.read_at(*off, *len as usize)?;
        let mut want = vec![0u8; (*len).min(size.saturating_sub(*off)) as usize];
        if !want.is_empty() {
            f.read_exact_at(&mut want, *off)?;
        }
        c.check(
            got == want,
            format!(
                "range read {off}+{len} = {} B equals source ({name})",
                got.len()
            ),
        );
    }
    Ok(())
}

// Read the same live index population as Store::usage, grouped by blob type and content ID.
// Keep this fixture observer out of the production store API.
type LiveBlobs = BTreeMap<(bool, String), u64>;

fn live_blobs(cfg: &StoreConfig) -> Res<LiveBlobs> {
    let opts: BTreeMap<String, String> = [
        ("bucket", cfg.bucket.as_str()),
        ("root", cfg.root.as_str()),
        ("endpoint", cfg.endpoint.as_str()),
        ("region", cfg.region.as_str()),
        ("access_key_id", cfg.access_key_id.as_str()),
        ("secret_access_key", cfg.secret_access_key.as_str()),
        ("enable_virtual_host_style", "false"),
        ("disable_config_load", "true"),
        ("disable_ec2_metadata", "true"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let backends = rustic_backend::BackendOptions::default()
        .repository("opendal:s3")
        .options(opts)
        .to_backends()
        .map_err(|_| "could not configure the fixture index observer")?;
    let repo = Repository::new(&RepositoryOptions::default().no_cache(true), &backends)
        .map_err(|_| "could not construct the fixture index observer")?
        .open(&Credentials::Password(cfg.password.clone()))
        .map_err(|_| "could not open the fixture index observer")?;
    let mut sizes = LiveBlobs::new();
    for index in repo
        .stream_files::<IndexFile>()
        .map_err(|_| "could not list fixture indexes")?
    {
        for pack in index.map_err(|_| "could not read a fixture index")?.1.packs {
            for blob in pack.blobs {
                let key = (
                    blob.tpe == BlobType::Data,
                    blob.id.to_hex().as_str().to_string(),
                );
                *sizes.entry(key).or_default() += u64::from(blob.location.length);
            }
        }
    }
    Ok(sizes)
}

#[test]
#[ignore = "needs the loopback S3 store that verify.sh starts"]
fn p1() -> Res<()> {
    log::set_logger(&Capture)?;
    log::set_max_level(log::LevelFilter::Trace);
    let mut c = Checks(vec![]);

    let img = PathBuf::from(env("IMAGE")?);
    let run = format!("/p1-{}", std::process::id());
    let base = StoreConfig {
        endpoint: env("ENDPOINT")?,
        region: "us-east-1".into(),
        bucket: env("BUCKET")?,
        root: String::new(),
        access_key_id: env("S3_KEY")?,
        secret_access_key: env("S3_SECRET")?,
        password: env("PASSWORD")?,
    };
    *SECRETS.lock().unwrap() = vec![base.secret_access_key.clone(), base.password.clone()];
    let cfg = |name: &str| StoreConfig {
        root: format!("{run}/{name}"),
        ..base.clone()
    };
    // The runner cleans this private directory even if the test aborts.
    let work = PathBuf::from(env("WORK")?).join("p1");
    std::fs::create_dir(&work)?;

    let size = std::fs::metadata(&img)?.len();
    let img_hash = sha256(&img)?;
    println!(
        "image sha256={img_hash} apparent={size} alloc_kib={}",
        alloc_kib(&img)?
    );

    println!("\n=== P1-1 init with fixed 1 MiB chunks and fixed 32 MiB packs");
    let store = Store::init(&cfg("main"))?;
    let layout = store.layout()?;
    println!("layout read back from the repository: {layout:?}");
    c.check(
        layout == LAYOUT
            && layout.fixed_chunks
            && layout.chunk_size == MIB
            && layout.pack_size == 32 * MIB
            && layout.pack_growfactor == 0,
        "repository config read back: fixed-size chunker, 1 MiB chunks, 32 MiB data packs, growfactor 0",
    );
    c.check(
        Store::init(&cfg("main")).is_err(),
        "init refuses a root that already holds a repository",
    );
    let wrong = Store::open(&StoreConfig {
        password: format!("{}-wrong", base.password.len()),
        ..cfg("main")
    });
    c.check(
        matches!(&wrong, Err(e) if clean(&e.to_string())),
        "open with a wrong tenant password is refused; error text holds no secret",
    );
    let wrong = Store::open(&StoreConfig {
        secret_access_key: format!("{}-wrong", base.secret_access_key.len()),
        ..cfg("main")
    });
    c.check(
        matches!(&wrong, Err(e) if clean(&e.to_string())),
        "open with a wrong S3 secret is refused; error text holds no secret",
    );

    println!("\n=== P1-2 backups: gen1 and gen2 from a file, branch from a stream");
    let (a, b) = (work.join("a.raw"), work.join("b.raw"));
    let member = |host: &'static str, tags: &'static [&'static str]| Member {
        name: "disk.raw",
        host,
        tags,
    };
    std::fs::copy(&img, &a)?;
    let t = Instant::now();
    let gen1 = store.backup_file(&a, &member("disk-a", &["machine=m1", "gen=1"]))?;
    println!("gen1 {gen1:?} wall_s={:.2}", t.elapsed().as_secs_f64());
    c.check(
        gen1.bytes == size && gen1.data_added_packed < 400_000_000,
        format!(
            "gen1 read {} B, packed {} B < 400,000,000 B",
            gen1.bytes, gen1.data_added_packed
        ),
    );

    for off in [500, 900, 1500, 2500] {
        write_random(&a, off * MIB, 50 * MIB)?;
    }
    let g2h = sha256(&a)?;
    let t = Instant::now();
    let gen2 = store.backup_file(&a, &member("disk-a", &["machine=m1", "gen=2"]))?;
    println!("gen2 {gen2:?} wall_s={:.2}", t.elapsed().as_secs_f64());
    c.check(
        (200 * MIB..=215 * MIB).contains(&gen2.data_added_packed)
            && gen2.parent.as_ref() == Some(&gen1.id),
        format!(
            "gen2 packed {} B within [200,215] MiB; parent = gen1 (same host field)",
            gen2.data_added_packed
        ),
    );

    std::fs::copy(&img, &b)?;
    write_random(&b, 1200 * MIB, 100 * MIB)?;
    let brh = sha256(&b)?;
    let before_branch = live_blobs(&cfg("main"))?;
    let t = Instant::now();
    let branch =
        store.backup_stream(File::open(&b)?, &member("disk-b", &["machine=m2", "gen=1"]))?;
    println!("branch {branch:?} wall_s={:.2}", t.elapsed().as_secs_f64());
    c.check(
        branch.bytes == size && (100 * MIB..=108 * MIB).contains(&branch.data_added_packed),
        format!(
            "branch from a stream read {} B, packed {} B within [100,108] MiB (shares gen1's chunks)",
            branch.bytes, branch.data_added_packed
        ),
    );

    let usage = store.usage()?;
    println!("usage {usage:?}");
    c.check(
        usage.largest_data_pack > 0 && usage.largest_data_pack <= 36 * MIB,
        format!(
            "largest of {} data packs is {} B <= 36 MiB (target 32 MiB, growfactor 0)",
            usage.data_packs, usage.largest_data_pack
        ),
    );
    let listed = store.list()?;
    let tags = |id: &SnapshotId| {
        listed
            .iter()
            .find(|s| &s.id == id)
            .map(|s| (s.host.clone(), s.tags.clone()))
    };
    c.check(
        listed.len() == 3
            && tags(&gen2.id) == Some(("disk-a".into(), vec!["gen=2".into(), "machine=m1".into()]))
            && tags(&branch.id)
                == Some(("disk-b".into(), vec!["gen=1".into(), "machine=m2".into()])),
        "list returns the 3 member snapshots with their host field and tags",
    );

    println!("\n=== P1-3 restore without a client cache, sparse by content");
    let t = Instant::now();
    let r = store.restore(&gen2.id, &work.join("rs2"))?;
    println!(
        "restore gen2 wall_s={:.2} file={}",
        t.elapsed().as_secs_f64(),
        r.strip_prefix(&work)?.display()
    );
    c.check(sha256(&r)? == g2h, "gen2 restore byte-identical (SHA-256)");
    let ra = alloc_kib(&r)?;
    c.check(
        ra < 1_700_000,
        format!("sparse restore allocates {ra} KiB < 1,700,000 KiB"),
    );
    c.check(
        store.restore(&gen2.id, &work.join("rs2")).is_err(),
        "restore refuses a destination that already exists",
    );
    let r = store.restore(&branch.id, &work.join("rsb"))?;
    c.check(
        sha256(&r)? == brh && r.file_name().is_some_and(|n| n == "disk.raw"),
        "stream-backed branch restores byte-identical under its member name",
    );

    println!("\n=== P1-4 range reads across chunk and partition boundaries (no restore)");
    let mut ranges: Vec<(u64, u64, String)> = [
        (0, 4096, "protective MBR + GPT header"),
        (MIB - 100, 200, "first chunk boundary"),
        (500 * MIB - 512, 1024, "into a changed region"),
        (550 * MIB - 10, 20, "out of a changed region"),
        (777 * MIB + 123, 3 * MIB + MIB / 2, "spans 4 chunks"),
        (size - 100, 1000, "clamped at end of file"),
        (size + 10, 10, "past end of file"),
    ]
    .into_iter()
    .map(|(o, l, n)| (o, l, n.to_string()))
    .collect();
    for (i, (f, l)) in gpt_partitions(&File::open(&a)?, size)?.iter().enumerate() {
        ranges.push((
            f * 512 - 2048,
            4096,
            format!("partition {i} start (LBA {f})"),
        ));
        ranges.push((
            (l + 1) * 512 - 2048,
            4096,
            format!("partition {i} end (LBA {l})"),
        ));
    }
    range_reads(&mut c, &store, &gen2.id, &a, &ranges)?;
    range_reads(
        &mut c,
        &store,
        &branch.id,
        &b,
        &[
            (MIB - 100, 200, "stream member, first chunk boundary".into()),
            (
                1200 * MIB - 512,
                1024,
                "stream member, into its changed region".into(),
            ),
            (size - 100, 1000, "stream member, clamped at end".into()),
        ],
    )?;

    let reader = store.reader(&gen2.id)?;
    assert!(
        matches!(reader.read_at(0, 8 * MIB as usize + 1), Err(e) if e.to_string().contains("8 MiB")),
        "range above the 8 MiB limit must be refused"
    );
    assert_eq!(reader.read_at(0, 8 * MIB as usize)?.len(), 8 * MIB as usize);
    assert_eq!(reader.read_at(reader.size() - 1, 4096)?.len(), 1);
    assert!(reader.read_at(0, 0)?.is_empty());
    assert!(reader.read_at(reader.size(), 1)?.is_empty());
    assert!(reader.read_at(u64::MAX, 1)?.is_empty());
    assert!(
        reader
            .read_at(reader.size(), 8 * MIB as usize + 1)
            .is_err_and(|e| e.to_string() == "range read exceeds 8 MiB"),
        "range cap must apply even at EOF"
    );

    println!("\n=== P1-5 exact-ID forget, then two-phase prune");
    let live0 = store.usage()?.live_packed_bytes;
    let before_prune = live_blobs(&cfg("main"))?;
    let unknown: SnapshotId = "0".repeat(64).parse()?;
    let ids = || -> Res<std::collections::BTreeSet<_>> {
        Ok(store.list()?.into_iter().map(|s| s.id).collect())
    };
    let before = ids()?;
    let refused = store.forget(&[branch.id, unknown]).is_err_and(|e| {
        e.to_string() == format!("snapshot {unknown} is not in the repository; nothing forgotten")
    });
    let after = ids()?;
    c.check(
        refused && after == before,
        "forget identifies the unknown ID and removes nothing",
    );
    store.forget(std::slice::from_ref(&branch.id))?;
    let mut left: Vec<_> = store.list()?.into_iter().map(|s| s.id).collect();
    left.sort();
    let mut want = vec![gen1.id, gen2.id];
    want.sort();
    c.check(
        left == want,
        format!(
            "branch {} forgotten by exact ID; gen1 and gen2 kept",
            branch.id
        ),
    );

    let ph1 = store.prune(Duration::from_secs(23 * 3600))?;
    println!(
        "phase 1 (keep_marked 23 h): marked={} deleted={} pack_files={} unreferenced={}",
        ph1.marked.len(),
        ph1.deleted.len(),
        ph1.pack_files,
        ph1.unreferenced
    );
    c.check(
        !ph1.marked.is_empty() && ph1.deleted.is_empty(),
        format!(
            "phase 1: {} pack(s) marked, all {} pack files kept",
            ph1.marked.len(),
            ph1.pack_files
        ),
    );
    // Grace 0 is only safe because nothing else touches this repository.
    let ph2 = store.prune(Duration::ZERO)?;
    println!(
        "phase 2 (keep_marked 0): marked={} deleted={} written={} pack_files={}",
        ph2.marked.len(),
        ph2.deleted.len(),
        ph2.written.len(),
        ph2.pack_files
    );
    c.check(
        ph2.deleted == ph1.marked,
        format!(
            "phase 2 deleted exactly the {} pack(s) phase 1 marked, compared by ID",
            ph1.marked.len()
        ),
    );
    // Observation, not a criterion: the deleting run also repacks (first seen in receipts/red-2.log).
    println!(
        "phase 2 also repacked: wrote {} pack(s), marked {} replaced pack(s) for a later run",
        ph2.written.len(),
        ph2.marked.len()
    );
    c.check(
        ph2.marked.is_disjoint(&ph1.marked)
            && ph2.pack_files + ph2.deleted.len() == ph1.pack_files + ph2.written.len(),
        format!(
            "pack files reconcile: {} before - {} deleted + {} written = {} after; nothing deleted stays marked",
            ph1.pack_files,
            ph2.deleted.len(),
            ph2.written.len(),
            ph2.pack_files
        ),
    );
    let live2 = store.usage()?.live_packed_bytes;
    let after_prune = live_blobs(&cfg("main"))?;
    c.check(
        before_prune.values().sum::<u64>() == live0 && after_prune.values().sum::<u64>() == live2,
        "live index byte totals match Store::usage before and after prune",
    );
    c.check(
        before_branch.keys().all(|id| before_prune.contains_key(id))
            && before_branch.keys().eq(after_prune.keys()),
        "prune preserves exactly the pre-branch live blob IDs",
    );
    // The summary includes data and tree blobs; only charge IDs introduced by this branch.
    let branch_freed: u64 = before_prune
        .iter()
        .filter(|(id, _)| !before_branch.contains_key(*id) && !after_prune.contains_key(*id))
        .map(|(_, bytes)| *bytes)
        .sum();
    let pb = branch.data_added_packed;
    let live_drop = i128::from(live0) - i128::from(live2);
    println!(
        "live payload {live0} -> {live2}: net drop {live_drop} B; branch-only reclaimed {branch_freed} B; other net drop {} B; branch added {pb} B",
        live_drop - i128::from(branch_freed)
    );
    c.check(
        (pb.saturating_sub(MIB)..=pb + 8 * MIB).contains(&branch_freed),
        "reclaimed branch-only bytes within [branch - 1 MiB, branch + 8 MiB]",
    );
    let findings = store.check()?;
    c.check(
        findings.is_empty(),
        format!(
            "check with all pack data read: no errors, {} warning(s)",
            findings.len()
        ),
    );
    for (name, s, want) in [("gen1", &gen1, &img_hash), ("gen2", &gen2, &g2h)] {
        let r = store.restore(&s.id, &work.join(format!("after-{name}")))?;
        c.check(
            &sha256(&r)? == want,
            format!("{name} still restores byte-identical after the purge"),
        );
    }

    println!("\n=== Streams: odd length, and a source that fails mid-upload");
    let side = Store::init(&cfg("side"))?;
    let odd: Vec<u8> = (0..2 * MIB + MIB / 2 + 123)
        .map(|i| (i % 251) as u8)
        .collect();
    let s = side.backup_stream(
        io::Cursor::new(odd.clone()),
        &member("disk-odd", &["gen=1"]),
    )?;
    let r = side.restore(&s.id, &work.join("odd"))?;
    c.check(
        s.bytes == odd.len() as u64
            && std::fs::read(&r)? == odd
            && side.reader(&s.id)?.read_at(2 * MIB - 5, 4 * MIB as usize)?
                == odd[(2 * MIB - 5) as usize..],
        format!(
            "stream of {} B (not a chunk multiple) restores and range-reads identical",
            odd.len()
        ),
    );
    // Same host field and name, different bytes: the second stream must be read, not taken from the first.
    let next: Vec<u8> = odd.iter().map(|b| b ^ 0xFF).collect();
    let s2 = side.backup_stream(
        io::Cursor::new(next.clone()),
        &member("disk-odd", &["gen=2"]),
    )?;
    let r = side.restore(&s2.id, &work.join("odd2"))?;
    c.check(
        s2.bytes == next.len() as u64 && std::fs::read(&r)? == next,
        "a second stream under the same host field and name stores its own bytes",
    );
    let failed = side.backup_stream(Failing(3 * MIB), &member("disk-bad", &["gen=1"]));
    println!(
        "failing stream: {}",
        match &failed {
            Ok(b) => format!("returned Ok({})", b.id),
            Err(e) if clean(&e.to_string()) => format!("returned Err: {e}"),
            Err(_) => "returned Err with a secret in its text".into(),
        }
    );
    c.check(
        matches!(&failed, Err(e) if clean(&e.to_string())),
        "a stream that fails mid-upload returns an error, never a snapshot ID",
    );
    let orphans: Vec<_> = side
        .list()?
        .into_iter()
        .filter(|x| x.id != s.id && x.id != s2.id)
        .map(|x| x.id)
        .collect();
    println!(
        "orphan snapshots left by the failed stream: {}",
        orphans.len()
    );
    if !orphans.is_empty() {
        side.forget(&orphans)?;
    }
    c.check(
        side.list()?.len() == 2,
        "the failed stream's orphan (if any) is listed and forgotten by exact ID",
    );

    println!("\n=== Secrets and logs");
    c.check(
        LEAKS.lock().unwrap().is_empty(),
        format!(
            "no S3 secret or tenant password in {} log records (all targets at trace, reqsign capped at info)",
            RECORDS.load(Ordering::Relaxed)
        ),
    );
    REQSIGN_DEBUG.store(true, Ordering::Relaxed);
    c.check(
        matches!(Store::open(&cfg("main")), Err(e) if e.to_string().contains("reqsign")),
        "open is refused while debug logging is enabled for reqsign_core",
    );
    // Upstream pin: the reason for that refusal. If this stops holding after an upgrade, drop the guard.
    let opts: BTreeMap<String, String> = [
        ("bucket", base.bucket.as_str()),
        ("root", "/pin"),
        ("endpoint", base.endpoint.as_str()),
        ("region", "us-east-1"),
        ("access_key_id", base.access_key_id.as_str()),
        ("secret_access_key", base.secret_access_key.as_str()),
        ("enable_virtual_host_style", "false"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let be = rustic_backend::BackendOptions::default()
        .repository("opendal:s3")
        .options(opts)
        .to_backends()?;
    let _ = be.repository().list(rustic_core::FileType::Snapshot);
    REQSIGN_DEBUG.store(false, Ordering::Relaxed);
    let mut leaks = LEAKS.lock().unwrap().clone();
    let n = leaks.len();
    leaks.sort();
    leaks.dedup();
    c.check(
        n > 0 && leaks.iter().all(|l| l.contains("reqsign")),
        format!("upstream pin: with reqsign debug logging on, {n} record(s) carry the S3 secret: {leaks:?}"),
    );

    std::fs::remove_dir_all(&work)?;
    println!("\n=== {} check(s) failed", c.0.len());
    assert!(c.0.is_empty(), "failed checks: {:#?}", c.0);
    Ok(())
}
