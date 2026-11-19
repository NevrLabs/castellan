//! Minimal node-agent storage CLI for spike P2 (rustic_core 0.14 as a library, no rustic CLI).
//! Every subcommand prints one JSON line on success and exits non-zero on any error.
//!
//!   snap init <root>
//!   snap backup <root> <path> <host> <tag>     path = file or directory; stored as its base name
//!   snap backup <root> - <host> <tag> <name>   read stdin (e.g. `< /dev/pve/vm-1-disk-0`), stored as <name>
//!   snap restore <root> <id> <outdir>          sparse by content, no client cache
//!   snap list <root>
//!   snap forget <root> <id>...                 exact IDs only
//!   snap check <root>                          read all data
//!   snap prune <root> <keep_marked_hours>       two-phase prune; 0 only with no concurrent access
//!   snap stats <root>                          live packed bytes in the index (data + tree)
//!
//! Credentials come from P2_ENDPOINT, P2_BUCKET, P2_S3_KEY, P2_S3_SECRET, P2_PASSWORD.
use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{Context, Result, bail, ensure};
use bytesize::ByteSize;
use rustic_backend::BackendOptions;
use rustic_core::{
    BackupOptions, CheckOptions, ConfigOptions, Credentials, KeyOptions, LocalDestination,
    LsOptions, OpenStatus, PathList, PruneOptions, Repository, RepositoryOptions, RestoreOptions,
    SnapshotOptions,
    jiff::Span,
    repofile::{Chunker, PackId, SnapshotId},
};
use serde_json::json;

fn env(k: &str) -> Result<String> {
    std::env::var(k).with_context(|| format!("missing env {k}"))
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();
    let a: Vec<String> = std::env::args().skip(1).collect();
    ensure!(a.len() >= 2, "usage: snap <cmd> <root> ...");
    let (cmd, root) = (a[0].as_str(), a[1].as_str());
    let opts: BTreeMap<String, String> = [
        ("bucket", env("P2_BUCKET")?),
        ("root", root.to_string()),
        ("endpoint", env("P2_ENDPOINT")?),
        ("region", "us-east-1".into()),
        ("access_key_id", env("P2_S3_KEY")?),
        ("secret_access_key", env("P2_S3_SECRET")?),
        ("enable_virtual_host_style", "false".into()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let be = BackendOptions::default()
        .repository("opendal:s3")
        .options(opts)
        .to_backends()?;
    let creds = Credentials::Password(env("P2_PASSWORD")?);
    let base = Repository::new(&RepositoryOptions::default().no_cache(true), &be)?;
    if cmd == "init" {
        let cfg = ConfigOptions::default()
            .set_chunker(Chunker::FixedSize)
            .set_chunk_size(ByteSize::mib(1))
            .set_datapack_size(ByteSize::mib(32))
            .set_datapack_growfactor(0u32);
        base.init(&creds, &KeyOptions::default(), &cfg)?;
        println!("{}", json!({"init": root}));
        return Ok(());
    }
    let repo: Repository<OpenStatus> = base.open(&creds)?;
    match cmd {
        "backup" => {
            let stdin = a[2] == "-";
            ensure!(
                a.len() == if stdin { 6 } else { 5 },
                "backup <root> <path> <host> <tag> | backup <root> - <host> <tag> <name>"
            );
            let path = PathBuf::from(&a[2]);
            let name = if stdin {
                a[5].clone().into()
            } else {
                path.file_name()
                    .context("path has no file name")?
                    .to_owned()
            };
            let repo = repo.to_indexed_ids()?;
            let snap = SnapshotOptions::default()
                .host(a[3].clone())
                .add_tags(&a[4])?
                .to_snapshot()?;
            let src = PathList::from_string(&a[2])?.sanitize()?;
            let opts = if stdin {
                BackupOptions::default().stdin_filename(name.to_string_lossy())
            } else {
                BackupOptions::default().as_path(PathBuf::from(name))
            };
            let s = repo.backup(&opts, &src, snap)?;
            let sum = s.summary.as_ref().context("no summary")?;
            println!(
                "{}",
                json!({"id": s.id.to_hex().as_str(), "parent": s.parent.map(|p| p.to_hex().as_str().to_string()),
                       "data_blobs": sum.data_blobs, "data_added_packed": sum.data_added_packed,
                       "total_bytes": sum.total_bytes_processed})
            );
        }
        "restore" => {
            ensure!(a.len() == 4, "restore <root> <id> <outdir>");
            let out = PathBuf::from(&a[3]);
            ensure!(
                !out.exists(),
                "{} exists; restore needs a fresh directory",
                out.display()
            );
            let repo = repo.to_indexed()?;
            let node = repo.node_from_snapshot_path(&a[2], |_| true)?;
            let ls = repo.ls(&node, &LsOptions::default())?;
            let dest = LocalDestination::new(&format!("{}/", out.display()), true, !node.is_dir())?;
            let mut ro = RestoreOptions::default();
            // SparseRestore is not re-exported by rustic_core 0.14 (spike P1, F-P1-1).
            ro.sparse = Some(serde_json::from_str("\"ByContent\"")?);
            let plan = repo.prepare_restore(&ro, ls.clone(), &dest, false)?;
            repo.restore(plan, &ro, ls, &dest)?;
            println!("{}", json!({"restored": a[2], "into": a[3]}));
        }
        "list" => {
            let v: Vec<_> = repo
                .get_all_snapshots()?
                .into_iter()
                .map(|s| json!({"id": s.id.to_hex().as_str(), "host": s.hostname, "tags": s.tags.to_string(), "time": s.time.to_string()}))
                .collect();
            println!("{}", serde_json::Value::Array(v));
        }
        "forget" => {
            ensure!(a.len() >= 3, "forget <root> <id>...");
            let ids: Vec<SnapshotId> =
                a[2..].iter().map(|s| s.parse()).collect::<Result<_, _>>()?;
            let have: Vec<SnapshotId> = repo
                .get_all_snapshots()?
                .into_iter()
                .map(|s| s.id)
                .collect();
            for id in &ids {
                ensure!(
                    have.contains(id),
                    "snapshot {} not in repository",
                    id.to_hex().as_str()
                );
            }
            repo.delete_snapshots(&ids)?;
            println!("{}", json!({"forgotten": a[2..]}));
        }
        "check" => {
            let r = repo.check(CheckOptions::default().read_data(true))?;
            let msgs: Vec<String> = r.0.iter().map(|(l, e)| format!("{l:?}: {e}")).collect();
            r.is_ok()?;
            println!("{}", json!({"check": "ok", "findings": msgs}));
        }
        "prune" => {
            ensure!(a.len() == 3, "prune <root> <keep_marked_hours>");
            let h: i64 = a[2].parse()?;
            let opts = PruneOptions::default().keep_marked(Span::new().hours(h));
            let plan = repo.prune_plan(&opts)?;
            let unref = plan.stats.packs_unref;
            repo.prune(&opts, plan)?;
            let packs = repo.list::<PackId>()?.count();
            println!(
                "{}",
                json!({"prune_keep_marked_h": h, "packs_unref_before": unref, "pack_files_after": packs})
            );
        }
        "stats" => {
            let live: u64 = repo.infos_index()?.blobs.iter().map(|b| b.size).sum();
            println!("{}", json!({"live_packed": live}));
        }
        _ => bail!("unknown command {cmd}"),
    }
    Ok(())
}
