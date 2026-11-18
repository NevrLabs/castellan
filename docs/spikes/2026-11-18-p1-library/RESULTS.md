# Spike P1 2026-11-18: rustic_core as a library

**Question (concept §9 P1):** can Castellan drive `rustic_core` 0.14.0 + `rustic_backend` 0.8.0 directly, without the rustic CLI, for:
- init with fixed 1 MiB chunks and fixed 32 MiB packs;
- backup, then a byte-identical restore without the client cache;
- exact-ID forget plus two-phase prune;
- range reads across chunk and partition boundaries?

**Verdict: yes.** Every assertion passed, `exit=0` ([p1.log](p1.log)), in a rerun after the review fixes (S-02: the runner owns a fresh `run-*` directory and the program refuses an existing work root). One engine defect was found (F-P1-2): it costs space, not correctness. One API gap was found (F-P1-1); it has a workaround.

## Evidence

| File | What |
|---|---|
| [src/main.rs](src/main.rs), [Cargo.toml](Cargo.toml), [Cargo.lock](Cargo.lock) | The spike program. It pins `rustic_core =0.14.0`, `rustic_backend =0.8.0` (feature `opendal` only) and `opendal 0.59.5` (`Cargo.lock`). Every check is an `ensure!`, and the first failure makes the program exit non-zero. The wrappers exit with that code as well as logging `exit=<rc>` (review S-03); in the retained run the wrapper returned 0 |
| [build.sh](build.sh), [build.log](build.log) | `cargo fmt`, `cargo build --release`, `cargo clippy --release -- -D warnings`: all rc=0 on the MacBook under `~/.cache/hermes-verification.lock`. Toolchain (Rust 1.100, aarch64-apple-darwin) is *narrated*: not in the log |
| [run.sh](run.sh), [p1.log](p1.log) | Run 2026-11-18 ~18:09Z on a fresh loopback SeaweedFS 4.54 in a run-owned directory, removed afterwards. Binary SHA-256 `9d5693cb…8dd2372c` (`p1.log:2`). Source equality between the Mac and the repo was checked by hand and is *narrated* (no hashes in the log). Credentials come from the environment and are not logged |

Earlier runs that same day:
- The first stopped on a harness bug: the restore helper expected `disk.raw`, but rustic restores the backed-up file name (`a.raw`). It now finds the single restored file (*narrated*, log overwritten).
- The second passed every assertion and was used to design P1-6 (*narrated*).
- The third passed every assertion; its log is retained at commit `5b68549` (`git show 5b68549:docs/spikes/2026-11-18-p1-library/p1.log`) and is cited below as "run 3".

## Results

| Step | Measured (`p1.log`) | Assertion |
|---|---|---|
| P1-1 init | `ConfigOptions::set_chunker(FixedSize).set_chunk_size(1 MiB).set_datapack_size(32 MiB).set_datapack_growfactor(0)`. Read back from the stored config: `fixed_size`, 1,048,576, 33,554,432, growfactor 0 (`:7`) | config equals the request |
| P1-2 backups | gen1 (pristine) packed 272,206,874 B; gen2 (+200 MiB urandom) packed 209,770,185 B, with `parent` = gen1; branch (gen1 + 100 MiB, another host field) packed 104,903,375 B (`:11-16`). 3 tree + 20 data packs; largest data pack 34,028,224 B (`:17-19`) | size bounds; parent; pack ≤ 36 MiB |
| P1-3 restore | `--no-cache` equivalent (`RepositoryOptions::no_cache`), sparse by content: gen2 restored in 1.90 s, including 2 read retries (`:23-24`, see F-P1-4); SHA-256 equals the source; 1,307,648 KiB allocated (`:25-29`) | byte-identical; < 1,700,000 KiB |
| P1-4 range reads | `Repository::open_file` + `read_file_at` on gen2 **with no restore**: 11 ranges equal the source bytes (`:32-42`). They cover the protective MBR and GPT header, the first chunk boundary, entry into and exit from a changed region, a 3.5 MiB read across 4 chunks, end-of-file clamping, reads past the end, and 4 KiB windows across both GPT partitions' start and end. Partition bounds come from the GPT and are validated against the disk size | each range equals source |
| P1-5 purge | `delete_snapshots([branch])` by exact ID; the branch is gone and gen1/gen2 remain. Phase 1 (`PruneOptions::default()`, `keep_marked` 23 h): **5 packs marked, all 23 pack files kept**. Phase 2 (`keep_marked(Span::new())`): **deleted exactly the 5 marked pack IDs**, 20 remain (`:45-49`). These are compared as exact `PackId` sets from `Repository::list::<PackId>()` and `IndexFile::packs_to_delete`. Live payload 586,880,434 → 479,736,157 B, freed 107,144,277 B = branch 104,903,375 B + 2,240,902 B (`:50`). `check(read_data)` reports no errors; gen1 and gen2 restore byte-identical after the purge (`:52-58`) | exact set equality; freed within bounds; check; hashes |
| P1-6 observation | The same pristine image backed up into two more fresh repositories (det1, det2): data_blobs 1,096 / 1,096 / 1,096; packed 272,206,874 / 272,206,877 / 272,206,877 B (`:67`). det1 and det2 each hold **1,096 data-blob entries for 1,083 distinct IDs = 13 duplicates** (`:63,66`). Run 3 (`5b68549`): det1/det2 held 1,088 entries for **the same 1,083 distinct IDs = 5 duplicates**, with data_blobs 1,096 / 1,088 / 1,088. The main repo's duplicate count was not measured | observation only |

## Findings

| ID | Finding | Effect on Castellan |
|---|---|---|
| F-P1-1 | **`SparseRestore` is not exported.** `RestoreOptions::sparse` is public, but its type `SparseRestore` lives in the `pub(crate)` module `commands::restore` and is not re-exported (`rustic_core-0.14.0/src/lib.rs:131-176`). A library user cannot name `SparseRestore::ByContent`. Workaround in P1: build it with `serde_json::from_str("\"ByContent\"")`, since the enum derives `Deserialize` | Works, but is fragile across versions. Report upstream with a one-line re-export fix. Castellan wraps sparse restore in one function |
| F-P1-2 | **Duplicate blobs inside one backup.** In `rustic_core-0.14.0/src/blob/packer.rs`, the packer checks "already stored?" against the indexer, which only learns a blob when its pack is written. The source says so: `// TODO: We may still save duplicate blobs - the indexer is only updated when the packfile write has completed`. Measured across the two retained runs: four fresh repositories always held **1,083 distinct data blobs**, but 5 or 13 duplicate entries, and `data_blobs` (1,088 or 1,096) moved by exactly that amount. This makes duplicates a **plausible explanation of storage limit L12** (first backups of one image differ between runs). It is *inferred*: the historical v3/v4 blob IDs were not attributed. It may also explain L5 (prune's "unused" bytes are the second copies; *inferred*) | Correctness is unaffected: duplicates are valid encrypted copies, restores were byte-identical, and `check` was clean. The cost is a few MiB per first backup of a 3 GiB disk, reclaimed by prune. Accept for v1; report upstream; track the duplicate count in P6 |
| F-P1-3 | The restore destination keeps the **stored file name** (`a.raw`), not a name chosen at restore time. A single-file restore into a directory creates `<dir>/<stored name>`. Backups set `BackupOptions::as_path`, but the restore still used the source's base name | The node agent restores into a private temp dir and then moves the single file into place (concept §5.7 partial restores), so the stored name is irrelevant |
| F-P1-4 | `opendal` logs a WARN `stat failed NotFound` on `init` (HeadObject on `config`). This is expected: init checks that no repo exists. The retained run shows 2 `error decoding response body … retrying Read (attempt 1)` WARNs during the gen2 restore (`:23-24`), followed by a byte-identical result; run 3 showed none (storage spike L6) | Log noise. Retry counts go into P6/P8 budgets |

## Limits

| ID | Limit | Next proof |
|---|---|---|
| P1-L1 | One run, local loopback SeaweedFS, macOS arm64. The node agent targets Linux x86_64 (Proxmox and Firecracker hosts) as well as macOS | P2: Linux node build |
| P1-L2 | Phase 2 used `keep_marked = 0` with no concurrent access | P5/P6 |
| P1-L3 | No concurrent backups (destructive prune overlap remains storage limit L3) | P6 |
| P1-L4 | The duplicate-blob explanation of L5 is inferred from source plus P1-6 counts; the S7 unused bytes were not traced to specific blob IDs | P6: compare duplicate blob IDs with prune's unused set |
