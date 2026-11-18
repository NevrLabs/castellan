# Spike 2026-11-18: rustic as the disk-snapshot engine

**Question:** can `rustic` (engine: `rustic_core` 0.14) store raw VM disks in S3-compatible storage, keeping only the data that is needed, with few S3 calls, while still allowing clean purge?

**Verdict: yes, for the concept, on one local-loopback sample.** The strict re-run (v2) passed every assertion and exited 0. Every number below comes from a retained log. Anything without a log is marked *narrated, not evidenced*. The limits of this evidence are listed at the end. They are inputs to P1 and P6, not blockers.

## Evidence files

| File | What it is |
|---|---|
| [spike2.sh](spike2.sh) | v2 script: `set -euo pipefail`, fails on the first broken assertion. Identical to the copy that ran on the MacBook (checked by `diff`) |
| [spike2.log](spike2.log) | v2 full stdout/stderr, ends `exit=0` (run 2026-11-18 13:02:35Z–13:05:07Z) |
| [spike2-b3.log](spike2-b3.log), [spike2-p3.log](spike2-p3.log) | S7 side logs: throttled backup with its own rc and timestamps, and the prune that ran inside it |
| [spike2-chk.log](spike2-chk.log), [spike2-chk2.log](spike2-chk2.log) | S8/S9 `check --read-data` output. Only the open lines are printed; the pass is the rc asserted in `spike2.log` |
| [spike.sh](spike.sh), [spike.log](spike.log) | v1 (superseded). Kept for the numbers that reconcile, see below |

## Setup (v2)

| Item | Value | Source |
|---|---|---|
| Host | MacBook (M3 Pro, APFS), local loopback, no network | narrated (host facts are not in the log) |
| Engine | `rustic` v0.12.0 release binary, SHA-256 `ad012a7d…d72d0fe` (the tarball `r.tgz` is `a8f7ddf3…cd37348`; v1 RESULTS gave the tarball hash as the binary's). It wraps `rustic_core` 0.14 | `spike2.log:3-4` |
| Object store | SeaweedFS 4.54 (`weed server -s3`, one volume server, fresh directory per run) | `spike2.log:3`, S0 |
| Repo config | `--set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB --set-datapack-growfactor 0` (fixed 32 MiB packs), zstd default | `spike2.sh:35-37` |
| Test disk | Debian 13 genericcloud arm64 `disk.raw`, SHA-256 `e808f760…4dabf1`, 3,221,225,472 B apparent, 1,243,744 KiB allocated | `spike2.log:5` |
| Tenants | `t1`, `t2`: separate repos (`/t1`, `/t2` in one bucket), separate passwords | S1, S1b |
| S3 counters | SeaweedFS `SeaweedFS_s3_request_total` by type, read before and after every step | `spike2.sh:8` |

Changes are written with `os.urandom`, which does not compress, so change sizes are the **worst case**.

## Results (v2, all from `spike2.log`)

| Step | Measured | S3 delta (PUT/GET/LIST/DELETE) | Assertion |
|---|---|---|---|
| S1 init t1, S1b init t2 | One repo each | **262 / 2 / 0 / 0 per init** | none (rc via `pipefail`) |
| S2 gen1: pristine disk | 1,096 data blobs; `data_added` 1,149,445,541 B; **packed 272,207,037 B**; engine time 1.49 s | **12** / 3 / 3 / 0 | PASS: packed < 400 MB |
| S3 gen2: +200 MiB (4 × 50 MiB) | 200 blobs; **packed 209,770,370 B**; 1.21 s | **10** / 3 / 3 / 0 | PASS: within [200, 215] MiB |
| S4 branch: gen1 + 100 MiB on machine B | 100 blobs; **packed 104,903,542 B**; 0.95 s. Shares every gen1 chunk | **7** / 3 / 3 / 0 | PASS: within [100, 108] MiB |
| after S4 | Packed sum **586,880,949 B = 559.69 MiB**. `repoinfo`: data 559.6 MiB, total 559.7 MiB; **3 tree packs + 20 data packs**; largest data pack 32.5 MiB | | none |
| S5 cold sparse restore of gen2 (`--no-cache`, `--sparse by-content`) | **1.54 s** wall; SHA-256 equals the source; **1,307,648 KiB allocated** (1.25 GiB of 3 GiB apparent) | 0 / 38 / 4 / 0 | PASS: byte-identical; PASS: < 1.7 GiB allocated |
| S6 tenant isolation | t2's key on t1's repo: rc=1, `C002 … No suitable key found` | (read-only) | PASS: refused with C002; PASS: positive control (t1 key opens t1); PASS: t2 repo empty |
| S7 forced overlap: gen3 (+300 MiB) as a throttled stdin backup, prune started 6 s in | Backup ran 27.43 s, rc=0. Prune ran 0.23 s, rc=0, **fully inside** the backup window. Prune found **0 packs to delete or repack** | 14 / 6 / 7 / 3 | PASS: both rc=0; PASS: prune window inside backup window |
| S8 integrity | `check --read-data` rc=0. Cold restore of gen1, gen2, branch and gen3: each SHA-256 equals its source | 0 / 211 / 22 / 0 | PASS × 5 |
| S9 purge branch | `forget` by exact snapshot ID. Phase 1 (default `keep-marked` 23 h): plan "to delete 5 packs, 102 blobs, 100.0 MiB", no repack; data packed 859.6 → 759.6 MiB. Phase 2 (`--keep-marked 0s`, see limits): 5 marked packs (100.0 MiB) deleted, 4 packs (74.3 MiB) repacked to drop 3.8 MiB unused; data packed **755.7 MiB**. **Freed 103.9 MiB** = 100.0 MiB of branch data + 3.8 MiB unused that existed before the purge | 5 / 29 / 29 / 9 | PASS: freed within [95, 110] MiB; PASS: `check --read-data` rc=0; PASS: gen1, gen2, gen3 still byte-identical |
| S10 SeaweedFS compaction (`volume.vacuum -garbageThreshold 0.01`) | Data directory **1,053,116 → 850,884 KiB (−197.5 MiB)**. The log does not break this down by cause (deleted packs, old copies of repacked packs, replaced index objects) | | none (observed only) |

**Run totals:** baseline after bucket creation PUT=0 / GET=0 / LIST=1; final PUT=572 / GET=504 / LIST=107 / DELETE=12 / HEAD=0. Run delta **572 / 504 / 106 / 12**, of which 524 PUTs are the two `init`s.

## v1 numbers that reconcile with `spike.log`

v1 used growing packs (no `growfactor 0`) and is superseded. Only these figures are backed by its log:

| Figure | Value | `spike.log` |
|---|---|---|
| Packed additions gen1 + gen2 + branch | 272,207,036 + 209,770,350 + 104,903,550 = **586,880,936 B = 559.7 MiB, 22 packs** (3 tree + 19 data) | 12, 19, 26, 43, 55-56 |
| Per-backup PUT deltas | **11 / 10 / 7** | 8, 14, 21, 27 |
| Run delta (final minus baseline) | **310 PUT / 131 GET / 48 LIST / 5 DELETE** | 3, 110 |
| gen2 restore | 2.63 s; hash matches; **not sparse** (3.0 GiB allocated) | 60-66 |

**Narrated, not evidenced in v1** (review F04–F06): the "C002" refusal (the v1 log shows a CLI usage error), "99 MiB deleted / 738.8 MiB remaining", the gen3 restore hash, the SeaweedFS vacuum result, the 577 / 265 / 98 / 27 call totals, "about 520 marker PUTs", and the overlap of backup and prune. v2 now measures each of these except the old totals, which are dropped.

## What this shows for the design

- **Only real data is stored.** A 3 GiB disk with 1.19 GiB allocated stores 272 MB packed. Zero ranges dedup to one chunk.
- **Snapshots and branches cost only their changes** (210 MB for +200 MiB, 105 MB for a +100 MiB branch). The repository has no parent chains: removing the branch kept gen1–gen3 byte-identical and `check --read-data` clean.
- **Pooling inside a backup works.** With fixed 32 MiB packs a backup costs 7–12 PUTs for 100–260 MiB packed. Each `init` costs 262 PUTs once per repo.
- **Per-tenant repos isolate keys.** The wrong key fails with C002, the right key opens the repo, and the other tenant's repo holds nothing.
- **Sparse restore works.** A cold `--sparse by-content` restore allocates about the source's allocation, not the apparent size.
- **Purge reclaims exactly the branch's unique data** through exact-ID forget plus two-phase prune. SeaweedFS frees physical space after `volume.vacuum`.

## Limits of this evidence (inputs to P1 / P6)

| ID | Limit | Next proof |
|---|---|---|
| L1 | One sample on local loopback; wall times are not network times | P8 on R2, LAN and WAN |
| L2 | CLI only, not the `rustic_core` API | P1 |
| L3 | S7 proves that a backup and a prune can **overlap**, not that a **destructive** prune is safe during a backup: this prune had nothing to delete or repack | P6: prune with marked/repacked packs during 4 concurrent backups |
| L4 | Phase 2 used `--keep-marked 0s` instead of waiting 23 h. This is allowed only with no concurrent access, which held here | P5 real `keep_marked` cycle |
| L5 | The 3.8 MiB "unused" that phase 2 dropped had already been reported by the S7 prune. Its origin is not determined | P6 |
| L6 | One SeaweedFS server error during S5 (`ReadNeedleData write … no buffer space available`, `weed.log` 13:03:16Z, not archived). The restore still hashed identically, but restore stdout was discarded, so a client retry is not logged | P6: capture client stderr; S-2 of v1 stays open |
| L7 | `check --read-data` passes are rc-only; the side logs carry no completion summary | Capture full output in P1 |
| L8 | Script defect: `packed()` matches two `Data` rows and prints two lines. S9 parses only the first (total data packed), so the freed figure is correct, but the log has stray `32.5MiB` lines | Fix in the P1 harness; v2 is kept unchanged so it matches its log |
| L9 | Changes are urandom; real workloads compress and change differently | Real workload trace |
| L10 | S10 is observed, not asserted, and its 197.5 MiB is not broken down | P5 |
