# Spike 2026-11-18: rustic as the disk-snapshot engine

**Question:** can `rustic` (engine: `rustic_core` 0.14) store raw VM disks in S3-compatible storage, keeping only the data that is needed, with few S3 calls, while still allowing clean purge?

**Verdict: yes, for the concept, on one local-loopback sample.** The strict run **v3** passed every assertion and exited 0 ([spike3.log](spike3.log)). Every number below traces to a retained log, unless it is marked *narrated*. Limits L1–L11 at the end bound this evidence; they are inputs to P1, P5 and P6, not blockers.

## Runs

| Run | Harness | Status |
|---|---|---|
| v1 | [spike.sh](spike.sh), [spike.log](spike.log) | Superseded. Growing packs, no assertions. Only the figures in "v1 numbers that reconcile" are evidence |
| v2 | [spike2.sh](spike2.sh), [spike2.log](spike2.log), side logs `spike2-{b3,p3,chk,chk2}.log`, server log [spike2-weed.log](spike2-weed.log) | Superseded. Exit 0, but review r2 (R2-01) showed fail-open checks: `|| true` on forget/prune, a non-fatal tenant-empty check, discarded client output. Kept unchanged so the script matches its log |
| **v3** | [spike3.sh](spike3.sh), [spike3.log](spike3.log), per-command logs [spike3-L/](spike3-L/), server log [spike3-weed.log](spike3-weed.log) | **Current evidence.** Run 2026-11-18 13:36:07Z–13:38:42Z, `exit=0`. Two earlier v3 attempts that same day stopped on harness bugs before any rustic assertion (13:31Z: a SeaweedFS left over from an earlier probe was still running, so bucket creation failed; 13:35Z: rustic's stderr was written into the middle of its JSON on a shared file descriptor). Both are fixed in the script; neither log is retained |

**What v3 changes against v2 (R2-01):**
- Every rustic command runs through `must`/`run`. stdout, stderr and rc go to `spike3-L/NNN-<name>.{log,err}`, and a non-zero rc fails the run. Nothing is masked with `|| true`.
- Byte accounting reads `repoinfo --json` instead of rounded tables.
- A forgotten ID must be absent from the snapshot list. Phase 1 must mark packs and delete no pack file. Phase 2 must issue S3 DELETEs. An empty tenant repo is checked fatally.
- S3 counters are reported per operation (`s3_op[...]`) and per whole step (`s3_step_total`).
- The run logs SHA-256 of the script, the rustic binary, its tarball and `weed`, plus the redacted profile.

## Setup (v3)

| Item | Value | Source |
|---|---|---|
| Host | MacBook (M3 Pro, APFS), SeaweedFS on loopback, no external network | narrated (host facts are not in the log) |
| Engine | `rustic` v0.12.0 release binary SHA-256 `ad012a7d…d72d0fe`, from tarball `r.tgz` SHA-256 `a8f7ddf3…cd37348`. It wraps `rustic_core` 0.14 | `spike3.log:4-5` |
| Object store | SeaweedFS 4.54, `weed` SHA-256 `78a60c06…4447d2`, one server, fresh data directory per run | `spike3.log:4-5`, S0 |
| Script | `spike3.sh` SHA-256 `beb3358a…a1e6d7`, the same bytes as this repo's copy | `spike3.log:5` |
| Repo config | `init --set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB --set-datapack-growfactor 0` | `spike3-L/001-init-t1.log` |
| Profiles | t1: `opendal:s3`, bucket `castellan`, root `/t1`, secrets redacted in the log. t2 differs only in root `/t2` and password (asserted) | `spike3.log:7-19` |
| Test disk | Debian 13 genericcloud arm64 `disk.raw`, SHA-256 `e808f760…4dabf1`, 3,221,225,472 B apparent, 1,243,744 KiB allocated | `spike3.log:6` |

Changes are written with `os.urandom`, which does not compress, so change sizes are the incompressible case.

## Results (v3)

The S3 columns show requests for the named operation only. The step total in brackets also counts that step's verification reads (repoinfo, snapshot listing, check, restores).

| Step | Measured | S3 PUT/GET/LIST/DELETE | Assertion |
|---|---|---|---|
| S1 init t1, t2 | One repo each | **262 / 2 / 0 / 0 per init** | rc=0 |
| S2 gen1, pristine disk | 1,096 data blobs; `data_added` 1,149,445,541 B; **packed 272,207,038 B**; engine 1.36 s | **12** / 3 / 3 / 0 | packed < 400,000,000 B |
| S3 gen2, +200 MiB (4 × 50 MiB) | 200 data blobs; **packed 209,770,366 B**; 1.17 s | **10** / 3 / 3 / 0 | packed within [200, 215] MiB |
| S4 branch, gen1 + 100 MiB on machine B | 100 data blobs; **packed 104,903,555 B**; 0.99 s. It re-uses every gen1 chunk it did not overwrite | **7** / 3 / 3 / 0 (step 7/6/9/0) | packed within [100, 108] MiB |
| after S4 | Live index bytes **586,880,959 B** (= the sum of the three packed figures); **23 pack files** (3 tree + 20 data), 586,939,269 B; data packs 2.38–34.03 MB (the size is a target, not an exact size) | | none |
| S5 restore gen2 with no rustic cache (`--no-cache`, `--sparse by-content`; SeaweedFS and OS caches not flushed) | **5.46 s** wall. SHA-256 equals the source. **1,307,648 KiB allocated** (1.25 GiB of 3 GiB apparent; the source has 1.19 GiB). The client retried 2 pack reads (`error decoding response body`); the server logged `no buffer space available` at the same second | 0 / 36 / 2 / 0 (step 0/39/4/0) | byte-identical; allocation < 1,700,000 KiB |
| S6 tenant isolation | t2's key on t1's repo: non-zero rc with `C002 … No suitable key found` | (step 0/8/5/0) | C002 refusal; positive control (t1 key opens t1); t2 repo has zero snapshots |
| S7 forced overlap: gen3 (+300 MiB) as a throttled stdin backup; prune started 6 s in | Backup 27.27 s, rc=0. Prune 0.22 s, rc=0, **fully inside** the backup window. Prune plan: **0 packs to delete or repack** (non-destructive) | 14 / 6 / 7 / 3 | both rc=0; prune window inside the backup window |
| S8 integrity | `check --read-data` rc=0. Cold restores of gen1, gen2, branch and gen3: each SHA-256 equals its source, and each restore yields exactly one file | (step 0/213/22/0) | 5 PASS |
| S9 purge branch | `forget` by exact ID `803748d1…`. The ID is absent afterwards; gen1/gen2/gen3 remain | forget 0/3/1/**1** | ID absent; others listed |
| S9 phase 1 (default `keep-marked` 23 h) | Plan: delete 5 packs / 102 blobs / 100.0 MiB, repack 0. **5 packs marked, 34 → 34 pack files.** Live bytes 901,525,566 → 796,622,011; 104,903,555 B pending delete. The 2 S3 DELETEs are index objects only (`spike3-weed.log`, 20:38:10 local) | 1 / 3 / 4 / 2 | ≥1 pack marked; no pack file deleted |
| S9 phase 2 (`--keep-marked 0s`, see L4) | The 5 marked packs (100.0 MiB) were deleted. 4 packs (74.3 MiB) were repacked to drop 12 blobs / 3.8 MiB unused, and those 4 old packs are now marked. Pack files 34 → 32, 901,596,613 → 870,608,216 B (−29.55 MiB now; 77,937,059 B more after the next prune cycle). The S3 DELETEs are 5 data packs + 1 index object (`spike3-weed.log`, 20:38:11 local) | 4 / 11 / 4 / 6 | ≥1 S3 DELETE |
| S9 result | **Live bytes freed 108,935,183 B (103.89 MiB) = branch 104,903,555 B + 4,031,628 B** of the unused data that S7's prune had already reported. `check --read-data` rc=0; gen1, gen2 and gen3 byte-identical | (step 5/238/55/9) | freed within [branch − 1 MiB, branch + 8 MiB]; check; 3 hashes |
| S10 SeaweedFS `volume.vacuum -garbageThreshold 0.01` | Shell rc=0; 7 volumes compacted; data directory **1,019,788 → 850,888 KiB (−164.9 MiB)**. The drop is not attributed to specific objects | 0 | none (observed only) |

**Run totals (`spike3.log:24,129`):** baseline after bucket creation 0/0/1/0; final **572 / 520 / 109 / 12** (HEAD 0). The two inits account for 524 of the 572 PUTs. The step totals add up to the final counters.

## v1 numbers that reconcile with `spike.log`

| Figure | Value | `spike.log` |
|---|---|---|
| Packed additions gen1 + gen2 + branch | 272,207,036 + 209,770,350 + 104,903,550 = **586,880,936 B = 559.7 MiB, 22 packs** (3 tree + 19 data, growing pack size) | 12, 19, 26, 43, 55-56 |
| Per-backup PUT deltas | **11 / 10 / 7** | 8, 14, 21, 27 |
| Run delta (final minus baseline) | **310 PUT / 131 GET / 48 LIST / 5 DELETE** | 3, 110 |
| gen2 restore | 2.63 s; hash matches; **not sparse** (3.0 GiB allocated) | 60-66 |

**Narrated, not evidenced, in v1 (review F04–F06):** the "C002" refusal (the v1 log shows a CLI usage error), "99 MiB deleted / 738.8 MiB remaining", the gen3 restore hash, the SeaweedFS vacuum result, the 577 / 265 / 98 / 27 call totals, "about 520 marker PUTs", and the overlap of backup and prune. v3 now measures each of these except the old totals, which are dropped.

## What this shows for the design

- **Only real data is stored.** A 3 GiB disk with 1.19 GiB allocated stores 272 MB packed. Zero ranges dedup to one chunk.
- **Snapshots and branches cost only their changes** (210 MB for +200 MiB, 105 MB for a +100 MiB branch). The repository has no parent chains: purging the branch kept gen1–gen3 byte-identical and `check --read-data` clean.
- **Pooling inside a backup works.** With 32 MiB target packs, a backup costs 7–12 PUTs for 100–260 MiB packed. `init` costs 262 PUTs once per repository on SeaweedFS; this is not measured on R2.
- **Per-tenant repositories separate keys.** The wrong key fails with C002, the right key opens its repo, and the other tenant's repo is empty. This is key separation only; S3 credential scoping is P7.
- **Sparse restore works.** The restore allocates about the source's allocation, not the apparent size.
- **Purge is two-phase and reclaims the branch.** Phase 1 only marks. Phase 2 deletes the 5 marked packs. Logical live bytes drop by the branch's packed size plus pre-existing unused data. Physical object bytes follow over the next prune cycle (repacked packs wait `keep_marked`) and, on SeaweedFS, after `volume.vacuum`.

## Limits of this evidence (inputs to P1 / P5 / P6)

| ID | Limit | Next proof |
|---|---|---|
| L1 | One sample on local loopback. `--no-cache` disables only the rustic client cache; SeaweedFS and OS caches stay warm. Wall times (including S5's 5.46 s versus v2's 1.54 s) are not network or cold-storage times | P8 on R2, LAN and WAN |
| L2 | CLI only, not the `rustic_core` API | P1 |
| L3 | S7 proves that a backup and a prune overlap, not that a **destructive** prune is safe during a backup: this prune had nothing to delete or repack | P6 (now requires marked/repacked/deleted packs during overlap) |
| L4 | Phase 2 used `--keep-marked 0s` instead of waiting 23 h. That is allowed only with no concurrent access, which held here (single-threaded S9) | P5 real `keep_marked` cycle |
| L5 | The origin of the 4,031,628 B (12 blobs) of unused data that S7's prune reported is not determined | P6 |
| L6 | SeaweedFS `no buffer space available` errors on loopback during S5 (`spike3-weed.log:660-668`) caused 2 client retries (`spike3-L/008-restore-gen2.err`). They are retained but not diagnosed. v2 (`spike2-weed.log:660`) and v1 (`spike.log:89-90`) show the same pattern | P6/P8: retry counts per run; check on the LAN |
| L7 | `check --read-data` prints no summary at default verbosity; a pass is its rc=0 (`spike3-L/012-check1.log`, `032-check2.log`) | Capture verbose output in P1 |
| L8 | Changes are urandom; real workloads compress and change differently | Real workload trace |
| L9 | S10 is observed, not asserted, and its 164.9 MiB is not broken down by object | P5 |
| L10 | Restores hash a single file. Multi-disk machine generations and platform bundles are not exercised | P2 |
| L11 | The isolation test proves key separation inside one bucket and one S3 credential; it says nothing about S3 authorization between prefixes | P7 |
