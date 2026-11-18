# Spike 2026-11-18: rustic as the disk-snapshot engine

**Question:** can `rustic` (engine: `rustic_core` 0.14) store raw VM disks in S3-compatible storage, keeping only the data that is needed, with few S3 calls, while still allowing clean purge?

**Verdict: yes, for the concept, on one local-loopback sample.** Run **v4** passed every assertion and exited 0 ([spike4.log](spike4.log)). Each number below traces to a retained log or is marked *narrated*. The limits L1–L13 at the end bound this evidence. They are inputs to P1, P5 and P6, not blockers.

## Runs

| Run | Harness | Status |
|---|---|---|
| v1 | [spike.sh](spike.sh), [spike.log](spike.log) | Superseded. Growing packs, no assertions. Only the figures in "v1 numbers that reconcile" count as evidence |
| v2 | [spike2.sh](spike2.sh), [spike2.log](spike2.log), side logs `spike2-{b3,p3,chk,chk2}.log`, [spike2-weed.log](spike2-weed.log) | Superseded. Fail-open checks (review r2, R2-01) |
| v3 | [spike3.sh](spike3.sh), [spike3.log](spike3.log), [spike3-L/](spike3-L/), [spike3-weed.log](spike3-weed.log) | Superseded. Exit 0. Review r3 (R3-01) still found two gaps: (1) a JSON parse error or curl failure could be read as success; (2) prune phases were checked only through counts. RESULTS v3 also wrongly said every rustic call went through `run` (S7's direct calls had their rc retained and checked). The recorded hashes and receipts are real, but v3's "strict" claim was too strong. Two earlier v3 attempts on 2026-11-18 stopped on harness bugs before any rustic step ran (a leftover SeaweedFS server, and stderr mixed into JSON); *narrated*, logs not retained |
| **v4** | [spike4.sh](spike4.sh), checker [spike4_check.py](spike4_check.py), [spike4.log](spike4.log), per-command logs [spike4-L/](spike4-L/), server log [spike4-weed.log](spike4-weed.log) | **Current evidence.** Run 2026-11-18 14:29:22Z–14:31:53Z, `exit=0` |

**What v4 changes against v3 (R3-01):**
- JSON parsing, metrics scraping, forget absence and pack-set checks go through `spike4_check.py`; the other assertions (hashes, byte bounds, backup summaries) stay inline in the script. The checker exits non-zero on JSON that fails to parse at its start, missing input, an unreachable metrics endpoint or a body without `# TYPE`. It is **not** fully strict: review r4 (R4-01) showed it accepts trailing junk after a valid JSON value, negative or fractional counters, malformed label sets and decreasing counters (L13). Its `selftest` runs first and must pass 14 negative and 6 positive controls (`spike4.log:1`). The negative controls include malformed JSON, a missing metrics body, index-only deletes, a forgotten ID still present, and deletion of an unmarked pack.
- Forget: the exact branch ID must be absent **and** every kept ID must be present, read from validated JSON.
- Prune phases are checked on exact pack-ID sets: `rustic list packs` before and after each phase, and the `packs_to_delete` IDs from every index file (`rustic cat index`).
  - Phase 1 must keep every pack file and mark at least one.
  - Phase 2 must delete exactly the set marked in phase 1, and nothing else.
- The S7 prune now runs through `run`. The throttled stdin backup cannot, because it reads from a pipe; it writes stdout, stderr, rc and its time window to `spike4-L/s7-backup.{log,err}`.
- Bucket creation is asserted, and the run reports final minus baseline.
- Remaining `|| true` uses are teardown or observation only: killing a stale server (followed by a fatal absence check), the EXIT trap, and the `grep -c` counts of retries and vacuum events.
- macOS ships bash 3.2, which has no `inherit_errexit`. Every command substitution whose failure matters either ends in the checker (non-zero rc, so `set -e` fires on the assignment) or calls `must`/`die`, which exit explicitly.

## Setup (v4)

| Item | Value | Source |
|---|---|---|
| Host | MacBook (M3 Pro, APFS), SeaweedFS on loopback, no external network | *narrated* (host facts are not in the log) |
| Engine | `rustic` v0.12.0 release binary SHA-256 `ad012a7d…d72d0fe`, from tarball `r.tgz` SHA-256 `a8f7ddf3…cd37348`. It wraps `rustic_core` 0.14 (source provenance from review r1, not a runtime library test) | `spike4.log:5-6` |
| Object store | SeaweedFS 4.54, `weed` SHA-256 `78a60c06…4447d2`, one server, fresh data directory per run | `spike4.log:5-6`, `:22-23` |
| Script, checker | `spike4.sh` SHA-256 `47e15dd1…74a405`; `spike4_check.py` SHA-256 `37fb43d5…9699e9`. Both equal the repo copies | `spike4.log:6` |
| Repo config | `init --set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB --set-datapack-growfactor 0` | `spike4-L/001-init-t1.log:1` |
| Profiles | t1: `opendal:s3`, bucket `castellan`, root `/t1`, secrets redacted. t2 differs only in root `/t2` and password (asserted) | `spike4.log:8-20` |
| Test disk | Debian 13 genericcloud arm64 `disk.raw`, SHA-256 `e808f760…4dabf1`, 3,221,225,472 B apparent, 1,243,744 KiB allocated | `spike4.log:7` |
| S3 counters | The SeaweedFS server metric `SeaweedFS_s3_request_total`, summed by `type`. It reports **HEAD=0**, yet rustic's stderr shows HeadObject calls during `init` (`spike4-L/001-init-t1.err`, `002-init-t2.err`). So the metric is not a full count of all S3 methods (L11) | `spike4_check.py` `counters` |

Changes are written with `os.urandom`, which does not compress, so change sizes are the incompressible case.

## Results (v4)

S3 columns are server-metric deltas for the named operation. The step total in brackets also includes that step's verification reads (repoinfo, snapshot listing, pack listing, index reads, check, restores).

| Step | Measured | S3 PUT/GET/LIST/DELETE | Assertion |
|---|---|---|---|
| S1 init t1, t2 | One repo each | **262 / 2 / 0 / 0 per init** | rc=0 |
| S2 gen1, pristine disk | 1,097 data blobs; `data_added` 1,150,494,117 B; **packed 272,807,570 B**; engine 1.32 s | **12** / 3 / 3 / 0 | packed < 400,000,000 B |
| S3 gen2, +200 MiB (4 × 50 MiB) | 200 data blobs; **packed 209,770,361 B**; 1.16 s | **10** / 3 / 3 / 0 | packed within [200, 215] MiB |
| S4 branch, gen1 + 100 MiB on machine B | 100 data blobs; **packed 104,903,541 B**; 0.97 s. Re-uses every gen1 chunk it did not overwrite | **7** / 3 / 3 / 0 (step 7/6/9/0) | packed within [100, 108] MiB |
| after S4 | Live index payload **587,481,472 B** (= sum of the three packed figures); **23 pack objects** (3 tree + 20 data) totalling **587,539,823 B**. Data pack objects 3,428,808–33,894,590 B: 32 MiB is a target, not an exact size | | none |
| S5 restore gen2 without the rustic cache (`--no-cache`, `--sparse by-content`; SeaweedFS and OS caches not flushed) | **1.74 s** wall. SHA-256 equals the source. **1,307,648 KiB allocated** (1.25 GiB of 3 GiB apparent; source 1.19 GiB). 3 client read retries (`error decoding response body`), at the same second as server `no buffer space available` errors | 0 / 38 / 2 / 0 (step 0/41/4/0) | byte-identical; allocation < 1,700,000 KiB |
| S6 tenant isolation | t2's key on t1's repo: rc=1 with `C002 … No suitable key found` | (step 0/8/5/0) | C002 refusal; positive control (t1 key opens t1); t2 repo JSON is exactly `[]` |
| S7 forced overlap: gen3 (+300 MiB) as a throttled stdin backup; prune started 6.01 s in | Backup 27.53 s, rc=0. Prune 0.23 s, rc=0, **fully inside** the backup window. Prune plan: **0 packs to delete, repack or recover** (non-destructive) | 14 / 6 / 7 / 3 | both rc=0; prune window inside backup window |
| S8 integrity | `check --read-data` rc=0. Cold restores of gen1, gen2, branch, gen3: each SHA-256 equals its source, and each yields exactly one file | (step 0/221/22/0) | 5 PASS |
| S9 forget | Exact ID `b850e253…`. Absent afterwards; the 3 kept IDs are present | 0 / 3 / 1 / **1** | checker `absent` |
| S9 phase 1 (default `keep-marked` 23 h) | **5 packs marked; all 34 pack files kept** (`spike4-L/packs-p0.txt` ⊆ `packs-p1.txt`, `marked-m1.txt`). Live payload 902,126,085 → 797,222,544 B; 104,903,541 B of indexed payload pending delete. Its 2 S3 DELETEs are index objects only (`spike4-weed.log`, 21:31:21 local) | 1 / 3 / 4 / 2 | checker `phase1` |
| S9 phase 2 (`--keep-marked 0s`, see L4) | **Deleted pack set = the 5 marked IDs exactly** (`packs-p1.txt` − `packs-p2.txt` = `marked-m1.txt`). The server log shows those 5 `data/` DELETEs plus 1 index DELETE (21:31:23 local). 4 packs were repacked to drop 11 blobs of unused data (plan: `spike4-L/035-prune-phase2.err`), and those 4 old packs are now marked (`marked-m2.txt`). Pack objects 34 → 32 files, 902,197,173 → 872,731,260 B (−28.10 MiB). The 79,461,989 B still pending is **indexed payload** of the marked packs, not a measured object size | 4 / 11 / 4 / 6 | checker `phase2` |
| S9 result | **Live payload freed 108,935,087 B (103.89 MiB) = branch 104,903,541 B + 4,031,546 B** of additional unused payload removed by the phase-2 repack (797,222,544 − 793,190,998 B, `spike4.log:102,108`). S7's prune had reported 4.4 MiB unused (`spike4-L/012-s7-prune.err`); whether that is the same data is not determined. `check --read-data` rc=0. gen1, gen2, gen3 byte-identical | (step 5/235/67/9) | freed within [branch − 1 MiB, branch + 8 MiB]; check; 3 hashes |
| S10 SeaweedFS `volume.vacuum -garbageThreshold 0.01` | Shell rc=0; 6 volumes compacted (server log); data directory **1,020,848 → 861,152 KiB (−155.95 MiB)**. Not attributed to particular objects | 0 | none (observed only) |

**Run totals (`spike4.log:24,130,132`):** baseline after bucket creation 0/0/1/0. Final **572 / 527 / 121 / 12** (PUT/GET/LIST/DELETE, metric HEAD 0). Run delta **572 / 527 / 120 / 12**. The two inits account for 524 of the 572 PUTs.

**v3 versus v4, same image and script logic:** the gen2 and branch packed additions differ by a few bytes. gen1 differs: 1,097 data blobs, 1,150,494,117 B raw and 272,807,570 B packed in v4, against 1,096 blobs, 1,149,445,541 B and 272,207,038 B in v3, i.e. one more raw MiB and 600,532 more packed bytes for an identical source hash. The cause is not determined (L12). v3's S5 took 5.46 s and v4's 1.74 s; both are loopback figures (L1).

## v1 numbers that reconcile with `spike.log`

| Figure | Value | `spike.log` |
|---|---|---|
| Packed additions gen1 + gen2 + branch | 272,207,036 + 209,770,350 + 104,903,550 = **586,880,936 B = 559.7 MiB, 22 packs** (3 tree + 19 data, growing pack size) | 12, 19, 26, 43, 55-56 |
| Per-backup PUT deltas | **11 / 10 / 7** | 8, 14, 21, 27 |
| Run delta (final minus baseline) | **310 PUT / 131 GET / 48 LIST / 5 DELETE** | 3, 110 |
| gen2 restore | 2.63 s; hash matches; **not sparse** (3.0 GiB allocated) | 60-66 |

**Narrated, not evidenced, in v1 (review F04–F06):** the "C002" refusal (the v1 log shows a CLI usage error), "99 MiB deleted / 738.8 MiB remaining", the gen3 restore hash, the SeaweedFS vacuum result, the 577 / 265 / 98 / 27 call totals, "about 520 marker PUTs", and the overlap of backup and prune. v4 now measures each of these except the old totals, which are dropped.

## What this shows for the design

- **Only real data is stored.** A 3 GiB disk with 1.19 GiB allocated stores 273 MB packed. Zero ranges dedup to one chunk.
- **Snapshots and branches cost only their changes:** 210 MB for +200 MiB, and 105 MB for a +100 MiB branch. The repository has no parent chains, so purging the branch left gen1–gen3 byte-identical and `check --read-data` clean.
- **Pooling inside a backup works.** With a 32 MiB pack target, a backup costs 7–12 PUTs (server metric) for 100–260 MiB packed. `init` costs 262 PUTs once per repository on SeaweedFS. None of this is measured on R2.
- **Per-tenant repositories separate keys.** The wrong key fails with C002, the right key opens its repo, and the other tenant's repo is empty. This proves key separation only; S3 credential scoping is P7.
- **Sparse restore works.** The restored disk allocates about what the source allocates, not its apparent size.
- **Purge is two-phase and exact.** Phase 1 only marks, and every pack file survives. Phase 2 deletes exactly the marked packs. Live payload drops by the branch's packed size plus pre-existing unused data. Physical objects follow over the next prune cycle (repacked packs wait `keep_marked`) and, on SeaweedFS, after `volume.vacuum`.

## Limits of this evidence (inputs to P1 / P5 / P6)

| ID | Limit | Next proof |
|---|---|---|
| L1 | One sample on local loopback. `--no-cache` disables only the rustic client cache; SeaweedFS and OS caches stay warm. Wall times (S5: 5.46 s in v3, 1.74 s in v4) are not network or cold-storage times | P8 on R2, LAN and WAN |
| L2 | CLI only, not the `rustic_core` API | P1 |
| L3 | S7 proves a backup and a prune can overlap. It does not prove a **destructive** prune is safe during a backup: this prune had nothing to delete, repack or recover | P6 (requires mark, repack, delete and recover during overlap) |
| L4 | Phase 2 used `--keep-marked 0s` instead of waiting 23 h. That is allowed only with no concurrent access, which held here (S9 is single-threaded) | P5: a real `keep_marked` cycle |
| L5 | The origin of the 4,031,546 B (11 blobs) of unused payload removed in phase 2, and its relation to the 4.4 MiB unused that S7's prune reported, are not determined | P6. Likely explanation from P1 (F-P1-2, inferred): duplicate blobs stored within one backup, dropped by the next repack |
| L6 | SeaweedFS `no buffer space available` errors on loopback during S5 coincided with 3 client retries in v4 (same pack paths and second) (`spike4-weed.log:659-674`, `spike4-L/008-restore-gen2.err`); v3, v2 and v1 show the same pattern. Retained, not diagnosed | P6/P8: retry counts per run; check on the LAN |
| L7 | `check --read-data` prints no summary at default verbosity; a pass is its rc=0 (`spike4-L/013-check1.log`, `040-check2.log`) | Verbose output in P1 |
| L8 | Changes are urandom; real workloads compress and change differently | Real workload trace |
| L9 | S10 is observed, not asserted, and its 155.95 MiB is not broken down by object | P5 |
| L10 | Restores hash a single file. Multi-disk machine generations and platform bundles are not exercised | P2 |
| L11 | The isolation test proves key separation inside one bucket with one S3 credential; it says nothing about S3 authorization between prefixes. The S3 counts are one server metric that reports HEAD=0 although HEAD requests occur, so they are not a billable-request census | P7; P6/P8 count requests per HTTP method at the client or a proxy |
| L12 | gen1 added one more 1 MiB data blob in v4 than in v3 for the same source hash. Cause not determined | **Plausible explanation from P1 (F-P1-2), inferred:** rustic_core's packer can store a blob twice within one backup (upstream TODO in `packer.rs`); across two P1 runs, four fresh repos held the same 1,083 distinct data blobs but 5 or 13 duplicate entries, so the data-blob count of an identical first backup varies by run. The v3/v4 blob IDs were not attributed |
| L13 | `spike4_check.py` is not fully strict (R4-01): it accepts trailing junk after a valid JSON value, negative or fractional counter values, malformed label sets and decreasing counters. In v4 the kept-ID checks guard the forget assertion, the pack-set checks are independent of the counters, and the retained counters reconcile, so no v4 result depends on these gaps. v4's files stay unchanged so they match the log | P1 harness: strict JSON suffix (`rc=N` only), integer non-negative counters, monotonic deltas, with negative controls |
