# Delta re-check: P1 / P2 Tart / P4 Tart

Reviewed `main` at `5b68549634afcaaf34b720f781fa65df4804b725`, delta `0e513c4..5b68549`. Initial worktree clean. Only this report changed; no remote hosts, VM experiments, builds, commits or pushes. Verification below means source/retained receipts plus small local mocked checks, not a fresh provider run.

## Verdict and counts

**HOLD — 9 CLOSED, 1 PARTIAL, 0 OPEN. New findings: 0 MAJOR, 2 MINOR; both VERIFIED, 0 SUSPECTED.**

Hold is confined to the remaining **original S-02** cleanup/reuse issue in P1 and the probe, not the Tart restart result. The refreshed P2/P4 main entry points no longer delete shared node/restore directories. P2's retained restart evidence is sufficient for the requested stand-in-catalog experiment. P4 still supports Linux `reclaim=true` and macOS `reclaim=false`.

The remaining original issue is not counted again as a new finding. New minor issues do not invalidate the retained successful runs. The small decimal rounding error below is presentation, not a wrong underlying measurement or changed acceptance result.

## Closure table

| ID | Status | File:line evidence and disposition |
|---|---|---|
| S-01 | CLOSED | Catalog reads and atomic/fsynced file rewrite: [p2_tart.py:97-109](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:97); initial persisted catalog and gen1 publication: [:248-249,285-286](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:248). It is under `W/catalog.json`, outside `W/node` and the VM, not an in-memory substitute. Coordinator starts a new session/group, a running backup is checked, whole group receives SIGKILL and its disappearance is checked [:300-322](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:300). Catalog length one, unchanged hashes of both local disks, new reconciler rc=0, one forgotten orphan and exact repo/catalog equality are **checks**, not merely log messages [:324-337](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:324). Fresh process reads disk catalog [:424-430,454-457](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:424). Both [Linux:38-44](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-linux.log:38) and [macOS:38-44](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-macos.log:38) show root completed, coordinator/upload killed, intact disks/no gen2, and restarted reconciliation. Length-one catalog is sufficient in this run because gen1 is persisted before child launch and the only publication operation appends. No Postgres, power-loss durability or fencing proof is implied. |
| S-02 | PARTIAL | **Tart main-path defect fixed:** [begin/finish:433-448](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:433), [exclusive disk creation:91-94](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:91), [P2 refusal/ownership:245-257](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:245), [install ownership:233-240](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:233), [P4 refusal/ownership:117-126](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4_tart.py:117). Child roles bypass parent `finish` [:454-457](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:454); coordinator stage removal is within the supplied parent workspace. All current `restore_member` callers pass `W` descendants, although the helper itself has no containment check [:204-220](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:204), [P4:164,196](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4_tart.py:164). Runner creates/deletes only its fresh `sw-*` directory [run.sh:26-29,46-48](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/run.sh:26). **Not closed in original full scope:** [P1 run.sh:19,41](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p1-library/run.sh:19) still recursively deletes fixed `sw` and `work`; [P1 main.rs:147,305-307](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p1-library/src/main.rs:147) retains preexisting-path deletion. [probe-macos.sh:7-15](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/probe-macos.sh:7) is unchanged and still unsafe; [RESULTS:31](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/RESULTS.md:31) now warns not to reuse it, but that is not an executable guard. [test_harness.py:17-31](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/test_harness.py:17) passed locally and checks disk refusal/helper cleanup/sentinel survival; it does **not** call `main`'s VM-exists refusal, inject a main exception, exercise owned-VM cleanup or launch either child role. The concept's blanket closure [:482-487](/home/rpw/projects/castellan/docs/concept.md:482) is therefore too broad. |
| S-03 | CLOSED | Explicit nonzero failures and child rc propagate in [P1 run.sh:18,34,42](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p1-library/run.sh:18), [P1 build.sh:12-16](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p1-library/build.sh:12), [P2 run.sh:18,25,38,42-51](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/run.sh:18). Executed all three actual embedded Python wrapper bodies with mocked external operations and child rc=7: all raised `SystemExit(7)`. [P1 RESULTS:15](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p1-library/RESULTS.md:15) correctly says P1 was not rerun and its historical log exit is authoritative. |
| S-04 | CLOSED | [P1 RESULTS:32,39](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p1-library/RESULTS.md:32) limits duplicate counts to det1/det2, leaves original count unmeasured, preserves their 600,449 B difference and labels historical attribution inferred. [Storage RESULTS:102](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/RESULTS.md:102) now says plausible/inferred and historical blob IDs unattributed. |
| S-05 | CLOSED | [P1 RESULTS:16-17,41](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p1-library/RESULTS.md:16) marks toolchain/source equality/earlier retries narrated. All four rerun logs retain binary hash, compiler host/version and six source-hash entries at lines 9-16; I recomputed and matched every entry to committed files (P2's harness appears twice by design). Individual platform sizes are in both [P2 logs:32-34](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-macos.log:32). [P2 RESULTS:61,72](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/RESULTS.md:61) uses five retained-run unreferenced packs and labels earlier 4–6 narrated. This is adequate source/run provenance, not a reproducible-build attestation. |
| S-06 | CLOSED | [P2 RESULTS:56,73](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/RESULTS.md:56) now states exact restored KiB and labels scaling with allocated/logical size inferred. Exact macOS input 31,401,696 KiB is [p2-macos.log:50](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-macos.log:50). The conceptual units/scaling defect is fixed; the new last-digit rounding nit is N-02 below. |
| S-07 | CLOSED | [P2 RESULTS:62](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/RESULTS.md:62) and [P4 RESULTS:66](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/RESULTS.md:66) explicitly report counts, not exact marked/deleted sets, and reserve exact-set proof for P1. This closes the overclaim by qualification, not by adding an ID-set oracle. |
| S-08 | CLOSED | New [same_as_file:75-84](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4_tart.py:75) hashes bytes at each original file-block offset against its original digest; both local and S3-restored images use it [:157-175](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4_tart.py:157). Receipts show zero nonzero/zero stale in [Linux:42,47](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4-linux.log:42) and [macOS:45,50](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4-macos.log:45). [P4 RESULTS:43-45,57](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/RESULTS.md:43) explicitly leaves first-run stale content unmeasured/inferred. Local synthetic original/zero/changed-block check also passed. |
| S-09 | CLOSED | [P4 RESULTS:5,33,55](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/RESULTS.md:5) states sync + clean shutdown, limits plaintext conclusion to test blocks and marks hole punching inferred/unmeasured. [P2 RESULTS:69,71](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/RESULTS.md:69) restricts UUID observation to three boots, marks cause/universal behavior inferred and disk-number history narrated; stable addressing is a design rule. [Concept:182-185](/home/rpw/projects/castellan/docs/concept.md:182) matches. These requested documentation fixes are complete; the unchanged P4 module docstring's shorthand `fsynced` is not a newly introduced finding. |
| S-10 | CLOSED | [Concept:335](/home/rpw/projects/castellan/docs/concept.md:335) distinguishes expiry, prune/backend reclaim and independent copies. [P4 RESULTS:57](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/RESULTS.md:57) also requires prune/backend reclaim. Neither claims exact-ID forget alone securely erases stored data. |

### Exact remaining S-02 fixes (original finding, not new)

1. P1 runner: allocate exclusive `mkdtemp` directories for SeaweedFS and work; pass only the new work path to the Rust program and remove only those owned paths. For direct Rust invocation, refuse an existing work root rather than clearing it; keep every restore destination within that owned root.
2. Probe: either remove the obsolete executable probe, or fail fast and acquire explicit VM/data ownership before any stop/delete/unlink. Use a fresh workspace; no unconditional shared `probe-data.raw` deletion. The warning alone is not the requested guard.
3. Extend the local regression to invoke actual P2 and P4 VM-exists refusal with mocked Tart, then inject an exception after VM ownership and assert only owned resources are targeted. Exercise child-role dispatch without parent cleanup and assert foreign node/stage/restore sentinels survive. Preserve disk bytes, not just file existence, on `new_disk` refusal. Correct the concept closure to PARTIAL until this scope is met.

## New delta-only findings

### N-01 — MINOR / VERIFIED: new coordinator is not reaped on an early abort

Location: [p2_tart.py:300-314,440-448](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2_tart.py:300).

The new coordinator group is terminated only after the marker, liveness and `pgrep` assertions succeed. If the marker is seen but `pgrep` returns no matching upload (or raises), `check` exits before `killpg`; parent `finally` goes straight to `finish`, which deletes owned VMs/workspace without terminating/waiting for the coordinator group. The process can still be reading/uploading while its files disappear. I executed the actual AST statements at lines 300-338 with a live stub coordinator and a no-match `pgrep`: observed only workspace `rmtree`, no `killpg`, coordinator still live. No external process or real VM was started.

**Exact fix:** wrap coordinator spawn/use in `try/finally`; before any parent VM/workspace cleanup, terminate its process group if it still exists, wait/reap it, and assert no group members remain. Add a mocked no-match/exception regression. Keep the successful SIGKILL assertions intact. This is bounded abort-path hygiene, not evidence of foreign-path deletion or an incorrect retained result; hence MINOR under the supplied severity rule.

### N-02 — MINOR / VERIFIED: new macOS allocation display rounds down inconsistently

Location: [P2 RESULTS:73](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/RESULTS.md:73).

31,401,696 KiB × 1,024 / 1,000,000,000 = **32.155336704 GB**. To two decimal places this is **32.16 GB**, not 32.15 GB. The exact KiB figure and original measurement are correct; Linux's 1,403,380 KiB = 1.43706112 GB correctly rounds to 1.44 GB.

**Exact fix:** replace `32.15 GB` with `32.16 GB` (or use the full exact decimal). No rerun is needed.

## Numeric receipt audit

All experimental table numbers were reconciled against the new retained logs, except explicitly historical/narrated observations. The only numeric presentation discrepancy is N-02. Source declarations (Python 3.9, library versions, thresholds and sizes) are configuration/compatibility claims rather than measured timings; Python 3.9 and SeaweedFS 4.54 are not independently version-printed in these new logs. Rust version/host **are** printed. The minor line-reference slip in P2 RESULTS:51 points at stop `:24`; its PASS receipt is `:25`.

### P2 (both current logs have matching line layout)

| RESULTS location / values | Retained receipt |
|---|---|
| Toolchain Rust 1.100.0, target aarch64-apple-darwin; snap binary/source hashes | [Linux:9-16](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-linux.log:9), [macOS:9-16](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-macos.log:9); all source hashes recomputed equal |
| Tart 2.41.1 and image digests | Both logs `:18`; logical image sizes 20,000,000,000 / 50,000,000,000 B `:29`; data disk 1,073,741,824 B `:31` |
| Boot create/wake/branch: Linux 8.1 / 4.8 / 4.7 s; macOS 28.8 / 22.1 / 22.2 s | Both logs `:21,52,60` |
| Capture: Linux 15.2 s, root 368,203,540 B / 1,279 blobs, data 8,389,721 B, platform 1,629 B; config/NVRAM 279 / 131,072 B | [p2-linux.log:29-35](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-linux.log:29) |
| Capture: macOS 117.7 s, root 22,710,572,542 B / 30,669 blobs, data 8,389,729 B, platform 587,127 B; config/NVRAM 587 / 33,579,164 B | [p2-macos.log:29-35](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p2-tart/p2-macos.log:29) |
| Gen2 root adds 0 B, one orphan, no published gen2 | Both logs `:39-44`; assertion join in S-01 above |
| Restore four files: Linux 11.3 s and 1,403,380 of 19,531,250 KiB; macOS 54.1 s and 31,401,696 of 48,828,125 KiB | Both logs `:50-51`; allocation conversions recomputed above; 22.7 GB/368 MB packed and 1.44 GB allocation are correct rounded summaries |
| MAC values, preserved macOS serial/UUID, changed Linux UUIDs on three observed boots, branch serial/UUID | Both logs `:22-23,54-55,61-62`; all displayed identifiers match |
| Five unreferenced packs per run; 23 h then 0 h; Linux 21→16 packs, macOS 679→674 | Both logs `:67-72`; exact phase membership is not inferred from these counts |
| Workspace removed, no VMs, unchanged plist hash, exit=0 | Both logs `:75-79` |

Earlier 4–6 packs, earlier disk numbering and unsuccessful attempts are explicitly narrated in RESULTS; they are not passed off as rerun measurements. The three observed Linux boots are distinct UUID observations, not a universal mechanism proof.

### P4 current run

| RESULTS location / values | Retained receipt |
|---|---|
| Binary/toolchain/source provenance | Both logs `:9-16`; all source hashes recomputed equal |
| 1 GiB = 1,073,741,824 B, 262,144 blocks × 4,096 B; g1 locations nine Linux/five macOS extents | Both logs `:19,30,35-36`; thresholds in [p4_tart.py:23-24,135,173,188](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4_tart.py:23) |
| g0 Linux 366,144,641 B; macOS 22,739,815,686 B | Both logs `:26` |
| g1 Linux +1,076,640,603 B; macOS +1,202,655,085 B | Both logs `:33-34` |
| Linux 16.8 GiB trimmed; former blocks local/export 0 nonzero and 0 stale | [p4-linux.log:40,42,47](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4-linux.log:40) |
| macOS extra mount cycle; former blocks local/export 0 nonzero and 0 stale | [p4-macos.log:39-50](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4-macos.log:39) |
| g2 Linux 10,326,996 B (<50 MiB); macOS 151,107,765 B (>=50 MiB) | Linux `:43,47-48`; macOS `:46,50-51` |
| Linux live packed 1,453,112,240→373,018,460 B, freed 1,080,093,780 B; packs 49→19, 23 h then 0 h | [p4-linux.log:51-54](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4-linux.log:51); subtraction recomputed exact and >=1 GiB |
| macOS live packed 24,093,578,536→23,118,246,882 B, freed 975,331,654 B; packs 713→683 | [p4-macos.log:54-56](/home/rpw/projects/castellan/docs/spikes/2026-11-18-p4-tart/p4-macos.log:54); subtraction recomputed exact |
| Clean check, surviving restores, rc=0 | Linux `:55-62`; macOS `:58-65`; hashes after prune are correctly **not** claimed rechecked |

### P4 historical run at `8d29cea`

Read with `git show 8d29cea:docs/spikes/2026-11-18-p4-tart/p4-macos.log`; current file has been replaced, so these are **historical blob line numbers**, not links to the current same-numbered line.

- `:19`: g0 **22,747,910,166 B**; `:26-27`: g1 **1,204,431,424 B**.
- `:28-29`: **262,144/262,144 blocks, five extents**.
- `:33-38`: delete/extra mount cycle, **2,986 nonzero former blocks** locally; `:42-44`: S3 restore byte-identical, same nonzero count and `reclaim=false`.
- `:39,43`: g2 **147,051,116 B**; `:47-49`: 23 h/0 h prune, packs **713→683**, **24,099,392,706−23,124,077,845 = 975,314,861 B** freed.
- `:51-52,57`: clean check, surviving restores, `exit=0`.
- Recomputed **2,986×4,096 = 11.6640625 MiB**, rounded **11.7 MiB**; **98.86093139648438%** zero, rounded **98.9%**. Original-content matches were not measured in that run, as now disclosed.

P4 RESULTS:14 additionally says Linux passed **both** runs. The older Linux log is also retained at `8d29cea`: `:26-29,35-41,46-48` shows g1 +1,076,375,176 B, all blocks located/nine extents, zero export, g2 10,317,627 B, 1,080,076,669 B freed and clean check. The claim is true; adding the same historical-log citation for Linux would improve discoverability, not alter a result.

The final macOS zero export plus size failure does not prove where all packed churn originates. P4 RESULTS already discloses the unseparated delta; unchanged log text `g2 still references the deleted data` is not an oracle for stale content. The conservative capability decision is correct independently of that interpretation.

## Local checks actually executed

- `PYTHONDONTWRITEBYTECODE=1 python3 -B docs/spikes/2026-11-18-p2-tart/test_harness.py`: **passed**; no Tart/S3 calls. This test's coverage limits are stated in S-02.
- In-memory mocked P2/P4 `main` VM-exists refusals: **passed**, foreign VM and node sentinels preserved, no external delete calls. Injected exception/finally workspace cleanup: **passed**. Mock catalog commit/read/orphan exact selection: **passed**. These do not replace the retained real restart logs.
- New stale-block helper, synthetic original/zero/changed nonzero blocks: **passed**, one original match and two nonzero blocks.
- Actual embedded wrapper code with external calls/files mocked and child rc=7: **passed for P1 build, P1 run, P2/P4 runner**, each exits 7.
- N-01 negative control: **reproduced** the missing coordinator cleanup with actual new parent statements and mocked process/pgrep, without starting any external process.
- Parsed Python syntax for P2/P4/test files: **passed**. Recomputed source SHA-256s and programmatically asserted P2/P4 numeric rows/rounding/subtractions: **passed except N-02 display rounding**.
- `git diff --check`: passed. Final scope inspection is restricted to this report; no provider behavior, full Rust build or remote runtime verification was attempted.

## Verified-correct clearance

P2 restart reconciliation is now real and asserted, the new receipts match committed harness sources, the Tart main deletion paths are workspace/owned-VM scoped, wrapper failure codes propagate, all material P2/P4 measurements reconcile, and the old nonzero-block observation is no longer represented as a measured stale-content match. P1's original library acceptance is not reopened by this delta re-check. No unrun later spike is cleared here.
