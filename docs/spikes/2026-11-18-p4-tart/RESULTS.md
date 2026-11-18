# Spike P4 (Tart) 2026-11-18: only-needed-data on Tart Linux and Tart macOS

**Question (concept §9 P4).** Does a deleted, trimmed file stop costing storage? The test, on a machine at rest:
1. Take g0.
2. Write a unique, incompressible 1 GiB file, flush it, then take g1 (must add ≥ 1 GiB packed). The flush is `sync` plus a clean VM shutdown, not a per-file `fsync` call.
3. Delete the file, trim, then take g2.

**Pass criteria (`reclaim=true`):**
- the raw export of g2, restored from S3, reads zero over the file's former ranges;
- g2 adds < 50 MiB packed over g1;
- after expiring g1 and pruning, the 1 GiB is logically free.

**Verdict:**
- **Tart Linux: `reclaim=true`.** All criteria were met in both runs.
- **Tart macOS: `reclaim=false`.** g2 added ≥ 147 MB in both runs, so the concept's default for macOS stands. Whether the deleted blocks themselves read zero **varied between runs** (F-P4T-2).

Logs: [p4-linux.log](p4-linux.log) and [p4-macos.log](p4-macos.log) (final runs, `exit=0`). The first macOS run is cited from commit `8d29cea` (`git show 8d29cea:docs/spikes/2026-11-18-p4-tart/p4-macos.log`).

## Evidence

| File | What |
|---|---|
| [p4_tart.py](p4_tart.py) | The harness. It reuses the P2 helpers ([../2026-11-18-p2-tart/p2_tart.py](../2026-11-18-p2-tart/p2_tart.py)), including the per-run workspace and owned-VM cleanup, and runs through the same [run.sh](../2026-11-18-p2-tart/run.sh) (`P2_SCRIPT=p4_tart.py`) |
| `snap` | Built from [../2026-11-18-p2-tart/snap/](../2026-11-18-p2-tart/snap/) (subcommand `stats` = live packed bytes from the index). Binary, toolchain and source hashes are logged at `:9-16`; the source hashes equal the committed files |

**How the file is located.**
- The file is an AES-128-CTR keystream with a fixed key (`openssl enc`, present in both guests).
- The host computes the same stream and indexes its 262,144 blocks of 4 KiB, keeping each block's digest.
- It then scans the raw g1 image to find the file's physical ranges, with no guest filesystem tooling.
- After the delete, each former block is checked two ways:
  - **nonzero**: does it still read anything other than zeros?
  - **stale**: do its bytes still equal the original file block? This is the review S-08 oracle.
- Every block was found on both OSes, in 9 extents on Linux and 5 on macOS. So these test blocks are stored as plaintext in the raw image. That says nothing about whether the volume as a whole is encrypted.

## Results

| Step | Linux | macOS (final run) | macOS (first run, `8d29cea`) |
|---|---|---|---|
| g0 (image at rest) | 366,144,641 B packed (`:26`) | 22,739,815,686 B (`:26`) | 22,747,910,166 B |
| g1 after writing the file | **+1,076,640,603 B** (PASS, `:33`) | **+1,202,655,085 B** (PASS, `:33`) | +1,204,431,424 B |
| File blocks located in raw g1 | 262,144 / 262,144, 9 extents | 262,144 / 262,144, 5 extents | 262,144 / 262,144, 5 extents |
| Delete + trim | `rm`, `sync`, `fstrim -v /` ("16.8 GiB trimmed") | `rm`, `sync`; no explicit trim (macOS has no user `fstrim`); one extra boot cycle | same |
| Former blocks still nonzero / still holding the original data, local image | **0 / 0** (`:42`) | **0 / 0** (`:45`) | 2,986 / not measured |
| g2 restored from S3, byte-identical to the captured image | PASS | PASS | PASS |
| Raw export of g2: former blocks nonzero / original data | **0 / 0** | 0 / 0 | 2,986 / not measured |
| g2 added over g1 | **10,326,996 B** (< 50 MiB: PASS) | 151,107,765 B (FAIL) | 147,051,116 B (FAIL) |
| `reclaim` | **true** | **false** (zero: yes; size: no) | **false** (zero: no; size: no) |
| Expire g1 (exact-ID forget), then prune with `keep_marked` 23 h, then 0 h | live packed 1,453,112,240 → 373,018,460 B: **freed 1,080,093,780 B** (≥ 1 GiB: PASS); pack files 49 → 19 (`:51-53`) | freed 975,331,654 B (observed); pack files 713 → 683 | freed 975,314,861 B |
| `check --read-data` after prune; g0 and g2 still restore | PASS (restore succeeds; hashes not rechecked) | PASS | PASS |

## Findings

| ID | Finding | Effect on Castellan |
|---|---|---|
| F-P4T-1 | **Tart Linux reclaims fully.** After guest `fstrim`, every former block of the file reads zero in the restored export. The next snapshot adds only 10.3 MB, and expiring the old generation frees the whole 1 GiB. Whether the host APFS file actually punched holes is *inferred*: host allocation was not measured | §5.2 discard matrix: `tart` (Linux) → `discard` verified, `reclaim=true`. The node agent runs `fstrim` in the guest before every capture of a running machine |
| F-P4T-2 | **Tart macOS does not meet the criteria, and its result varies between runs.** The first run left 2,986 former blocks nonzero (11.7 MiB, 98.9 % zeroed). The final run left 0. Both runs added ≥ 147 MB in g2: that is OS writes across 2 boots, plus the leftover blocks in the first run. The harness does not separate the two | §5.2: `tart` (macOS) stays `reclaim=false`. A forced trim path for macOS guests is unexplored |
| F-P4T-3 | **Deleted data can survive in the raw disk on macOS.** In the first run, 2,986 former file blocks were nonzero after deletion. Whether they still held the file's bytes was not measured then (*inferred*). The final run, which measured it, found 0 blocks with the original data | Security note for §6: deleting a file inside a guest is not secure erasure. Old generations always keep it. On `reclaim=false` providers later ones may too. Only expiring every referencing generation, followed by prune and backend reclaim, removes Castellan's copies |

## Limits

| ID | Limit | Next proof |
|---|---|---|
| P4T-L1 | Two macOS runs disagree on zeroing; the remainder depends on timing or idle time not controlled here | More samples before v1 budgets (P8) |
| P4T-L2 | The g2 delta on macOS is not split into leftover file blocks versus OS churn | Diff g1 and g2 chunk lists if it matters |
| P4T-L3 | Host-side allocation (hole punching) was not measured; only zero reads | Record `st_blocks` of g1/g2 images if needed |
| P4T-L4 | The prune is reported by counts; exact marked/deleted pack sets are asserted only in P1 | P5/P6 |
| P4T-L5 | Proxmox VM, Proxmox LXC and Firecracker are not covered | P4 homelab part (needs owner approval) |
