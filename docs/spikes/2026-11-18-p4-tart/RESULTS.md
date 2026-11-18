# Spike P4 (Tart) 2026-11-18: only-needed-data on Tart Linux and Tart macOS

**Question (concept §9 P4).** Does a deleted, trimmed file stop costing storage? The test, on a machine at rest:
1. Take g0.
2. Write a unique, incompressible, fsynced 1 GiB file, then take g1 (must add ≥ 1 GiB packed).
3. Delete the file, trim, then take g2.

**Pass criteria (`reclaim=true`):**
- the raw export of g2, restored from S3, reads zero over the file's former ranges;
- g2 adds < 50 MiB packed over g1;
- after expiring g1 and pruning, the 1 GiB is logically free.

**Verdict:**
- **Tart Linux: `reclaim=true`.** All criteria were met.
- **Tart macOS: `reclaim=false`.** The criteria were missed, so the concept's default for macOS stands. APFS did free 98.9 % of the file's blocks without any explicit trim (F-P4T-2).

Both runs ended with `exit=0`: [p4-linux.log](p4-linux.log), [p4-macos.log](p4-macos.log).

## Evidence

| File | What |
|---|---|
| [p4_tart.py](p4_tart.py) | The harness. It reuses the P2 helpers ([../2026-11-18-p2-tart/p2_tart.py](../2026-11-18-p2-tart/p2_tart.py)), and runs through the same [run.sh](../2026-11-18-p2-tart/run.sh) (`P2_SCRIPT=p4_tart.py`), which takes the lock, builds and starts a fresh loopback SeaweedFS |
| `snap` | Built from [../2026-11-18-p2-tart/snap/](../2026-11-18-p2-tart/snap/), which gained a `stats` subcommand (live packed bytes from the index). Binary SHA-256 `e91b43be…7f99dc1a4` (both logs `:9`) |
| [p4-linux.log](p4-linux.log), [p4-macos.log](p4-macos.log) | The final runs on the MacBook, 2026-11-18, Linux first. Harness, run.sh and snap sources hashed equal on the Mac and in the repo |

**How the file is located.** The file is an AES-128-CTR keystream with a fixed key (`openssl enc`, present in both guests). The host computes the same stream, indexes all 262,144 4 KiB blocks, and scans the raw g1 image for them. This finds the file's exact physical ranges with no guest filesystem tooling. Every block was found on both OSes: 9 extents on Linux, 5 on macOS. The macOS root volume is therefore not encrypted at the block level in this image.

An earlier Linux attempt is *narrated*, because its log was overwritten. Its restore failed: the P4 harness used the P2 module's repository root, so there was "no repository config file". The fix was `h.ROOT = ROOT`. Up to that point its numbers matched the final run.

## Results

| Step | Linux | macOS |
|---|---|---|
| g0 (image at rest) | 366,196,729 B packed | 22,747,910,166 B packed |
| g1 after writing the 1 GiB file | **+1,076,375,176 B** (≥ 1 GiB: PASS) | **+1,204,431,424 B** (PASS) |
| File blocks located in raw g1 | 262,144 / 262,144, 9 extents | 262,144 / 262,144, 5 extents |
| Delete + trim | `rm`, `sync`, `fstrim -v /` → "16.8 GiB trimmed" | `rm`, `sync`; no explicit trim (macOS has no user `fstrim`); one extra boot cycle |
| Former file blocks still non-zero in the local image | **0** | **2,986** (11.7 MiB; 98.9 % zeroed) |
| g2 restored from S3, byte-identical to the captured image | PASS | PASS |
| Raw export of g2: former file blocks non-zero | **0** | 2,986 |
| g2 added over g1 | **10,317,627 B** (< 50 MiB: PASS) | 147,051,116 B (FAIL) |
| `reclaim` | **true** | **false** |
| Expire g1 (exact-ID forget) + two-phase prune | live packed 1,452,889,532 → 372,812,863 B: **freed 1,080,076,669 B** (≥ 1 GiB: PASS); packs 49 → 19 | freed 975,314,861 B (observed); packs 713 → 683 |
| `check --read-data` after prune; g0 and g2 still restore | PASS | PASS |
| VMs left | none | none |

## Findings

| ID | Finding | Effect on Castellan |
|---|---|---|
| F-P4T-1 | **Tart Linux reclaims fully.** Guest `fstrim` goes through Virtualization.framework, and the APFS sparse file punches holes: every former file block reads zero. The next snapshot adds only 10.3 MB, and expiring the old generation frees the whole 1 GiB | §5.2 discard matrix: `tart` (Linux) → `discard` verified, `reclaim=true`. The node agent runs `fstrim` in the guest before every capture of a running machine |
| F-P4T-2 | **Tart macOS reclaims most, but not all.** With no explicit trim, 98.9 % of the deleted file's blocks were zero after one more boot. The 2,986 blocks left (11.7 MiB) hold stale file data. g2 added 147 MB. That covers the leftover file blocks plus macOS's own writes across 2 boots, and the harness does not separate the two. Expiring g1 still freed 975 MB of 1,204 MB | §5.2: `tart` (macOS) stays `reclaim=false` under the strict criterion. In practice most deleted space returns; a forced trim path for macOS guests is unexplored |
| F-P4T-3 | **Stale data survives deletion on macOS.** Deleted file contents remain in the raw disk, and therefore in the snapshot, for ~1 % of blocks | Security note for §6: deleting a secret inside a macOS guest does not remove it from later generations. Only expiring every generation that holds it does. The same applies to any provider with `reclaim=false` |

## Limits

| ID | Limit | Next proof |
|---|---|---|
| P4T-L1 | One run per OS; the macOS remainder (2,986 blocks) may vary between runs and with idle time | Rerun before v1 budgets (P8) |
| P4T-L2 | The g2 delta on macOS is not split into leftover file blocks versus OS churn | Diff g1 and g2 chunk lists if it matters |
| P4T-L3 | Proxmox VM, Proxmox LXC and Firecracker are not covered | P4 homelab part (needs owner approval) |
