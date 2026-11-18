# Spike 2026-11-18: rustic as the disk-snapshot engine

**Question:** can `rustic` (engine: `rustic_core` 0.14) store raw VM disks in S3-compatible storage, keeping only the data that is needed, with few S3 calls, while still allowing clean purge?

**Verdict: yes, for the concept.** Every check below passed. The open items at the end are things to measure before production, not blockers.

## Setup

| Item | Value |
|---|---|
| Host | MacBook (M3 Pro, macOS 26.6.2, APFS) |
| Engine | `rustic` v0.12.0 release binary (aarch64-apple-darwin, SHA-256 `a8f7ddf3…cd37348`). It wraps `rustic_core` 0.14 |
| Object store | SeaweedFS 4.54 (`weed server -s3`, local, one volume server) |
| Repo config | `--set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB`, zstd default |
| Test disk | Debian 13 genericcloud arm64 `disk.raw`: 3.0 GiB apparent, 1.2 GiB allocated, GPT (ESP at 1 MiB, root at 128 MiB, both 1 MiB-aligned) |
| Tenants | `t1`, `t2`: separate repos (`/t1`, `/t2` prefixes in one bucket), separate passwords |
| Raw log | [spike.log](spike.log), script [spike.sh](spike.sh) |

Changes were written with `os.urandom`, which does not compress. These figures are therefore the **worst case** for the size of a change. Real file changes compress.

## Results

| # | Step | Result | Evidence |
|---|---|---|---|
| 1 | **gen1**: pristine disk | 3 GiB read in **1.3 s**. 1,096 non-zero 1 MiB chunks. **272 MB stored** (1.15 GB of real data, compressed). **11 S3 PUTs** | log step 2 |
| 2 | **gen2**: 200 MiB changed | Only the **200 changed chunks** were stored (210 MB). **10 PUTs**. 1.2 s | log step 3 |
| 3 | **branch**: separate machine from gen1 plus 100 MiB of its own changes | Only **105 MB** stored. It shares every gen1 chunk. **7 PUTs** | log step 4 |
| 4 | Total for 3 snapshots of a 3 GiB disk | **560 MiB in 22 packs** (vs 9 GiB as full images) | repoinfo |
| 5 | Restore gen2 | SHA-256 **matches** the source. 2.6 s. A plain restore writes 3.0 GiB; `--sparse by-content` writes **1.2 GiB** | log step 6, verification step |
| 6 | Tenant isolation | t2's password against t1's repo: `C002 … No suitable key found` | verification run |
| 7 | Purge gen1+gen2 while gen3 and branch remain | `prune` freed only data that no remaining snapshot uses. Shared chunks were kept | verification run |
| 8 | Purge branch (100 MiB unique) | **99 MiB deleted**: 4 packs repacked, then removed. Remaining 738.8 MiB. `check --read-data` rc=0. gen3 restore hash matches | verification runs |
| 9 | Backup running **concurrently** with prune | Both rc=0. `check` clean afterwards. All snapshots intact | log step 9 |
| 10 | S3 calls for the whole run (init, 4 backups, 2 restores, 3 prunes, checks) | ≈577 PUT, 265 GET, 98 LIST, 27 DELETE. About 520 of the PUTs are `init` writing its 256 data-prefix directory markers, once per repo | metrics |

## What this proves for the design

- **Only real data is stored.** Zero ranges cost nothing: they dedup to one zero chunk, so a 3 GiB disk with 1.2 GiB of data stores 272 MB.
- **Snapshots and branches cost only their changes.** Neither holds a reference back to its parent, so purging one never breaks another.
- **Pooling works without extra code.** A snapshot costs about 10 S3 PUTs regardless of the number of 1 MiB chunks, because chunks are packed into objects of about 32 MiB.
- **Per-tenant repos isolate tenants.** Each tenant has its own key, and no data is shared.
- Fixed-size chunking keeps 1 MiB chunks aligned with partitions. A partition (the root filesystem for Firecracker/LXC) is a byte range of the stored disk.

## Open items (measure before production; none block the concept)

| ID | Item | Why it matters |
|---|---|---|
| S-1 | SeaweedFS did not shrink on disk after rustic DELETEs (`volume.vacuum` left usage unchanged in this run) | Disk space is reclaimed by SeaweedFS compaction, not by rustic. Tune vacuum or garbage thresholds. R2 bills on object size, so this is SeaweedFS-only |
| S-2 | Transient `error decoding response body` read retries during prune (all succeeded on retry) | Check under load. Possibly SeaweedFS chunked responses |
| S-3 | Library-level use (`rustic_core` API) not yet exercised; only the CLI was | The node agent links the library. Confirm the fixed-size chunker, `forget`/`prune` and the VFS range reads through the API |
| S-4 | Lock-free concurrency confirmed for one backup during a prune, not at scale | Run many parallel backups plus prune per tenant |
| S-5 | Real-workload change sizes and compressibility | Replace urandom with a real workload trace |
| S-6 | R2 numbers (latency, cost) | Same test against R2 |
| S-7 | Wall times are a warm local loopback (no network) | Repeat over the LAN and WAN |
