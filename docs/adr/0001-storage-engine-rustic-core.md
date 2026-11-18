# ADR 0001: Disk snapshots stored with rustic_core in per-tenant S3 repositories

- **Status:** proposed (2026-11-18)
- **Deciders:** NevrLabs owner
- **Evidence:** [spike 2026-11-18](../spikes/2026-11-18-storage/RESULTS.md)

## Context
Castellan must store long-lived machine disks in S3-compatible storage (R2, SeaweedFS). Requirements:
- store only needed data, never full images;
- incremental snapshots;
- branching;
- several runtime formats (Firecracker, Proxmox VM/LXC, Tart);
- encryption;
- few S3 calls;
- easy purge of old disks.

## Options
1. **Proxmox Backup Server.** Rejected: Proxmox-specific, and Castellan is provider-neutral.
2. **Layered block format (overlaybd).** Rejected as the source of truth. Linux-only runtime, and parent-chain layers make purging parents hard. Kept as a candidate for Firecracker lazy boot.
3. **Our own chunk store.** Viable, but re-implements dedup, encryption, packing, index and prune.
4. **`rustic_core` 0.14.0** (restic-compatible Rust library) with **`rustic_backend` 0.8.0** (OpenDAL S3). Both Apache-2.0 OR MIT.

## Decision
Use `rustic_core` with:
- one repository per tenant;
- fixed 1 MiB chunks;
- fixed 32 MiB data packs (growfactor 0);
- one `disk.raw` per disk, all disks of a machine published together as one machine generation (concept §5.5); retention decided in the catalog and executed by exact-ID `forget`;
- two-phase prune with a job deadline under `keep_marked` (concept §5.6).

Castellan owns the catalog, policies and provider import/export around it.

## Consequences
- Dedup, AES-256-CTR + Poly1305-AES encryption, packing (in-backup S3 pooling), retention and prune come from a maintained library. The library API surface was verified against source in review round 1. Measured by the strict spike v4 (all assertions passed, one local SeaweedFS sample): 3 snapshots of a 3 GiB disk hold 587,481,472 B of live index payload in 23 pack objects totalling 587,539,823 B (v1 had 22 with growing packs); sparse restore byte-identical; wrong tenant key refused (C002); a backup and a non-destructive prune overlapped cleanly; purging a branch marked 5 packs in phase 1 and deleted exactly those 5 in phase 2, freeing its 104,903,541 B of live payload, with the other generations byte-identical.
- Lock-free does not mean unbounded: parallel jobs must finish within prune's `keep_marked` grace (default 23 h), and `--instant-delete` is forbidden while anything accesses the repository.
- No cross-tenant dedup, by design. Templates are stored once per tenant (accepted, see concept Q1).
- Repository semantics (lock-free design, prune) must still be validated with a **destructive** prune during concurrent backups (spike limit L3, P6).
- If the library API cannot do something the CLI does (spike limit L2, P1), we contribute upstream or fall back to option 3 with the same on-disk concepts.
