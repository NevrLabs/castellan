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
4. **`rustic_core`** (restic-compatible Rust library).

## Decision
Use `rustic_core` with:
- one repository per tenant;
- fixed 1 MiB chunks;
- packs of about 32 MiB;
- one `disk.raw` file per disk snapshot.

Castellan owns the catalog, policies and provider import/export around it.

## Consequences
- Dedup, encryption, packing (S3 pooling), retention and prune come from a maintained library (spike: 3 snapshots of a 3 GiB disk stored in 560 MiB and 22 packs; purge reclaimed exactly the unique data).
- No cross-tenant dedup, by design. Templates are stored once per tenant (accepted, see concept Q1).
- Repository semantics (lock-free design, prune) must be validated under concurrency (spike S-4).
- If the library API cannot do something the CLI does (spike S-3), we contribute upstream or fall back to option 3 with the same on-disk concepts.
