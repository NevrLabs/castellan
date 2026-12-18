# ADR 0011: A3 offline stopped snapshots, branching with identity reset, consistency levels, and interim-catalog migration

| Field | Value |
|---|---|
| Status | Proposed (implementation for slice A3 offline half; closes BUILD-MAP items `M11`, `P7b`, `O5`, and `O7`; live Firecracker boot and `discard`/`reclaim` measurement remain parked on the D4 host stop) |
| Date | 2026-12-18 |
| Slice | A3 — stopped snapshot and branch generation pipeline, guest identity-reset hook & put durability, Postgres snapshot consistency column (schema v4), and populated interim-catalog migration to Postgres (concept §3, §5.4, §5.5, §8 row A3, §9) |
| Supersedes | nothing (extends ADR 0008 and ADR 0010) |

## Context

Slice A2 (PR #9, ADR 0010) landed `crates/castellan-image` with pinned upstream inputs, the bounded `CSTPLAT1` platform bundle, the `CatalogLock`-guarded interim file catalog, exact-ID orphan reconciliation, and `castellan-api` schema v3 (human-only image publication grants).

Four concrete offline items remain open in `docs/plan/BUILD-MAP.md` under A3:
1. **A3 snapshot & branch generation pipeline (concept §8 row A3):** capture an atomic generation (`root.raw` + `platform.bin` with pinned kernel) of a stopped isolate, record consistency level (`stopped`, never guest-inflated), destroy local isolate state, restore/branch with byte-identical root verification **before boot**, regenerate branch identity (`machine-id`, guest-agent credential, MAC) before any lease, and reconcile partial-upload orphans by exact ID while rejecting corrupt/partial restores.
2. **BUILD-MAP `O5` & `O7` (`crates/castellan-guest`):** wire a real `FileIdentityHooks` implementation for `RESET_IDENTITY` (A0 left hooks `Unwired`) and decide the durability rule for guest `put` parent-directory fsync.
3. **BUILD-MAP `P7b` (`crates/castellan-api` schema v4):** record the adapter-observed consistency level (`stopped` | `fs-quiesced` | `crash`) on every snapshot row (schema v4, refusing v1–v3 without guessing) and prove a non-quiesced `crash` capture is labelled `crash`.
4. **BUILD-MAP `M11` (`crates/castellan-api` migration):** prove migration from a **populated** interim file catalog into Postgres, passing tenant scoping and sandbox/branch lifecycle checks, and proving a **failed** migration rolls back Postgres cleanly while leaving the interim file byte-for-byte intact.

## Decisions

1. **Interim file catalog schema v2 (`crates/castellan-image::interim`).** Bumps `INTERIM_SCHEMA_VERSION` from `1` to `2` (refusing v1 on load — no silent upgrade). Adds `snapshots: BTreeMap<String, SnapshotRecord>` (id, isolate_id, name, generation_id, parent_image_name, consistency, created_by, created_at_ms) and `branches: BTreeMap<String, BranchRecord>` (id, source_snapshot_id, isolate_id, machine_id_sha256, agent_id_sha256, mac, created_at_ms). `validate()` enforces:
   - every `generation.consistency` and `snapshot.consistency` is in `{"stopped", "crash"}` (`fs-quiesced` is not produced in v1, concept §5.4);
   - every snapshot references an existing generation and parent image;
   - every branch references an existing snapshot and carries valid SHA-256 identity hashes and unicast locally-administered MAC;
   - `orphans` remains strictly disjoint from every committed generation member ID.

2. **Atomic stopped-isolate snapshot & branch pipeline (`crates/castellan-image::pipeline`).**
   - `capture_isolate_snapshot`: acquires `CatalogLock`, verifies on-disk catalog equality (N1), requires `IsolatePowerState::Stopped` for `"stopped"` consistency (only an explicit `IsolatePowerState::CrashFallback` records `"crash"`, never upgraded by guest input), verifies the pinned kernel, packs `platform.bin` (`CSTPLAT1`), hashes `root.raw` inside `HashingReader` during upload (no TOCTOU), uploads both members under `iso-<isolate_id>-root` and `iso-<isolate_id>-platform` (`isolate=<id>`, `gen=<n>`, `member=root|platform`), and stages commit on a clone before `save_atomic`. Partial failures publish nothing, leave local `root.raw` untouched, and persist uploaded orphan IDs via `persist_orphans`.
   - `branch_from_snapshot`: restores `root.raw` and `platform.bin` from S3 into a private (`0700`) staging directory, verifies exact SHA-256 of `root.raw`, `platform.bin`, and unpacked kernel **before** any boot, generates a fresh `BranchIdentity` (128-bit `machine_id`, 256-bit `agent_id`, and locally-administered unicast MAC guaranteed distinct from the parent `platform.json` MAC), updates the branch's `platform.json` with the new MAC, writes `branch-identity.json` (`0600`), fsyncs files and directories across atomic rename to `dest`, and records `BranchRecord` under `CatalogLock`. Any failure removes the staging directory so zero partial files land at `dest`.

3. **Guest identity-reset hook (`O5`) and `put` durability (`O7`) (`crates/castellan-guest`).**
   - **O5:** Adds `FileIdentityHooks` implementing `GuestHooks::reset_identity` against configured absolute paths (`machine_id_path`, `agent_identity_path`), refusing identical paths, symlinks, and relative/`..` paths, generating fresh 128-bit lowercase hex `machine-id` (mode `0444`) and 256-bit lowercase hex `agent-identity` (mode `0600`) from `/dev/urandom`, writing via `TempFile` (`O_CREAT | O_EXCL` + `sync_all` + atomic rename + parent directory `sync_all`), and proving over `serve` + `Client::reset_identity` that both files change on every reset. `castellan-agent` wires `FileIdentityHooks` when both `--machine-id-path` and `--agent-identity-path` (or `CASTELLAN_MACHINE_ID_PATH` + `CASTELLAN_AGENT_IDENTITY_PATH`) are configured, defaulting to `Unwired` when omitted. `quiesce` remains `UNIMPLEMENTED` until `fs-quiesced` exists.
   - **O7 durability rule:** `TempFile::commit` now propagates `File::open(dir)?.sync_all()?` errors rather than discarding them. Rationale: a `put` followed by an isolate stop and `stopped` snapshot must not report `OK` if the directory entry rename was not synced to the guest filesystem.

4. **Snapshot consistency level in `castellan-api` (schema v4, `0004_snapshot_consistency.sql`, closes `P7b`).**
   - `SCHEMA_VERSION` advances `3 -> 4`; v1, v2, and v3 catalogs are refused without migration or stamp rewrite.
   - `snapshot` gains `consistency text not null constraint snapshot_consistency_check check (consistency in ('stopped', 'fs-quiesced', 'crash'))` (verified in `ensure_schema`).
   - `adapter::Capture` gains `consistency: Consistency`; `commit_snapshot` stores the adapter-reported level verbatim (guest cannot inflate it); `catalog::Snapshot` serializes `consistency`. `FakeAdapter::crashing_capture()` proves a non-quiesced capture is stored and returned as `"crash"`.

5. **Populated interim-catalog → Postgres migration (`crates/castellan-api::migrate`, closes `M11`).**
   - `migrate_interim_catalog(db, catalog_path, tenant_name, operator_name)` reads `catalog_path` read-only (never mutating, renaming, or deleting it), validates schema v2 and all digests/MACs/references (including `branches` records), refuses an **empty** catalog (`interim_catalog_empty`) and refuses unresolved **orphans** (`interim_catalog_has_orphans`), and commits tenant, human operator principal, migrated images, historical `destroyed` sandbox rows (backed by an explicit revoked migration approval row preserving `sandbox.approval_id NOT NULL` without granting live creates), and committed snapshots (with their exact `consistency` level) inside ONE Postgres transaction. Active branch sandboxes are not imported as live rows; operators create new branches from migrated snapshots via `POST /v1/sandboxes` under a human approval.
   - Any failure rolls back Postgres cleanly and leaves the interim file byte-for-byte unchanged (verified by SHA-256 before/after). Migrated images and snapshots pass tenant scoping, human approval minting, sandbox creation, and branching checks.

## Scope limits (not proven by A3 offline)

- **Firecracker `discard` / `reclaim` (concept §8 row A3, Q9):** requires a real Linux KVM host running Firecracker; remains **unmeasured**, so `firecracker` continues to advertise `reclaim=false`.
- **Live guest boot after branch:** pre-boot rootfs byte-equality and offline `FileIdentityHooks` round trip are proven; booting the branched rootfs inside a jailed Firecracker microVM remains parked on the D4 host stop.
- Cross-builds prove `x86_64-unknown-linux-gnu` / `x86_64-unknown-linux-musl` compilation on macOS, not Linux runtime execution.
