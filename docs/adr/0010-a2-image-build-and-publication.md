# ADR 0010: A2 offline image build, store custody, interim catalog, and publication approval

| Field | Value |
|---|---|
| Status | Proposed (implementation for slice A2 offline half; live rootfs assembly and Firecracker boot remain parked on the D4 host stop) |
| Date | 2026-12-18 |
| Slice | A2 — image build tooling, tenant-scoped S3 store integration, interim file catalog, and human-only image publication grant (concept §5.1, §5.5, §8, §9; BUILD-MAP `Publication grant (A4b review 2 N3)`) |
| Supersedes | nothing |

## Context

`crates/castellan-store` (PR #8) provides tenant-repository primitives over `rustic_core 0.14.0` and `rustic_backend 0.8.0` (OpenDAL S3). Its independent reviews left **S-01** open as a consuming-process gate: the consumer binary must install a panic hook that never emits raw panic payloads and cap `reqsign*` log targets at `Info` before loading credentials.

Slice A2 (concept §8) requires:
1. Pinning the upstream base image (`ubuntu-24.04.squashfs`) and kernel (`vmlinux-6.1.188`) by exact size and SHA-256, refusing corrupted downloads before any build or upload.
2. Capturing `root.raw` and the `platform` bundle (`platform.json` + kernel) as one atomic generation into the tenant's S3 repository, recording it in an interim file catalog (until A3/A4a prove migration to Postgres), wiping local state, and restoring byte-identically from the tenant repo alone.
3. Proving on a real S3 store (loopback SeaweedFS on the MacBook) that a wrong-prefix / wrong-tenant S3 credential is refused and that a tenant-scoped node credential cannot read, write, or delete outside its tenant scope.
4. Closing BUILD-MAP `Publication grant (A4b review 2 N3)`: publishing an image from a snapshot requires an explicit recorded human approval in `castellan-api`'s approval store, with retained-secrets warning acknowledgment and audit trail (concept §9).

## Decisions

1. **Process-wide S-01 custody (`castellan_image::custody`).** `install_custody` installs a permanent `log::Log` filter that drops any record whose target starts with `reqsign` at level `Debug` or `Trace` regardless of `log::set_max_level`, and installs a `std::panic::set_hook` that writes only thread name and source location (`file:line`) — never `PanicHookInfo::payload()`. Proven by spawning a real child binary (`custody_probe`) that emits a disposable secret marker through both `log::debug!(target: "reqsign_core::api", ...)` and `panic!(...)`, and asserting zero occurrences of the marker on stdout and stderr.

2. **Exact upstream pins (`castellan_image::pins`).** `UBUNTU_2404_SQUASHFS` (98,885,632 B, sha256 `3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d`) and `VMLINUX_6_1_188` (45,188,080 B, sha256 `c7f899cbd24b856bca2a6db1736a48f90b4fe1f75cd3f53e775f36d8e8b00a40`) are verified by streaming size + SHA-256 before any build or upload. A mismatched, truncated, or oversized input returns an error with zero store or catalog writes. `AssemblyPlan` emits the unmounted Linux rootfs assembly plan (`unsquashfs`, strip `sshd` and `/root/.ssh/authorized_keys`, install `castellan-guest`, `mke2fs -d`) for the live host step without invoking host tools offline.

3. **Bounded platform bundle (`castellan_image::bundle`).** Rather than invoking an untrusted archive extractor, the `platform` member uses a fixed, bounded binary envelope:
   - 8-byte magic `CSTPLAT1`
   - big-endian `u32` `json_len` (capped at 64 KiB) + UTF-8 `PlatformMeta` (`platform.json`: `version: 1`, `arch`, `boot_mode`, `kernel_name`, `kernel_sha256`, `kernel_size`, `initrd`, `cmdline`, `mac`)
   - big-endian `u64` `kernel_len` (capped at 256 MiB) + raw kernel bytes
   - trailing bytes are refused.
   On unpack, the kernel length and SHA-256 are re-verified against `platform.json`. There are no paths, symlinks, permissions, or compression bombs in the envelope.

4. **Atomic interim file catalog (`castellan_image::interim`).** Schema-versioned JSON (`version: 1`) persisted with `0600` temp file + `sync_all` + atomic rename + parent directory `sync_all`. Tracks `tenant_id`, `images`, `generations`, and `orphans`. Refuses unknown versions, malformed JSON, duplicate image names, or publishing without a non-empty `publication_approval_id` and `secrets_warning_acknowledged == true`. Feeds A3 and A4a's M11 migration proof.

5. **Atomic generation capture and staged restore (`castellan_image::pipeline`).**
   - `capture_image_generation` validates member names, digests, and publication metadata before uploading `root.raw` (`host="img-<name>-root"`) and `platform.bin` (`host="img-<name>-platform"`) via `castellan-store`. If the second member fails, nothing is published to `images` or `generations`; the uploaded first member's `SnapshotId` is recorded in `catalog.orphans` and returned for exact-ID reconciliation (`reconcile_orphans`).
   - `restore_image_generation` restores both members into a private (`0700`) staging directory next to `dest`, verifies exact SHA-256 of `root.raw`, `platform.bin`, and unpacked `vmlinux`, and atomically renames the staging directory to `dest`. On any failure, the staging directory is removed so no partial file ever appears at `dest`.

6. **Per-tenant S3 credential isolation (measured on real SeaweedFS 4.54).** Each tenant has its own repository prefix/bucket and its own S3 credential. The MacBook gate configures distinct SeaweedFS identities for `tenant-a` and `tenant-b` (prefix-scoped `Read`/`List`/`Write` on `castellan/tenant-a/*` vs `castellan/tenant-b/*`, plus a separate maintenance identity for delete/prune tests where SeaweedFS scopes actions). The gate asserts that a wrong-prefix credential is refused on open/backup/list and cannot delete outside its tenant prefix.

7. **Human-only image publication gate in `castellan-api` (schema v3, `0003_image_publication.sql`).**
   - Reuses A4b's Postgres approval store and schema-versioning rule (v2 catalogs are refused at startup, not migrated; ADR 0008 decision 2, BUILD-MAP P7b).
   - Adds `publication_approval` (`id`, `tenant_id`, `issued_by`, `snapshot_id`, `image_name`, `secrets_warning_acknowledged check (= true)`, `expires_at`, `revoked_at`, `consumed_at`, `created_at`) with composite `(tenant_id, ...)` foreign keys to `principal` and `snapshot`.
   - Extends `image` with nullable `source_snapshot_id`, `publication_approval_id`, `published_by` (all composite tenant FKs) and a structural check constraint requiring all three to be either `null` (bootstrap seed image) or `not null` (published image). Thus no snapshot-published image can exist in Postgres without a recorded human `publication_approval`, and the `source_snapshot_id` FK acts as the implicit pin for as long as the image exists.
   - Routes:
     - `POST /v1/approvals/publications` (human-only; requires `secrets_warning_acknowledged: true`, committed snapshot in tenant, bounded `expires_at > now`, valid `image_name`)
     - `DELETE /v1/approvals/publications/{id}` (human-only; revokes grant)
     - `POST /v1/images/publish` (idempotent; locks `publication_approval` `for update` under `ReadCommitted`, checks tenant, human issuer, not revoked, not consumed, not expired via `Db::now()`, `secrets_warning_acknowledged`, matching `snapshot_id` still `committed`, matching `image_name`, image name unused; atomically marks `consumed_at` and inserts `image`)
     - `GET /v1/images` (tenant-scoped list)
     - `DELETE /v1/images/{id}` (human-only; unpins source snapshot; refuses `409 image_in_use` if sandboxes or approvals reference the image)

## Scope limits (not proven by A2 offline)

- Live rootfs assembly (`unsquashfs` + `mke2fs -d`) and booting `ubuntu-24.04-agent` in a real Firecracker microVM on a Linux KVM host remain parked on the D4 host stop.
- Cross-builds prove `x86_64-unknown-linux-gnu` compilation on macOS, not Linux runtime execution.
- Migration from the interim file catalog to Postgres belongs to A3 / A4a M11 once A3 populates generations and snapshots.
