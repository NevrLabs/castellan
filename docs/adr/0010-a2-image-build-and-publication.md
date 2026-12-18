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
3. Proving on a real S3 store (loopback SeaweedFS on the MacBook) that a wrong-prefix / wrong-tenant S3 credential is refused and that a tenant-scoped node credential cannot read, write, list, or delete outside its tenant scope.
4. Closing BUILD-MAP `Publication grant (A4b review 2 N3)`: publishing an image from a snapshot requires an explicit recorded human approval in `castellan-api`'s Postgres approval store, with retained-secrets warning acknowledgment and audit trail (concept §9).

## Decisions

1. **Process-wide S-01 custody (`castellan_image::custody`).** `install_custody` is serialized by an internal mutex and installs a permanent `log::Log` filter that drops any record whose target starts with `reqsign` at level `Debug` or `Trace` regardless of `log::set_max_level`, plus a `std::panic::set_hook` that writes only thread name and source location (`file:line`) — never `PanicHookInfo::payload()` and ignoring `RUST_BACKTRACE`. Proven by spawning `custody_probe` with `RUST_BACKTRACE=1` and a disposable secret marker emitted through `reqsign_core::api` DEBUG/TRACE logs, a worker-thread panic, and a main-thread panic, asserting zero occurrences of the marker on stdout and stderr.
   - **Residual S-01 limits:** Rust has no API to detect a third-party `std::panic::set_hook` overwrite after install; binaries must not allow dependencies to replace the hook. Uncaught `JoinError` display formatting in async runtimes and `castellan-store`'s caught-panic error text (which redacts literal configured secrets only) remain caller-logging obligations.

2. **Required upstream pins (`castellan_image::pins`, `pipeline::CaptureRequest`).** `UBUNTU_2404_SQUASHFS` (98,885,632 B, sha256 `3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d`) and `VMLINUX_6_1_188` (45,188,080 B, sha256 `c7f899cbd24b856bca2a6db1736a48f90b4fe1f75cd3f53e775f36d8e8b00a40`) are verified by streaming size + SHA-256 before any build or upload. Both `squashfs_pin` and `kernel_pin` are required (non-optional) in `CaptureRequest`, and the catalog's `base_squashfs_sha256` and `kernel_sha256` fields are derived directly from those verified pins rather than supplied by the caller. `AssemblyPlan` emits the unmounted Linux rootfs assembly plan (`unsquashfs`, strip `sshd` and `/root/.ssh/authorized_keys`, install `castellan-guest`, `mke2fs -d`) for the live host step without invoking host tools offline.

3. **Bounded platform bundle (`castellan_image::bundle`).** Rather than invoking an untrusted archive extractor, the `platform` member uses a fixed, bounded binary envelope:
   - 8-byte magic `CSTPLAT1`
   - big-endian `u32` `json_len` (capped at 64 KiB) + UTF-8 `PlatformMeta` (`platform.json`: `version: 1`, `arch`, `boot_mode`, `kernel_name`, `kernel_sha256`, `kernel_size`, `initrd`, `cmdline`, `mac`)
   - big-endian `u64` `kernel_len` (capped at 256 MiB) + raw kernel bytes
   - trailing bytes are refused.
   `kernel_name` refuses reserved staging names (`root.raw`, `platform.json`). `pack_platform_bundle` opens the output with `O_CREAT | O_EXCL` (`0600`, never following symlinks) and removes it on any write error. On unpack, the kernel length and SHA-256 are re-verified against `platform.json`.

4. **Atomic interim file catalog (`castellan_image::interim`).** Schema-versioned JSON (`version: 1`) persisted with `0600` temp file + `sync_all` + atomic rename + parent directory `sync_all`, serialized on one host by an exclusive nonblocking advisory lock (`<catalog_path>.lock`, `CatalogLock`). Tracks `tenant_id`, `images`, `generations`, and `orphans`.
   - **Boundary with `castellan-api`:** the interim file catalog is strictly the pre-migration local/bootstrap store record for A2/A3 (concept §5.5, §8 A2). It records an explicit `operator_confirmation` string and `secrets_warning_acknowledged == true` (not a Postgres approval check). Control-plane snapshot-to-image publication approval enforcement against Postgres lives in `castellan-api` (decision 7 below); wiring the node agent to invoke `castellan-image` from `castellan-api` belongs to the live node-agent integration slice.

5. **Atomic generation capture, exact-ID orphan reconciliation, and staged restore (`castellan_image::pipeline`).**
   - `capture_image_generation` acquires `CatalogLock`, validates all metadata and required pins before creating staging files or calling `store`, hashes `root.raw` inside a `HashingReader` during `store.backup_stream` (eliminating check-then-reopen TOCTOU), and removes temporary bundle files via RAII guard on every exit path. If the second member or catalog write fails, nothing is published to `images` or `generations`; every uploaded member ID (including any orphan named in `castellan-store`'s incomplete-backup error) is recorded in `catalog.orphans`.
   - `reconcile_orphans` acquires `CatalogLock` and forgets **only** the exact snapshot IDs recorded in `catalog.orphans` (intersected with `store.list()` and verified disjoint from committed generations), never touching unlisted repository snapshots that may belong to in-flight work.
   - `restore_image_generation` refuses if `dest` (including a dangling symlink) exists, stages into a private (`0700`) sibling directory, verifies exact SHA-256 of `root.raw`, `platform.bin`, and unpacked kernel, fsyncs restored files and parent directory across the rename, and removes the staging directory on any failure so no partial file ever lands at `dest`.

6. **Per-tenant S3 credential isolation (measured on real SeaweedFS 4.54).** Each tenant has its own repository prefix/bucket and its own S3 credential. The MacBook gate proves on real SeaweedFS 4.54:
   - Wrong-tenant bucket credential is refused with HTTP 403 on open, init, and direct S3 `DeleteObject`.
   - Wrong-prefix credential inside a shared bucket (`shared-tenants/tenant-a/*` against `/tenant-b`) is refused with HTTP 403 on open, init, direct S3 `List`, and direct S3 `DeleteObject`.
   - **Named open item against concept §9 (measured on SeaweedFS 4.54):** SeaweedFS's `s3.json` `Write` action authorizes both `PutObject` and `DeleteObject`, so a `node-a` credential with `Write:tenant-a` can delete within its own `tenant-a` bucket (measured directly in `tests/a2_store.rs`). Enforcing concept §9's same-tenant delete split ("Delete permission is held only by the maintenance owner") requires an S3 backend or IAM policy layer that separates `s3:PutObject` from `s3:DeleteObject` (e.g. R2 or an S3 gateway), which is tracked for P8/production store provisioning.

7. **Human-only image publication gate in `castellan-api` (schema v3, `0003_image_publication.sql`).**
   - Extends A4b's Postgres approval store with a `publication_approval` table and follows ADR 0008 decision 2 / BUILD-MAP P7b (v1 and v2 catalogs are refused at startup, not migrated).
   - `publication_approval` carries `id`, `tenant_id`, `issued_by` (composite FK to `principal`), `snapshot_id` (composite FK to `snapshot`), `image_name`, `secrets_warning_acknowledged check (= true)`, `expires_at`, `revoked_at`, `consumed_at`, `created_at`. Rows remain as the permanent publication audit record even if the published image is later deleted.
   - `image` gains nullable `source_snapshot_id`, `publication_approval_id`, `published_by` (all composite tenant FKs), `unique (tenant_id, publication_approval_id)`, and `image_publication_fields_consistent` check constraint (all three NULL for bootstrap seed images, or all three NOT NULL for snapshot-published images). Startup's `ensure_schema` verifies the constraint shapes and foreign keys.
   - Application-enforced transaction invariants inside `Db::publish_image` (under `ReadCommitted` + `for update of pa`, tested across two independent Postgres connections): issuer principal must be `human`, not revoked, not consumed, not expired via `Db::now()`, `secrets_warning_acknowledged = true`, `snapshot_id` matches and is `committed`, `image_name` matches, name unused (`UNIQUE_VIOLATION` mapped to `409 image_already_exists`).
   - Routes: `POST /v1/approvals/publications` (human-only), `DELETE /v1/approvals/publications/{id}` (human-only), `POST /v1/images/publish` (idempotent), `GET /v1/images` (tenant-scoped), `DELETE /v1/images/{id}` (human-only; unpins `source_snapshot_id`; returns `409 image_in_use` while any sandbox — including destroyed historical rows due to `sandbox.image_id` FK — or approval references the image).

## Scope limits (not proven by A2 offline)

- Live rootfs assembly (`unsquashfs` + `mke2fs -d`) and booting `ubuntu-24.04-agent` in a real Firecracker microVM on a Linux KVM host remain parked on the D4 host stop.
- Cross-builds prove `x86_64-unknown-linux-gnu` compilation on macOS, not Linux runtime execution.
- Same-tenant `PutObject` vs `DeleteObject` IAM split is unachievable in SeaweedFS 4.54 `s3.json` (measured; tracked for R2/P8).
- Amending concept §8 row A2 and migrating the interim file catalog to Postgres belong to the concept-amendment / A3 / A4a M11 follow-up once A3 populates generations.
