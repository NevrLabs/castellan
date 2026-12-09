-- Castellan catalog, schema version 2 (slice A4b): approvals and leases.
--
-- Applied together with 0001 only to a completely empty catalog; a stamped catalog with
-- any other version is refused and never upgraded by guessing (ADR 0008 decision 2, row
-- S3 of the port inventory). A version-1 catalog is therefore refused by a build that
-- expects version 2 — the offline slices have no live catalog to migrate yet (A2/A3 own
-- the interim-file-catalog migration).
--
-- Tenant binding stays a database fact: `sandbox.approval_id` names its approval through a
-- composite `(tenant_id, approval_id)` key, and the approval gains the `unique (tenant_id,
-- id)` that key needs. A create cannot consume another tenant's approval.

-- The approval is the create gate: a sandbox row records which approval it consumed, and
-- the lifetime and concurrent counts are derived from those rows (one source of truth, no
-- counter to drift).
alter table approval
  add constraint approval_tenant_id_key unique (tenant_id, id);

alter table sandbox
  add column approval_id text,
  add constraint sandbox_approval_fk
    foreign key (tenant_id, approval_id) references approval (tenant_id, id);

-- An expired lease is revoked (access withdrawn) before the isolate is destroyed. The two
-- facts are separate columns: `revoked_at` is set first, `released_at` only once the guest
-- is gone, so a failed destroy stays visible and is retried instead of looking released.
alter table lease
  add column revoked_at bigint;

create index lease_expiry on lease (expires_at) where released_at is null;

update castellan_schema set version = 2;
