-- Castellan catalog, schema version 2 (slice A4b): approvals and leases.
--
-- Applied together with 0001 only to a completely empty catalog; a stamped catalog with
-- any other version is refused and never upgraded by guessing (ADR 0008 decision 2, row
-- S3 of the port inventory). A version-1 catalog is therefore refused by a build that
-- expects version 2, with its stamp left alone — the offline slices have no live catalog to
-- migrate yet (A2/A3 own the interim-file-catalog migration), and P7b keeps the upgrade
-- runner as a precondition of the first stored catalog.
--
-- Tenant binding stays a database fact: `sandbox.approval_id` names its approval through a
-- composite `(tenant_id, approval_id)` key, and the approval gains the `unique (tenant_id,
-- id)` that key needs. A create cannot consume another tenant's approval.

-- The approval is the create gate: a sandbox row records which approval it consumed, and
-- the lifetime and concurrent counts are derived from those rows (one source of truth, no
-- counter to drift). `not null` is the structural half of the gate: an ungated sandbox
-- cannot be stored at all, so a branch that skipped the gate would fail to insert rather
-- than live without a lease.
alter table approval
  add constraint approval_tenant_id_key unique (tenant_id, id);

-- A grant issued in error is withdrawn, not left to expire: the gate refuses a revoked
-- approval as it refuses an expired one. `widened_by`/`widened_at` record who raised a
-- ceiling, so a grant cannot grow without a name against it.
alter table approval
  add column revoked_at bigint,
  add column widened_by text,
  add column widened_at bigint;

-- `widened_by` names a principal in the same tenant, like `issued_by`: a ceiling never grows
-- without a real principal of this tenant against it (N7).
alter table approval
  add constraint approval_widened_by_fk
    foreign key (tenant_id, widened_by) references principal (tenant_id, id);

-- A ceiling is a positive number. The mint and widen routes refuse a non-positive one; the
-- catalog says it too, so a hand-written row cannot be a grant that admits nothing (N7).
alter table approval
  add constraint approval_limits_positive
    check (max_ttl_seconds > 0 and max_concurrent > 0 and max_lifetime > 0);

alter table sandbox
  add column approval_id text not null,
  add constraint sandbox_approval_fk
    foreign key (tenant_id, approval_id) references approval (tenant_id, id);

-- The approved resource class travels with the grant: the lease carries the class the gate
-- matched and every create and branch hands that class to the adapter, so a size cannot be
-- decided anywhere the approval was not checked.
alter table lease
  add column resource_class text not null;

-- An expired lease is revoked (access withdrawn) before the isolate is destroyed. The two
-- facts are separate columns: `revoked_at` is set first, `released_at` only once the guest
-- is gone, so a failed destroy stays visible and is retried instead of looking released.
alter table lease
  add column revoked_at bigint;

create index lease_expiry on lease (expires_at) where released_at is null;

update castellan_schema set version = 2;
