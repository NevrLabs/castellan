-- Castellan catalog, schema version 1 (slice A4a).
--
-- Postgres is the source of truth (docs/concept.md §5.5). This file is applied only to a
-- completely empty catalog; a database that already carries a `castellan_schema` row is
-- checked against SCHEMA_VERSION and refused on a mismatch, never reset.
--
-- Timestamps are epoch milliseconds (BIGINT): no timezone library in the control plane.
-- `sandbox` is the concept's *isolate*; the slice brief and CLI call it a sandbox.

create table castellan_schema (
  version    integer primary key,
  applied_at bigint  not null
);

insert into castellan_schema (version, applied_at) values (1, 0);

create table tenant (
  id         text primary key,
  name       text not null unique,
  created_at bigint not null
);

create table principal (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  kind       text not null check (kind in ('human', 'agent')),
  name       text not null,
  created_at bigint not null
);

-- A token is a public id plus the sha256 of a 32-byte random secret. The secret is shown
-- once, at mint, and never stored.
create table token (
  id           text primary key,
  tenant_id    text not null references tenant(id),
  principal_id text not null references principal(id),
  hash         text not null,
  created_at   bigint not null,
  expires_at   bigint,
  revoked_at   bigint
);

create table image (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  name       text not null,
  created_at bigint not null,
  unique (tenant_id, name)
);

create table sandbox (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  image_id   text not null references image(id),
  kind       text not null check (kind in ('ephemeral', 'persistent')),
  status     text not null check (status in
               ('creating', 'ready', 'running', 'stopped', 'snapshotting', 'parked', 'failed', 'destroyed')),
  created_at bigint not null,
  updated_at bigint not null
);

create table snapshot (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  sandbox_id text not null references sandbox(id),
  name       text not null,
  created_at bigint not null
);

-- Branch is the provenance edge: this sandbox started from that snapshot.
create table branch (
  id          text primary key,
  tenant_id   text not null references tenant(id),
  snapshot_id text not null references snapshot(id),
  sandbox_id  text not null references sandbox(id),
  created_at  bigint not null
);

-- One *active* lease per sandbox: released leases stay as history.
create table lease (
  id            text primary key,
  tenant_id     text not null references tenant(id),
  sandbox_id    text not null references sandbox(id),
  fencing_token bigint not null,
  expires_at    bigint not null,
  released_at   bigint,
  created_at    bigint not null
);

create unique index lease_one_active on lease (sandbox_id) where released_at is null;

-- Approvals are human-only. A4a defines the table and the refusal; the gate is A4b.
create table approval (
  id                text primary key,
  tenant_id         text not null references tenant(id),
  issued_by         text not null references principal(id),
  image_id          text not null references image(id),
  resource_class    text not null,
  max_ttl_seconds   bigint not null,
  max_concurrent    integer not null,
  max_lifetime      integer not null,
  expires_at        bigint not null,
  created_at        bigint not null
);

create table job (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  sandbox_id text references sandbox(id),
  kind       text not null,
  state      text not null check (state in ('staged', 'repo-committed', 'catalog-committed')),
  created_at bigint not null
);

-- Idempotency by key plus canonical payload fingerprint (port-inventory §12 row S2).
create table idempotency (
  tenant_id     text not null references tenant(id),
  key           text not null,
  fingerprint   text not null,
  resource_kind text not null,
  resource_id   text not null,
  created_at    bigint not null,
  primary key (tenant_id, key)
);
