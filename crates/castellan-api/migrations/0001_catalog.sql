-- Castellan catalog, schema version 1 (slice A4a).
--
-- Postgres is the source of truth (docs/concept.md §5.5). This file is applied only to a
-- completely empty catalog; a database that already carries a `castellan_schema` row is
-- checked against SCHEMA_VERSION *and* against the exact table/column set (catalog.rs),
-- and refused on any difference — never reset, never upgraded by guessing.
--
-- Timestamps are epoch milliseconds (BIGINT): no timezone library in the control plane.
-- `sandbox` is the concept's *isolate*; the slice brief and CLI call it a sandbox.
--
-- Tenant binding is a database fact, not a convention: every parent carries
-- `unique (tenant_id, id)` and every child names its parent through a composite foreign key
-- `(tenant_id, parent_id)`, so no row can reach across a tenant boundary.

create table castellan_schema (
  version    integer primary key,
  applied_at bigint  not null
);

insert into castellan_schema (version, applied_at)
  values (1, (extract(epoch from clock_timestamp()) * 1000)::bigint);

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
  created_at bigint not null,
  unique (tenant_id, id)
);

-- A token is a public id plus the sha256 of a 32-byte random secret. The secret is shown
-- once, at mint, and never stored. `issued_by` is the principal that minted it, so a
-- credential always has a trail. An agent token's `expires_at` is required by the mint
-- handler, not by this schema: the rule lives in the principal's kind, which a column check
-- on this table cannot read.
create table token (
  id           text primary key,
  tenant_id    text not null,
  principal_id text not null,
  hash         text not null,
  issued_by    text not null,
  created_at   bigint not null,
  expires_at   bigint,
  revoked_at   bigint,
  unique (tenant_id, id),
  foreign key (tenant_id, principal_id) references principal (tenant_id, id),
  foreign key (tenant_id, issued_by)    references principal (tenant_id, id)
);

create table image (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  name       text not null,
  created_at bigint not null,
  unique (tenant_id, name),
  unique (tenant_id, id)
);

create table sandbox (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  image_id   text not null,
  kind       text not null check (kind in ('ephemeral', 'persistent')),
  status     text not null check (status in
               ('creating', 'ready', 'running', 'stopped', 'snapshotting', 'parked', 'failed', 'destroyed')),
  created_by text not null,
  created_at bigint not null,
  updated_at bigint not null,
  unique (tenant_id, id),
  foreign key (tenant_id, image_id)   references image (tenant_id, id),
  foreign key (tenant_id, created_by) references principal (tenant_id, id)
);

-- `state` is the commit point: a snapshot row exists only once the backend captured it.
-- A pending row is invisible to every read and is removed when the capture fails, so a
-- failed snapshot can never be branched or replayed.
create table snapshot (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  sandbox_id text not null,
  name       text not null,
  state      text not null check (state in ('pending', 'committed')),
  created_by text not null,
  created_at bigint not null,
  unique (tenant_id, id),
  foreign key (tenant_id, sandbox_id) references sandbox (tenant_id, id),
  foreign key (tenant_id, created_by) references principal (tenant_id, id)
);

-- Branch is the provenance edge: this sandbox started from that snapshot.
create table branch (
  id          text primary key,
  tenant_id   text not null references tenant(id),
  snapshot_id text not null,
  sandbox_id  text not null,
  created_at  bigint not null,
  foreign key (tenant_id, snapshot_id) references snapshot (tenant_id, id),
  foreign key (tenant_id, sandbox_id)  references sandbox (tenant_id, id)
);

-- One *active* lease per sandbox: released leases stay as history.
create table lease (
  id            text primary key,
  tenant_id     text not null references tenant(id),
  sandbox_id    text not null,
  fencing_token bigint not null,
  expires_at    bigint not null,
  released_at   bigint,
  created_at    bigint not null,
  foreign key (tenant_id, sandbox_id) references sandbox (tenant_id, id)
);

create unique index lease_one_active on lease (tenant_id, sandbox_id) where released_at is null;

-- Approvals are human-only. A4a defines the table and the refusal; the gate is A4b.
create table approval (
  id                text primary key,
  tenant_id         text not null references tenant(id),
  issued_by         text not null,
  image_id          text not null,
  resource_class    text not null,
  max_ttl_seconds   bigint not null,
  max_concurrent    integer not null,
  max_lifetime      integer not null,
  expires_at        bigint not null,
  created_at        bigint not null,
  foreign key (tenant_id, issued_by) references principal (tenant_id, id),
  foreign key (tenant_id, image_id)  references image (tenant_id, id)
);

create table job (
  id         text primary key,
  tenant_id  text not null references tenant(id),
  sandbox_id text,
  kind       text not null,
  state      text not null check (state in ('staged', 'repo-committed', 'catalog-committed')),
  created_at bigint not null,
  foreign key (tenant_id, sandbox_id) references sandbox (tenant_id, id)
);

-- Idempotency by principal, operation and canonical payload fingerprint (port-inventory §12
-- row S2). The principal is part of the key: one caller's key can never replay another
-- caller's resource. The operation (method, route template and path id) is stored next to
-- the fingerprint, so the same key on a second target is a conflict, not a replay.
create table idempotency (
  tenant_id    text not null,
  principal_id text not null,
  key          text not null,
  operation    text not null,
  fingerprint  text not null,
  resource_id  text not null,
  created_at   bigint not null,
  primary key (tenant_id, principal_id, key),
  foreign key (tenant_id, principal_id) references principal (tenant_id, id)
);
