-- Castellan catalog, schema version 4 (slice A3):
--   1. Snapshot consistency level (`stopped`, `fs-quiesced`, or `crash`) on `snapshot` (BUILD-MAP P7b).
--   2. `snapshot_member` and `image_provenance` tables so populated interim-catalog migrations carry
--      full member snapshot IDs, SHA-256 digests, byte sizes, and image provenance into Postgres
--      without data loss (concept §5.5, §9, BUILD-MAP M11).
--
-- Applied together with 0001..0003 only to a completely empty catalog; a stamped catalog with
-- any other version (including v1, v2, or v3) is refused and never upgraded by guessing
-- (ADR 0008 decision 2, BUILD-MAP P7b).

alter table snapshot
  add column consistency text not null default 'crash',
  add constraint snapshot_consistency_check
    check (consistency in ('stopped', 'fs-quiesced', 'crash'));

alter table snapshot
  alter column consistency drop default;

create table snapshot_member (
  tenant_id        text   not null,
  snapshot_id      text   not null,
  member_kind      text   not null constraint snapshot_member_kind_check
                     check (member_kind in ('root', 'platform')),
  repo_snapshot_id text   not null,
  sha256           text   not null,
  size_bytes       bigint not null constraint snapshot_member_size_check check (size_bytes > 0),
  primary key (tenant_id, snapshot_id, member_kind),
  constraint snapshot_member_snapshot_fk
    foreign key (tenant_id, snapshot_id) references snapshot (tenant_id, id)
);

create table image_provenance (
  tenant_id                    text    not null,
  image_id                     text    not null,
  generation_id                text    not null,
  root_repo_snapshot_id        text    not null,
  root_sha256                  text    not null,
  root_size_bytes              bigint  not null check (root_size_bytes > 0),
  platform_repo_snapshot_id    text    not null,
  platform_sha256              text    not null,
  platform_size_bytes          bigint  not null check (platform_size_bytes > 0),
  base_squashfs_sha256         text    not null,
  kernel_sha256                text    not null,
  operator_confirmation        text    not null,
  published_by_name            text    not null,
  secrets_warning_acknowledged boolean not null check (secrets_warning_acknowledged),
  primary key (tenant_id, image_id),
  constraint image_provenance_image_fk
    foreign key (tenant_id, image_id) references image (tenant_id, id) on delete cascade
);

update castellan_schema set version = 4;
