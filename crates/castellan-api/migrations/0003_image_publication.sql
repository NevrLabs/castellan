-- Castellan catalog, schema version 3 (slice A2): human-only image publication grant.
--
-- Applied together with 0001 and 0002 only to a completely empty catalog; a stamped catalog
-- with any other version (including v1 or v2) is refused and never upgraded by guessing
-- (ADR 0008 decision 2, BUILD-MAP P7b).
--
-- Concept §9 ("Image publication"): a snapshot carries every secret on its disk; publishing
-- an image requires explicit human approval, retained-secrets warning acknowledgment, and an
-- audit record. Concept §5.5: published images are implicitly pinned for as long as the image
-- exists; deleting the image unpins.

create table publication_approval (
  id                           text primary key,
  tenant_id                    text not null references tenant(id),
  issued_by                    text not null,
  snapshot_id                  text not null,
  image_name                   text not null,
  secrets_warning_acknowledged boolean not null check (secrets_warning_acknowledged = true),
  expires_at                   bigint not null,
  revoked_at                   bigint,
  consumed_at                  bigint,
  created_at                   bigint not null,
  unique (tenant_id, id),
  constraint publication_approval_issued_by_fk
    foreign key (tenant_id, issued_by)   references principal (tenant_id, id),
  constraint publication_approval_snapshot_fk
    foreign key (tenant_id, snapshot_id) references snapshot (tenant_id, id)
);

-- Bootstrap seed images have all three publication columns NULL; every image published from a
-- snapshot must carry its source snapshot (the implicit pin), its unique publication approval,
-- and the publishing principal. Human issuer and snapshot/name matching are enforced inside
-- `Db::publish_image` under `for update of pa`.
alter table image
  add column source_snapshot_id text,
  add column publication_approval_id text,
  add column published_by text,
  add constraint image_source_snapshot_fk
    foreign key (tenant_id, source_snapshot_id) references snapshot (tenant_id, id),
  add constraint image_publication_approval_fk
    foreign key (tenant_id, publication_approval_id) references publication_approval (tenant_id, id),
  add constraint image_publication_approval_unique
    unique (tenant_id, publication_approval_id),
  add constraint image_published_by_fk
    foreign key (tenant_id, published_by) references principal (tenant_id, id),
  add constraint image_publication_fields_consistent
    check (
      (source_snapshot_id is null and publication_approval_id is null and published_by is null)
      or
      (source_snapshot_id is not null and publication_approval_id is not null and published_by is not null)
    );

update castellan_schema set version = 3;
