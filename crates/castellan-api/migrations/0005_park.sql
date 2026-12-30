-- Fresh catalogs only. Wall time cannot reconstruct the last park of a v4 row.
alter table snapshot add unique (tenant_id, sandbox_id, id);
alter table sandbox
  add column park_snapshot_id text,
  add column resume_approval_id text,
  add constraint sandbox_park_fk foreign key (tenant_id, id, park_snapshot_id)
    references snapshot (tenant_id, sandbox_id, id),
  add constraint sandbox_resume_fk foreign key (tenant_id, resume_approval_id)
    references approval (tenant_id, id);

update castellan_schema set version = 5;
