-- Castellan catalog, schema version 4 (slice A3): snapshot consistency level (BUILD-MAP P7b).
--
-- Applied together with 0001..0003 only to a completely empty catalog; a stamped catalog with
-- any other version (including v1, v2, or v3) is refused and never upgraded by guessing
-- (ADR 0008 decision 2, BUILD-MAP P7b).
--
-- Concept §5.4: every snapshot generation records the consistency level the node actually
-- achieved (`stopped`, `fs-quiesced`, or `crash`); the guest can never raise its own level.
-- Dropping the default after creation forces every future insert to name the level explicitly.

alter table snapshot
  add column consistency text not null default 'stopped',
  add constraint snapshot_consistency_check
    check (consistency in ('stopped', 'fs-quiesced', 'crash'));

alter table snapshot
  alter column consistency drop default;

update castellan_schema set version = 4;
