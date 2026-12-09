# Receipts

All runs on the MacBook under `~/.cache/hermes-verification.lock`, from
`~/castellan-work/api`, synced with `rsync` from this directory. The database is a
throwaway Postgres 16 cluster created inside the run's own directory and removed on exit;
credentials are generated in-test.

| File | What it is |
|---|---|
| `prepare-1.log` | red: first run, no lock file yet — the hash step ran before the lockfile step |
| `prepare-2.log` | red: `Request` needs a body type in axum middleware |
| `prepare-3.log` | red: loop binding shadowed the `request` helper; `Db` is not `Debug` |
| `prepare-4.log` | red: a `request` binding shadowed the helper in one more scope |
| `prepare-5.log` | red: two failing checks (flag parsing, seed before schema) — the suite ran |
| `prepare-6.log` | red: one failing check (same-tenant agent is not cross-tenant) — the suite ran |
| `prepare-7.log` | red: all 25 checks pass; clippy rejects a six-field tuple |
| `prepare-8.log` | red: same, clippy rejects the CLI's tuple return |
| `prepare-9.log` | green: fmt, 25 checks, clippy `-D warnings` |
| `gate-1.log` | green: fmt --check, clippy, 25 checks, linux cross-build |
| `gate-2.log` | green: same after the duplicate-status no-op; this is the committed tree |
| `gate-3.log` | green, review round 1 (intermediate): fmt --check, clippy, 16 unit + 34 integration checks, linux cross-build |
| `gate-4.log` | green, review round 1: fmt --check, clippy, 16 unit + 35 integration checks, linux cross-build |
| `gate-5.log` | green, review round 1 (committed tree): same with 36 integration checks, after the m9 replay change |
| `prepare-10.log` | red, round 2: the first gate of the round-2 tree — a new check seeded rows before the schema existed, so the suite ran and failed |
| `gate-6.log` | green, review round 2 (committed tree): fmt --check, 18 unit + 46 integration checks, linux cross-build |
| `gate-7.log` | green, review round 3 (committed tree): fmt --check, 18 unit + 55 integration checks, linux cross-build |
| `red-*.log` | one per security guard: the guard removed from the synced tree, the one check that proves it run against that tree, failing |

`gate-7.log` is the receipt for the review-round-3 head: its `shasum - a 256` lines match
the committed bytes. Each run's hash block pins the inputs it measured.

## Red receipts (review round 1)

`red.py` holds one exact revert per guard; `gate.sh tests <filter>` runs a single check
against the reverted tree. The recipe, run from this crate's directory:

```bash
ssh macbook "python3 - <case>" < red.py                      # revert exactly one guard
ssh macbook "bash -s -- tests <test-name>" < gate.sh > receipts/red-<case>.log 2>&1
rsync -a --delete --exclude target --exclude receipts ./ macbook:castellan-work/api/   # restore
```

`prepare-1.log`..`prepare-8.log` are the round-0 reds and are **not** guard evidence: they
show harness and compile failures, not a check failing because its guard was absent. The
`red-*` logs are that evidence.

## Red receipts (review round 2)

`red.py` gained five cases for the guards this round added. Two round-1 cases were rewritten
to follow the code as it now reads (`snapshot-cleanup`'s indentation, and the `leases` query
that gained `created_at`); a round-1 receipt pins the round-1 `red.py` it ran with, so those
logs stay the evidence for that head and are not recomputable from this tree.

| Case | Guard removed | Check that fails |
|---|---|---|
| `fence-destroy` | the destroy of a guest whose fence failed (N1) | `a_failed_fence_destroys_the_guest_and_leaves_a_retryable_row` |
| `snapshot-order` | the `stop` before a capture (N2) | `a_snapshot_stops_captures_and_starts_in_that_order` |
| `snapshot-restart` | `stopped` on a failed restart, so the row claims `running` (N2) | `a_failed_restart_leaves_the_row_stopped` |
| `key-release` | the spawned task freeing its idempotency key (N5) | `a_create_past_the_deadline_finishes_in_its_spawned_task` |
| `reconcile-startup` | `snapshotting -> stopped` at startup (N11) | `startup_reconciles_interrupted_work` |

## Red receipts (review round 3)

Review round 3 fixed P1–P6 in `crates/castellan-api` and `docs/adr/0008`. The fake now
boots a guest on `create` and `branch`, so the P1 checks fail without the `ready` guards.

| Case | Guard removed | Check that fails |
|---|---|---|
| `snapshot-ready-stop` | the `stop` before capturing a booted `ready` guest (P1) | `a_snapshot_of_a_ready_sandbox_stops_the_booted_guest_first` |
| `start-ready` | the no-backend-call rule for `ready -> running` (P1) | `a_ready_sandbox_start_moves_the_row_without_starting_a_booted_guest` |
| `failed-stop-restore` | the status restore and cleanup after a failed `stop` (P3) | `a_failed_stop_leaves_the_booted_guest_and_the_row_alone` |
| `adapter-status-code` | the distinct `fence_failed_guest_running` code (P2) | `an_unfenced_guest_that_cannot_be_destroyed_is_reported_as_still_running` |
| `snapshot-claim` | the snapshot handler's compare-and-set (P4/P5) | `a_snapshot_that_loses_the_claim_captures_nothing` |
| `exec-claim` | the first-exec compare-and-set (P5) | `a_first_exec_that_loses_the_claim_does_not_exec` |
| `start-claim` | the start route's `stopped -> running` claim (P4) | `a_start_that_loses_the_claim_does_not_call_the_backend` |
| `serve-reconcile` | the `reconcile_startup` call in `serve` (P5) | `serve_reconciles_before_it_answers` |
| `reconcile-create-key` | the key release for a `creating -> failed` row (P6) | `startup_reconciles_interrupted_work` |

The two claim checks make the race deterministic instead of sleeping on it. The exec check
holds the sandbox row in an uncommitted transaction and waits in `pg_stat_activity` until
the handler is queued behind the lock (`pg_blocking_pids`), so the change lands between its
read and its claim. The snapshot check cannot do that — the reserve's foreign key would
block first — so a test-only trigger moves the row inside the reserve transaction, after the
handler's read and before the task's claim.

## A4b receipts (offline half, review round 1)

`gate-12.log` is the receipt for this head: `fmt --check`, clippy `-D warnings`, 21 unit + 93
integration checks, the Linux cross-build, `exit=0`. Its `shasum -a 256` block equals the
committed bytes (`sha256sum -c` on the tree, done when this file was written).

**Every red receipt here was re-recorded at this head.** Review 1 found that 22 of the previous
35 logs ran against a different `tests/api.rs` and all 35 against an earlier `red.py`, so the
whole set was regenerated: `red.py` (86 cases) and `tests/api.rs` are the same bytes for every
log, and each log's hash block was checked against the committed file with that case's
replacement applied and nothing else. `gate-12.log` hashes the unmutated tree.

The recipe is unchanged:

```bash
ssh macbook "python3 - <case>" < red.py                      # revert exactly one guard
ssh macbook "bash -s -- tests <check>" < gate.sh > receipts/red-<case>.log 2>&1
rsync -a --delete --exclude target --exclude receipts ./ macbook:castellan-work/api/   # restore
```

A driver ran the 86 cases in one pass (restore from a pristine copy, `touch` the sources so the
build cannot reuse the mutated artifact, revert one guard, run the one check, keep the log, and
refuse a log whose check did not fail). It is not committed: `red.py` plus the recipe above is
the reproducible part.

Two case names from the earlier rounds are gone. `publication-human` is deleted with the
function it mutated (ADR decision 14: the store-level publication refusal had no caller and
accepted any create approval, so A4b does not claim that proof item — A2 owns it).
`serve-reconcile` (delete the reconcile) became `serve-reconcile-beside` (spawn the reconcile
*and* the sweeps, then serve), because the old mutation hung instead of failing and the check it
named could not tell "before accept" from "beside accept".

| Case | Check that fails without the guard |
|---|---|
| `adapter-status-code` | `an_unfenced_guest_that_cannot_be_destroyed_is_reported_as_still_running` |
| `agent-list` | `an_agent_lists_only_its_own_token` |
| `agent-revoke` | `an_agent_cannot_revoke_a_human_token_but_a_human_can` |
| `approval-class` | `a_create_without_a_usable_approval_is_refused` |
| `approval-concurrent` | `an_approval_counts_lifetime_and_concurrent_separately` |
| `approval-counts` | `a_concurrent_create_race_consumes_exactly_one_approval` |
| `approval-expired` | `a_create_without_a_usable_approval_is_refused` |
| `approval-image` | `a_create_without_a_usable_approval_is_refused` |
| `approval-lifetime` | `an_approval_counts_lifetime_and_concurrent_separately` |
| `approval-not-human` | `a_create_without_a_usable_approval_is_refused` |
| `approval-revoke-write` | `a_revoked_approval_is_refused_at_use` |
| `approval-revoked` | `a_revoked_approval_is_refused_at_use` |
| `approval-ttl` | `ttl_is_bounded_by_the_approval_and_unknown_fields_are_refused` |
| `argv-length` | `the_exec_cap_and_argument_length_are_observed` |
| `bind-loopback` | `http::tests::bind_refuses_a_non_loopback_address` |
| `branch-fence-code` | `an_unfenced_branch_that_cannot_be_destroyed_is_reported` |
| `branch-gate` | `a_branch_consumes_an_approval_and_takes_a_lease` |
| `branch-lease` | `a_branch_consumes_an_approval_and_takes_a_lease` |
| `branch-spawn` | `a_snapshot_and_a_branch_past_the_deadline_finish_and_replay` |
| `class-to-adapter` | `the_approved_class_is_stored_and_handed_to_the_adapter` |
| `cli-get` | `a_refused_cli_get_exits_non_zero_and_writes_nothing` |
| `cli-mint` | `the_cli_answers_the_approval_contract` |
| `clock-fail-gate` | `a_dead_clock_refuses_instead_of_never_expiring` |
| `clock-fail-sweep` | `a_dead_clock_refuses_instead_of_never_expiring` |
| `commit-failure-cleanup` | `a_commit_failure_leaves_the_sandbox_stopped_and_publishes_nothing` |
| `compensating-destroy-branch` | `a_guest_the_catalog_refuses_is_destroyed` |
| `compensating-destroy-create` | `a_guest_the_catalog_refuses_is_destroyed` |
| `cross-tenant-revoke` | `a_cross_tenant_revoke_is_not_found` |
| `destroy-order` | `a_failed_destroy_leaves_a_retryable_row` |
| `exec-cap-clamp` | `the_exec_cap_and_argument_length_are_observed` |
| `exec-claim` | `a_first_exec_that_loses_the_claim_does_not_exec` |
| `expiry-kind` | `a_persistent_lease_is_not_swept` |
| `failed-stop-restore` | `a_failed_stop_leaves_the_booted_guest_and_the_row_alone` |
| `failed-sweep-destroy` | `restart_mid_create_reconciles_without_leaking_a_guest` |
| `failed-sweep-failure` | `the_failed_row_sweep_retries_a_failure_and_closes_a_clean_row` |
| `failed-sweep-notfound` | `the_failed_row_sweep_retries_a_failure_and_closes_a_clean_row` |
| `fake-guest-stopped` | `adapter::tests::a_stopped_guest_refuses_exec_put_and_get` |
| `fence-destroy` | `a_failed_fence_destroys_the_guest_and_leaves_a_retryable_row` |
| `gate-lock` | `two_reservations_cannot_double_spend_an_approval` |
| `gate-tenant` | `a_cross_tenant_approval_is_invisible_and_ungated_rows_cannot_be_stored` |
| `idem-principal` | `the_same_key_from_another_principal_creates_its_own_resource` |
| `idem-second-target` | `a_reused_key_on_a_second_target_is_a_conflict` |
| `instance-lock` | `a_second_control_plane_refuses_the_catalog` |
| `invalid-ttl` | `invalid_ttls_and_approval_limits_are_named` |
| `key-release` | `a_create_past_the_deadline_finishes_in_its_spawned_task` |
| `lease-class` | `the_approved_class_is_stored_and_handed_to_the_adapter` |
| `lease-guard-exec` | `an_expired_lease_withdraws_access_without_a_sweep` |
| `lease-guard-get` | `an_expired_lease_withdraws_access_without_a_sweep` |
| `lease-guard-put` | `an_expired_lease_withdraws_access_without_a_sweep` |
| `lease-guard-snapshot` | `an_expired_lease_withdraws_access_without_a_sweep` |
| `lease-guard-start` | `an_expired_lease_withdraws_access_without_a_sweep` |
| `lease-release-create` | `a_failed_create_and_a_destroy_release_the_lease` |
| `lease-release-destroy` | `a_failed_create_and_a_destroy_release_the_lease` |
| `mint-limits` | `invalid_ttls_and_approval_limits_are_named` |
| `mint-ttl-bound` | `invalid_ttls_and_approval_limits_are_named` |
| `multi-byte` | `a_multi_byte_argv_with_a_small_cap_does_not_break_the_adapter` |
| `reconcile-create-key` | `startup_reconciles_interrupted_work` |
| `reconcile-lease-release` | `restart_mid_create_reconciles_without_leaking_a_guest` |
| `reconcile-startup` | `startup_reconciles_interrupted_work` |
| `reconcile-stop` | `a_reconciled_row_has_its_guest_stopped` |
| `schema-gated` | `a_version_one_catalog_is_refused_and_left_alone` |
| `schema-v1` | `a_version_one_catalog_is_refused_and_left_alone` |
| `serve-expiry-sweep` | `serve_sweeps_expiries_and_failed_rows_before_it_answers` |
| `serve-failed-sweep` | `serve_sweeps_expiries_and_failed_rows_before_it_answers` |
| `serve-reconcile-beside` | `the_listener_accepts_nothing_until_the_reconcile_finishes` |
| `snapshot-claim` | `a_snapshot_that_loses_the_claim_captures_nothing` |
| `snapshot-cleanup` | `a_failed_snapshot_publishes_nothing_and_restores_the_status` |
| `snapshot-code` | `a_failed_snapshot_publishes_nothing_and_restores_the_status` |
| `snapshot-order` | `a_snapshot_stops_captures_and_starts_in_that_order` |
| `snapshot-ready-stop` | `a_snapshot_of_a_ready_sandbox_stops_the_booted_guest_first` |
| `snapshot-restart` | `a_failed_restart_leaves_the_row_stopped` |
| `snapshot-spawn` | `a_snapshot_and_a_branch_past_the_deadline_finish_and_replay` |
| `snapshot-status-guard` | `a_snapshot_of_a_destroyed_row_cleans_up_its_claim` |
| `snapshot-stopped-restop` | `a_snapshot_of_a_stopped_row_does_not_stop_it_again` |
| `start-claim` | `a_start_that_loses_the_claim_does_not_call_the_backend` |
| `start-ready` | `a_ready_sandbox_start_moves_the_row_without_starting_a_booted_guest` |
| `start-spawn` | `a_start_past_the_deadline_still_undoes_its_claim` |
| `start-undo` | `a_failed_start_undoes_the_claim_and_a_second_start_reaches_the_backend` |
| `sweep-revoke` | `an_expired_lease_revokes_then_destroys` |
| `tenant-paths-lease` | `cross_tenant_lookups_are_tenant_scoped` |
| `tenant-paths-sandbox` | `cross_tenant_lookups_are_tenant_scoped` |
| `tenant-paths-snapshot` | `cross_tenant_lookups_are_tenant_scoped` |
| `token-cursor` | `lists_are_bounded_and_page_by_cursor` |
| `widen-narrow` | `a_widen_is_tenant_scoped_never_narrows_and_records_who` |
| `widen-tenant` | `a_widen_is_tenant_scoped_never_narrows_and_records_who` |
| `wrong-secret` | `a_wrong_secret_for_a_known_token_id_is_refused_without_disclosing_state` |

## What the earlier section said, corrected (R5)

- **The token-cursor mutation ran the statement.** `token-cursor` now mutates the cursor
  predicate to `($3::bigint is null or ($4::text is not null) or true)`, so the statement still
  executes and the check fails on the cursor assertion instead of on a 500.
- **`serve-reconcile` is a reorder, not a deletion** (see above).
- **The periodic pass is drivable offline, and is driven.** `a_lease_that_expires_while_serving_
  is_revoked_and_destroyed` starts `serve_with` on a 50 ms period with an injected clock, moves
  the clock 61 s forward and waits for the sweep to revoke the lease and destroy the guest with
  no restart. The clock is injected (`Db::open_with_clock`) rather than waited on.
- **The `for update` is provable offline, and is proved.** `two_reservations_cannot_double_spend_
  an_approval` runs two reserves on two catalog connections, holds both behind a third
  transaction's row lock, releases them together and requires exactly one to consume a 1/1
  approval. The `gate-lock` receipt shows the check failing without the row lock.
- **What is still not provable offline:** the live leak-proof (a real microVM process gone after a
  restart, and an inventory call for a guest left behind a `destroyed` row) needs an enrolled KVM
  host; and the adapter actually honouring a resource class (the fake records it). Nothing else in
  this slice is deferred.

Process note (unchanged, and it bit this round): a red run mutates the synced copy, and restoring
with `rsync` preserves the *older* source mtime, so the build reuses the mutated artifact. Green
receipts are taken after `touch src/*.rs tests/*.rs migrations/*.sql red.py gate.sh` on the
MacBook; the driver does the same before every case.
