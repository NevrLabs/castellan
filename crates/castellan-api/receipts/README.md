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

## A4b and review-4 receipts (offline half)

`gate-11.log` is the receipt for the A4b head: `fmt --check`, clippy `-D warnings`, 21 unit
+ 71 integration checks, Linux cross-build, `exit=0`. `fmt-1..6.log` are the formatting
passes the gate requires. The new red receipts (each `tests <one check>` against a tree with
exactly one guard removed; the log's `shasum` block pins the mutated inputs):

| Case | Guard removed | Check that fails |
|---|---|---|
| `start-undo` | the start route's claim undo in the spawned task (Q1) | `a_failed_start_undoes_the_claim_and_a_second_start_reaches_the_backend` |
| `commit-failure-cleanup` | settling the row and freeing the key after a failed commit (Q2/Q4b) | `a_commit_failure_leaves_the_sandbox_stopped_and_publishes_nothing` |
| `snapshot-code` | the capture-failure code (Q2) | `a_failed_snapshot_publishes_nothing_and_restores_the_status` |
| `snapshot-status-guard` | the snapshot status guard (Q4c) | `a_snapshot_of_a_destroyed_row_cleans_up_its_claim` |
| `snapshot-stopped-restop` | the no-stop rule for a `stopped` row (Q4e) | `a_snapshot_of_a_stopped_row_does_not_stop_it_again` |
| `fake-guest-stopped` | the fake refusing exec on a stopped guest (Q3) | `adapter::tests::a_stopped_guest_refuses_exec_put_and_get` |
| `bind-loopback` | the loopback rule at the `bind` call site (Q4) | `http::tests::bind_refuses_a_non_loopback_address` |
| `exec-cap-clamp` | the `max_bytes` clamp (Q4) | `the_exec_cap_and_argument_length_are_observed` |
| `argv-length` | the 4096-byte argument limit (Q4) | `the_exec_cap_and_argument_length_are_observed` |
| `token-cursor` | the `/v1/tokens` keyset cursor (Q4) | `lists_are_bounded_and_page_by_cursor` |
| `tenant-paths-sandbox` | the sandbox tenant predicate (Q4) | `cross_tenant_lookups_are_tenant_scoped` |
| `tenant-paths-snapshot` | the snapshot tenant predicate (Q4) | `cross_tenant_lookups_are_tenant_scoped` |
| `tenant-paths-lease` | the lease tenant predicate (Q4) | `cross_tenant_lookups_are_tenant_scoped` |
| `serve-reconcile` | the reconcile-before-serving call (Q4g) | `health_waits_for_the_startup_reconcile` |
| `compensating-destroy-create` | the compensating destroy of a created guest (Q4h) | `a_guest_the_catalog_refuses_is_destroyed` |
| `compensating-destroy-branch` | the compensating destroy of a branch guest (Q4h) | `a_guest_the_catalog_refuses_is_destroyed` |
| `branch-fence-code` | the branch's `fence_failed_guest_running` code (Q4d) | `an_unfenced_branch_that_cannot_be_destroyed_is_reported` |
| `snapshot-spawn` | the spawned snapshot task (Q4f) | `a_snapshot_and_a_branch_past_the_deadline_finish_and_replay` |
| `branch-spawn` | the spawned branch task (Q4f) | `a_snapshot_and_a_branch_past_the_deadline_finish_and_replay` |
| `exec-claim` | the first-exec compare-and-set result (Q4i) | `a_first_exec_that_loses_the_claim_does_not_exec` |
| `start-claim` | the start claim result (Q4i) | `a_start_that_loses_the_claim_does_not_call_the_backend` |
| `snapshot-cleanup` | the failed-capture cleanup (regenerated at this head) | `a_failed_snapshot_publishes_nothing_and_restores_the_status` |
| `snapshot-order` | the stop before a capture (regenerated at this head) | `a_snapshot_stops_captures_and_starts_in_that_order` |
| `approval-not-human` | the human-issuer check (A4b gate) | `a_create_without_a_usable_approval_is_refused` |
| `approval-expired` | the expiry check | `a_create_without_a_usable_approval_is_refused` |
| `approval-image` | the image check | `a_create_without_a_usable_approval_is_refused` |
| `approval-class` | the resource-class check | `a_create_without_a_usable_approval_is_refused` |
| `approval-ttl` | the TTL ceiling | `ttl_is_bounded_by_the_approval_and_unknown_fields_are_refused` |
| `approval-counts` | both lifetime/concurrent counts | `a_concurrent_create_race_consumes_exactly_one_approval` |
| `sweep-revoke` | revoke-before-destroy on expiry | `an_expired_lease_revokes_then_destroys` |
| `failed-sweep-destroy` | the P2 sweep calling the adapter | `restart_mid_create_reconciles_without_leaking_a_guest` |
| `publication-human` | the human-issuer check on publication | `an_image_cannot_be_published_without_a_recorded_human_approval` |
| `reconcile-lease-release` | releasing a dead create's lease | `restart_mid_create_reconciles_without_leaking_a_guest` |
| `serve-expiry-sweep` | the expiry sweep in `serve` | `serve_sweeps_expiries_and_failed_rows_before_it_answers` |
| `serve-failed-sweep` | the P2 sweep in `serve` | `serve_sweeps_expiries_and_failed_rows_before_it_answers` |

Not provable offline (named in ADR 0008 decision 14): the **periodic** P2 pass and the live
proof that a real microVM process is gone after a restart. Both need an enrolled KVM host and
are the parked live half. The `for update` on the approval row is also not what serialises the
offline race — the catalog's single connection does that — but it is the live guarantee that
the counts are read under the lock; the `approval-counts` red proves the counts, not the lock.

Process note: a red run mutates the synced copy, and restoring with `rsync` preserves the
older source mtime, so Cargo can reuse the mutated artifact. The green receipts here were
taken after `touch`-ing `src/*.rs` and `tests/*.rs` on the MacBook; a green run after a red
without that is not evidence.
