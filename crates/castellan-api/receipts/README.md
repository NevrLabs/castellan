# Receipts

The [offline PR workflow](../../../.github/workflows/offline.yml) now runs this gate on GitHub-hosted Ubuntu. The `api-<head SHA>` artifact contains `head.sha`, `gate.log` and, after a successful gate, `red-a7.log`. Match the SHA and input hashes before using a receipt. Each `RED` line requires the named test and intended assertion to fail, not just a nonzero exit. Earlier logs refer to their original source and mutation tables.

Historical runs on the MacBook under `~/.cache/hermes-verification.lock`, from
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

`gate-12.log` was the receipt for the review-round-1 head: `fmt --check`, clippy `-D warnings`,
21 unit + 93 integration checks, the Linux cross-build, `exit=0`. Its `shasum -a 256` block
equals the bytes committed at that head.

**Every red receipt in that round was re-recorded at that head.** Review 1 found that 22 of the
previous 35 logs ran against a different `tests/api.rs` and all 35 against an earlier `red.py`,
so the whole set was regenerated: `red.py` (86 cases) and `tests/api.rs` are the same bytes for
every log, and each log's hash block was checked against the committed file with that case's
replacement applied and nothing else. `gate-12.log` hashes the unmutated tree. **This round did
it again** — see "A4b fix round 2" below; `gate-13.log` and the 94 `red-*.log` files are the
receipts for the current head.

The recipe is unchanged:

```bash
ssh macbook "python3 - <case>" < red.py                      # revert exactly one guard
ssh macbook "bash -s -- tests <check>" < gate.sh > receipts/red-<case>.log 2>&1
rsync -a --delete --exclude target --exclude receipts ./ macbook:castellan-work/api/   # restore
```

A driver ran the 86 cases in one pass (restore from a pristine copy, `touch` the sources so the
build cannot reuse the mutated artifact, revert one guard, run the one check, keep the log, and
refuse a log whose check did not fail). It was not committed that round: `red.py` plus the
recipe above was the reproducible part. **It is committed now** as `red_all.sh` (see below), so
the set can be re-recorded without rebuilding the harness from a description.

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
| `branch-class` | `the_approved_class_is_stored_and_handed_to_the_adapter` |
| `branch-fence-code` | `an_unfenced_branch_that_cannot_be_destroyed_is_reported` |
| `branch-gate` | `a_branch_consumes_an_approval_and_takes_a_lease` |
| `branch-lease` | `a_branch_consumes_an_approval_and_takes_a_lease` |
| `branch-spawn` | `a_snapshot_and_a_branch_past_the_deadline_finish_and_replay` |
| `class-to-adapter` | `the_approved_class_is_stored_and_handed_to_the_adapter` |
| `cli-get` | `a_refused_cli_get_exits_non_zero_and_writes_nothing` |
| `cli-mint` | `the_cli_answers_the_approval_contract` |
| `clock-fail-branch` | `a_dead_clock_refuses_instead_of_never_expiring` |
| `clock-fail-gate` | `a_dead_clock_refuses_instead_of_never_expiring` |
| `clock-fail-snapshot` | `a_dead_clock_refuses_instead_of_never_expiring` |
| `clock-fail-sweep` | `a_dead_clock_refuses_instead_of_never_expiring` |
| `commit-failure-cleanup` | `a_commit_failure_leaves_the_sandbox_stopped_and_publishes_nothing` |
| `compensating-destroy-branch` | `a_guest_the_catalog_refuses_is_destroyed` |
| `compensating-destroy-create` | `a_guest_the_catalog_refuses_is_destroyed` |
| `cross-tenant-approval-revoke` | `a_revoked_approval_is_refused_at_use` |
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
| `revoked-lease-guard` | `a_revoked_lease_is_refused_before_it_expires` |
| `schema-gated` | `a_version_one_catalog_is_refused_and_left_alone` |
| `schema-v1` | `a_version_one_catalog_is_refused_and_left_alone` |
| `serve-expiry-sweep` | `serve_sweeps_expiries_and_failed_rows_before_it_answers` |
| `serve-failed-sweep` | `serve_sweeps_expiries_and_failed_rows_before_it_answers` |
| `serve-reconcile-beside` | `a_failed_reconcile_refuses_to_serve` |
| `serve-startup-sweep` | `serve_refuses_a_dead_clock` |
| `serve-sweep-beside` | `the_listener_accepts_nothing_until_the_startup_sweep_finishes` |
| `snapshot-claim` | `a_snapshot_that_loses_the_claim_captures_nothing` |
| `snapshot-cleanup` | `a_failed_snapshot_publishes_nothing_and_restores_the_status` |
| `snapshot-code` | `a_failed_snapshot_publishes_nothing_and_restores_the_status` |
| `snapshot-order` | `a_snapshot_stops_captures_and_starts_in_that_order` |
| `snapshot-ready-stop` | `a_snapshot_of_a_ready_sandbox_stops_the_booted_guest_first` |
| `snapshot-restart` | `a_failed_restart_leaves_the_row_stopped` |
| `snapshot-spawn` | `a_snapshot_and_a_branch_past_the_deadline_finish_and_replay` |
| `snapshot-status-guard` | `a_snapshot_of_a_snapshotting_row_is_refused_and_spends_nothing` |
| `snapshot-stopped-restop` | `a_snapshot_of_a_stopped_row_does_not_stop_it_again` |
| `start-claim` | `a_start_that_loses_the_claim_does_not_call_the_backend` |
| `start-ready` | `a_ready_sandbox_start_moves_the_row_without_starting_a_booted_guest` |
| `start-spawn` | `a_start_past_the_deadline_still_undoes_its_claim` |
| `start-undo` | `a_failed_start_undoes_the_claim_and_a_second_start_reaches_the_backend` |
| `sweep-loop` | `a_lease_that_expires_while_serving_is_revoked_and_destroyed` |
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
  restart) and the **inventory call** — neither is built rather than not provable: a `list` on
  the trait and a pass that destroys guests with no live row would run against the fake exactly
  as the periodic pass does; and the adapter actually honouring a resource class (the fake
  records it). The inventory call and the live leak-proof need an enrolled KVM host.

Process note (unchanged, and it bit this round): a red run mutates the synced copy, and restoring
with `rsync` preserves the *older* source mtime, so the build reuses the mutated artifact. Green
receipts are taken after `touch src/*.rs tests/*.rs migrations/*.sql red.py gate.sh` on the
MacBook; the driver does the same before every case.

## A4b fix round 2 (review 2's minors)

`gate-13.log` is the receipt for this head: `fmt --check`, clippy `-D warnings`, **23 unit + 100
integration** checks, the Linux cross-build, `exit=0`. Its `shasum - a 256` block equals the
bytes committed for the inputs the gate hashes (`Cargo.toml`, `Cargo.lock`, `src/*.rs`,
`tests/*.rs`, `migrations/*.sql`, `gate.sh`, `red.py`).

`red.py` has **94 cases** (86 + 8). Nine existing cases were rewritten so the red lands on their
own guard, and eight are new:

| Case | Why it was rewritten, or what it now reverts |
|---|---|
| `token-cursor` | the mutation keeps `$4` referenced (`($4::text is not null) or true`), so the statement still runs and `lists_are_bounded_and_page_by_cursor` fails on "the token cursor did not advance" instead of a 500 (N2) |
| `branch-gate` | keeps `approval_required`, skips only the gate, so `a_branch_consumes_an_approval_and_takes_a_lease` fails on the gate's own 403 for `k-br-image` instead of on the `not null` column's 500 (N1(f)) |
| `approval-revoke-write` | `set revoked_at = revoked_at`: the statement runs, the revoke writes nothing, and `a_revoked_approval_is_refused_at_use` fails on the 403 it expects (N1(g)) |
| `serve-reconcile-beside` | reverts **only** the reconcile now; the sweep half is its own case (N1(c)) |
| `serve-sweep-beside` | **new**: the startup sweep spawned beside `axum::serve`, so `the_listener_accepts_nothing_until_the_startup_sweep_finishes` is answered before the sweep finishes (N1(c)) |
| `serve-startup-sweep` | **new**: a failed startup sweep is logged and served through, so `serve_refuses_a_dead_clock` never gets its `Err` (N1(d)) |
| `sweep-loop` | **new**: no periodic pass at all, so `a_lease_that_expires_while_serving_is_revoked_and_destroyed` fails in its own wait for the destroy (N1(b)) |
| `revoked-lease-guard` | **new**: `revoked_at.is_some()` dropped, so a revoked-but-unexpired lease is usable and `a_revoked_lease_is_refused_before_it_expires` fails (N1(a)) |
| `branch-class` | **new**: the branch hands the adapter `default` instead of its gated class (N1(h)) |
| `clock-fail-branch` | **new**: the branch reserve reads the wall clock (N1(j)) |
| `clock-fail-snapshot` | **new**: the snapshot reserve reads the wall clock (N1(j)) |
| `cross-tenant-approval-revoke` | **new**: `revoke_approval` without its tenant predicate (N1(e)) |
| `reconcile-stop` | followed the `stop` behind the bounded adapter call (N5) |
| `serve-expiry-sweep`, `serve-failed-sweep` | followed `sweep_once_with` (N4) |
| `failed-sweep-destroy`, `failed-sweep-notfound` | followed `adapter_within` (N4) |

Two fixtures were added where a guard had none. A `snapshotting` row with a **live** lease is
the one case the status guard decides by itself, so it has its own check
(`a_snapshot_of_a_snapshotting_row_is_refused_and_spends_nothing`, red
`snapshot-status-guard` — the destroyed row it used to probe is refused by the lease as well);
and `an_expired_lease_withdraws_access_without_a_sweep` drives exec from `running` and start and
snapshot from `stopped` (N1(k)).

**All 94 logs were re-recorded at this head** by `red_all.sh`, which refuses a log whose check
passed and a log whose tree did not compile. It is the committed driver:

```bash
rsync -a --delete --exclude target --exclude receipts ./ macbook:castellan-work/api-pristine/
ssh macbook 'bash -s' < red_all.sh          # ~/castellan-work/red-out/red-<case>.log
```

Case → check lives in this file's table above; the driver is generated from it, and
`python3 red_check.py` asserts every case still matches its source exactly once (the cheap check
that a case would not refuse to apply). `python3 red_verify.py receipts/` recomputes each log's
`shasum` block from this tree with that case's replacement applied and nothing else.

### What each red says

Every log fails in the check named for it, on the assertion its guard owns:

| Case | Fails at | Message |
|---|---|---|
| `adapter-status-code` | `api.rs:2603` | assertion `left == right` failed: the caller was not told that the guest may still be runn |
| `agent-list` | `api.rs:742` | assertion `left == right` failed: [{"created_at":1,"expires_at":null,"id":"000000000000000 |
| `agent-revoke` | `api.rs:669` | assertion `left == right` failed: {"id":"0000000000000001","revoked":true}: an agent revok |
| `approval-class` | `api.rs:3516` | assertion `left == right` failed: k-class: {"created_at":1796855965310,"id":"sb-d4a5d5656d |
| `approval-concurrent` | `api.rs:4894` | assertion `left == right` failed: {"created_at":1796855973606,"id":"sb-e3f04ca00603d6cc"," |
| `approval-counts` | `api.rs:3553` | assertion `left == right` failed: the race did not consume exactly one approval (b: {"crea |
| `approval-expired` | `api.rs:3516` | assertion `left == right` failed: k-expired: {"created_at":1796855990211,"id":"sb-ed287dff |
| `approval-image` | `api.rs:3516` | assertion `left == right` failed: k-image: {"created_at":1796855998897,"id":"sb-ec1da295b8 |
| `approval-lifetime` | `api.rs:4882` | assertion `left == right` failed: a spent lifetime unit admitted another create: {"created |
| `approval-not-human` | `api.rs:3516` | assertion `left == right` failed: k-agent-issued: {"created_at":1796856015823,"id":"sb-79c |
| `approval-revoke-write` | `api.rs:5590` | assertion `left == right` failed: {"created_at":1796856024095,"id":"sb-cd4a17ec45be02bc"," |
| `approval-revoked` | `api.rs:5590` | assertion `left == right` failed: {"created_at":1796856032579,"id":"sb-a9410372feb2dced"," |
| `approval-ttl` | `api.rs:1872` | assertion `left == right` failed: {"created_at":1796856040921,"id":"sb-f9de9270dcc7152a"," |
| `argv-length` | `api.rs:4207` | assertion `left == right` failed: {"exit_code":0,"stderr":"","stdout":"fake: aaaaaaaaaaaaa |
| `bind-loopback` | `http.rs:1654` | assertion failed: matches!(bind("0.0.0.0:0".parse().unwrap()).await, |
| `branch-class` | `api.rs:5989` | assertion `left == right` failed: the adapter did not receive the gated classes |
| `branch-fence-code` | `api.rs:4054` | assertion `left == right` failed |
| `branch-gate` | `api.rs:4311` | assertion `left == right` failed: k-br-image: {"created_at":1796856087427,"id":"sb-e954c2e |
| `branch-lease` | `api.rs:4342` | called `Option::unwrap()` on a `None` value |
| `branch-spawn` | `api.rs:4119` | assertion `left == right` failed: the branch task was dropped at the deadline |
| `class-to-adapter` | `api.rs:5989` | assertion `left == right` failed: the adapter did not receive the gated classes |
| `cli-get` | `api.rs:2553` | a refused read wrote the error body to the output file |
| `cli-mint` | `api.rs:6078` | assertion `left == right` failed: {"error":"invalid_body"} |
| `clock-fail-branch` | `api.rs:5778` | assertion `left == right` failed: dead branch: {"created_at":1796856146107,"id":"sb-73493c |
| `clock-fail-gate` | `api.rs:5703` | assertion `left == right` failed: dead create: {"created_at":1796856154962,"id":"sb-38d4a8 |
| `clock-fail-snapshot` | `api.rs:5751` | assertion `left == right` failed: dead snapshot: {"created_at":1796856164770,"id":"snap-1b |
| `clock-fail-sweep` | `api.rs:5713` | the sweep ran on a dead clock |
| `commit-failure-cleanup` | `api.rs:3944` | assertion `left == right` failed |
| `compensating-destroy-branch` | `api.rs:4025` | the booted branch was left behind |
| `compensating-destroy-create` | `api.rs:3986` | the booted guest was left behind |
| `cross-tenant-approval-revoke` | `api.rs:5644` | assertion `left == right` failed |
| `cross-tenant-revoke` | `api.rs:795` | assertion `left == right` failed |
| `destroy-order` | `api.rs:1391` | assertion `left == right` failed |
| `exec-cap-clamp` | `api.rs:4223` | the adapter was given an unclamped cap: 999999 |
| `exec-claim` | `api.rs:3262` | assertion `left == right` failed: {"exit_code":0,"stderr":"","stdout":"fake: true\n","trun |
| `expiry-kind` | `api.rs:5856` | assertion `left == right` failed: the sweep selected a persistent sandbox |
| `failed-stop-restore` | `api.rs:2961` | assertion `left == right` failed: a failed stop left the row in an unreachable state |
| `failed-sweep-destroy` | `api.rs:3717` | assertion failed: fake.calls().iter().any(|c| c == "destroy:sb-leak") |
| `failed-sweep-failure` | `api.rs:5264` | assertion `left == right` failed |
| `failed-sweep-notfound` | `api.rs:5296` | assertion `left == right` failed |
| `fake-guest-stopped` | `adapter.rs:560` | assertion failed: matches!(a.exec(&exec(crate::EXEC_CAP)), |
| `fence-destroy` | `api.rs:2675` | a guest whose fence failed is still running |
| `gate-lock` | `api.rs:5149` | assertion `left == right` failed: a 1/1 approval was spent twice: Ok(New) Ok(New) |
| `gate-tenant` | `api.rs:4970` | assertion `left == right` failed: the gate read another tenant's approval row |
| `idem-principal` | `api.rs:1210` | assertion `left == right` failed: {"created_at":1796856465850,"id":"sb-f47c1938ea25a44e"," |
| `idem-second-target` | `api.rs:1142` | assertion `left == right` failed: {"created_at":1796856474303,"id":"snap-8cb5a3646993b7a8" |
| `instance-lock` | `api.rs:5888` | a second control plane started on one catalog |
| `invalid-ttl` | `api.rs:5170` | assertion `left == right` failed: k-t0: {"created_at":1796856503529,"id":"sb-9e8ad29662fa9 |
| `key-release` | `api.rs:3121` | assertion `left == right` failed: a failed create past the deadline kept its key |
| `lease-class` | `api.rs:5965` | assertion `left == right` failed: the lease does not carry the gated class |
| `lease-guard-exec` | `api.rs:4454` | assertion `left == right` failed: {"exit_code":0,"stderr":"","stdout":"fake: true\n","trun |
| `lease-guard-get` | `api.rs:4480` | assertion `left == right` failed: {"error":"not_found"} |
| `lease-guard-put` | `api.rs:4467` | assertion `left == right` failed: {"bytes":0,"path":"/w/a"} |
| `lease-guard-snapshot` | `api.rs:4484` | assertion `left == right` failed: {"created_at":1796856682114,"id":"snap-0b13e4c1df593d49" |
| `lease-guard-start` | `api.rs:4482` | assertion `left == right` failed: {"id":"sb-9cd49165c7ad9fe8","status":"running"} |
| `lease-release-create` | `api.rs:5330` | a failed create kept an active lease on a sandbox that never booted |
| `lease-release-destroy` | `api.rs:5367` | assertion `left == right` failed: a destroyed sandbox kept an active lease |
| `mint-limits` | `api.rs:5207` | assertion `left == right` failed: {"error":"internal"} |
| `mint-ttl-bound` | `api.rs:5207` | assertion `left == right` failed: {"created_at":1796856861833,"expires_at":4102444800000," |
| `multi-byte` | `adapter.rs:340` | assertion failed: self.is_char_boundary(new_len) |
| `reconcile-create-key` | `api.rs:1471` | assertion `left == right` failed: the key of a create reconciled to `failed` is still spen |
| `reconcile-lease-release` | `api.rs:3703` | the dead create kept an active lease |
| `reconcile-startup` | `api.rs:1450` | assertion `left == right` failed |
| `reconcile-stop` | `api.rs:5938` | the reconciled row's guest was left booted: Elapsed(()) |
| `revoked-lease-guard` | `api.rs:4617` | assertion `left == right` failed: {"exit_code":0,"stderr":"","stdout":"fake: true\n","trun |
| `schema-gated` | `api.rs:6047` | a version-2 catalog without the approval gate was accepted |
| `schema-v1` | `api.rs:6012` | the refusal is not the version refusal: catalog version 1 does not have this build's colum |
| `serve-expiry-sweep` | `api.rs:3764` | serve did not sweep before answering: Elapsed(()) |
| `serve-failed-sweep` | `api.rs:3764` | serve did not sweep before answering: Elapsed(()) |
| `serve-reconcile-beside` | `api.rs:5408` | serve started over a catalog it could not reconcile: Err(Elapsed(())) |
| `serve-startup-sweep` | `api.rs:5816` | serve started on a dead clock: Err(Elapsed(())) |
| `serve-sweep-beside` | `api.rs:5523` | the unknown route was answered while the startup sweep was still blocked |
| `snapshot-claim` | `api.rs:3206` | assertion `left == right` failed: {"created_at":1796857038065,"id":"snap-29cd0ee77ce3ba10" |
| `snapshot-cleanup` | `api.rs:1319` | assertion `left == right` failed |
| `snapshot-code` | `api.rs:1316` | assertion `left == right` failed |
| `snapshot-order` | `api.rs:2769` | assertion `left == right` failed: {"error":"snapshot_failed_sandbox_stopped"} |
| `snapshot-ready-stop` | `api.rs:2804` | assertion `left == right` failed: {"error":"snapshot_failed_sandbox_stopped"} |
| `snapshot-restart` | `api.rs:2847` | assertion `left == right` failed: {"created_at":1796857081695,"id":"snap-5244c569a9655524" |
| `snapshot-spawn` | `api.rs:4099` | assertion `left == right` failed: {"error":"snapshot_incomplete"} |
| `snapshot-status-guard` | `api.rs:3873` | assertion `left == right` failed |
| `snapshot-stopped-restop` | `api.rs:3907` | assertion `left == right` failed: a stopped row was stopped again: ["create:sb-33acdd14fb8 |
| `start-claim` | `api.rs:3305` | assertion `left == right` failed: {"id":"sb-5cc5b2ff9c1ce85d","status":"running"} |
| `start-ready` | `api.rs:3036` | the start route started a guest that was already booted: ["create:sb-c0ad1924e455f65f", "s |
| `start-spawn` | `api.rs:4846` | assertion `left == right` failed: the claim outlived the request future |
| `start-undo` | `api.rs:3800` | assertion `left == right` failed |
| `sweep-loop` | `api.rs:4668` | the periodic pass never destroyed the expired guest: Elapsed(()) |
| `sweep-revoke` | `api.rs:3657` | the lease was not revoked before the destroy |
| `tenant-paths-lease` | `api.rs:4243` | assertion failed: db.leases("t2", 10, None).await.unwrap().is_empty() |
| `tenant-paths-sandbox` | `api.rs:4241` | assertion failed: db.sandbox("t2", &sandbox).await.unwrap().is_none() |
| `tenant-paths-snapshot` | `api.rs:4242` | assertion failed: db.snapshot("t2", &id(&snap)).await.unwrap().is_none() |
| `token-cursor` | `api.rs:1799` | assertion `left == right` failed: the token cursor did not advance |
| `widen-narrow` | `api.rs:5071` | assertion `left == right` failed |
| `widen-tenant` | `api.rs:5033` | assertion `left == right` failed: {"error":"internal"} |
| `wrong-secret` | `api.rs:517` | assertion `left == right` failed: known id 0000000000000001 |

Five of these show a status the guard's removal reaches *through* a second, structural guard,
which is still the guard's own effect: `mint-limits` and `widen-tenant` answer 500 because the
schema's new `check (> 0)` and `widened_by` key refuse the row the route let through (the check
still fails on the 400/404 it expects); `schema-v1` fails on the message because the version
guard is what names the refusal; `approval-revoke-write` fails on the 403 it expects with the
create that should have been refused. `sweep-loop`, `serve-expiry-sweep`,
`serve-failed-sweep` and `reconcile-stop` fail in the check's own wait for the guard's effect,
which is the only way an absent action shows.

## A6 fix round 1 (review 1's N6, N7 and the m7 wording)

`gate-15.log` is the receipt for this head: `cargo fmt --check`, clippy `-D warnings`, **26 unit
+ 103 integration** checks, the Linux cross-build, `exit=0`, and its `shasum - a 256` block
equals the committed bytes.

Four things changed in `src/http.rs` and one in `tests/api.rs`:

- **A failed accept no longer ends the control plane** (N6). `serve_loop` keeps the rule
  `axum::serve` had: connection-level errors are the client's and the loop continues at once,
  transient errors (`EMFILE`, `ENFILE`, …) are logged and retried after a second, and only a
  listener whose descriptor is gone (`EBADF`) returns. The seam is a private `Accept` trait, so
  `http::tests::an_accept_error_does_not_stop_the_listener` fault-injects one `EMFILE` and then
  serves a real request, and an `EBADF` listener ends the loop.
- **`serve_with` takes the two listener limits as arguments** and `serve` passes
  `HEADER_READ_TIMEOUT` and `MAX_CONNECTIONS` (N7). The unit checks still drive `serve_http`
  with small values; the new integration check `the_shipped_listener_uses_the_m7_limits` goes
  through `serve` itself, holds every permit, refuses the next connection and sees a silent
  socket closed after the shipped ten seconds — so a `serve` that passed an hour and no cap
  fails it.
- That check is the slowest in the suite (~11 s: it waits out the shipped ten-second header
  deadline). That is the price of witnessing the shipped value instead of a parameter.

The red receipts for these guards (`accept-error-fatal`, `serve-cap-unbounded`,
`serve-timeout-unbounded`, and the earlier `header-timeout`/`connection-cap`) are recorded by the
tools crate's driver, because that round mutates both crates and owns the table:
`crates/castellan-tools/receipts/`. The driver runs this crate's gate with
`CASTELLAN_GATE_DIR` pointed at a per-run directory, so it never syncs over
`~/castellan-work/api`.

## A6 fix round 2 (review 2's R2-3)

`gate-16.log` is the receipt for this head: `cargo fmt --check`, clippy `-D warnings`, **26 unit
+ 103 integration** checks, the Linux cross-build, `exit=0`, and its `shasum - a 256` block
equals the committed bytes.

`http::tests::an_accept_error_does_not_stop_the_listener` gained two halves and one fix:

- **The back-off is counted.** A listener whose accepts always fail with `EMFILE` counts its
  attempts; the check requires at most two in 500 ms, so a loop that retried without sleeping
  (16 572 tries in the red receipt) fails it.
- **The `EBADF` branch has its own red.** `accept-ebadf-retried` deletes the branch: the `Gone`
  half then times out instead of ending the loop with the error.
- **`serve-cap-unbounded` passes `MAX_CONNECTIONS * 100`, not `usize::MAX`.** The old value
  panicked inside `Semaphore::new`, so the check failed on a dead listener ("connection refused")
  rather than on the cap; the red receipt now fails at the cap assertion ("a connection past
  MAX_CONNECTIONS was served").
- The `Flooded` stub yields (`yield_now`) between attempts: an `accept` always ready is the
  loop's own await point, and without it a spinning loop starves a current-thread test runtime
  instead of being observed and aborted.
