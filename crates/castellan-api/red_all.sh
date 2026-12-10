#!/bin/bash
# Record one red receipt per case in red.py, from a pristine copy, at the pinned tree.
#
# On the MacBook:
#   rsync -a --delete --exclude target --exclude receipts ./ macbook:castellan-work/api-pristine/
#   ssh macbook 'bash -s' < red_all.sh
# then pull ~/castellan-work/red-out/red-*.log back into receipts/.
#
# Per case: restore the pristine sources, touch every input (a restored file keeps the OLDER
# mtime, so the build would reuse the mutated artifact), revert exactly one guard, run the one
# check through gate.sh, and keep the log only if that check failed. A log whose check passed, or
# whose tree did not compile, is reported and is not evidence.
set -u
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
# A per-run directory, not the shared `~/castellan-work/api`: this driver syncs a mutated tree
# for every case, and the shared directory belongs to whichever lane is running its gate.
OUT=$HOME/castellan-work/red-out
W=$OUT/api-run
export CASTELLAN_GATE_DIR=$W
P=$HOME/castellan-work/api-pristine
mkdir -p "$OUT" "$W"

# case|check filter
CASES=$(cat <<'EOF'
adapter-status-code|an_unfenced_guest_that_cannot_be_destroyed_is_reported_as_still_running
agent-list|an_agent_lists_only_its_own_token
agent-revoke|an_agent_cannot_revoke_a_human_token_but_a_human_can
approval-class|a_create_without_a_usable_approval_is_refused
approval-concurrent|an_approval_counts_lifetime_and_concurrent_separately
approval-counts|a_concurrent_create_race_consumes_exactly_one_approval
approval-expired|a_create_without_a_usable_approval_is_refused
approval-image|a_create_without_a_usable_approval_is_refused
approval-lifetime|an_approval_counts_lifetime_and_concurrent_separately
approval-not-human|a_create_without_a_usable_approval_is_refused
approval-revoke-write|a_revoked_approval_is_refused_at_use
approval-revoked|a_revoked_approval_is_refused_at_use
approval-ttl|ttl_is_bounded_by_the_approval_and_unknown_fields_are_refused
argv-length|the_exec_cap_and_argument_length_are_observed
bind-loopback|http::tests::bind_refuses_a_non_loopback_address
branch-class|the_approved_class_is_stored_and_handed_to_the_adapter
branch-fence-code|an_unfenced_branch_that_cannot_be_destroyed_is_reported
branch-gate|a_branch_consumes_an_approval_and_takes_a_lease
branch-lease|a_branch_consumes_an_approval_and_takes_a_lease
branch-spawn|a_snapshot_and_a_branch_past_the_deadline_finish_and_replay
class-to-adapter|the_approved_class_is_stored_and_handed_to_the_adapter
cli-get|a_refused_cli_get_exits_non_zero_and_writes_nothing
cli-mint|the_cli_answers_the_approval_contract
clock-fail-branch|a_dead_clock_refuses_instead_of_never_expiring
clock-fail-gate|a_dead_clock_refuses_instead_of_never_expiring
clock-fail-snapshot|a_dead_clock_refuses_instead_of_never_expiring
clock-fail-sweep|a_dead_clock_refuses_instead_of_never_expiring
commit-failure-cleanup|a_commit_failure_leaves_the_sandbox_stopped_and_publishes_nothing
compensating-destroy-branch|a_guest_the_catalog_refuses_is_destroyed
compensating-destroy-create|a_guest_the_catalog_refuses_is_destroyed
cross-tenant-approval-revoke|a_revoked_approval_is_refused_at_use
cross-tenant-revoke|a_cross_tenant_revoke_is_not_found
destroy-order|a_failed_destroy_leaves_a_retryable_row
exec-cap-clamp|the_exec_cap_and_argument_length_are_observed
exec-claim|a_first_exec_that_loses_the_claim_does_not_exec
expiry-kind|a_persistent_lease_is_not_swept
failed-stop-restore|a_failed_stop_leaves_the_booted_guest_and_the_row_alone
failed-sweep-destroy|restart_mid_create_reconciles_without_leaking_a_guest
failed-sweep-failure|the_failed_row_sweep_retries_a_failure_and_closes_a_clean_row
failed-sweep-notfound|the_failed_row_sweep_retries_a_failure_and_closes_a_clean_row
fake-guest-stopped|adapter::tests::a_stopped_guest_refuses_exec_put_and_get
fence-destroy|a_failed_fence_destroys_the_guest_and_leaves_a_retryable_row
gate-lock|two_reservations_cannot_double_spend_an_approval
gate-tenant|a_cross_tenant_approval_is_invisible_and_ungated_rows_cannot_be_stored
idem-principal|the_same_key_from_another_principal_creates_its_own_resource
idem-second-target|a_reused_key_on_a_second_target_is_a_conflict
instance-lock|a_second_control_plane_refuses_the_catalog
invalid-ttl|invalid_ttls_and_approval_limits_are_named
key-release|a_create_past_the_deadline_finishes_in_its_spawned_task
lease-class|the_approved_class_is_stored_and_handed_to_the_adapter
lease-guard-exec|an_expired_lease_withdraws_access_without_a_sweep
lease-guard-get|an_expired_lease_withdraws_access_without_a_sweep
lease-guard-put|an_expired_lease_withdraws_access_without_a_sweep
lease-guard-snapshot|an_expired_lease_withdraws_access_without_a_sweep
lease-guard-start|an_expired_lease_withdraws_access_without_a_sweep
lease-release-create|a_failed_create_and_a_destroy_release_the_lease
lease-release-destroy|a_failed_create_and_a_destroy_release_the_lease
mint-limits|invalid_ttls_and_approval_limits_are_named
mint-ttl-bound|invalid_ttls_and_approval_limits_are_named
multi-byte|a_multi_byte_argv_with_a_small_cap_does_not_break_the_adapter
reconcile-create-key|startup_reconciles_interrupted_work
reconcile-lease-release|restart_mid_create_reconciles_without_leaking_a_guest
reconcile-startup|startup_reconciles_interrupted_work
reconcile-stop|a_reconciled_row_has_its_guest_stopped
revoked-lease-guard|a_revoked_lease_is_refused_before_it_expires
schema-gated|a_version_one_catalog_is_refused_and_left_alone
schema-v1|a_version_one_catalog_is_refused_and_left_alone
serve-expiry-sweep|serve_sweeps_expiries_and_failed_rows_before_it_answers
serve-failed-sweep|serve_sweeps_expiries_and_failed_rows_before_it_answers
serve-reconcile-beside|a_failed_reconcile_refuses_to_serve
serve-startup-sweep|serve_refuses_a_dead_clock
serve-sweep-beside|the_listener_accepts_nothing_until_the_startup_sweep_finishes
snapshot-claim|a_snapshot_that_loses_the_claim_captures_nothing
snapshot-cleanup|a_failed_snapshot_publishes_nothing_and_restores_the_status
snapshot-code|a_failed_snapshot_publishes_nothing_and_restores_the_status
snapshot-order|a_snapshot_stops_captures_and_starts_in_that_order
snapshot-ready-stop|a_snapshot_of_a_ready_sandbox_stops_the_booted_guest_first
snapshot-restart|a_failed_restart_leaves_the_row_stopped
snapshot-spawn|a_snapshot_and_a_branch_past_the_deadline_finish_and_replay
snapshot-status-guard|a_snapshot_of_a_snapshotting_row_is_refused_and_spends_nothing
snapshot-stopped-restop|a_snapshot_of_a_stopped_row_does_not_stop_it_again
start-claim|a_start_that_loses_the_claim_does_not_call_the_backend
start-ready|a_ready_sandbox_start_moves_the_row_without_starting_a_booted_guest
start-spawn|a_start_past_the_deadline_still_undoes_its_claim
start-undo|a_failed_start_undoes_the_claim_and_a_second_start_reaches_the_backend
sweep-loop|a_lease_that_expires_while_serving_is_revoked_and_destroyed
sweep-revoke|an_expired_lease_revokes_then_destroys
tenant-paths-lease|cross_tenant_lookups_are_tenant_scoped
tenant-paths-sandbox|cross_tenant_lookups_are_tenant_scoped
tenant-paths-snapshot|cross_tenant_lookups_are_tenant_scoped
token-cursor|lists_are_bounded_and_page_by_cursor
widen-narrow|a_widen_is_tenant_scoped_never_narrows_and_records_who
widen-tenant|a_widen_is_tenant_scoped_never_narrows_and_records_who
wrong-secret|a_wrong_secret_for_a_known_token_id_is_refused_without_disclosing_state
EOF
)

bad=0
n=0
while IFS='|' read -r case filter; do
  [ -z "$case" ] && continue
  n=$((n+1))
  rsync -a --delete --exclude target --exclude receipts "$P"/ "$W"/ || { echo "SYNC_FAILED $case"; bad=$((bad+1)); continue; }
  touch "$W"/src/*.rs "$W"/tests/*.rs "$W"/migrations/*.sql "$W"/red.py "$W"/gate.sh
  if ! ( cd "$W" && python3 red.py "$case" >/dev/null ); then
    echo "REVERT_FAILED $case"; bad=$((bad+1)); continue
  fi
  log=$OUT/red-$case.log
  bash "$W/gate.sh" tests "$filter" > "$log" 2>&1
  if grep -q '^exit=0$' "$log"; then
    echo "NOT_RED $case"; bad=$((bad+1))
  elif ! grep -q 'test result: FAILED' "$log"; then
    echo "NO_TEST_RAN $case"; bad=$((bad+1))
  else
    echo "RED $case"
  fi
done <<< "$CASES"
echo "RED_ALL_DONE bad=$bad cases=$n"
