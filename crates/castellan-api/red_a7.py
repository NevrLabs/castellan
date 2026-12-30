"""Run on a disposable checkout after a green API gate, never on the editing host."""
import os
from pathlib import Path
import subprocess

from red import CASES

recovery = "a7_park_and_resume_failures_and_crash_recovery"
proofs = {
    "a7-late-rollback": ("a7_committed_results_survive_late_rollback", "destroyed committed guest"),
    "a7-lost-park": ("a7_committed_results_survive_late_rollback", "lost park key"),
    "a7-stale-park": ("a7_persistent_park_resume_byte_identical_rechecks_concurrent_without_consuming_lifetime", "old park replayed"),
    "a7-stale-resume": ("a7_persistent_park_resume_byte_identical_rechecks_concurrent_without_consuming_lifetime", "stale resume"),
    "a7-generation": ("a7_persistent_park_resume_byte_identical_rechecks_concurrent_without_consuming_lifetime", "wrong park"),
    "a7-persistent-branch": ("a7_resume_checks_lease_at_publication", "persistent branch"),
    "a7-saturated-grant": ("a7_saturation_cannot_attach_a_replacement", "grant moved on 503"),
    "a7-saturated-snapshot": ("a7_resume_concurrency_saturation_and_sweep_exclusion", "snapshot advanced status"),
    "a7-delete-lock": ("a7_park_excludes_resume_until_destroy_returns", "DELETE bypassed lock"),
    "a7-replay-snapshot": ("a7_completed_replays_while_exec_holds_the_isolate", "snapshot replay blocked"),
    "a7-replay-resume": ("a7_completed_replays_while_exec_holds_the_isolate", "resume replay blocked"),
    "a7-replay-park": ("a7_park_excludes_resume_until_destroy_returns", "park replay blocked"),
    "a7-foreign": ("a7_resume_concurrency_saturation_and_sweep_exclusion", "foreign lock disclosed"),
    "a7-consistency": ("a7_park_refuses_crash_consistency", "weak capture"),
    "a7-expired": ("a7_resume_checks_lease_at_publication", "expired resume"),
    "a7-grant": ("a7_park_and_resume_failures_and_crash_recovery", "grant refunded"),
    "a7-n1-park-cleanup": ("a7_park_excludes_resume_until_destroy_returns", "park must block resume"),
    "a7-n2-tenant-mismatch": ("inventory_sweep_destroys_orphan_guests_behind_destroyed_rows",
                              "wrong owner is not a destroy"),
    "a7-n2-late-destroy": ("a7_sweep_timeout_keeps_lock_until_destroy_exits",
                           "late destroy must retain the isolate lock"),
    "a7-n2-not-found": ("a7_inventory_disappearance_is_not_a_confirmed_destroy",
                        "NotFound is not a confirmed destroy"),
    "a7-b1-reconcile-resume": (recovery, "interrupted resume must recover to parked"),
    "a7-m2-rollback-status": (recovery, "failed stop must preserve running"),
    "a7-m3-sweep-lock": ("a7_resume_concurrency_saturation_and_sweep_exclusion",
                         "sweep must skip an isolate held by AdapterGate"),
    "a7-m8-approval-still-active": (
        "a7_persistent_park_resume_byte_identical_rechecks_concurrent_without_consuming_lifetime",
        "active approval override must be refused"),
    "lease-release-destroy": ("a7_delete_closes_the_row_and_its_lease_together", "row closed without its lease"),
    "a7-foreign-hold": ("a7_foreign_request_never_holds_the_isolate", "foreign request held the isolate"),
    "a7-start-claim": ("a7_saturation_refuses_park_and_start_before_any_write", "start claimed first"),
    "a7-saturated-park": ("a7_saturation_refuses_park_and_start_before_any_write", "park ignored saturation"),
    "a7-disabled-park": ("a7_disabled_service_refuses_park_and_resume", "disabled park"),
    "a7-disabled-resume": ("a7_disabled_service_refuses_park_and_resume", "disabled resume"),
    "a7-pending-park": ("a7_pending_park_and_resume_are_not_replays", "pending park replayed"),
    "a7-pending-resume": ("a7_pending_park_and_resume_are_not_replays", "pending resume replayed"),
    "a7-lost-snapshot": ("a7_committed_snapshot_keeps_its_key_after_a_lost_reply", "lost snapshot key"),
    "a7-live-create": ("a7_failed_publish_spares_a_live_guest", "destroyed live create"),
    "a7-live-branch": ("a7_failed_publish_spares_a_live_guest", "destroyed live branch"),
    "a7-closed-attempt": ("a7_expiry_during_create_leaves_no_guest", "guest outlived its closed row"),
    "a7-unsettled-attempt": ("a7_unsettled_create_keeps_its_guest_until_expiry", "destroyed an unsettled guest"),
    "a7-delete-replay": ("inventory_sweep_destroys_orphan_guests_behind_destroyed_rows", "destroyed replay blocked"),
    "a7-expiry-parks": ("a7_expiry_parks_a_persistent_guest", "expiry did not park"),
    "a7-expiry-successor": ("a7_expiry_spares_a_resumed_successor", "parked a successor lease"),
    "a7-expiry-lock": ("a7_expiry_respects_the_isolate_lock_and_the_switch", "expiry ignored the isolate lock"),
    "a7-expiry-retry": ("a7_expiry_respects_the_isolate_lock_and_the_switch", "expiry gave up on a brief hold"),
    "a7-expiry-disabled": ("a7_expiry_respects_the_isolate_lock_and_the_switch", "disabled service parked"),
    "a7-expiry-late": ("a7_expiry_timeout_keeps_the_lock_until_the_park_ends", "late park lost its lock"),
    "a7-expiry-creating": ("a7_expiry_settles_a_persistent_row_left_creating", "stuck create not settled"),
    "a7-expiry-resumed": ("a7_expiry_settles_a_persistent_row_left_creating", "expired resume lost its park"),
    "a7-cut-create": ("a7_cut_connection_at_create_commit", "destroyed a committed create"),
    "a7-cut-park": ("a7_cut_connection_at_park_commit", "lost the only copy"),
    "a7-cut-resume": ("a7_cut_connection_at_resume_commit", "destroyed a committed resume"),
}

here = Path(__file__).resolve().parent
if Path(os.environ["CASTELLAN_GATE_DIR"]).resolve() != here or Path.cwd() != here:
    raise SystemExit("wrong gate directory")
for case, (test, reason) in proofs.items():
    print(f"== {case}", flush=True)
    (file, old, new), = CASES[case]
    path = Path(file)
    original = path.read_text()
    if original.count(old) != 1:
        raise SystemExit(f"{case}: mutation target moved")
    try:
        path.write_text(original.replace(old, new))
        run = subprocess.run(["bash", "gate.sh", "tests", test], text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        print(run.stdout, flush=True)
        lines = run.stdout.splitlines()
        if (run.returncode != 101 or f"test {test} ... FAILED" not in lines
                or not any(line == reason or line.startswith(f"assertion `left == right` failed: {reason}")
                           for line in lines)):
            raise SystemExit(f"{case}: missing expected assertion failure")
        print(f"RED {case}: {reason}", flush=True)
    finally:
        path.write_text(original)
