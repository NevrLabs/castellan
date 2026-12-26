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
