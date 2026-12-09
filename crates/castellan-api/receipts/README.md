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
| `gate-6.log` | green, review round 2 (committed tree): fmt --check, clippy, 18 unit + 46 integration checks, linux cross-build |
| `red-*.log` | one per security guard: the guard removed from the synced tree, the one check that proves it run against that tree, failing |

`gate-6.log` is the receipt for the review-round-2 head: its `shasum - a 256` lines match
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
