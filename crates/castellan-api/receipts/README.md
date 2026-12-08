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

`gate-2.log` is the receipt for the pushed commit. The `shasum -a 256` lines at the top of
each run pin the inputs it measured.
