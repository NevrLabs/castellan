# castellan

Docs-first. Read `docs/concept.md` before changing anything. Record decisions as ADRs in `docs/adr/`. Keep spike evidence (script, raw log, results) together under `docs/spikes/<date>-<topic>/`. Measured numbers only: label anything unmeasured.

Use GitHub-hosted Ubuntu for the API, guest and microVM offline PR gates. Other heavy builds/tests run on the MacBook (shared lock `~/.cache/hermes-verification.lock`), never on Terminus. Every design change gets an independent reviewer agent.
