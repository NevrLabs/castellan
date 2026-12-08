# Delta re-check (round 4): Castellan concept r0.6.3

| Field | Value |
|---|---|
| Reviewed | `ec0c8d2cafb8da844801ad05b2f663f61414694d` (`git rev-parse HEAD` confirmed before reading), branch `castellan/concept-r06` |
| Scope | Round-3 report; `docs/concept.md` §3, §5.5, §5.7, §8 (A0-A8 + dependencies), §9, §12; ADR 0007; `docs/plan/port-inventory.md` §12 (count table, rows); README and MAP.md top note (version bump only) |
| Method | Read-only. `git status` on the in-scope files (concept, ADR 0007, README, MAP, port-inventory, the round-3 report): **clean**. Citations resolved with `git show HEAD:<path>`. `git diff --quiet 0a7ae0a HEAD -- docs/spikes` = no spike change, so the round-3 log lines still hold. Both Mermaid blocks of `concept.md` (HEAD copy) parsed with `mermaid.parse` v12.2.0 (jsdom): **OK, OK**. All relative links in concept, ADR 0007, README resolve to tracked files; the `#8-…` and `#12-…` anchors resolve (concept:317, inventory:537). §12 counts recomputed from the rows by script. |
| Out of scope | `crates/`, `docs/design/`, ADRs 0002-0006, the seven modified spike files, MAP.md body links to untracked handbacks (pre-existing) |

## Dispositions

| ID | State | Evidence |
|---|---|---|
| **B2** | **CLOSED** | Every digest and size in A0 ([concept.md:325](/home/rpw/projects/castellan/docs/concept.md)) was compared by script to HEAD: squashfs `3b142d0a…6578d`, 98,885,632 B = `p2-fc-host.log:8`; `vmlinux-6.1.188` `c7f899cb…a40`, 45,188,080 B = `p2-fc-host.log:7`; both are full 64-hex. `p2-fc.log:2` carries the same kernel digest. The derived `rootfs a31ea610…` (p2-fc.log:2) is no longer the pin, and `a31ea610` no longer appears in concept, ADR, README or MAP (grep). A0 derives the ext4 (sshd and `authorized_keys` out, agent in) and records its digest; A1 and A2 take that image ([concept.md:326-327](/home/rpw/projects/castellan/docs/concept.md)). The squashfs is fetchable: the full URL is in the cited log lines (`p2_fc_host.py:16,21-23`), so the pin is reproducible in principle. Remaining gaps are minors m1, m3 (below), not a pin defect. |
| **N16** | **CLOSED** | Round-3 correction taken in its second form: interim file catalog (spike shape) for A2/A3, replaced and migrated in A4a, and A3 added to A5 ([concept.md:329,336](/home/rpw/projects/castellan/docs/concept.md)). Edge check below finds no slice that needs an artefact created by a **later** slice. Two edges are still implicit and one artefact has no owner: m1, m2. |
| **N9** | **CLOSED** | Recomputed from the rows ([inventory:545,548-549](/home/rpw/projects/castellan/docs/plan/port-inventory.md)): keep = fence_live (1) + reboot_leak/conn (2) + fence-check/matrix (2) + egress proxy (1) = **4 rows, 6 files**; retire = template-build = **1 row, 1 file**; total **5 rows / 7 files**. Source 1+1+2+3 = 7, checks 3+3+3+7 = 16 (rows by C/S id: S4; S2; S5,S7; S1,S3,S6; C8,13,14; C4,9,15; C7,12,16; C1,2,3,5,6,10,11) all reconcile. |

### N16 dependency edges (concept.md:336, checked against each slice's Outcome and Proof)

| Edge | Needed for | Result |
|---|---|---|
| A1 → A0 | A0's derived ext4 and kernel | ok |
| A2 → A0, store crate, interim catalog | derived image; tenant repo; image name and pin rows (§5.5:224,234) | ok; interim catalog has no owner (m1) |
| A3 → A2, interim catalog | image to branch from; `staged → repo-committed → catalog-committed` and orphan reconcile (§5.5:225,228) | ok |
| A4a replaces interim, proves migration | migration proof needs the interim format | ok, but A4a → A2/A3 is implicit (m1) |
| A4b live → A4a, A1 | leases, jailed microVM | ok; **A4b → A2 missing** (m2) |
| A5 → A1, A3, A4b | NIC on a branch (A3), lease verdict (A4b), jailer (A1) | ok, round-3 gap closed |
| A6 → A4a, A4b | tool surface over stable API | ok (A2 image reached only through A4b's live half, see m2) |
| A7 → A3, A4b | park/resume, resume count re-check (now proved in A7:333) | ok |
| A8 → A4a, A5 | admission, isolation | ok |
| Cycles / forward needs | none found | |

## Regression findings (introduced by the r0.6.3 edits)

No blocker, no major.

- **m1 — MINOR — VERIFIED. The interim file catalog is needed by A2/A3 and replaced by A4a, but no slice builds it, and §5.5 still says "Postgres is the source of truth".** The only implementation is the spike's `catalog.json` in `p2_tart.py:98-110` (Python harness); A2's Outcome ([concept.md:327](/home/rpw/projects/castellan/docs/concept.md)) does not list it. A4a's migration proof needs a fixture in the interim format, defined only by A2/A3. Correction: A2's Outcome gets "builds the interim file catalog (image name + pin; job record; reconcile)"; dependencies add "A4a needs A2/A3 (migration fixture)"; one sentence in §5.5:224 "Postgres from A4a; A2/A3 run on an interim file catalog".
- **m2 — MINOR — VERIFIED. A4b → A2 is missing.** A4b's new proof "publishing an image without a human approval is refused" ([concept.md:330](/home/rpw/projects/castellan/docs/concept.md)) and its live "restart mid-create reconciles" both need A2's publish path and a published image. A4b's listed dependencies (A4a, A1) do not reach A2 (A6 inherits the gap). Correction: "A4b needs A2".
- **m3 — MINOR — VERIFIED. A0's claims about the derived image are not in its proof.** The proof ([concept.md:325](/home/rpw/projects/castellan/docs/concept.md)) checks the squashfs digest only. Nothing fails if sshd or `authorized_keys` survive in the ext4, the kernel digest is never checked before boot, and A1 does not re-check the derived digest. Correction: add to A0's proof "the derived ext4 contains no sshd binary or unit and no `authorized_keys` (listed from the image), the kernel sha256 equals the pin, the derived sha256 is recorded"; add to A1's proof "the image's sha256 equals A0's record". Also say A2 reuses A0's derivation (its image content digest equals the A0 record) rather than re-deriving.
- **m4 — MINOR — VERIFIED. The NIC-less attestation has no negative control** ([concept.md:326,344](/home/rpw/projects/castellan/docs/concept.md)). Concept §10 F2 is the lesson against a check that has never been seen to fail. Correction: A1's proof adds "the same attestation run against a microVM started with one tap returns FAIL", so the three probes (tun fd, `ip link`, vsock peer) are shown able to fail.
- **m5 — MINOR — SUSPECTED. "Derived image digest" is a record, not a rebuild target.** `mke2fs -d` writes a random UUID/hash seed and current timestamps, so a rebuild from the same pinned inputs gives a different sha256; and `unsquashfs` keeps root ownership only when run as root. Correction: state the digest is recorded per build (not recomputed), or fix `-U`, `-E hash_seed=` and `E2FSPROGS_FAKE_TIME`; state that assembly runs as root on the scratch host. Optional: put the CI URL (`…/firecracker-ci/20261118-6d7cfa9c6b53-0/x86_64/`) in A0 rather than only in the cited log.

### Observation (pre-existing, not a regression, not gating)

- port-inventory:543 header says "§3.3: 5 rows, 7 files", but inventory §3.3 (:161-) has **6 table rows** (fence-check.py and fence-matrix.proxmox.json are separate rows there); §12 merges them into 5 (:579-583). The 5 rows / 7 files are correct for §12. Reword to "(§3.3: 7 files, shown as 5 rows)". Present in r0.6.2 and round 3.

### Checked, no finding

- §3/§5/§8/§9 agreement: no NIC before A5, link-down deny-all NIC after (§3:129, §8:321, §9:349); fence result from the running process (§8:326, §9:344); `retained-local` 7-day TTL and "not a live root" (§3:129, §5.7:263-264); persistent create refused until A7 (§5.6:253 = A4b proof :330); resume re-check proved in A7 (:333, §7.1:307); `Snapshotting → Stopped: committed, was stopped` present (:114); deferred triggers listed (§5.4:221, §12 tail).
- Mermaid: both blocks parse; the two `Snapshotting --> Stopped` edges have different labels and are valid.
- Counts: §12 review table (21/23 closed, 2 partial; 1 new major, 10 new minor) equals the round-3 report footer; r0.5 totals 1/25/15 unchanged.
- Citations introduced or changed: `p2-fc-host.log:7-8`, `p2-fc.log:2`, `RESULTS FC-L2 as committed at 0a7ae0a` (HEAD RESULTS:154; the modified working-tree RESULTS.md lacks it, hence the commit pin is correct), `p2-fc.log:17-19,37-38`, `F-FC-1..4`: all present at HEAD. README, MAP.md:5 and ADR 0007:3,7 carry r0.6.3 and the Tart wording is aligned with concept:277.

## Verdict

All three round-3 items are closed. The five new items are minors; m1-m3 are slice-entry conditions (before A2 starts, before A0's live boot, before A4b), none is a re-review trigger. Because m3 and m4 are proofs that cannot currently fail, this is APPROVE-WITH-CHANGES rather than APPROVE. No further review round is required; apply m1-m5 as text edits and carry them as slice-entry checks.

VERDICT: APPROVE-WITH-CHANGES — B2 CLOSED, N16 CLOSED, N9 CLOSED; regressions B0/M0/m5

Report: /home/rpw/projects/castellan/docs/reviews/2026-12-09-concept-r06-r4-delta-review.md
