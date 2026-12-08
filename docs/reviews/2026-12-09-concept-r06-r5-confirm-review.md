# Confirm-only delta check (round 5): Castellan concept r0.6.4

| Field | Value |
|---|---|
| Reviewed | `a6c48f9ece6533bcbe394a77dae29dcf82cad83f` (`git rev-parse HEAD` confirmed equal before reading), branch `castellan/concept-r06` |
| Scope | Round-4 report; the changed hunks of `git show HEAD` in `docs/concept.md` (header :5, §5.5 :224, A0/A1 rows :325-326, dependencies :336, §12 rows :409-410), `docs/plan/port-inventory.md:543`, README :7,:13, ADR 0007 :3 (MAP.md version bump read as well) |
| Method | Read-only. `git diff --quiet HEAD` on concept, port-inventory, README, MAP, ADR 0007, and the two cited spike logs: **clean** (`git status` shows nothing for them; the untracked `docs/plan/handback/`, `crates/`, `docs/design/`, ADRs 0002-0006 and the seven modified spike files are out of scope). Citations resolved with `git show HEAD:<path>`. Every relative link in concept, README, ADR 0007 and port-inventory resolves to a tracked file at HEAD (the only misses are in MAP.md's body, links to untracked handbacks: pre-existing, out of scope). Anchors `#8-minimal-slices-…` (concept:317) and `#12-re-disposition-…` (inventory:537) resolve. Hunks of this commit touch concept lines 5, 224, 325, 326, 336, 409-410 only; the two Mermaid blocks (:62-83, :98-123) are byte-unchanged from the round-4 parse, so no new parse risk (no parser re-run). No builds, no live infrastructure. |

## Dispositions

| ID | State | Evidence |
|---|---|---|
| **m1** interim catalog | **CLOSED** | §5.5 ([concept.md:224](/home/rpw/projects/castellan/docs/concept.md)): "Before A4a exists, A2/A3 run on an **interim file catalog** in the spike's shape; A4a replaces it and proves the migration." Dependencies ([:336](/home/rpw/projects/castellan/docs/concept.md)): "A2 needs A0, the store crate and **builds** the interim file catalog; A3 needs A2 and that catalog; A4a replaces … and proves the migration". A4a row ([:329](/home/rpw/projects/castellan/docs/concept.md)) carries the replace-and-migrate proof. Nit, not gating: the ownership sits in the dependencies line, not in A2's Outcome cell (:327, unedited). |
| **m2** A4b → A2 | **CLOSED** | [concept.md:336](/home/rpw/projects/castellan/docs/concept.md): "A4b's live half needs A4a and A1, and its publish-refusal proof needs A2's publish path". The proof it serves is still in A4b ([:330](/home/rpw/projects/castellan/docs/concept.md)); A2's own interim "explicit recorded operator confirmation" ([:327](/home/rpw/projects/castellan/docs/concept.md)) is consistent. A6 reaches A2 through A4b. |
| **m3** A0 proof can fail | **CLOSED** | A0 proof ([:325](/home/rpw/projects/castellan/docs/concept.md)): "Fail-if-absent checks: the squashfs digest and the kernel digest match the pins before assembly; in the derived image `sshd` is absent from `PATH`, `/root/.ssh/authorized_keys` does not exist, and the guest agent's binary runs." A1 ([:326](/home/rpw/projects/castellan/docs/concept.md)): "A1 re-checks the derived image digest before boot." Squashfs/kernel digests and sizes still equal `p2-fc-host.log:7-8` at HEAD; `p2-fc.log:2` carries the kernel digest. |
| **m4** attestation negative control | **CLOSED** | A1 ([:326](/home/rpw/projects/castellan/docs/concept.md)): "an isolate deliberately given a tap, and one given a second vsock peer, are both refused." The three probes of the attestation (tun fd, `ip link`, vsock peer; §9 :344) are each covered by at least one control. |
| **m5** build record, not rebuild target | **CLOSED** | A0 ([:325](/home/rpw/projects/castellan/docs/concept.md)): digest "as the build record (a `mke2fs -d` rebuild is not bit-reproducible, so the rebuild check is that the image boots and passes the assertions, not digest equality)". A1's digest re-check is against the record, not a rebuild, so the two statements agree. |
| **Inventory header** | **CLOSED** | [port-inventory.md:543](/home/rpw/projects/castellan/docs/plan/port-inventory.md): "§3.3 has 6 rows / 7 files; merged here to 5". Recomputed: §3.3 table (:164-171) = fence_live (1 file), reboot_leak+conn (2 files in one row), fence-check, fence-matrix, egress-proxy yaml, template-build = **6 rows, 7 files**. §12 rows (:579-583) = 5 rows (fence-check and matrix merged): keep 4 rows/6 files + retire 1 row/1 file = **5 rows / 7 files**, matching the :550 total. |

## Regression findings

No blocker, no major, no minor.

Checked, no finding:

- **§3/§5/§8/§9 agreement.** §9 :344 attestation text is unchanged and matches A1's; §8 :321 and §9 :349 (no NIC before A5; branch NIC deny-all and link-down after) untouched; §5.5 addition does not contradict "Postgres is the source of truth" (it is scoped to "before A4a"); §5.6/§5.7 not edited; dependency graph has no cycle or forward need (A2 ← A4b adds a backward edge only).
- **Proofs that cannot fail.** A0's new checks each have a failing state (a bad digest, a surviving `sshd`, a present `authorized_keys`, a binary that does not run). A1's attestation now has positive-failure controls. No new proof without a failing case.
- **Links and anchors.** Delta-report link (`reviews/…r4-delta-review.md`) and `ec0c8d2` resolve; README :7/:13, ADR 0007 :3 and MAP :5 carry r0.6.4; the only remaining `r0.6.3` strings in the concept are the history rows (:409, header :5).
- **Counts.** §12 row for r0.6.3 (B2, N16, N9 CLOSED; 5 new minor) equals the round-4 report footer; port-inventory §12 table totals (7 / 16 / 5 rows, 7 files) reconcile with the rows.
- **Citations changed in this revision.** `p2-fc-host.log:7-8`, `p2-fc.log:2`: present at HEAD with matching values. The new `[Delta report]` link target is tracked.

### Observations (non-gating, carry as slice-entry checks)

- A0's `sshd` check is "absent from `PATH`"; a unit file or a binary off `PATH` would pass it, and only `/root/.ssh/authorized_keys` is asserted. State the PATH the check uses (the root login PATH) when A0's checks are written; listing the image for `sshd`/`ssh.service` and `*/authorized_keys` is the stricter form.
- The negative control gives an isolate a tap before A5. §8 :321 says "every isolate has no NIC at all". Treat the control as a test fixture: unleased, link-down, unbridged, destroyed afterwards. One clause at A1's entry is enough.
- A1 re-checks "the derived image digest" without saying where the record lives; name the A0 output file when A1 starts.
- Round 4's root-ownership remark (`unsquashfs` run as root for `mke2fs -d`) is not in A0's text; a mis-owned image would fail A0's boot assertions visibly, so it needs no gate.

## Verdict

All five round-4 minors and the inventory count header are closed by text present at `a6c48f9`. No regression found. r0.6.4 is shipped by review and no further round is required.

VERDICT: APPROVE — m1-m5 5/5 closed; regressions B0/M0/m0

Report: /home/rpw/projects/castellan/docs/reviews/2026-12-09-concept-r06-r5-confirm-review.md
