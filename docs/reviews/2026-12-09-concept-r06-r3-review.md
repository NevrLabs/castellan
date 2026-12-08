# Independent re-review (round 3): Castellan concept r0.6.2

| Field | Value |
|---|---|
| Reviewed | `0a7ae0a69c56b624a2e95b567f6a437d6650578a` (`git rev-parse HEAD` confirmed before reading), branch `castellan/concept-r06` |
| Scope | Round-2 report; `docs/concept.md` r0.6.2 (all); ADR 0007; `docs/plan/port-inventory.md` banner, §0, §12 (+§1 item 6, §3.3, §10 item 5 where cited); `README.md`; `docs/plan/MAP.md` top note; spike evidence only where a citation or pin depends on it |
| Method | Read-only. `git status` on the six in-scope files and this report's predecessor: **clean** (only untracked `docs/plan/handback/`, unrelated). Line numbers are working-tree lines of the in-scope files and equal HEAD. Citations were resolved with `git show HEAD:<path>`, not the working tree. Both Mermaid blocks of `concept.md` parsed with `mermaid.parse` (v12.2.0, jsdom): **OK, OK**. Every relative link in `concept.md`, README, ADR 0007 resolves to a tracked file; the two MAP.md:5 targets and both anchors (`#8-minimal-slices-for-agent-sandboxes-on-the-homelab`, `#12-re-disposition-under-concept-r06-isolate-model`) resolve. Counts recomputed from rows. |
| Out of scope | `crates/`, `docs/design/`, `docs/ui/`, ADRs 0002–0006, the seven modified (uncommitted) spike files, MAP.md body links to untracked handbacks (pre-existing r0.5 content) |

## Task A: round-2 dispositions

| ID | Disposition | Evidence / remaining clause |
|---|---|---|
| **B2** | **PARTIAL** | The base and kernel are now named in A0/A1 (concept.md:323-324) and §5.1 makes the kernel a generation member (:189). **Remaining clause: the rootfs digest points at the wrong object, so the pin cannot be checked.** `a31ea610…` in p2-fc.log:2 is `sha(rootfs.ext4)`, the **derived** 2 GiB ext4 the spike built per run from the CI squashfs (`p2_fc_host.py:40-53`, `p2_fc.py:138`). That image carries a per-run `ssh-keygen` key in `/root/.ssh/authorized_keys` (`p2_fc_host.py:41,48-50`), so it is not reproducible. The upstream, fetchable artefact is `ubuntu-24.04.squashfs`, 98,885,632 B, sha256 `3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d` (p2-fc-host.log:8; RESULTS:120). `vmlinux-6.1.188` `c7f899cb…` is correct (p2-fc-host.log:7). A2's \"a corrupted download is refused\" (:325) can only be checked against `3b142d0a…`. Correction: pin the **squashfs `3b142d0a…`** (and the CI URL) as the A0/A1/A2 input, write the full 64-hex digests into A0 or ADR 0007 (an 8-hex prefix is a citation, not a pin), say A0 derives an ext4 that (a) has sshd/authorized_keys removed (\"no SSH-by-default\", :21) and (b) has the guest agent installed, and record that derived image's digest as A0's output; A1 \"same rootfs\" means that derived image. |
| **M1** | **CLOSED** | :169 now reads \"the only candidate whose R1 and R4 case is not already ruled out by shape; gVisor is the open alternative (Q3)\"; ADR:16 and :177 carry \"a judgement, not a measurement\". (That wording is the round-2 suggestion; read strictly, \"only candidate not ruled out\" and \"gVisor is open\" sit uneasily. Optional: \"the candidate with the stronger boundary of the two not ruled out by shape\".) |
| **M5** | **CLOSED** | §5.7:262 has a default and the over-quota behaviour (destroy and alert, never keep beyond the quota). The definition is loose: see N18. |
| **M6** | **CLOSED** | (a) renew capped by the approval's max TTL and expiry (:305). (b) wrong-resource-class in A4b (:328). (c) principal type in A4a (:327), negative proofs in A4a and A4b. (d) \"Resume re-checks the concurrent count\" stated (:305). Where the proof of (d) lives is N19. |
| **M8** | **CLOSED** | Q1 (:384) now says 273 MB is measured once on an arm64 GPT image, not a microVM root, and quotes 109.6 MB. |
| **M11** | **CLOSED** | The first live boot is A0 everywhere: Q10 (:393), §4.2 (:167, :175), ADR:3, A0/A1 Approval cells (:323-324), HOLD bullet (:356), :334 (\"A0's live boot is the first slice that needs a host\"). No remaining \"A1\" gate text (grep). |
| **M12** | **CLOSED** | (a) park is out of A4b; \"persistent create refused until A7\" in the outcome (:328) and §5.6:252. (b) the listed dependencies are present (:334). Still-missing dependencies and the missing refusal proof are new: N16, N19. |
| **m3** | **CLOSED** | No `host key` in concept.md, ADR, README except the review-record sentence (:406). :129 reads \"Guest-agent credentials, machine-id and MAC\". |
| **N1** | **CLOSED** | NIC-less fence attestation defined (:319, :342), recorded as the lease's fence result, and in A1's proof (:324). Evidence quality: N20. |
| **N2** | **CLOSED** | Choice (a) taken: before A5 no NIC; after A5 a NIC on a deny-all tap, link down; identity reset, link up, fence verify, lease (:347, :329 A5 proof). §3:49/:129, §5/§8/§9 agree. |
| **N3** | **CLOSED** | v1 triggers = park + on-demand with stop-restart documented (:220); scheduled/idle deferred until `fs-quiesced`; retention counts parked and on-demand generations (:232). |
| **N4** | **CLOSED** | All five rules are in §9: S3 scoping + maintenance-owner delete (:344), image-publication approval + retained-secrets warning (:345), object-store limits + Q13 (:349, :396), partial-restore temp path (:350), nested host fence (:348). Proofs for them: N22. |
| **N5** | **CLOSED** | A5 proof lists \"a public name that resolves to a private address\" (:329); §9:341. |
| **N6** | **CLOSED** | :340 escalation: kill the jailed process, quarantine the node from new leases, alert. |
| **N7** | **CLOSED** | `Ready` → Stopped / Snapshotting / Destroyed present (:106-108). A neighbouring gap is N21. |
| **N8** | **CLOSED** | Kernel is a generation member (:189), A3 covers it (:326), §5.3 consistent. |
| **N9** | **PARTIAL** | Total is right (**5 rows / 7 files**, port-inventory:543, :549) but the per-disposition file counts are wrong. Rows 579-583: keep = fence_live (1 file) + reboot_leak/conn (2) + fence-check/matrix (2) + egress proxy (1) = **4 rows, 6 files**, not \"5\" (:544); retire = template-build (1) = **1 row, 1 file**, not \"2\" (:547). 6 + 1 = 7 only by compensation. Correction: `4 rows (6 files)` and `1 row (1 file)`. |
| **N10** | **CLOSED** | S5 (inventory:559) and S7 carry `mem_guard`/`pressure_ok` regardless; matches :592 item 7 and concept:375. |
| **N11** | **CLOSED** | Bare `firecracker --config-file` launcher (:323); quiesce hook unit-tested; A1 probes = the A8 checklist (:324, :332). |
| **N12** | **CLOSED** | Verified on the committed tree: `RESULTS FC-L2` (HEAD RESULTS:154), `F-FC-1..4` (:146-149), `p2-fc.log:2,14-20,17-19,37-38` (HEAD), `MAP` HOLD (HEAD MAP:14, :24, :36, :55) all resolve; no `8.5`/`3.3 s`/`p2-fc-66465daa` anywhere in the five files (grep: 0); inventory §12 citations (§1 item 6 :66, §10 item 5 :524, X-1..X-10, P-63 :408) resolve. Storage figures (272,807,570 / 209,770,361 / 104,903,541 / 1.74 s / 1.25 GiB) are in the clean storage RESULTS. Residual in the dirty checkout: N24. |
| **N13** | **CLOSED** | :334: no second node until the fencing path is tested; one node is the v1 deployment. |
| **N14** | **CLOSED** | Trash counts against quota; operator override for a bounded window (:236-237); copy-after-key-leak carries pins, clocks and quota (:396). |
| **N15** | **CLOSED** | `tart` row: \"Linux VM on Apple silicon (macOS only with the deferred NVRAM member, Q12)\" (:275); README link text and status say r0.6.2. ADR 0007:7 still says macOS-only: N23. |

### Recount

| Set | CLOSED | PARTIAL | OPEN | Total |
|---|---|---|---|---|
| Round-2 PARTIALs (B2, M1, M5, M6, M8, M11, M12, m3) | 7 | 1 (B2) | 0 | 8 |
| New in round 2 (N1–N4 major, N5–N15 minor) | 14 | 1 (N9) | 0 | 15 |
| **This round** | **21** | **2** | **0** | **23** |
| Cumulative with round-1 items closed in round 2 (21) | 42 | 2 | 0 | 44 |

## Task B: new material

### MAJOR

**N16 — MAJOR — VERIFIED. The dependency graph (:334) is still incomplete in two places, so A3 and A5 cannot be proven as written.**
- **A3 needs a catalog.** A3's proof \"no generation published … restart reconciles the orphan\" (:326) needs the `staged → repo-committed → catalog-committed` job record and catalog-vs-repository reconciliation (§5.5:224, :227). The catalog is A4a (:327, Postgres, offline) and A3's dependency is \"A2\" only. The same holds for A2's \"published as a named image\" (:325): image name and implicit pin are catalog rows (§5.5:223, :234). Correction: either add `A2/A3 need A4a's catalog` to :334 (A4a is offline and independent, so it can go first), or state the interim (a file catalog as in the spike, replaced in A4a, with the migration proven).
- **A5 needs A3.** A5's proof includes \"A branch: identity reset, THEN the deny-all tap is brought up, THEN the lease\" (:329); branch is built in A3 (:326). Add A3 to A5's dependencies (and A7's park/resume needs A3 already, :334).

### MINOR

- **N17 — MINOR — VERIFIED. A2's base is unnamed and conflicts with A0's.** A2 builds `debian-13-agent` from \"a digest- and hash-pinned base (rootfs + kernel)\" (:325, :295). A0/A1 are Ubuntu 24.04 (:323). No Debian 13 amd64 rootfs is named (the only Debian 13 genericcloud disk in the spikes is arm64, storage RESULTS), and a Firecracker-bootable kernel is the pinned `vmlinux-6.1.188`, not Debian's. Name the Debian rootfs and its source digest, or rename the first image `ubuntu-24.04-agent` and defer Debian. Before A2.
- **N18 — MINOR — VERIFIED ambiguity; vacuity SUSPECTED. The local-disk quota (:262) is not computable as written.** \"2 × the sum of live root sizes + 20 GiB\": (i) if a retained root (kept after a failed final snapshot) is itself a \"live root\", retained ≤ sum_live < quota, so the quota never binds; (ii) \"root size\" is undefined (apparent, up to 100 GiB per :257, versus allocated; roots are sparse: 2 GiB apparent, 1.25 GiB allocated in the measured runs); (iii) a kept root has no state in the diagram (`Snapshotting → Stopped` is the only keep edge, :115) and no expiry (idle purge is persistent-only, :235), so kept roots live until manually removed and only *new* ones are refused at the limit. Correction: define quota on allocated bytes of non-live retained roots versus 2 × allocated live bytes + 20 GiB (or a fixed number), give kept roots a state and a TTL (for example 7 days, then destroy and alert). Before A4b.
- **N19 — MINOR — VERIFIED. A4b's proof does not match its rules.** (i) \"resume re-checks the concurrent count\" is proven in A4b (:328), but park/resume does not exist until A7 (:331) and A4b refuses persistent create; move that proof to A7. (ii) §5.6:252 says \"A4b tests that refusal\" (persistent create refused), but A4b's Proof cell has no such case. Add it.
- **N20 — MINOR — VERIFIED. The NIC-less fence attestation is a static config check.** :324 and :342 derive the result from \"no `network-interfaces` in the VM config\", i.e. from what the node itself wrote. Concept §10 F2 (:370) is the lesson against this: a static policy check passed while enforcement was off. Correction: attest from the **running** process: no `/dev/net/tun` fd in `/proc/<pid>/fd` of the Firecracker process, no tap or veth in the isolate's host namespace (`ip link`), and the control-socket/`--config-file` view if available. Config absence stays as a secondary line.
- **N21 — MINOR — VERIFIED. State diagram: a successful snapshot of a `Stopped` (or never-run `Ready`) isolate has no committed edge back to `Stopped`.** The only edges out of `Snapshotting` on success are `→ Running: committed, restarted` (:113) and `→ Parked`; `→ Stopped` exists only for failure (:115). On-demand snapshot of a stopped isolate would restart it. Add `Snapshotting → Stopped: committed, was stopped`.
- **N22 — MINOR — VERIFIED. Four N4 rules are in §9 but no slice proves them.** S3 per-tenant credential scoping and maintenance-only delete (:344), image-publication approval and warning (:345, and A2 publishes an image before A4b's approvals exist), the partial-restore temp path on failure (:350; A3 proves \"equal before boot\" only), the nested host fence (:348; A0 and A1 run on it). Add one negative proof each (wrong-prefix credential refused; delete with a node credential refused; publish without approval refused; kill a restore, no partial file at the final path; microVM-tap traffic to anything but the allowed three refused on the host VM). Before A2/A3.
- **N23 — MINOR — VERIFIED. ADR 0007:7 calls `tart` \"an optional macOS-only adapter\"**; concept :275 says Linux VM on Apple silicon, with macOS only after Q12, and :179 says Tart serves the macOS case. State once: Tart is optional, disabled, Linux until Q12, macOS only after Q12.
- **N24 — MINOR — VERIFIED. N12 holds at this commit but not in the checkout.** `RESULTS FC-L2` (concept :153, :160, :172 via §4.2, ADR:16) exists in `git show HEAD:…/RESULTS.md:154` and is absent from the modified working-tree RESULTS.md (the seven uncommitted spike files). A reader of the checkout, or anyone who commits those files with this branch, loses the citation. Pin the cite as `RESULTS FC-L2 at 0a7ae0a` (or cite `HEAD:…/RESULTS.md:129`, \"`--no-api --config-file` without the jailer\"). Also note MAP's HOLD sentence (MAP:55) links untracked handbacks (`handback/p2-live-approval.md`); the statement is committed, its evidence is not.
- **N25 — MINOR — VERIFIED. §12's \"Demoted\" sentence (:408) omits the scheduled and idle snapshot triggers** that N3 deferred. Add them.
- **N26 — MINOR — SUSPECTED. A0's \"offline build, live boot\" (:323) hides Linux-root work.** Turning the squashfs into an ext4 (`mount -t squashfs … loop`, `mke2fs -d`) is what the spike did on the Linux host VM, not on the MacBook. State that rootfs assembly is part of the live step (or uses `unsquashfs` + `mke2fs -d` without mounting) and that only the guest-agent crate build is offline.

### Consistency checks that passed (no finding)

- **A0/A1/A2 split:** A1 \"same amd64 rootfs + kernel as A0\" is consistent (A1 does not need A2's image); A2 depends on A0 (:334). The B2 pin issue is the digest object, not the split; the A2 base name is N17.
- **No-NIC vs A5:** no NIC before A5 (:307, :319, :332), deny-all link-down NIC after, identity reset first, then link up, fence verify, lease (:347, :329). §3:49/:129, §5.6, §8, §9 agree; Firecracker's pre-boot-only NIC (round-2 N2) is satisfied because the NIC exists from boot and only the link state changes.
- **Fence result:** `fence_verify` host-side (:346); NIC-less attestation for A0–A4 (:342); live control for A5. §3 state diagram (:101), §8 intro (:319), A1/A5 proofs and §9 agree on a result per lease. Only the evidence quality (N20) is open.
- **Local-disk quota arithmetic:** see N18; no other number conflicts (§5.7 restore admission 1.2 × used + 10 GiB is node-level and fail-closed).
- **Fail-closed defaults:** egress deny-all, no DNS, unconfirmed stop escalates, missing fence stops the isolate; quota never deletes; no non-fail-closed default found.
- **Counts:** r0.5 totals 1/25/15 (:402); round 1 2+14+13 = 29 (:404); round 2 \"21/29, 8 partial, 4 + 11 new\" (:405) equals the round-2 report; inventory §12 source 1+1+2+3 = 7, checks 3+3+3+7 = 16 (rows match C/S ids); only the §3.3 per-disposition file split is wrong (N9).
- **Links:** README, ADR 0007, concept links all tracked; MAP.md:5 targets and both anchors resolve.

## Verdict

**APPROVE-WITH-CHANGES.** No blocker or design reversal remains. Round 2's four majors are closed; one blocker-class item (B2) is PARTIAL on a wrong digest, and one new MAJOR (N16, two missing dependencies) was found. Everything else is a text or proof correction.

**Minimum set to clear (a delta re-check of these three, not a full round):**
1. **B2:** pin the squashfs `3b142d0a…` (full digests, sshd/key removed, agent installed, derived digest recorded). Needed before A0's live boot.
2. **N16:** add A2/A3 → catalog (A4a) or an interim catalog, and A3 → A5 dependency. Needed before A2 starts.
3. **N9:** fix the §12 per-disposition file counts (4 rows / 6 files; 1 row / 1 file).

**Before the slice each touches:** N17 (A2), N18 and N19 (A4b), N20 (A1), N21, N22 (A2/A3), N26 (A0). **Any time:** N23, N24, N25.

If the three-item set above is applied and the delta check passes, no further full round is required; N17–N26 are tracked as slice-entry conditions, not as re-review triggers.

VERDICT: APPROVE-WITH-CHANGES — round-2 CLOSED 21/23, PARTIAL 2, OPEN 0; new B0/M1/m10

Report: /home/rpw/projects/castellan/docs/reviews/2026-12-09-concept-r06-r3-review.md
