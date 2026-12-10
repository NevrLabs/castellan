# Independent re-review (round 2): Castellan concept r0.6.1

| Field | Value |
|---|---|
| Reviewed | `b5c286f4de6fedeb1bc29aef15a8bcc6f0b0dc0f` (`git rev-parse HEAD` confirmed), branch `castellan/concept-r06` |
| Scope | Round-1 report; `docs/concept.md` r0.6.1 (all); ADR 0007; `docs/plan/port-inventory.md` banner, §0 pin, §3.3, §12; `README.md`; `docs/plan/MAP.md` top note; cited spike evidence only where a closure depends on it |
| Method | Read-only. Line numbers are working-tree lines of the in-scope files (they equal HEAD; the five in-scope doc files are clean). Both Mermaid blocks in `concept.md` were parsed with `mermaid.parse` (v12) and **parse OK**. Every relative link in `concept.md`, README, ADR 0007 and MAP.md:5 resolves to a tracked file. Disposition counts in port-inventory §12 were recomputed from the rows. |
| Out of scope | `crates/`, `docs/design/`, `docs/ui/`, ADRs 0002–0006, uncommitted spike edits (read only to check what a citation resolves to; see N12) |

## Task A — round-1 dispositions

| ID | Disposition | Evidence / remaining clause |
|---|---|---|
| **B1** | **CLOSED** | A0–A4 isolates have no NIC, vsock only (concept.md:301, :313). "Usable" = A0–A5 including token auth and tenant scoping in A4a (:313, :321). "Offline, trusted-workload development only" label present (:313). Side effects of the no-NIC rule are new findings N1, N2. |
| **B2** | **PARTIAL** | Guest-agent/vsock slice A0 exists with a falsifiable proof incl. first measured vsock round trip (:317). `exec.rs` re-scoped to child I/O only (inventory:558, :590, concept:362). **Remaining clause (name the base rootfs): the name is wrong and the kernel is unnamed.** concept.md:318 says A1's base is "the Debian 13 genericcloud rootfs fixture already used by the spike". The only Debian 13 genericcloud disk in any spike is the **arm64** disk for the MacBook storage test ([storage RESULTS:37](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/RESULTS.md)); the microVM spike booted the **Ubuntu 24.04 Firecracker-CI squashfs rootfs** with the CI kernel `vmlinux-6.1.188` on x86_64 (HEAD RESULTS:119-120, p2-fc.log:2). A0/A1 also have no kernel named (A2 pins one, too late). Correction: name an amd64 rootfs and a Firecracker-bootable `vmlinux` by digest for A0/A1, or say the spike's Ubuntu CI rootfs + `vmlinux-6.1.188` (digests in p2-fc.log:2) are the A0/A1 fixtures. |
| **M1** | **PARTIAL** | Jailer unmeasured (:150, :169, :267), jailer checks in A1 (:318), nested risk stated (:151, :168, ADR:21), R1/R2/R4 labelled unmeasured (:132, :147, :166), "second boundary" gone (grep: none). **Remaining clause ("only candidate satisfying R1–R4 without qualification"): :166 "the only candidate that can satisfy R1–R4 at all" is contradicted by the candidate's own table**, whose gVisor cells say R1 "usually yes", R2 "yes", R4 "strong" (:147-150). Correction: "the only candidate whose R1 and R4 case is not already ruled out by shape; gVisor is the open alternative (Q3)". Optional: ADR:16 "strongest boundary available" should carry concept:150's "a judgement, not a measurement". |
| **M2** | **CLOSED** | Q10 is a precondition for A1 live work (:164, :172, :318, :382, ADR:3); consumer-2 substrate open (:137, :148, :178, Q11); disk-backed adapters only (:263); README says proposed (README:9). The A0-live gap is tracked once, under M11. |
| **M3** | **CLOSED** | Goal 1 states 9.8 s + 4.0 s, two samples, nested, loopback (:24). Q2 uses Firecracker figures and says create = full restore (:374). "Cold wake" gone. Warm-pool numbers corrected (:363). Citation-resolution caveat for the 8.5/3.3 s serial rerun is N12. |
| **M4** | **CLOSED** | Levels restored with the level recorded on every generation (:206-215, :340); v1 stopped-only (:31, :211); fs-quiesced mechanism named (reflink/LVM, :212); park is `stopped` (:56, :124). Trigger interaction is new finding N3. |
| **M5** | **PARTIAL** | Expiry revokes, stops, destroys (:46, :123, :242); at most two retries then destroy and alert (:123, :247); `keep_on_failed_snapshot` is opt-in; edges Failed→Destroyed, Creating→Destroyed, Snapshotting→Destroyed present (:103-104, :113). **Remaining clause ("per-tenant local-disk quota so 'kept on failure' is bounded"):** the quota is named at :51, :123, :247 but has **no default and no over-quota behaviour**. §5.5's tenant quota (:234) is packed S3 bytes; §5.7 has no local-disk row. Correction: add a §5.7 row (default value, labelled provisional) and say what happens at the limit (destroy and alert, never keep). |
| **M6** | **PARTIAL** | Human-only approvals (:52, :299); concurrent + lifetime counts with atomic consume (:299); branch gated, resume/renew explicitly ungated (:299); negative proofs for no/expired/over-count/wrong-image approval and a race (:322). **Remaining clauses:** (a) renew is "capped by the policy TTL ceiling" (:299), which bounds one TTL, not cumulative renewals, and ignores approval expiry/revocation, so "renewing forever" is still possible; cap cumulative lifetime at the approval's max TTL/expiry. (b) Proof lacks **wrong resource class** (:322 names only image). (c) Nothing builds or proves "agent credential can never mint or widen an approval": A4a (:321) has tokens but no human-vs-agent principal type; add the principal type to A4a and one negative proof to A4b. (d) Resume consumes no approval count, so park/resume can exceed the concurrent count; state that resume re-checks the concurrent count. |
| **M7** | **CLOSED** | Destroyed-isolate policy (:230), image pin (:44, :122, :231), tenant quota (:234). Quota/key-rotation interactions are N14. |
| **M8** | **PARTIAL** | One stored unit `root.raw` + `platform.json` (:186); GPT/ESP re-wrap deferred (:187, Q12); arm64 caveat on the 273 MB set (:159, :194); Firecracker numbers carried (:158, :198); r0.5 limits restored (:252-257). **Remaining clause (label the 273 MB set):** Q1 (:373) still says "~273 MB per base image per tenant, measured once" with no arm64-GPT caveat; the only microVM-root figure is 109.6 MB root + 12.2 MB platform (:158). Relabel Q1. |
| **M9** | **CLOSED** | `fence_verify` decided from host-side evidence, guest probe supplementary (:338, :323; inventory:575). |
| **M10** | **CLOSED** | A5 lists IPv6, peer listener, guest route/address change, DNS, allowed path (:323); no-DNS default (:335); per-tenant egress identity gated before a second tenant (:335, Q6). One extra row is N5. |
| **M11** | **PARTIAL** | P2 custody HOLD added (:345); "host namespace" defined (:346); the Q10/HOLD gating text names A1. **Remaining clause ("offline build can start today" / A1 live work gated):** the rewrite put the first live microVM boot in **A0** (:317 "offline build, live boot", Approval "Live only"), but Q10 (:164, :172, :382, ADR:3), the HOLD bullet (:345) and :328 all gate "A1". :328 also says "A1 is the first slice that needs a host", which contradicts A0's live boot. Correction: gate the **first live boot (A0)** on Q10, the accepted P2 preflight or a no-cluster-change node, and owner OK; reword :328 to "A0's live boot is the first slice that needs a host"; same wording in :164, :172, :318, :382, ADR:3. |
| **M12** | **PARTIAL** | A4a/A4b split (:321-322); A2→store dependency declared (:328); orphan-reconcile kill-upload proof and `reclaim` number-or-failure in A3 (:320); A8 fixed escape checklist (:326); Where/Approval columns (:311-326). **Remaining clauses:** (a) "Move park out of A4's outcome": A4b still reads "ephemeral destroy vs persistent park" (:322); park is A7. Until A7, persistent creation must be refused. (b) :328 dependencies are incomplete: A4b live part needs A1; A5's "verified before lease … fails the lease" needs A4b leases; A6 "approval still enforced" needs A4a+A4b; A7 needs A3 and A4b; A8's cross-tenant checks need A4a. |
| **M13** | **CLOSED** | Where-it-runs column and shared-lock extension (:311-326); "never executed on Linux" carried into S4, C4, C15 (inventory:558, :565, :576) and §10 (:362); one Linux test run is an A1 gate (:318). |
| **M14** | **CLOSED** | Root pinned to `b5dfcbe:docs/concept.md` (inventory:20); banner (inventory:3); §12 count table present (:543-549). Recomputed: source 1+1+2+3=7 ✓, checks 3+3+3+7=16 ✓ (rows match C/S ids). The "Other tracked" column does not reconcile to §3.3 — see N9. |
| **m1** | **CLOSED** | concept:124 now cites §5.5. |
| **m2** | **CLOSED** | concept:390 "1 BLOCKER, 25 MAJOR, 15 MINOR" equals the r0.5 table (1; 17+6+2+0; 2+4+4+5). Round-1 row (:392) "2/14/13" = 29 ✓. |
| **m3** | **PARTIAL** | All named sites fixed (:338 "agent identity", :54 "filesystem images", :8, README, inventory C5/C9/S1) **except concept.md:126 "host key material"**, the line m3 named as `:121 "host keys"`. Isolates have no sshd; say "guest-agent credentials, machine-id and MAC". |
| **m4** | **CLOSED** | MAP.md:5, MAP.md:9 and ADR:14-15 links are correct and committed (files clean at HEAD); concept:183 and README no longer link untracked files (README states the UI demo and ADRs 0002/0003 are untracked). |
| **m5** | **CLOSED** | `ptrace` deprecated; gVisor DOC label has URL and date (:147, :150). |
| **m6** | **CLOSED** | Discard per-drive, off by default, `Sync` engine, version+engine pinned in A3 (:201, :320, Q9). |
| **m7** | **CLOSED** | Warm-pool figures corrected (:363; inventory:591). |
| **m8** | **CLOSED** | F1 "partially live-proven" (:358; inventory:586); F3 no Tart Linux (:360). |
| **m9** | **CLOSED** | Memory admission carried to node agent and A8 (:364, :326; inventory:592). Internal inconsistency is N10. |
| **m10** | **CLOSED** | Four Q6 criteria restated in §9 (:342); key delivery defined, `request_secret` demoted to build-out tooling (:341). |
| **m11** | **CLOSED** | gVisor must not host-mount tenant images (:174, Q3). |
| **m12** | **CLOSED** | Sessions/shared use dropped (:95, :241); park kills services stated (:56, :127). |
| **m13** | **CLOSED** | A2 digest/hash pin and refused corrupt download (:319); Q1 records the security trade-off (:373). |

### Recount

| | CLOSED | PARTIAL | OPEN | Total |
|---|---|---|---|---|
| BLOCKER (B1–B2) | 1 | 1 | 0 | 2 |
| MAJOR (M1–M14) | 8 (M2, M3, M4, M7, M9, M10, M13, M14) | 6 (M1, M5, M6, M8, M11, M12) | 0 | 14 |
| MINOR (m1–m13) | 12 | 1 (m3) | 0 | 13 |
| **Total** | **21** | **8** | **0** | **29** |

## Task B — new material

### MAJOR

**N1 — MAJOR — VERIFIED. A1–A4 have no fence, but §3 and §9 require a fence verdict on every lease.** §3:101 puts "fence verified" on `Creating → Ready`; §9:334 says "Missing or failed fence → stop the isolate and fail the lease"; §9:340 says "Every lease has a fence-verify result". Slices A1–A4 are NIC-less by design (:313) and define no `fence_verify` behaviour, so a literal build fails every lease, and the "no NIC" safety property is never evidenced by the node. A1's receipt "no tap or jail left" (:318) is vacuous for a NIC-less isolate. Correction: define the A0–A4 `fence_verify` as host-side attestation of **zero network devices** (empty `network-interfaces` in the VM config, no tap on the host, no vsock peer except the node), record it as the lease's fence result, and put it in A1's proof.

**N2 — MAJOR — VERIFIED conflict; mechanism SUSPECTED (Firecracker version unpinned).** A branch "boots with no NIC and no lease … the lease is issued only after the new identity is verified" (:49, :339), yet after the lease the isolate needs the proxy path from A5 ("applied before boot", :323). Firecracker's `PUT /network-interfaces/{id}` is "Pre-boot only" ([swagger](https://github.com/firecracker-microvm/firecracker/blob/main/src/firecracker/swagger/firecracker.yaml)); post-boot attach exists only behind PCIe hotplug in newer builds, and the spike's version (v1.18.0, p2-fc.log:1) was not tested for it. The text never says how a quarantined branch obtains its NIC. Correction: either (a) quarantine = NIC present on a tap whose rules are deny-all and link administratively down until identity is verified (then reword :49/:339 from "no NIC" to "no reachable network"), or (b) quarantine boot, identity reset, stop, reboot with the NIC (cost: one more ~4 s boot, budget it in Goal 1/Q2). State which, and test it in A5.

**N3 — MAJOR — VERIFIED. Scheduled and idle snapshot triggers contradict "v1 produces only `stopped`".** §5.4:211 says snapshot-on-demand stops first and :217 keeps "scheduled daily, and idle after 30 minutes"; §5.5:229 retains "7 daily + 4 weekly" for live isolates. With no `fs-quiesced` or `crash` in v1, each scheduled or idle trigger on a running isolate would stop it and kill its processes (§3:127 mentions only park). Correction: v1 triggers = park, on-demand (documented as stop-then-snapshot-then-restart, processes die), and none on a running isolate; mark scheduled/idle as "after `fs-quiesced`" and say the daily/weekly retention applies to parked and on-demand generations only.

**N4 — MAJOR — VERIFIED (grep of r0.6.1 vs `b5dfcbe`). r0.5 security rules were dropped without a Demoted/Dropped entry**, while §12:395 lists "key-custody criteria" as carried and enumerates what was demoted. Missing from `concept.md` (grep for `prefix`, `bucket`, `retained`, `second copy`, `rollback`, `temp path`, `delete permission`: none):
- per-tenant S3 credential scoping, "never one global key in nodes", delete permission held only by the maintenance owner (r0.5 §6 "Tenant ↔ tenant storage"; r0.6.1 :341 says only "its S3 credentials");
- "a snapshot carries every secret on its disk; publishing needs the owner's explicit approval with a retained-secrets warning" (r0.5 §6, `template publish`); r0.6.1's image publication (:44, :319) has no approval or warning;
- object-store compromise (availability, deletion, rollback not protected) and the r0.5 Q8 second copy; r0.6.1 reuses Q8 for density (:380);
- partial restores written to a temp path and removed on failure (r0.5 §5.7); A3 proves "equal before boot" but not the failure path;
- the nested Firecracker host VM's own outer fence (r0.5 §6 table), which A0/A1 live on akasha depend on.

Correction: carry each rule into §9 (or list it in the §12 "Demoted/Dropped" sentence with a reason and an owner decision).

### MINOR

- **N5 — MINOR — VERIFIED.** A5's proof (:323) omits "a public name resolving to a private address through the proxy" (inventory §10 item 9, line 528). Add the row: proxy must deny post-resolution private ranges.
- **N6 — MINOR — VERIFIED.** §9:334 "Unconfirmed stop → stays running" collides with "A TTL is never advisory" (:123). State the escalation: kill the jailed process, quarantine the node from new leases, alert.
- **N7 — MINOR — VERIFIED.** State diagram (:99-119): `Ready` has no edge to `Stopped`, `Snapshotting` (persistent lease end before any exec) or `Destroyed` (ephemeral expiry before any exec). Add them.
- **N8 — MINOR — VERIFIED.** "Platform bundle" (:48, :320) vs `platform.json` (:186) vs "kernel artefacts content-addressed in the tenant repository" (:204): it is unclear whether the kernel is a generation member. The measured 12,155,753 B platform member (:157) includes the 45 MB `vmlinux`. Say whether the kernel is a member of every generation (then atomicity and A3 cover it) or a separate pinned object.
- **N9 — MINOR — VERIFIED.** inventory:543-549 column "Other tracked (§3.3, 5)": §3.3 lists 6 table rows / 7 files (inventory:167-172); §12 collapses them to 5 rows. Say "5 rows (7 files)" or change the count; `keep 4` counts rows, not files.
- **N10 — MINOR — VERIFIED.** inventory:559 (S5 defer: memory admission ported "only if a Proxmox adapter is ever requested") contradicts :592 item 7 and concept:364 (carried to the node agent now, used by A8). Edit S5/S7 to say `mem_guard`/`pressure_ok` are carried regardless.
- **N11 — MINOR — VERIFIED.** A0/A1 proof wording: A0's outcome lists a **quiesce hook** (:317) with no proof and no v1 consumer (stopped-only); A1's "negative probe from inside" (:318) is undefined (reuse A8's checklist items); A0 boots a microVM before the adapter and jailer exist — say it uses a bare `firecracker --config-file` launcher, unjailed, on a scratch host.
- **N12 — MINOR — VERIFIED (escalate to MAJOR if the spike edits are not committed with this revision).** Cited P2 evidence resolves differently by tree: `RESULTS FC-L2` (concept :150, :157, :169; ADR:16) exists only at HEAD (HEAD RESULTS:154) and **not** in the modified working-tree file; "HOLD" and "serial rerun 8.5 s + 3.3 s" (:157, :345) exist only in the **uncommitted** RESULTS.md (WT lines 3, 25) — `git show HEAD:…/RESULTS.md` has 0 matches for either — and the 8.5/3.3 log `p2-fc-66465daa.log` is untracked. Re-point the citations to material present in the same commit, or commit the spike edits with the candidate.
- **N13 — MINOR — VERIFIED.** No slice builds or states the deferral of node enrolment, mTLS key delivery (:341), the per-isolate writer lease with fencing tokens (:223) or "stale node refused" (:221-223). With one node this is fine, but say "deferred until a second node; no second node before it passes" so the rule has an owner.
- **N14 — MINOR — SUSPECTED.** Quota/retention interactions: (i) at the 50 GiB packed quota "refuses new snapshots, never deletes" (:234), so park, `snapshot_on_end` and on-demand all fail, and the recovery path (delete → 7-day trash → expire → prune) frees nothing for days; define whether trash counts against quota and give an operator override. (ii) Key-leak recovery copies the tenant to a new repository (:342(3)); say that pins, destroyed-isolate expiry clocks and quota carry over unchanged (otherwise retention restarts or pins drop).
- **N15 — MINOR — VERIFIED.** Stale labels: §6 `tart` row says "Linux or macOS VM" (:269) but §5.1's single stored unit is an ext4 `root.raw` + `platform.json` (:186) and the r0.5 Tart NVRAM member is not carried; say "Linux only until Q12". README:13 link text reads "Concept r0.6"; README:7 and :9 say r0.6.1.

### Checks that passed (no finding)

- §8's dependency chain vs "usable": A5 is NIC-adding and requires A1 only; the incompleteness is recorded in M12.
- **A0 vs A1:** A0 does **not** need an image that A2 builds; A0's script builds the base, A2 depends on A0 (:328). The misnamed base is B2.
- Counts: round-1 total 29 = 2+14+13 ✓; §12 count rows ✓ except N9; r0.5 totals 1/25/15 ✓.
- Mermaid blocks (:62-83, :98-119) parse under mermaid v12.
- Links/anchors: `plan/port-inventory.md#12-re-disposition-under-concept-r06-isolate-model` and `../concept.md#8-minimal-slices-for-agent-sandboxes-on-the-homelab` resolve; no broken or untracked links in the in-scope files.
- Other r0.5 rules found carried: restore admission/pin during restore, retention/purge mechanics, key-custody criteria, no cross-tenant dedup, fencing-token job states.

## Verdict

**APPROVE-WITH-CHANGES.** No blocker remains; every remaining item is a text or proof correction, not a design reversal. B1 and 12/13 minors are closed. Eight round-1 findings are PARTIAL and four new MAJORs were found.

**Must close before A0's live boot (not before A0's offline build):** B2 (name the amd64 rootfs and the kernel by digest), M11 (gate A0's live boot on Q10, the P2 preflight/no-cluster node and owner OK), N1 (define the NIC-less `fence_verify`), N2 (say how a quarantined branch gets its network), M6(c) (principal type and the agent-cannot-mint proof).
**Before the slice each touches starts:** M1, M5, M6(a,b,d), M8, M12, N3 (before A3), N4 (before A4a/A5), and the minors N5–N15 and m3.

VERDICT: APPROVE-WITH-CHANGES — CLOSED 21/29, PARTIAL 8, OPEN 0, new blockers 0/majors 4/minors 11

Report: /home/rpw/projects/castellan/docs/reviews/2026-12-09-concept-r06-r2-review.md
