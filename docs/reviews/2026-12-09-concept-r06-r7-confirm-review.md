# Confirm review (round 7): Castellan concept r0.6.6, F1-F8 disposition

| Field | Value |
|---|---|
| Reviewed | `4793174af15a392defdc0b8ce24838cdabd35147` (`git rev-parse HEAD` confirmed equal before reading), branch `castellan/concept-r06` |
| Scope | Prior round [r6 report](2026-12-09-concept-r06-r6-owner-decisions-review.md); `git diff 2d579de 4793174` on [concept.md](../concept.md) (hunks at :5, :168, :275-276, :295-299, :330, :336-337, :341-342, :369-370, :422-423), [ADR 0007](../adr/0007-isolate-substrate.md), README and MAP top note |
| Method | Read-only; one file written (this report). Nothing built, nothing live. Mermaid: no hunk touches :62-123, so both blocks are byte-unchanged from the r0.6.4 parse (parser not re-run). Every relative link in concept, ADR 0007 and README resolves to a file on disk (scripted check). Anchor `#8-minimal-slices-for-agent-sandboxes-on-the-homelab` still matches the §8 heading (:328) |
| Not reviewed | Whether the owner saw the A5 rule list. Taken as stated |

## F1-F8 disposition

| ID | Status | Evidence |
|---|---|---|
| F1 akasha no longer cleared | **CLOSED** | [:369](../concept.md): akasha stays under the P2 HOLD, "needs an accepted preflight and a separate OK"; [:330](../concept.md) and the A0 Where cell ([:336](../concept.md)) say the same; A1 is "thinkcentre only" ([:337](../concept.md)). "Sanctioned scratch range" appears nowhere (grep, excluding reviews). §12 row ([:423](../concept.md)) states the gate. See m1 for one residual reading |
| F2 boundary stated once | **CLOSED** | Single statement at [:370](../concept.md): enrolled node's own per-isolate rules approved; Proxmox host/cluster firewall, SDN, bridges and `br_netfilter` need their own OK. A5 ([:342](../concept.md)) points to §9 and uses "enrolled node". The old "No ... mutation" line and the "touches no cluster networking" clause are gone |
| F3 LXC | **CLOSED** | [:297](../concept.md) and [:299](../concept.md): rejected on blast radius (shared Proxmox host kernel), passthrough "needs its own OK", "unmeasured"; the "unless a node cannot run a nested VM" exception is deleted (diff confirms). ADR [:22](../adr/0007-isolate-substrate.md) matches. §6 table [:276](../concept.md) distinguishes the wrapper from the retired `proxmox-lxc` adapter (see m3 on wording) |
| F4 "Default" | **CLOSED** | [:275](../concept.md) reads `**Default**, first slices` |
| F5 §12 table | **CLOSED** | No blank line between :421 and :423; the table is contiguous. The r0.6.6 row is restated with all qualifiers. The r0.6.5 row's "8 findings (3 MAJOR, 5 minor)" equals the r6 verdict |
| F6 approval wording | **CLOSED** | [:168](../concept.md) says "approved", not "in principle"; A0, A1 and A5 say "Approved 2026-12-09"; A0 records "owner delegated the host choice; this document selects thinkcentre first". A2, A3, A4b, A6, A7, A8 each carry "not covered by the 2026-12-09 grant"; A4a is offline with approval "None", correctly |
| F7 preconditions | **CLOSED** | [:295](../concept.md): `/dev/kvm`, SVM/VMX, an unshared node, "stop and ask; do not silently fail over". The kernel-version item from r6 was dropped. That is acceptable, since it was a suggestion |
| F8 ADR Q10 | **CLOSED** | [ADR :3](../adr/0007-isolate-substrate.md) and [:32](../adr/0007-isolate-substrate.md) record Q10 as answered; "If the owner intends..." is gone. Concept Q10 ([:406](../concept.md)) agrees |

F1-F8: 8/8 closed.

## Regression checks

Checked and clean: §3 and §5 untouched (no hunk). §8 and §9 hunks touch only the A0/A1/A5 cells, the intro and the HOLD bullets; the proofs, attestation text, nested-host-fence row ([:361](../concept.md)), EBS and field-hardware HOLDs are unchanged. No gate is loosened: A1 live and A2-A8 remain gated, and the akasha gate is stricter than in r0.6.5. Counts: nothing numeric changed apart from the §12 rows, which agree with the reports. README :7/:13 and MAP :5/:9 now say r0.6.6. No sentence claims akasha is approved.

Findings (all minor, none gating):

| ID | Severity | Where | Correction |
|---|---|---|---|
| m1 | minor | [concept.md:342](../concept.md) (A5 cell), [:370](../concept.md) | The A5 cell says "Approved ... for the enrolled node's own per-isolate rules" without the "thinkcentre" scope that A0 and A1 carry. :370 then says "whether bare metal or the nested VM". Read alone, A5 could be taken to cover the akasha nested VM. :369 and :168 contradict that, so the grant itself is unambiguous, but the cell is the weakest wording. Change to "Approved 2026-12-09 for the enrolled thinkcentre node's own per-isolate rules (akasha: see §9)". In :370 add "(the nested VM only once akasha is separately cleared)" |
| m2 | minor | [concept.md:296](../concept.md) | The akasha nested-VM row says only "Proven". Next to "Preferred" it reads as the standing fallback. Append "Needs an accepted preflight and a separate OK (§9)" so the gate is visible where the host choice is made |
| m3 | minor | [concept.md:276](../concept.md) | The row describes the generic host wrapper (bare metal or nested VM), then says "this runs the microVM inside one". "One" has no antecedent, because the container is only named in the retired adapter's clause. Reword: "...the retired `proxmox-lxc` adapter ran the workload in a container; the rejected LXC wrapper (§6.1) would run the microVM inside one" |

VERDICT: APPROVE-WITH-CHANGES — F1-F8 8/8; regressions B0/M0/m3

All three minors are wording fixes with no gate or number changed. They can be applied in a docs-only edit without another round. r0.6.6 is not marked shipped by review. Apply m1-m3, then ship.

/home/rpw/projects/castellan/docs/reviews/2026-12-09-concept-r06-r7-confirm-review.md
