# Delta review (round 6): Castellan concept r0.6.5, owner decisions of 2026-12-09

| Field | Value |
|---|---|
| Reviewed | `2d579dee4f1cccef8fbc22b2486195e389850698` (`git rev-parse HEAD` confirmed equal before reading), branch `castellan/concept-r06` |
| Scope | `git show 2d579de`; [concept.md](/home/rpw/projects/castellan/docs/concept.md) §4.2, §6, §6.1, §8 (A0/A1/A5), §9 HOLDs, §11 Q10, §12; [ADR 0007](/home/rpw/projects/castellan/docs/adr/0007-isolate-substrate.md); README; MAP top note |
| Method | Read-only (grep and read; one file written: this report). Nothing built, nothing live. Mermaid: the diff touches no mermaid line (0 changed). The two blocks are unchanged |
| Not reviewed | Whether the owner was shown the A5 rule list before saying "yea". Taken as stated |

## Findings

**F1: MAJOR, VERIFIED. [concept.md:368](/home/rpw/projects/castellan/docs/concept.md) The akasha fallback is cleared without the preflight, and this contradicts the HOLD it keeps.**
The r0.6.4 text said an akasha run needs "an accepted preflight packet *and* owner OK, or a thinkcentre node that needs no cluster change". The new text keeps the HOLD only for "cluster-wide reservation and volume custody", then lets the akasha nested VM run "inside the sanctioned scratch range". But the nested VM *is* a VMID plus a volume on the cluster, which is exactly the reservation and custody the HOLD says is not accepted. [MAP.md:51](/home/rpw/projects/castellan/docs/plan/MAP.md) says VMIDs 7100–7104 are "orchestrator only until W1 clears", and W1 is still HOLD ([MAP.md:55](/home/rpw/projects/castellan/docs/plan/MAP.md) says it is "not ready for an owner decision"). "Sanctioned scratch range" is defined nowhere. Owner answer (2) was "whichever", which is a delegation. It did not lift the P2 HOLD.
Correction: in §9 and the A0 row, clear **thinkcentre only**. Keep the fallback as: "akasha nested VM remains gated on an accepted preflight packet (VMID, volume, teardown custody) and a named owner OK; the 2026-12-09 grant does not cover it". Or ask the owner one narrow question about the akasha VMID and volume. Then change the §12 row (:422) and the commit's "No other normative change" accordingly, because this hunk loosens an r0.6.4 rule.

**F2: MAJOR, VERIFIED. [concept.md:341](/home/rpw/projects/castellan/docs/concept.md), [:368–369](/home/rpw/projects/castellan/docs/concept.md), [:296](/home/rpw/projects/castellan/docs/concept.md) The A5 grant says "the node's own rules", and "node" is ambiguous. The carve-out is worded three ways.**
§6.1 calls akasha "Proxmox node". The glossary's Node is the enrolled host, and §9 defines "host namespace" as the guest-side host. A reader of "approved for the node's own rules" on akasha can read it as the Proxmox host's own iptables or firewall, which :369 forbids. The boundary is also stated three different ways: A5 says "cluster/SDN mutation still needs a separate OK" (an escalation path), :369 says "No … mutation" (a flat ban), and :368 says "touches no cluster networking". :369 also lists "host iptables/nftables" as forbidden, with no note that on thinkcentre bare metal that is precisely what A5 is approved to write.
Correction: state the boundary once, in :369: "Approved (2026-12-09): nftables/iptables, tap and veth on the **enrolled node** only (a thinkcentre host, or the Firecracker host VM). Not approved, and each needs its own OK: any change to a Proxmox host, SDN, cluster or guest firewall, bridge, or `br_netfilter`." Then have A5, :368 and the §12 row point to it with "see §9", not restate it. Use "enrolled node" in the A5 row, never "node".

**F3: MAJOR, VERIFIED. [concept.md:296–298](/home/rpw/projects/castellan/docs/concept.md), [ADR 0007:20](/home/rpw/projects/castellan/docs/adr/0007-isolate-substrate.md) The LXC answer is right in substance but misses the main reason, and its stated reason contradicts the preferred path.**
- Item 1 of the brief, checked. The row is correct that a privileged container plus `/dev/kvm` passed through is needed in practice. The jailer needs `mknod`, chroot and writable cgroups. `c 10:232` is the right major and minor for `/dev/kvm`. "Unmeasured here" is true, and the doc is right to say so. "Possible" is not overstated.
- Missing: the LXC **shares the Proxmox host kernel**. A Firecracker, KVM or jailer escape then lands on the cluster node itself, not on a disposable VM. This is the real objection, and it is in neither §6.1 nor the ADR.
- Not true as written: the "second layer of defence" argument against LXC (:298, ADR :20) applies equally to **bare metal**, which §6.1 *prefers*. Bare metal has no outer VM either. The consistent rationale is blast radius: a dedicated trusted node is acceptable, a shared Proxmox cluster node is not.
- Not covered by the grant: passthrough means editing `/etc/pve/lxc/<id>.conf` raw `lxc.*` keys. That is a Proxmox host-config change, so it needs its own OK (F2 boundary).
- :298 ("not chosen unless a node cannot run a nested VM") opens an ungated exception, while ADR :20 says flatly "not chosen". The two differ.
Correction: rewrite :296 and :298 as: "Not chosen. It needs a privileged container, `/dev/kvm` passthrough via raw `lxc.*` keys (a Proxmox host-config change that needs its own OK), and it shares the Proxmox host kernel, so an escape lands on the cluster node. A nested VM, or a dedicated bare-metal node, gives a smaller blast radius. Unmeasured." Delete the "unless a node cannot run a nested VM" exception. Update the ADR sentence the same way, and add "unmeasured". Also add one clause to §6 :279: the LXC *wrapper* is not the retired `proxmox-lxc` *adapter*, so the reader does not see "never offered" next to §6.1.

**F4: MINOR, VERIFIED. [concept.md:275](/home/rpw/projects/castellan/docs/concept.md) The substrate is still called "Proposed default".**
The §6 adapter table says `**Proposed default**, first slices`. This is the residual 'proposed' the brief asked about.
Correction: `**Default**, first slices`. (:173 "proposed fence" and ADR :16 "fence is proposed, not proven" refer to the unproven jailer and are correct as written. Leave them.)

**F5: MINOR, VERIFIED. [concept.md:422](/home/rpw/projects/castellan/docs/concept.md) The new §12 row is outside the table.**
A blank line at :421 separates it from the r0.6.4 row, so the row renders as a stray paragraph of pipes.
Correction: delete the blank line at :421. After F1/F2, restate the row so it carries both qualifiers: "thinkcentre first; akasha fallback still preflight-gated; node-local rules only".

**F6: MINOR, VERIFIED. [concept.md:168](/home/rpw/projects/castellan/docs/concept.md), [:335](/home/rpw/projects/castellan/docs/concept.md), [:368](/home/rpw/projects/castellan/docs/concept.md) The approval wording differs, and the host choice is credited to the owner.**
- :168 says "approved in principle", while A0 and A1 say "Approved 2026-12-09". Pick one. "Approved" with the scope is the cleaner choice.
- :335 and :368 say the owner approved "thinkcentre first, akasha fallback". The owner said "whichever". Record it as "owner delegated host choice; this document selects thinkcentre first", so the doc does not put a choice in the owner's mouth.
- :329 still lists "akasha scratch nested host, or a thinkcentre node", in the opposite order.
- A2, A3, A4b, A6, A7 and A8 say "Live only" with no approval, and the grant covers only A0/A1/A5. Add "(not covered by the 2026-12-09 grant)" to the :329 definition so nobody reads A2+ as approved.

**F7: MINOR, SUSPECTED. [concept.md:335](/home/rpw/projects/castellan/docs/concept.md), [:157](/home/rpw/projects/castellan/docs/concept.md), [ADR 0007:25](/home/rpw/projects/castellan/docs/adr/0007-isolate-substrate.md) The thinkcentre-first default is defensible but under-specified.**
The preference rests on solid reasons: no cluster change, no HOLD, no nested layer, and a gVisor doc warning about nested virtualisation. The measurements all come from akasha nested, so bare-metal KVM is unmeasured (stated at :157 and ADR :25). The weak spot is that the doc never says what makes thinkcentre fail over to akasha. Add a precondition line: "`/dev/kvm` present, SVM/VMX flag, kernel version, a named thinkcentre node not shared with other workloads. If any fails, stop and ask. Do not fail over silently" (which also depends on F1).

**F8: MINOR, VERIFIED. [ADR 0007:30](/home/rpw/projects/castellan/docs/adr/0007-isolate-substrate.md) A stale consequence.**
"If the owner intends 'no hardware virtualisation anywhere', this decision reverses the storage plan…" now reads as if Q10 were still open. It also uses the framing of an answered question.
Correction: reword as "The owner confirmed hidden hardware virtualisation is acceptable (Q10, 2026-12-09). Reversing that would reverse the storage plan."

## Checked, no finding

- **Answer (1):** [§4.2 :168/:176](/home/rpw/projects/castellan/docs/concept.md), Q10 :405 and ADR :3 record "yes" without widening it. :176 adds the gloss "no VMID, cloud-init, installer or guest OS", which is the doc's own framing of the question. That is acceptable, and the owner's "yes" was to that question as asked.
- **No dropped rule:** §3 and §5 are untouched. The §8 and §9 diff hunks (A0/A1/A5 rows and the HOLD bullet) leave the proofs, attestation text, nested-host-fence row (:360), EBS and field-hardware HOLDs unchanged.
- **Links and anchors:** README links resolve. The MAP link `#8-minimal-slices-for-agent-sandboxes-on-the-homelab` matches the §8 heading. The new ADR "Host wrapper" heading has no incoming refs. r0.6.5 is carried in the concept header, README :7/:13 and MAP :5 and :9.
- **Counts:** nothing numeric changed. Earlier §12 rows (r0.6.3 and r0.6.4) are untouched.
- **Mermaid:** unchanged, so it parses as it did at the r0.6.4 approval.

VERDICT: HOLD — 8 findings (0 blocker, 3 major, 5 minor)

Reason for HOLD instead of APPROVE-WITH-CHANGES: F1 changes a normative gate under a commit that says "no other normative change", and F2 and F3 leave the approval boundary or the LXC answer open to a wrong reading. All three are small text fixes. After F1–F3 and F4–F5, a confirm-only check is enough.

/home/rpw/projects/castellan/docs/reviews/2026-12-09-concept-r06-r6-owner-decisions-review.md
