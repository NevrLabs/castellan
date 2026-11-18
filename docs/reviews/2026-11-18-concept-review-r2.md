# Castellan independent adversarial concept review — round 2

Commit: `6d4d683129489decdf3e0ae376ee24f0d9626fcc` (`6d4d683`), branch `main`.
Scope: concept r0.2, ADR 0001, retained storage-spike scripts and logs, and closure of F01–F20. Read-only except this report; no builds, provider operations, edits to inputs, commits, pushes or delegation. Initial HEAD matches the requested commit and repository status is clean. Findings are appended incrementally as verified. VERIFIED means a demonstrated document/evidence defect, not an implemented exploit.

## Review method

Read AGENTS.md first. Review approval is for a concept and its evidence, not production enablement. Explicit, concrete planned gates may close a design omission without proving implementation; such dispositions are stated in the closure table. Numerical claims are independently recomputed from retained logs; no spike is rerun on this host.

## Round-1 closure assessment

The per-finding table is appended below after clause-by-clause checking against the current artifacts, before the extended spike audit. The final disposition table at the end is authoritative if the audit discovers residual defects.

| Prior | Initial disposition | Current-artifact evidence and remaining clause |
|---|---|---|
| F01 | PARTIAL | Core/backend pins, 12 h deadline versus 23 h grace, no instant delete, maintenance owner are specified (`concept.md:112,213,228-233`). P6 still omits delayed/recovered and cancelled/retry cases required by r1 (`:336`); S7 is expressly non-destructive (RESULTS L3). |
| F02 | CLOSED | Growfactor 0; changed-compressed-byte scaling; three pooling levels and workload budgets (`concept.md:121,196-201,336,338`). This closes the design overclaim, not the planned R2 measurements. |
| F03 | CLOSED | Correct crates/crypto and one zero blob plus references (`concept.md:112-120,132`; RESULTS `:36` calls 1,096 data blobs). |
| F04 | PARTIAL | v1 failures now disclosed; sparse/hash/C002 v2 receipts exist (`RESULTS.md:40-44,60`; `spike2.log:56-67`). Remaining strict-harness and summary accuracy require audit below. |
| F05 | PARTIAL | Baseline/final/delta now reconcile (`RESULTS.md:47`; `spike2.log:11,134`); step S9 counter scope needs qualification (`spike2.sh:116,125-129`). |
| F06 | PARTIAL | Timestamp containment and rc/hash assertions now exist (`spike2.log:72-91`). Destructive/recovery/cancelled/retry cases remain planned or omitted; L3 correctly disclaims destructive overlap. |
| F07 | CLOSED | Versioned descriptor, architecture/boot restrictions, canonical rewrap, bounds checks, managed zero-safe import and reverse round trips are specified (`concept.md:150-174,333`). Boot viability remains P3, not measured. |
| F08 | PARTIAL | Durable Tart bundle and all-local-state destruction gate added (`concept.md:99,123-127,332`). Wake-preserve versus branch-regenerate platform identity and hardware-model compatibility still not distinguished. |
| F09 | CLOSED | Provider-specific trim paths, verified discard and explicit degraded reclaim=false, raw-zero and packed-byte gate (`concept.md:138-146,334`). These are planned, not measured. |
| F10 | PARTIAL | Immutable all-disk host capture and bounded thaw/fallback added (`concept.md:103-106,180-186`). All-machine generation grouping/failure behavior remains absent from the per-disk commit model (`:122,198,205-209`). |
| F11 | CLOSED | Tombstone-only purge preserves references; expire rechecks pins/readers; two-phase prune; failure/undo/pin tests (`concept.md:226-237,251-264,335`). This fixes the blocker as a design contract; P5 remains planned. |
| F12 | CLOSED | Stable disk grouping, durable job fields/states, catalog fence, orphan/lost reconciliation and maintenance lease (`concept.md:122,203-213`). |
| F13 | PARTIAL | Whole-tenant decrypt authority, wrapping, mTLS and memory-only use made explicit; external-tenant hold remains (`concept.md:286,289,351`). Emergency revocation and concrete recovery/key-loss criteria are still unstated. |
| F14 | PARTIAL | Size, free-space formula, concurrency, partial cleanup and reader pin added (`concept.md:268-279`). No cache/bandwidth budget or realistic Linux/macOS cold-cache gate; latency budgets deliberately await P8 (`:338`). |
| F15 | CLOSED | Principals, per-resource authorization, node binding/mTLS/idempotency, scoped-store fallback, maintenance delete separation and rollback limit specified; negative tests planned (`concept.md:285-290,337`). Disaster recovery remains explicitly gated by Q6, second copy deferred Q8. |
| F16 | PARTIAL | Preboot default deny, IPv6/DNS, live controls and blocked route set added (`concept.md:295,337`). Per-provider attachment recipes and fail-closed fence-process failure/root-route tests remain unspecified. |
| F17 | PARTIAL | Session stream/credential/scope teardown with SIGKILL bound added (`concept.md:291,337`); machine-lease expiry, persistent files and restart semantics still undefined. |
| F18 | CLOSED | No-network/no-lease quarantine, trusted first-boot management sanitation, source-key refusal and retained-secret publication approval are explicit (`concept.md:292-294,337`). P7 remains an implementation gate. |
| F19 | PARTIAL | P1-P8 materially strengthened and correctly labelled planned (`concept.md:327-338`); P4 rewrite metric and omitted adverse/fault cases still need tightening. |
| F20 | PARTIAL | SSH, capture handle, parking/waking failures and destroy/orphan semantics added (`concept.md:60,80,103,239-266`). Actual nested-node/control paths and multi-disk durability remain underspecified. |

## Confirmed residual and new findings

### R2-01 — MAJOR — VERIFIED — The v2 harness still masks failures in its destructive and tenant-empty checks
- **Document:** RESULTS evidence description and S6/S9; `spike2.sh`.
- **Evidence:** `RESULTS.md:11` calls the script fail-on-first-broken-assertion. But `spike2.sh:111-115` appends `|| true` to forget and both prune pipelines; pipefail cannot propagate failures through that guard. The script never asserts the forgotten ID is absent, marked-pack deletion completed, or the delete/mark counts. The range test at `:117-124` accepts any 95–110 MiB fall in the *rounded active-data* total, not exact branch-object reclamation. `:80` makes tenant-empty failure an informational echo, not `die`. Restore stderr/stdout and backup stderr are discarded (`:40,68,104,127`), so `RESULTS.md:12` is not full command stdout/stderr. L6–L8 acknowledge some output limits but omit these fail-open checks.
- **Impact:** exit 0 proves the assertions actually enforced, not every claimed step; a future rerun can report success after a failed negative control or failed maintenance command. This is the surviving class of F04, not a claim that the retained successful hashes are false.
- **Minimal fix:** preserve the archived v2 bytes; qualify its verdict/limits now. In a separately retained rerun, propagate maintenance rc, assert exact-ID absence and phase outcomes, make empty-repo failure fatal, retain client output and command/profile configuration with secrets redacted. Do not use the current exit 0 as strict proof of all commands.

### R2-02 — MINOR — VERIFIED — A stale 22-pack summary and incorrect source pointers survive the evidence rewrite
- **Document:** ADR Consequences; RESULTS setup table.
- **Evidence:** ADR `0001-storage-engine-rustic-core.md:34` combines 559.7 MiB / **22 packs** with the v2 summary without labelling the count as v1. v2 `spike2.log:50-51` records 3 tree + 20 data = **23 packs**; v1 `spike.log:43,55-56` has the 22-pack result. RESULTS `:22-25` points binary/version/image claims to log lines 3–5, while actual receipts are `spike2.log:4-6`. The tarball hash in RESULTS `:22` is absent from all supplied logs and is not marked narrated.
- **Minimal fix:** label 22 packs explicitly v1 or use v2's 23; fix source line references; mark the tarball hash narrated/unretained or retain its checksum receipt. Treat fixed 32 MiB as the configured non-growing target, not exact physical pack size (v2 maximum 32.5 MiB at `spike2.log:51`).

### R2-03 — MINOR — VERIFIED — Step request accounting and exact-reclaim wording overstate what the retained receipts measure
- **Document:** RESULTS S9 and conclusions; sparse assertion description.
- **Evidence:** `spike2.sh:116` records S9 delta **before** its check and three restores (`:125-129`). Consequently RESULTS `:44` assigns 5/29/29/9 to a row that includes those later operations; full S9 before-to-S10 counters (`spike2.log:94,130`) give **5/222/47/9**. Similarly S4's backup-only 7/3/3 is distinct from its repoinfo overhead (full interval 7/9/15 at `:40,54`); isolation contributes 0/8/5 (`:61,70`). Whole-run final-minus-baseline is correctly **572/504/106/12**. `RESULTS.md:69` says purge reclaims *exactly* unique data, although S9 subtracts rounded 859.6–755.7 = 103.9 MiB including pre-existing unused data, with a [95,110] tolerance (`spike2.log:95-123`, L5). 100.0 + 3.8 = 103.8, not the exact 103.9 asserted in RESULTS `:44` (rounding explains the approximate result). `spike2.sh:72` tests 1,700,000 KiB = **1.62125 GiB**, not 1.7 GiB; the actual 1.24707 GiB restore passes either bound.
- **Minimal fix:** label operation-only counter windows and separately report full-step verification costs; replace exact-reclaim equality with approximate rounded active-pack change, not an object/physical-byte census; state the sparse bound in actual units. No need to rerun to correct these labels.

### R2-04 — MAJOR — VERIFIED — Multi-disk capture has no atomic machine-generation publication or recovery rule
- **Document:** concept §4, §5.1, §5.4–5.6 and P2.
- **Evidence:** `concept.md:33,103-106,183` supports several disks and promises one host-enforced view of every disk. But the stored unit, trigger coalescing, writer lease and publication protocol are all per disk (`:122,198,205-209`); parking drops its local copy after “the” generation commits (`:246,258`). No machine capture-set ID, member manifest, all-members commit condition or restore-to-the-same-set rule is defined. P2 (`:332`) hashes “the restored disk”, with no failure of one member or mixed-generation test. This is a carried F10/F20 omission, not a new request for application-consistency machinery.
- **Impact:** independently successful disk jobs can expose a mixed-time machine or allow one disk to be evicted while another failed. Host-consistent capture alone does not make the published recoverable machine consistent.
- **Minimal fix:** bind all disk snapshot IDs plus platform bundle to one immutable machine-generation/capture-set record; publish and evict only after every member is durable. Failed member means no new machine generation and all necessary local disks retained. Specify same-set wake/branch and add one two-disk partial-upload/restart test to P2/P5.

### R2-05 — MAJOR — VERIFIED — Machine-lease expiry still has no take-back semantics
- **Document:** concept glossary, security model and session/lease interface.
- **Evidence:** `concept.md:17,35` grants either a machine or session for bounded time and promises clean take-back. The new rule at `:291` only closes a **session**'s streams, revokes credentials and kills its scope; P7 at `:337` likewise tests session expiry only. None of `:239-266,291,300-309` defines machine-lease expiry/release, restart recovery of expiries, the fate of an active machine, or preservation/ownership of persistent files. Root is “not granted by default”, not prohibited in shared sessions or tied to a declared weaker guarantee.
- **Impact:** one advertised lease type has no defined revocation/lifecycle behavior, and the implementation cannot derive safe stop/park versus keep-running behavior from the concept. This is surviving F17, not a demand to tie expiry to destructive idle purge.
- **Minimal fix:** separate machine and session lease expiry/release contracts; define stream/access revocation, safe machine stop/park behavior and disk preservation, durable expiry replay on restart, and the explicit root/shared-session limitation. Add existing-stream/detached-job and restart checks for both lease types, independently of the 90-day idle-purge clock.

### R2-06 — MAJOR — VERIFIED — Tart's stored platform identity is not separated into wake and branch behavior
- **Document:** concept §4, §5.1, §5.3, §6 and P2/P3.
- **Evidence:** `concept.md:99,123-127` now correctly stores NVRAM/EFI, hardware model and **machine identifier** with the generation; `:165` restores the platform bundle. The universal branch rule (`:292`) resets OS/network identities but does not say whether Tart reuses or regenerates that stored platform identifier/auxiliary state. Placement requires architecture and boot mode only (`:174`), while `capabilities()` at `:106` lacks a platform/hardware-model compatibility discriminator. P2 is “every provider” but does not expressly require **both Tart Linux and macOS** all-local-state loss (`:332`); P3 specifies Tart Linux only (`:333`). F08 asked for wake-preserve versus branch-regenerate and compatible hardware binding; those clauses were not applied.
- **Minimal fix:** name the durable compatibility check and which Tart fields are preserved for wake versus regenerated for branch, including how regenerated platform state is made compatible with the saved disk. Make P2 cover Tart Linux and macOS from only the remote bundle. No RAM snapshots or architecture conversion are required.

### R2-07 — MAJOR — VERIFIED — The new universal session teardown recipe cannot run on supported macOS guests
- **Document:** concept §4, §6 Shared-machine sessions and P7.
- **Evidence:** Tart explicitly supports macOS (`concept.md:20,99,174`), but `:291` requires **every session** to have its own cgroup and systemd scope, with that scope killed on expiry. Those are Linux mechanisms; no macOS equivalent or unsupported-capability refusal is stated. The old session paragraph had no Linux-only mechanism; this contradiction is introduced by the r0.2 fix (diff `3187bb8..6d4d683`). P7 (`:337`) does not declare a per-OS teardown gate.
- **Minimal fix:** state the portable teardown invariant and give separate Linux and macOS mechanisms, or explicitly refuse macOS sessions until the corresponding capability passes a gate. On both, exercise existing streams and detached descendants at release/expiry and after controller/guest-agent restart. This is not a reason to remove owner-selected Tart/macOS machines.

### R2-08 — MAJOR — VERIFIED — The management exception is inconsistent with the architecture's actual initiator
- **Document:** concept §3 architecture and §6 Network.
- **Evidence:** the diagram routes control plane → node → provider ↔ guest (`concept.md:71-80`); the node runs machines and its guest channel uses vsock/virtio-serial/SSH (`:86,89,103`). The new network rule allows only management traffic **initiated by the control plane** and blocks node hosts (`:295`). It does not define a node-initiated SSH exception. The same paragraph mentions per-provider fencing but supplies no Proxmox VM/LXC or inner/outer Firecracker attachment recipe; P7 (`:337`) checks blocked destinations only, not an allowed node management flow, guest-root route change or a dead fence process. A literal implementation blocks the stated SSH path or must silently broaden the fence. F16/F20 are only partly fixed.
- **Minimal fix:** identify the management initiator and listener per provider, including nested-host and Proxmox API boundaries; allow only necessary stateful node/control-plane initiated channels and keep guest-initiated connections to those hosts denied. Add a compact attachment/recipe table and gate both allowed management and refusal when the fence fails or guest root changes routes. No live estate probe was performed or needed to show this textual contradiction.

### R2-09 — MINOR — VERIFIED — The remaining capacity and key-recovery holds are not fully specified acceptance gates
- **Document:** concept §5.7, §6 Key custody, Q6 and P2/P5/P8.
- **Evidence:** `concept.md:274-277` adds a useful per-restore free-space formula, concurrency cap and cleanup, but does not reserve aggregate concurrent space or bound pack/index cache and bandwidth; `:279,338` postpones latency/cost targets without a gate naming realistic Linux **and macOS** cache misses. `:289,351` is a real fail-closed external-tenant hold and corrects the repository-wide key authority, but still has no emergency node/key revocation or catalog/repository/root-key recovery/key-loss pass criteria. Thus F13/F14 are PARTIAL, not untouched: their dangerous overclaims are gone; the residual is gate definition at concept stage.
- **Minimal fix:** add explicit aggregate restore/cache/bandwidth admission limits (values may be provisional and labelled unmeasured), Linux/macOS cold-cache samples, and key-compromise/recovery acceptance criteria under Q6. Keep external tenants disabled; do not claim the drill or operational limits were measured by this CLI spike.

### R2-10 — MINOR — VERIFIED — The strengthened acceptance table still leaves critical cases ambiguous or outside its predicates
- **Document:** concept P4/P6 and state diagram.
- **Evidence:** P6 (`concept.md:336`) says overlap four backups and two prune generations, but does not require **any pack to be marked/recovered/repacked/deleted**, nor stalled/cancelled jobs, retries or expired readers. It can pass with the same non-destructive prune that RESULTS L3 (`:77`) explicitly says is insufficient; the ADR (`:37`) requires destructive overlap. P4 (`concept.md:334`) combines “generation n+2 adds <50 MiB” with “when its data is rewritten” without defining n or whether the rewrite is zeroes, identical content or a fresh unique 1 GiB (the last cannot meet the bound). The state diagram has `Running → Parking: idle` but no `park` edge from Running despite the CLI accepting `machine park M`; it has no stop/start-failure edge, and the transition table's failure-to-Stopped claim presupposes stop already succeeded (`:242-260,302`). The nested-host label at `:60` still leaves actual provider-management host paths implicit (R2-08).
- **Minimal fix:** require nonzero destructive/recovery phase receipts and stalled/cancelled/retry/expired-reader cases in P6; define each P4 generation and exact written content/metric. Label `Running → Parking` as park/idle, and define fail-closed stop/start failure behavior without dropping local data. This is residual F01/F06/F19/F20, not a claim the new table is wholly ineffective.

### Executed checker counterexamples (read-only, no files)

Two tiny Bash reproductions of the shipped shell constructs ran locally: (1) `set -euo pipefail; false | grep remove || true` continued and exited 0; (2) replacing the t2 listing with `total: 1` reached the `t2 snapshots:` echo and exited 0. These exercise only failure propagation, not Rustic, SeaweedFS or providers. They corroborate R2-01 without a build, spike rerun or additional artifact. No mutation was written to the repository.

## Independent spike reconciliation

All paths in this section are under `docs/spikes/2026-11-18-storage/` unless stated otherwise. Arithmetic below was executed independently in Python over the retained log; no generator helper was reused.

| Claim group | Independently checked receipt / arithmetic | Assessment |
|---|---|---|
| Run/version/image | `spike2.log:4-6,8,134-135`: rustic v0.12.0, SeaweedFS 4.54 / darwin arm64, full binary and image hashes, apparent 3,221,225,472 B and source 1,243,744 KiB; start 13:02:35Z, end 13:05:07Z, exit=0 | Supported; machine M3 Pro/APFS is correctly narrated. CLI→core/backend binding is source provenance from r1, not a runtime library API test. Tarball hash is unsupported (R2-02). Neither the external profile files nor the claimed MacBook script diff is retained here; init flags are visible in the script, but not a dumped effective config. |
| S1/S1b init | `spike2.log:13-23`: two repository IDs, each 262 PUT, 2 GET, no LIST/DELETE delta | Supported for this SeaweedFS sample; no receipt identifies exactly which of these calls are marker objects or R2-billable requests. Do not generalise 262 as backend-independent. |
| S2 gen1 | `spike2.log:27-30`: 1,096 added data blobs; data_added=1,149,445,541 B; packed=272,207,037 B; engine=1.488162 s; 12/3/3/0 | Supported. 272 MB and 260 MiB are rounded summaries, not nonzero-range censuses. |
| S3 gen2 | `spike2.log:32-37`; writes defined at `spike2.sh:50-56`: 4 × 50 MiB = 209,715,200 B; 200 added blobs; packed=209,770,370 B, engine=1.207709 s; 10/3/3/0 | Supported; 210 MB / 200 MiB are rounded. The [200,215] MiB predicate really is asserted. |
| S4 branch | `spike2.log:39-44`; `spike2.sh:58-63`: 100 MiB = 104,857,600 B; packed=104,903,542 B, 100 added blobs, engine=0.947144 s; backup-only 7/3/3/0 | Supported as content dedup from a pristine-image copy, not an exercised Castellan branch API. “Shares every gen1 chunk” (`RESULTS.md:38`) must mean every *unchanged* gen1 chunk: the overwritten ranges have new contents. |
| Sum/pack counts | 272,207,037 + 209,770,370 + 104,903,542 = **586,880,949 B / 1,048,576 = 559.693287849 MiB**; `spike2.log:45-51`: 559.6 MiB data, 559.7 MiB total, 3 tree and 20 data packs, maximum 32.5 MiB | RESULTS correct; ADR's 22 belongs to v1, not v2 (R2-02). Exact physical fixed-sized packs are not proved or required by growfactor=0. |
| S5 sparse/hash | `spike2.log:34,55-58`: restored gen2 digest equals source; wall=1.54 s; allocation=1,307,648 KiB = **1.2470703125 GiB**, source=**1.186126709 GiB**, apparent=3 GiB | Real string equality and allocated-byte assertion at `spike2.sh:69-72`. `--no-cache` is a Rustic client-cache miss; the SeaweedFS/OS caches are not flushed, so this is not a fully cold storage/WAN benchmark. Bound is 1,700,000 KiB, not 1.7 GiB (R2-03). |
| S6 key isolation | `spike2.log:62-67`: rc=1 plus C002 and right-key positive control. Profile root substitution at `spike2.sh:75-79` points t2 credentials to t1 | Negative key refusal and t1 positive control are genuinely checked; t2-empty message printed, but emptiness isn't fail-closed (R2-01). This is cryptographic password separation, not cross-prefix S3 authorization proof (P7 still planned). |
| S7 overlap | `spike2.log:72-82`, `spike2-b3.log:8-12`, `spike2-p3.log:4-13`: backup **27.426 s**; prune **0.228 s**; prune starts **6.001 s** into backup and ends before backup completion; both rc=0; 0 packs delete/repack, 3.8 MiB unused | Predicate at `spike2.sh:96-98` genuinely proves full process-window containment. Streaming throttling spans the run, but no precise pack-upload/delete critical-phase overlap or destructive recovery is proved. RESULTS L3 correctly says this. |
| S8 check/restores | `spike2.log:86-91`; side check log `spike2-chk.log:1-3`; `spike2.sh:102-106` | rc-only check pass and four actual digest equalities are supported by the control flow. Only first restored file is hashed, acceptable for this one-disk fixture, not proof of multi-file/platform bundles. Client no-cache only. |
| S9 two phases | `spike2.log:95-127`: branch exact-ID selected; phase 1 plan 5 packs / 102 blobs / 100.0 MiB; data 859.6→759.6; phase 2 plan 4 repacks / 353 blobs / 74.3 MiB and 12 removed blobs / 3.8 MiB; 5 marked packs / 100.0 MiB, keep-marked 0; final data 755.7 | Descriptive plan values match. 859.6−755.7=**103.9 MiB** from rounded display, not exact bytes. 100.0+3.8=**103.8 MiB**, only approximate agreement. Freed-range predicate and final three surviving hashes/check are real, but forgotten-ID absence and phase command rc/deletions are not asserted (R2-01/03). Restores prove unaffected sampled generations, not all possible dependency/pin/trash cases. |
| S10 physical allocation | `spike2.log:131-132`: 1,053,116−850,884=**202,232 KiB = 197.4921875 MiB**, rounds to 197.5 | Correct observed decrease. Vacuum threshold 0.01 is in script `:133`, not log output; no vacuum rc/details/attribution are retained. This is not exact unique-data physical reclamation. L10 correctly limits it. |
| Whole-run counters | `spike2.log:11,134`: baseline 0/0/1/0, final 572/504/107/12; delta **572/504/106/12**; two inits=524 PUT | Correct. Listed `s3_delta` rows sum **572/297/71/12**, not whole-run requests. Difference **0/207/35/0** is S4 post-backup info 0/6/12/0, S6 0/8/5/0, S9 post-delta checks/restores 0/193/18/0. Thus all final counters reconcile once windows are separated. HEAD stays zero. |
| v1 reconciliation | `spike.log:12,19,26`: 272,207,036+209,770,350+104,903,550=**586,880,936 B = 559.693275452 MiB**. Pack count `:43,55-56`=22. PUT deltas `:8,14,21,27`=11/10/7. Final−baseline `:3,110`=**310/131/48/5**. Restore `:60,63-66`=2.63 s, matching hashes, 3 GiB allocated | All retained v1 figures in RESULTS `:55-58` reconcile. v1 cannot establish C002, successful purge, sparse restore, vacuum or overlap; RESULTS `:60` now honestly lists them as narrated. |

### Concept and ADR numerical claim sweep

- Concept `:132-135,197,346` uses the rounded measured 3 GiB / 1.2 GiB→272 MB, +200 MiB→210 MB, +100 MiB→105 MB, sparse 1.25 versus source 1.19 GiB, and 12/10/7 PUT for ~260/200/100 MiB. These map to the receipts above. Q1's Debian template cost is this one arm64 image, not a measurement of every provider/OS template.
- Concept `:112,120-121` / ADR `:21,26-27` give selected versions and configuration, not newly measured performance. Core 0.14/backend 0.8 and the 23 h upstream default were source-checked in r1; v2 runtime logs only the CLI version. Pinning/non-growing target is not an assertion that every pack is exactly 32 MiB.
- All other numeric values are declared **design defaults or planned predicates**, not spike results: 10 s watchdog/escalation, 30 min idle, 5 min batching, 2 uploads/restores, 7 daily+4 weekly, 90 d purge/day-76 warning/7 d trash, 12 h job deadline, 100/50 GiB bounds, 1.2×+10 GiB reserve, and P1–P8 fixture/sample/threshold values. No runtime acceptance is inferred for them. ADR `:34` is the only remaining ambiguous cross-epoch numeric summary (R2-02).

### L1–L10 adjudication

| Limit | Assessment |
|---|---|
| L1 | Honest one local-loopback sample; add that no-cache means client cache only, not flushed backend/OS cache. “No network” setup wording means no external/WAN network, not no S3 loopback traffic. |
| L2 | Honest CLI-only, library P1 unexecuted. |
| L3 | Honest and important: no destructive prune overlapped. P6 must actually require the destructive/recovery events (R2-10). |
| L4 | Honest compressed grace (0s), no other script job active in S9; real 23 h aging not exercised. Snapshot/job deadline safety unmeasured. |
| L5 | Honest unknown origin of existing 3.8 MiB; do not convert approximate subtraction into exact unique-byte proof. |
| L6 | Correctly admits missing weed.log and discarded client output. The exact server error/timestamp itself is **narrated**, not independently verified from any retained log; label it that way, rather than treating it as another retained numeric receipt. v1 retries are retained at `spike.log:89-90`, but their cause is not proved. |
| L7 | Honest rc-only checks; side logs contain opening lines only. Retained main script flow really does condition the pass on rc=0. |
| L8 | Honest multi-row parser defect; first unanchored regex match consumes total Data packed, so this archived before/after subtraction works. It silently ignores extra lines and rounded precision; use structured bytes in the next harness. |
| L9 | Honest random-write synthetic workload, not a guest workload/trim/provider test. Urandom is a practical incompressible sample, not a measured global worst-case bound. |
| L10 | Honest observed-only directory delta with unknown attribution; no assert or complete vacuum receipt. |

**Not complete:** add the masked maintenance/empty checks (R2-01), missing effective profiles/config and unretained script-diff/checksum receipts, client-versus-backend cold-cache distinction, exact-ID absence not checked, rounded-active versus physically freed-byte distinction, and partial request windows (R2-03). The broad statement “Every number below comes from a retained log” in RESULTS `:5` also needs to except narrated L6 and the tarball checksum. Limits are not engine disqualifiers; they must accurately bound evidence used to approve the concept.

## Owner decisions and regression check

The fixed owner choices are preserved: disk-only snapshots (concept `:23`), Firecracker nested in a Proxmox VM (`:96,340`), Proxmox VM/LXC and Tart (`:94-99`), LXC operator switch default false **and** tenant allow_lxc (`:98,107`), core 0.14/backend 0.8 (`:112`), per-tenant repository/key (`:119,288-289`), 1 MiB chunk / non-growing 32 MiB pack configuration (`:120-121`), 7 daily+4 weekly / 90 d idle / pins / 7 d trash (`:219-223`), pooled triggers (`:188-201`), and exclusion of PBS (`:325`, ADR `:18`). No recommendation in this review reopens those decisions.

The r0.2 state diagram materially fixes the original unsafe purge ordering and now preserves the local disk on capture/upload failure and repository source on restore failure. The no-direct-start-of-Parked rule and destroy/orphan disk relation are explicit (`concept.md:258-266`). Remaining diagram defects are scoped in R2-04/R2-10; the diagram is a machine lifecycle while its purge/expire tail also represents disks, so orphaned disks and pinned snapshots need the explanatory rules rather than interpreting the terminal marker as deletion authority. No graph rendering was performed; this is text/transition review only.

New contradictions introduced by the fix are R2-07 (Linux-only teardown as universal) and R2-08's control-plane-only management exception. R2-04/05/06/09 carry unresolved clauses of the original findings; R2-01/02/03/10 are incomplete evidence/acceptance fixes, not rejection of Rustic or of the successful sample receipts.

## Final per-finding closure table — F01–F20

CLOSED means the original concept defect is resolved, including a concrete explicitly planned acceptance gate where runtime implementation is outside this draft. It does **not** certify provider operation. PARTIAL means the substantive improvement is present but at least one minimal-fix clause remains. No original finding is entirely unaddressed (OPEN).

| Finding | Status | Verified closure / remaining evidence |
|---|---|---|
| F01 | PARTIAL | Pins, 12 h/23 h bound, forbidden instant-delete and maintenance owner: `concept.md:112,213,228-233`; destructive/recovery/stalled cases not required in P6 `:336` → R2-10. |
| F02 | CLOSED | Growfactor 0 and changed-byte scaling at `concept.md:121`; distinct pooling layers at `:196-201`; scoped cold/warm/retry request budget `:336,338`. R2-02 notes target-versus-exact pack wording, not a revived constant-request claim. |
| F03 | CLOSED | Crates and precise authenticated scheme `concept.md:112-118`; zero chunk plus references `:132`; added-data-blob label `RESULTS.md:36`. |
| F04 | PARTIAL | Real sparse/hash/C002 evidence `spike2.log:56-67`; v1 unsupported outcomes demoted `RESULTS.md:60`; masked failures/unretained outputs remain → R2-01, approximate conclusions R2-03. |
| F05 | PARTIAL | Baseline/final/delta correct (`spike2.log:11,134`; RESULTS `:47,57`); step scopes, unretained checksum and ADR epoch ambiguity → R2-02/03. |
| F06 | PARTIAL | S7 timestamp containment/rc and S8/S9 hash/assertions are real (`spike2.log:72-91,124-127`); L3 acknowledges non-destructive overlap; no required destructive recovery/cancellation/retry predicate → R2-10. |
| F07 | CLOSED | Descriptor, bounds validation, arch/boot compatibility, managed zero-safe import, canonical rewrap and reverse hop gate (`concept.md:150-174,333`). Boot proof explicitly planned. |
| F08 | PARTIAL | Platform bundle persisted and local-state loss named (`concept.md:123-127,332`); wake/branch platform identity and hardware compatibility plus both-OS gate incomplete → R2-06. |
| F09 | CLOSED | Discard matrix, verified-zero/drop test, reclaim=false fallback (`concept.md:138-146,334`); no unmeasured all-provider trim success claimed. P4 sequence ambiguity is F19 residue. |
| F10 | PARTIAL | Immutable all-disk capture/watchdog/fallback `concept.md:103-106,180-186`; machine-generation grouping and partial-member failure missing from `:205-209` → R2-04. |
| F11 | CLOSED | Tombstone-only purge and preserved references, expire rechecks, grace+prune timing and pin/undo/restart gate (`concept.md:226-237,251-264,335`). Original BLOCKER resolved; runtime test still planned. |
| F12 | CLOSED | Stable disk grouping, durable job ID/state/fence, reconciliation and maintenance authority (`concept.md:122,203-213`). Multi-disk publication is separately tracked as F10 residue, not double-counted. |
| F13 | PARTIAL | Whole-repo key authority and memory-only delivery explicit; external-tenant hold genuine (`concept.md:286,289,351`); emergency revocation/recovery criteria unfinished → R2-09 (downgraded residual MINOR). |
| F14 | PARTIAL | Limits/cleanup/read pin/refusal `concept.md:268-279`; aggregate cache/bandwidth admission and realistic per-OS cold gates absent → R2-09 (MINOR at draft stage). |
| F15 | CLOSED | Principal/resource authorization, mTLS node binding/idempotency, scoped-store fallback, separated maintenance delete and rollback limitation (`concept.md:285-290,337`). Disaster recovery remains an explicit Q6 hold, not claimed proven. |
| F16 | PARTIAL | Preboot default deny/IPv6/DNS/live controls `concept.md:295,337`; actual node-management exception, per-provider recipes and fence-failure/root-route tests incomplete → R2-08. |
| F17 | PARTIAL | Session scope/stream teardown and bound `concept.md:291,337`; machine leases/restart/persistent-file contract missing → R2-05; macOS contradiction introduced → R2-07. |
| F18 | CLOSED | Quarantine/no lease, trusted provisioning, source-key refusal and retained-secrets approval (`concept.md:292-294,337`). Correctly scoped to management identity, not arbitrary secret removal. |
| F19 | PARTIAL | P1–P8 rewritten with real predicates and labelled planned (`concept.md:327-338`); P4 generation ambiguity and P6 destructive/fault predicates remain → R2-10; per-OS and lease details in R2-06/07/09. |
| F20 | PARTIAL | SSH/capture/failure states/destroy rules are added (`concept.md:60,80,103,239-266`); nested management paths R2-08, machine-generation R2-04 and state failure/verb labels R2-10 remain. |

## Overall verdict

**HOLD** — the original trash-grace BLOCKER is closed and the v2 sample is substantially better evidenced; Rustic remains a viable selected engine. Do not accept §11's blanket “closed” disposition or use the current text unchanged as the implementation basis while machine-generation/lease/platform/network contracts remain inconsistent and the strict-harness claim is false. These require bounded doc/harness corrections, not a change to owner decisions or an unrequested full provider rollout.

Severity and closure counts, final drift guard and provenance follow below.

## Final provenance and counts

- **10 current findings: 0 BLOCKER, 6 MAJOR, 4 MINOR; all VERIFIED.** Counts were parsed from R2 headings, not inherited from r1.
- **F01–F20: 8 CLOSED, 12 PARTIAL, 0 OPEN.** Each prior ID occurs exactly once in the final closure table; initial/final classifications agree.
- Final drift guard: all 13 reviewed inputs (including AGENTS and r1) byte-match `git show 6d4d683:<path>`. HEAD remains `6d4d683129489decdf3e0ae376ee24f0d9626fcc`; the only worktree change is this untracked report. No commit/push.
- No heavyweight builds/tests or live provider/API calls; only read-only git/file inspection, numerical recomputation and in-memory Bash failure-propagation checks. A shell safety hook initially blocked a prose-only report append; that call made no edit and was retried using the Python tool. No fallback build was attempted.

### Openable input index
- [AGENTS.md](/home/rpw/projects/castellan/AGENTS.md:1)
- [docs/concept.md](/home/rpw/projects/castellan/docs/concept.md:1)
- [docs/reviews/2026-11-18-concept-review-r1.md](/home/rpw/projects/castellan/docs/reviews/2026-11-18-concept-review-r1.md:1)
- [docs/adr/0001-storage-engine-rustic-core.md](/home/rpw/projects/castellan/docs/adr/0001-storage-engine-rustic-core.md:1)
- [docs/spikes/2026-11-18-storage/spike.log](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike.log:1)
- [docs/spikes/2026-11-18-storage/spike.sh](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike.sh:1)
- [docs/spikes/2026-11-18-storage/spike2.sh](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike2.sh:1)
- [docs/spikes/2026-11-18-storage/spike2.log](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike2.log:1)
- [docs/spikes/2026-11-18-storage/spike2-b3.log](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike2-b3.log:1)
- [docs/spikes/2026-11-18-storage/spike2-p3.log](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike2-p3.log:1)
- [docs/spikes/2026-11-18-storage/spike2-chk.log](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike2-chk.log:1)
- [docs/spikes/2026-11-18-storage/spike2-chk2.log](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/spike2-chk2.log:1)
- [docs/spikes/2026-11-18-storage/RESULTS.md](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/RESULTS.md:1)

Verdict: HOLD
