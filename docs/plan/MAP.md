# Castellan work map

Updated 2026-11-19. The orchestrating thread owns this file. Lanes report through `docs/plan/handback/<lane>.md`.

> **2026-12-09 — direction change.** [Concept r0.6](../concept.md) (now r0.6.3) re-centers Castellan on isolates (image → create → exec/files → snapshot → branch → destroy), with a hidden microVM as the proposed default backend. The destination, gate checkpoint and waves W1–W14 below describe the r0.5 machine model and are **historical** until the r0.6.3 slice list (concept §8, A0–A8) is reviewed. Do not start new VM-provider work from this map; use [concept r0.6.3 §8](../concept.md#8-minimal-slices-for-agent-sandboxes-on-the-homelab).

## Destination

Castellan v1 on the homelab: an isolate API, CLI and node agents running the proposed microVM backend, with the r0.5 gate evidence (P1 accepted; P2 Tart measured, Proxmox/Firecracker HOLD) carried as input and the r0.6.3 slices A0–A8 green.

## Starting point

- Concept r0.5 approved for spikes. ADR 0001 (storage), 0002 (console baseline) and 0003 (inventory and tokens) reviewed for design only.
- P1 passed. P2 and P4 passed on Tart. P2 on Proxmox VM, LXC and Firecracker: runs exit 0, review **HOLD** (7 partial).
- No control plane, CLI or node agent exists. Spike code: `docs/spikes/**` (Rust `snap`, Python harnesses).
- Homelab gateway to port from: `/home/rpw/work/castellan-pr/castellan` (read-only input, concept §8).
- From here the gates run against the real crates, not new throwaway scripts. ADR 0004 records this for review.

## §9 gate checkpoint — 2026-11-26

| Gate | Current evidence and next requirement |
| --- | --- |
| P1 | Passed through the library on a private SeaweedFS fixture. [Current locked crate evidence](handback/store.md); real-credential consumption stays gated on panic and signer-log policy. |
| P2 | Tart Linux/macOS passed historically. Proxmox VM/LXC and nested Firecracker remain HOLD. [Offline boundary evidence and installed preflight request](handback/p2-hold.md); installed witness/replica proof and exact live custody are not established. |
| P3 | No provider round trip. The [D-06 descriptor check](../../crates/castellan-disk/receipts/idmap-green.log) reduces one source gap; generation/root binding, canonical validation, adapter custody and target delegation remain open. |
| P4 | Tart Linux measured `reclaim=true`, Tart macOS `reclaim=false`. Proxmox and Firecracker discard/prune measurements are not run. |
| P5 | [Catalog draft check](../spikes/2026-11-26-catalog-ddl/RESULTS.md) only. Requires executable lease, park, recovery, retention and provider transactions. |
| P6 | PUT/retry counting and controlled backup/prune overlap are not verified. No pooling budgets, concurrent recovery or stale-writer fence acceptance. The catalog check is not evidence for these. |
| P7 | No end-to-end acceptance. Requires authenticated integrated API, guest/session lifecycle, actual network policy with live controls, and node isolation; configured rules and offline auth models do not qualify. |
| P8 | Not run; after P5/P6, authorized R2 resources and credentials, then measured cold/warm samples. |

## Workstreams

| ID | Work | Closes | Depends on | State |
| --- | --- | --- | --- | --- |
| W1 | P2 Proxmox hold: reservation, exact volume custody, store endpoints, teardown | P2 | — | **HOLD**; [R-02 and R-12 closed in source; R-03 endpoint fix confirmed; isolation follow-up passed in a Linux fixture](handback/p2-hold.md); cluster reservation, LXC block equality and provider qualification remain open |
| W2 | Storage crate `castellan-store` from the P1/`snap` spikes | P1 on real crate | — | [Bounded-read follow-up passed the locked gate](../../crates/castellan-store/receipts/range-limit-green.log); [P1 accepted on the reviewed baseline, credentialed integration held](../reviews/2026-11-22-castellan-store-review.md) |
| W3 | Disk descriptor, GPT validation, canonical re-wrap, platform bundle `castellan-disk` | P3 prerequisite | — | 14 synthetic integration tests and Linux cross-build passed on the D-06 baseline; [independent GO for structural range validation only](../reviews/2026-11-26-offline-continuation-review.md#2-disk-d-06--structural-ranges-only). The [canonical-use and durable-write HOLD](../reviews/2026-11-21-castellan-disk-review.md) remains. |
| W4 | ADR 0004: crates, catalog schema, job and fencing protocol, API, sign-in, build order | design for W6–W10 | — | [Proposed ADR](../adr/0004-v1-implementation-architecture.md); [Capture r4](../design/catalog-capture-r4.md) [approved for static design handoff only](../reviews/2026-11-21-catalog-capture-r4-design-review.md); remaining schema, implementation approval and runtime evidence pending |
| W5 | Port plan for the homelab gateway: keep, merge, retire | input to W7, W11 | — | **Done:** [port inventory](port-inventory.md); dispositions below |
| W6 | Catalog crate and migrations (Postgres), state machine, leases, fencing | P5, P6 | W4 | Wave 2 |
| W7 | Node agent and provider adapters (tart, proxmox-vm, proxmox-lxc, firecracker) | P2–P5 | W2, W3, W4, W5 | Wave 2–3 |
| W8 | Control-plane API and `castellan` CLI | P5, P7 | W4, W6 | Wave 2–3 |
| W9 | Storage concurrency half of P6 on the store crate (overlapping backups and prunes, PUT budget) | P6 (storage) | W2 | Wave 2 |
| W10 | Live console: sign-in, inventory, token management (ADR 0002, 0003) | console acceptance | W6, W8 | Wave 3 |
| W11 | Fences and guest agent: quarantine, session teardown, `fence_verify` | P7 | W5, W7 | Wave 3 |
| W12 | P3 cross-provider and P4 on Proxmox and Firecracker | P3, P4 | W1 cleared, W3, W7 | Wave 3 |
| W13 | P5 park, wake, purge; catalog half of P6 | P5, P6 | W6–W8; W9 for integrated storage custody | Wave 4 |
| W14 | P8 on R2 | P8 | W13, R2 bucket and credentials | Blocked on owner |

Shared resources, one user at a time: akasha scratch VMIDs 7100–7104 (orchestrator only until W1 clears) and the MacBook (verification lock). The orchestrator joins the crates into one workspace at integration.

## Decisions waiting on the owner

- **Live P2 preflight — HOLD, not ready for an owner decision.** Original set A was withdrawn. The [independent A2 review](../reviews/2026-11-26-p2-passive-preflight-review.md) held the [pinned packet](handback/p2-live-approval.md) for submission. Correct the SSH trust boundary, cancellation cleanup, receipt validation and path wording before resubmission. B still has no eligible runner or authorization.

1. **Concept r0.6, with its own review.** Proposed changes: the LXC criterion below; §6 DNS wording ("no DNS, or DNS only to the fence's own resolver", because both existing fences allow none); the added P7 checks in the port inventory §10 item 9; and a separate Tart NVRAM member in the same atomic generation rather than inline hex in `platform.json` ([disk review D-08](../reviews/2026-11-21-castellan-disk-review.md#d-08--blocker--verified-historical-size--source-inline-hex-commits-a-large-file-contract-into-small-metadata)).
   **LXC P2 criterion (R-04).** Proxmox LXC on ZFS stores a dataset, not a block device, so "SHA-256 of every restored disk" cannot be measured there. Recommended: amend §9 so dataset-backed containers pass on exported-image hash plus installed tree manifest, as r0.6 with its own review. Alternative: run the LXC lane on a block-backed storage outside the approved scratch scope.
2. **R2 bucket and credentials** for P8, through a secure prompt when W13 is done.

## Wave 1 results

### L3 `disk`: review disposition

The [independent review](../reviews/2026-11-21-castellan-disk-review.md) holds canonical import/re-wrap and durable metadata writes. The existing crate is for disposable fixtures only. Both green receipts ran the same 13 synthetic integration tests on macOS plus a Linux cross-build. The tests compare against stored `sfdisk` fixtures; neither gate ran `sfdisk`, `sgdisk`, Linux tests or a provider. The older RED used a stub and earlier tests. P3 is unchanged.

| Finding | Owner and closure gate (open unless noted) |
| --- | --- |
| D-01 | W6/W7: issue the descriptor and exact immutable member from the same authorized generation and bind the replacement root to the job's runtime disk. Test equal layouts with different non-root bytes and assert no old-root reads. |
| D-02 | W3/W7: require an adapter-verified boot disk and root identity; GPT inference is only a hint. Reject unresolved or ineligible roots before writing; prove the ESP and other partitions survive. |
| D-03 | W3: bound and verify both GPT copies, their agreement, GUIDs and the protective MBR policy before canonical admission. Retain both sector-size fixtures. |
| D-04 | W3/W7: document the exact-length stream and fresh, non-aliasing staging contract. Inject I/O and finalization failures; no partial output may publish or replace a prior generation. |
| D-05 | W3/W6/W7: bound bytes before decode, reject duplicate disk keys and compare exact disk/NIC inventory with authorized catalog and provider state. Test the limits and wrong membership before side effects. |
| D-06 | The descriptor now rejects zero-length, overflowing, and overlapping same-kind ranges on both ID axes. The [locked MacBook gate](../../crates/castellan-disk/receipts/idmap-green.log) passed 14 synthetic tests and the Linux x86-64 cross-build. W7 still owns mapping coverage, target subordinate-ID delegation and provider admission; D-06 remains partial. |
| D-07 | W3/W7: validate boot/profile and NIC identity; resolve boot artifacts from the trusted kernel inventory only. Verify provider-native Tart state and wake/branch identity before releasing the lease. |
| D-08 | [r3](../design/tart-nvram-member-r3.md) [accepted as a proposal only](../reviews/2026-11-21-tart-nvram-r3-design-review.md#evidence-limits-and-verdict): 3 carryovers closed statically, no regressions or new findings. Concept amendment needs a separate owner decision and review. W6/DDL, implementation and first durable writes are not approved; inline hex remains on HOLD. W13 owns integrated custody with W6/W7/W9 prerequisites before live retirement or expiry. |
| D-09 | Added a [test-only read-span recorder](../../crates/castellan-disk/tests/disk.rs) for both sector sizes and a virtual near-`u64::MAX` disk. The [latest MacBook attempt](/home/rpw/work/castellan-snapshots/disk-read-spans-1pqhex6_/gate.log) refused before compilation because the shared lock was busy; the test is unverified. The adapter round trip with populated boot and ID-map fields remains open. |

### L5 `port` (done 2026-11-20)

The gateway at `436761f` (clean) covers `create`, `start`, `stop`, `destroy`, `health` and `capabilities()` for `proxmox-vm` and `tart` only. It has no `capture`, `export`, `import` or `release`, and nothing for `proxmox-lxc` or `firecracker`; those come from the P2 spikes. The orchestrator re-read 10 of its 619 citations and reran one negative search; all matched. The rest rest on the lane's own re-read.

| Inventory §10 item | Disposition |
| --- | --- |
| 1, 2 Fence files outside the lane's scope; router-fence harness lives in a receipt directory | W11 opens with a ticket that inventories those files and promotes the harness |
| 3 Warm pool | Deferred: not in v1. Orchestrator default; the owner can reverse it |
| 4 DNS wording, 9 added P7 checks | Concept r0.6 (owner decision 1). Until then W11 builds no resolver |
| 5 Tenancy at the fence, 6 reapers must not be ported | Sent to L4 for ADR 0004. W7 ports the ownership checks, `destroy` and admission; it does not port `release`, `recover`, `reap` or `spawn_reaper` |
| 7 Same allocator and name-pattern weaknesses as R-01 and R-02 | Checked when L1 hands back |
| 8 No test of this code has run on Linux | New gate: the node-agent and Proxmox adapter tests run once on a Linux host before W7 is accepted. Orchestrator runs it |
| 10 Cluster firewall switch | Read on akasha 2026-11-20 (pve-manager 9.2.21): cluster firewall `enable: 1`, `pve-firewall status` enabled/running, node-level `enable: 0`. Whether node-level off affects guest rules is unchecked. Both commands also print `Failed to parse SDN config: zone not found`; cause not investigated |

## Rules for all lanes

1. Read `AGENTS.md`, `docs/concept.md` and the ADRs your ticket names before changing anything. Decisions in them are settled.
2. You share one checkout with four other lanes and the orchestrator, and it holds uncommitted work. Git is read-only for you: no `add`, `commit`, `stash`, `checkout`, `restore`, `reset`, `clean`, `worktree` or `push`. The orchestrator commits.
3. Create and edit only your owned paths. Anything else you need changed goes under "Needs parent" in your handback.
4. Skills: `castellan-platform-architecture`, `terminus-fxbuilder-offload`, `test-driven-development`. Compute-heavy commands are blocked on this host, and the terminal guard rejects command lines that name build tools. Build and test on the MacBook: copy your sources to `~/castellan-work/<id>/` with `rsync`, write the commands to a script file, run `ssh macbook 'bash -s' < script.sh`. In the script: `export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH`, and hold `~/.cache/hermes-verification.lock` with Python `fcntl.flock` for the whole build or test (pattern: `docs/spikes/2026-11-19-p2-proxmox/build-linux.sh`). The Mac has bash 3.2, Python 3.9 and no `timeout` (use `perl -e 'alarm N; exec @ARGV'`). If the guard reports it "did not finish", the command did not run: retry it.
5. Rust gate: `cargo fmt --check`, `cargo clippy --locked -- -D warnings`, `cargo test --locked`, and a `cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu` build. Each crate is standalone for now, with its own committed `Cargo.lock` and no root workspace. Pin dependencies with `=x.y.z`. Save complete stdout and stderr as a receipt in your owned paths, ending with `exit=<rc>`.
6. An S3 store for tests is a fresh loopback SeaweedFS on the Mac, started and removed by your run inside the lock (pattern: `docs/spikes/2026-11-18-p1-library/run.sh`). Refuse to start if another `weed server` is running. Read its throwaway credentials from `~/castellan-storage-spike/` into the environment; never print or commit them.
7. No homelab or provider access: no SSH to Proxmox nodes, no guests, no Tart VMs. Wave 1 needs none. Live verification is an orchestrator gate.
8. Write the failing check first for new behaviour. Minimum code that passes: no speculative abstraction, no dependency a few lines can replace. Measured numbers only; label anything unmeasured.
9. Do the work yourself: no sub-agents, no polling loops.
10. Create your handback file first and keep it current. It lists each acceptance item as verified (with receipt), source-only or blocked, then "Needs parent", then every file you created or changed and any process you left running. Your final message is one status line and the absolute path of the handback.

## Wave 1 tickets

### L1 `p2-hold` — close the source remainder of the P2 Proxmox hold

- **Owned:** `docs/spikes/2026-11-19-p2-proxmox/{p2_pve.py,p2_lxc.py,p2_fc.py,p2_fc_host.py,launch.sh,test_harness.py,RESULTS.md}`, `docs/plan/handback/p2-hold.md`.
- **Read:** [review](../reviews/2026-11-19-spikes-review-p2-proxmox.md), [re-check](../reviews/2026-11-19-spikes-review-p2-proxmox-recheck.md) rows R-01, R-02, R-03, R-12, and `RESULTS.md`.
- **Do:** meet each closure condition the re-check states for those four rows.
  - R-01: hold the scratch slots for the whole run with a mechanism every node of the cluster sees; show which allocators it excludes and name the ones it cannot. Check Proxmox behaviour against its documentation or source, not against the nodes. The mechanism must not change datacenter, firewall or network configuration.
  - R-02: record the exact volume IDs this invocation allocated, compare the full before and after allocation on import, and use that record, not same-VMID name syntax, at every destructive call (VM destroy and CT clearing).
  - R-03: store endpoints private to the run or reserved for it; ownership checks tied to the connection actually used, including the volume port.
  - R-12: check the result of the reboot request; make the microVM kill run before shared cleanup even when it raises; retire the coordinator group handle once absence is proved; keep an explicit unresolved state on any teardown failure.
- **Not yours:** R-04 (decision pending), R-05 and R-11 (later receipts exist), any log file, any live run.
- **Accept:** one offline regression per change in `test_harness.py`, seen failing before the fix and passing after; whole suite passes with `python3 -B test_harness.py` (light, runs on this host); `bash -n launch.sh`; a "Source changes after the serial reruns" entry in `RESULTS.md` that claims no closure and no live evidence.

### L2 `store` — storage crate

- **Owned:** `crates/castellan-store/**`, `docs/plan/handback/store.md`.
- **Read:** [ADR 0001](../adr/0001-storage-engine-rustic-core.md), concept §5.1–§5.6, `docs/spikes/2026-11-18-p1-library/` (source and RESULTS), `docs/spikes/2026-11-18-p2-tart/snap/`.
- **Do:** a library crate over `rustic_core =0.14.0` and `rustic_backend =0.8.0` (OpenDAL S3 only, as in the P1 manifest) that the node agent will call. One tenant repository with fixed 1 MiB chunks and fixed 32 MiB packs; back up one member from a file or a stream under a stable host field and tags; restore sparse by content; list; forget exact IDs; two-phase prune; check; byte-range read. The catalog decides generations, so the crate works on member snapshots and treats the platform bundle as opaque bytes. Derive the interface from what the spikes actually call. Secrets never reach logs or error text.
- **Accept:** the P1 pass criterion of concept §9 exercised through the crate's public interface against loopback SeaweedFS on the Mac, with a receipt; rule 5 gate green.

### L3 `disk` — disk descriptor and canonical layout

- **Owned:** `crates/castellan-disk/**`, `docs/plan/handback/disk.md`.
- **Read:** concept §5.1 (platform bundle), §5.3, §6 (untrusted input), §9 P3.
- **Do:** a versioned, serialisable disk descriptor and platform bundle with the fields §5.1 and §5.3 list; GPT reading that treats the table as untrusted (bounds against disk size, overlap, sector size, integer overflow); the byte range of the validated root partition; re-wrap of a root filesystem into the canonical disk using the stored GPT and ESP of its source generation. No provider code, no root, no loop devices.
- **Accept:** unit tests on synthetic images built in the test, including hostile tables (overlap, out of bounds, zero length, overflowing LBAs) and a round trip `canonical → root range → re-wrap → byte-identical`; rule 5 gate green. State the GPT dependency choice (crate at a pinned version checked against its source, or hand-written) and why.

### L4 `arch` — ADR 0004, v1 implementation architecture

- **Owned:** `docs/adr/0004-v1-implementation-architecture.md`, `docs/design/**`, `docs/plan/handback/arch.md`. No code.
- **Read:** the whole concept, ADR 0001–0003 and their reviews, this map.
- **Do:** status "Proposed". Keep it lean: one control-plane binary serving API and console, one CLI, one node agent.
  - Crate map with dependency direction; `castellan-store` and `castellan-disk` are fixed inputs.
  - Postgres schema as reviewable DDL in `docs/design/`: tenants, principals and grants, API tokens with issuance keys, console sessions, nodes, machines, disks, generations and members, pins, trash, leases, jobs, writer and maintenance leases with fencing tokens, audit. Show which constraint enforces each invariant of §5.5, §5.6, §5.8 and ADR 0003.
  - Machine and job state machines; the node protocol (enrolment, mutual TLS, who initiates, idempotency, fencing, deadlines).
  - HTTP API resource list that mirrors concept §7 one to one, plus the inventory reads and token operations of ADR 0003. Authentication per credential type. Trusted sign-in: generic OIDC, no provider named.
  - Stack choices with the current version of each dependency, a URL per claim, and its API checked against source at that version.
  - Build order as tickets for W6–W13: owned paths, dependencies, and the §9 criterion each ticket must pass.
  - Mermaid: one data-flow diagram with controls, one entity diagram. Render-check every block with a real renderer, or say that none was available.
- **Accept:** every concept invariant named above maps to a schema constraint, a protocol rule or a named test; concept edits you need are listed under "Needs parent", not made.

### L5 `port` — port plan for the homelab gateway

- **Owned:** `docs/plan/port-inventory.md` (also your handback). Read-only everywhere else; never modify `/home/rpw/work/castellan-pr`.
- **Read:** concept §4, §6, §8; `/home/rpw/work/castellan-pr/castellan` (`src/`, `checks/`, receipts). Record its HEAD and whether it is dirty.
- **Do:** for each module and check script: keep, merge or retire, with `file:line` evidence, the provider-contract call or fence it serves, and its target (node agent, provider adapter, fence, guest agent). For each fence, state which §6 and P7 conditions its existing receipts cover and which need re-verification. PBS-backed disks retire. List pitfalls the code already encodes that the new adapters must keep.
- **Accept:** every source file and check script appears exactly once; every claim cites a line.

## Out of scope

Memory snapshots, Windows guests, public ingress, lazy boot (concept §1, Q2).
