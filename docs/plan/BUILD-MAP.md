# Castellan build map: agent-sandbox slices A0–A8

Created 2026-12-09 against [concept r0.6.6](../concept.md) §8, which stays the contract: the slice outcomes, proofs and dependencies live there, not here. This file only assigns work, names owners and records status. Each builder works on a branch and needs independent review before completion. The original PR stack targeted `castellan/concept-r06`. [PR #12](https://github.com/NevrLabs/castellan/pull/12) targets `main`; by owner request its [API and microVM gates](../../.github/workflows/offline.yml) run on GitHub-hosted Ubuntu instead of the MacBook. [PR #17](https://github.com/NevrLabs/castellan/pull/17) adds the guest gate there. The host stop remains in effect. Nobody pushes `main`.

## Waves

| Wave | Slice | Part | Builder | Reviewer (after build) | Branch | Needs live host | Status |
|---|---|---|---|---|---|---|---|
| 1 | **A0** | guest-agent crate + node-side channel, offline half | `deepseek` (overflow) | `opus` (untrusted-guest boundary) | `castellan/a0-guest-agent` | no | PR #3 built on `deepseek` (devin-swe lane hung; overflow until the lane returns to native Devin after 05:01Z); `opus` review 3 **APPROVE** at head 1061153 (rounds: HOLD, HOLD, APPROVE); minors N11-N17 and open items O1-O7 below |
| 1 | **A4a** | catalog, HTTP API, token auth, tenant scoping, fake adapter | `deepseek` | `fable` (authz and approval rules) | `castellan/a4a-catalog-api` | no | review 1 HOLD; review 2 HOLD (N1 fence, N2 snapshot semantics); `fable` review 4 **APPROVE** at head d9c2aa3 (rounds HOLD, HOLD, HOLD, APPROVE; Q1-Q5 minor residuals fold into A4b's first commits; done on its proof row apart from M11/m7) |
| 2 | **A2** | image build tooling (offline), then live image run | `devin-swe` | `sonnet` | `castellan/a2-image-build` | live half | waits for A0 |
| 2 | **A1** | microVM adapter: launcher, jailer config, NIC-less attestation (offline half) | `deepseek` | `opus` | `castellan/a1-microvm-adapter` | live half | A0 approved; offline library half built on `deepseek` (PR #4 at head a95d6f4, stacked on PR #3: launch config, jailer argv, NIC-less attestation decider, admission limiter, O8; guest 65 tests / 43 mutations, microvm 45 tests / 15 mutations; macOS blocks AF_UNIX send even with MSG_DONTWAIT, so O_NONBLOCK re-assert is paired); `opus` review 1 HOLD (M1-M11); fix round built (head 5cbb350); `opus` review 2 HOLD (M3 vsock peers unfounded on real sockets, M8 chroot check misses hardlink/bind-mount identity, N1 line-boundary evidence cut passes, N2 golden jailer argv has an io.max= form the real v1.18 jailer rejects); fix round 2 built (head d6c285d: M3 host-feedable socket model, M8 chroot file identity, N1 evidence trailers + per-tid threads, N2 two-part cgroup args, ADR 0009 corrected; microvm 134 tests / 107 mutations, guest gate binds 128 inputs); `opus` review 3 HOLD at d6c285d (M8, N1, N2 closed; M3 still open as N10 the node-identity peer check was deleted, N11 every isolate shares /vsock.sock so two isolates refuse each other; minors N12-N18); fix round 3 built (head 2809b4b: node-identity peer check restored, per-isolate vsock UDS naming, sock_diag reader, ChrootPlan constructor-only, ADR 0009 line fixes, PR body rewritten; 154 microvm tests, 133 mutations / 148 RED); `opus` review 4 running; ADR 0009 ready for acceptance review, Proposed until the owner approves L5; the Adapter-trait glue waits for A4a approval; live-half items L1-L7 below |
| 2 | **A4b** | approvals, leases, TTL, restart replay | `deepseek` | `fable` | `castellan/a4b-approvals-leases` | live half | `fable` review 1 HOLD at 77ea888 (R1, R2); fix round built (head ba3983f: R1/R2 closed on every guest-facing route, R3-R12 closed, 86 red receipts at head, gate 21 unit + 93 integration; branch now approval-gated and leased; R4(i) and the publication item answered by removal, judged in review 2); `fable` review 2 **APPROVE** at ba3983f; minors N1, N2, N4-N8 landed at head c79a4ee (gate-13: 23 unit + 102 integration; reserve transactions pinned to read committed, ADR decision 15); PR #5 ready to merge on owner OK; not done on its proof row: the publication item (A2) and the live items |
| 3 | **A3** | snapshot and branch, stopped | `devin-swe` | `sonnet` | `castellan/a3-snapshot-branch` | live | waits for A2 |
| 3 | **A5** | egress fence: rule generator and host-side harness | `devin-swe` | `neon` (fence strength) | `castellan/a5-egress-fence` | live | waits for A1, A3, A4b |
| 3 | **A6** | MCP / toolgw adapter over the HTTP API | `deepseek` | `sonnet` | `castellan/a6-tool-surface` | live | offline half built on `deepseek` (PR #6 at head ecc93fc, stacked on PR #5: 10 MCP tools over the HTTP API, m7 header timeout + connection cap in the API crate + ADR decision 18, gate-13/gate-14 green, 11 red receipts; no castellan-api dependency — tests spawn the shipped binary); `sonnet` review 1 HOLD at ecc93fc (N1 non-UTF-8 line ends the session with exit 0, N2 unbounded line length, N3 unescaped path segments let sandbox_destroy reach tokens/approvals, N4 idempotency key is a pure function of the JSON-RPC id and collides, N5 reqwest proxy/redirect defaults can leak the bearer token, N6 accept-loop error kills the control plane, N7 shipped serve values unwitnessed; Q1-Q11 minors); fix round dispatched on `deepseek` |
| 4 | **A7**, **A8** | park/resume; concurrency, admission, isolation checklist | `devin-swe` | `opus` for A8 | per slice | live | offline half merged ([PR #12](https://github.com/NevrLabs/castellan/pull/12), `dc9b75f`): `opus` **APPROVE** at head `1830137` with both hosted gates green (24 A7 and two A8 mutation proofs). Review minors merged in [PR #13](https://github.com/NevrLabs/castellan/pull/13) (`245d9af`), then AE1 in [PR #14](https://github.com/NevrLabs/castellan/pull/14) (`d22d6e1`) and AE3 in [PR #15](https://github.com/NevrLabs/castellan/pull/15) (`56e69f8`), 49 A7 proofs. AE2 below stays open. Live still held. |

Rules for the table: one `devin-swe` lane at a time; `gpt` and `glm` are overflow only (both were rate-limited at the 2026-12-09 probe); reviewers are only dispatched for the three high-value boundaries (A0 guest channel, A4a/A4b authorisation, A5/A8 fence and isolation), other slices rely on their gate receipts. A wave starts when its dependencies' PRs are reviewed, not merely opened.

## Hosts for live slices (measured read-only, 2026-12-09 ~04:28 local)

| Host | `/dev/kvm` | SVM/VMX flags | RAM total / used | Load | Other guests |
|---|---|---|---|---|---|
| pve-tc01 | present | 8 | 39 GiB / 31 GiB | 3.97 | `fxk3s-01` (k3s control plane), `talos`, `fxcompute-01`, a stopped template |
| pve-tc02 | present | 8 | 31 GiB / 24 GiB | 1.52 | `fxk3s-02` (k3s control plane), `hasst`, `fxk3s-w2`, `rivet-spike-01`, plus Docker on the host |

Concept §6.1 prefers a thinkcentre node **that is not shared with other work**, and says to stop and ask if a precondition fails. Both nodes carry a k3s control-plane VM (etcd), and `fxcluster-homelab-operations` already says to keep sandbox load off those nodes. tc02 also runs Docker, whose `FORWARD DROP` is the exact hazard behind the 2026-11-15 outage. Neither node meets the "unshared" precondition, so **no live slice starts**. Supervisor decision D2 (below) allows a capped nested VM on tc01 only after a passing pre-flight; pre-flight 2 failed on etcd latency. Offline halves do not need one.

## Supervisor decision D2 (2026-12-09 12:30 WIB): tc01 host constraint lifted, pre-flight re-run

Supersedes the earlier supervisor decision D1 ("no host touched, offline only, akasha HOLD stays"; relayed 2026-12-09 and relabelled as a supervisor call, not an owner statement). The akasha HOLD itself is unchanged. Still a **supervisor** decision (owner delegated fxcluster to the supervisor), not an owner statement. The supervisor shut down fxcompute-01 (VM 6970) on thinkcentre-01 to free RAM; Talos stays up. The supervisor allows a **dedicated nested VM on pve-tc01 under the same caps as before**, after a passing pre-flight:

- at most **4 GiB RAM and 2 vCPU**;
- memory headroom of at least **6 GiB after the VM** (the supervisor's floor, kept; not an owner rule);
- **stop if etcd latency is up**, measured this time (apiserver `/metrics` and etcd's own metrics);
- no cluster, SDN, host firewall or fxk3s-01 changes; no akasha, no tc02, no EBS; fence rules (tap, nftables) stay **inside that VM**.

Offline halves continue. Live halves may start only after the pre-flight passes. Until then: **do not touch tc01, tc02 or akasha, and create no VM.**

### Pre-flight 2, pve-tc01 (2026-12-09 12:31-12:39 WIB, read-only, measured)

Scripts: [tc01_preflight.sh](preflight/tc01_preflight.sh), [etcd_latency.py](preflight/etcd_latency.py), [etcd_native.sh](preflight/etcd_native.sh), [etcd_fsync_window.sh](preflight/etcd_fsync_window.sh). Raw output was read from the terminal, not saved to a log file.

| Reading | Value | Check |
|---|---|---|
| `MemAvailable` | 11,567,512 kB (11.03 GiB); `MemFree` 7.16 GiB; MemTotal 39.06 GiB | |
| Headroom after a 4 GiB VM | about **7.0 GiB** | **PASS** (floor 6 GiB) |
| Swap | 17.8 GiB total, 4.9 GiB used (was 7.5) | |
| fxcompute-01 | stopped; fxk3s-01 8 GiB, talos 16 GiB still running; template 7000 stopped | |
| `/dev/kvm`, nested | present, `kvm_intel nested=Y`, 8 vmx flags | PASS |
| Load / PSI avg300 | 3.83 to 6.11 on 4 threads; cpu some 16.8 to 19.1, memory 0.00, io 1.4 to 2.0 | CPU is contended |
| FORWARD policy, Docker | `ACCEPT`; docker inactive | PASS |
| local-lvm thin pool | data 57.19% | ok |
| apiserver `etcd_request_duration_seconds` (60 s and 120 s windows) | mean 18.3 ms and 17.5 ms against 13.6 ms lifetime; p50 <= 25 ms, p90 <= 50 ms, p99 <= 100 ms (bucket upper bounds) | about 30% above lifetime |
| etcd WAL fsync, three 60 s windows on fxk3s-01 | mean **14.1, 15.8, 11.0 ms** against **3.4 ms lifetime** (n 319 to 386 each) | **UP** |
| etcd backend commit, same windows | mean 3.7, 3.3, 4.1 ms against 4.2 ms lifetime | flat |
| etcd leader changes (lifetime), slow applies (lifetime) | 3, 898 | context |
| k3s nodes | fxk3s-01/02/03 and fxk3s-w2 Ready; mac-w1 NotReady (as before) | |

**Result: memory PASS, etcd latency UP, so STOP.** WAL fsync is 3 to 4.6 times its lifetime mean in all three windows, and above the 10 ms p99 that etcd's own tuning guidance names (a mean above 10 ms puts p99 above it as well). The supervisor gave no numeric threshold, so this is a judgement: I used the lifetime mean as the baseline and 10 ms as the guideline, and failed closed. **No VM was created and nothing was changed on tc01 or anywhere else.** What is not known: the cause (a just-stopped fxcompute-01 flushing, fxk3s-01's own thin-LV I/O, CPU contention at PSI 17-20), whether it settles, and the other two etcd members' fsync (only fxk3s-01 was read). The decision needed from the supervisor is a numeric etcd threshold, or a re-run after the host settles; this is not mine to relax.

## Supervisor decision D3 (2026-12-09): tc01 live VM only if a stricter re-run passes

Supersedes D2's open stop condition; still a **supervisor** decision, not an owner statement. The pre-flight stop on etcd latency was correct and is not relaxed unilaterally. Proceed with the dedicated nested VM on pve-tc01 **only if all of these pass on a re-run**:

1. A settle window of **at least 30 minutes** before the first measurement.
2. etcd WAL fsync: three 60 s windows on **each of the three members**. Pass only if **every window's mean is <= 10 ms on every member**.
3. CPU: fxk3s-01 run-queue stays **under 4.0** across the windows; if higher, report and stop.
4. Caps unchanged: VM <= 4 GiB RAM and 2 vCPU, at least 6 GiB headroom after it, no cluster, SDN or host-firewall changes, no akasha, no tc02, no EBS; fence rules stay inside the VM.

If etcd still fails after the settle window, **no VM is created**; the supervisor then places the microVM host elsewhere or parks the live half. If it passes, the numbers are recorded below as D3 evidence.

Scripts: [d3_member.sh](preflight/d3_member.sh) (per member, windowed WAL fsync and run-queue) and [d3_run.sh](preflight/d3_run.sh) (all three members in parallel plus tc01 memory, PSI and `qm list`).

### D3 evidence

Settle start: 2026-12-09 17:01 WIB. A 5 s smoke sample at 17:01 (too short to count) read fxk3s-01 17.2 ms (n=23), fxk3s-02 3.5 ms (n=22), fxk3s-03 195 ms (n=8, on akasha); fxk3s-01 run-queue mean 2.2 (max 4); tc01 `MemAvailable` 10.4 GiB, CPU PSI avg300 20.3. The real measurement is scheduled for 17:32 WIB (`d3_run.sh 60 3`); its numbers and verdict follow.

**D3 measurement, 2026-12-09 17:32:54 to 17:36:55 WIB** (31 minutes after the settle start; `d3_run.sh 60 3`, all three members sampled in the same three 60 s windows; raw output [d3_run_1732.out](preflight/d3_run_1732.out)):

| Member (host) | Window | WAL fsync mean | n | Rule (a) <= 10 ms | fxk3s run-queue mean |
|---|---|---|---|---|---|
| fxk3s-01 (tc01) | 1 | 14.65 ms | 298 | FAIL | 0.98 |
| fxk3s-01 (tc01) | 2 | 21.72 ms | 277 | FAIL | 0.80 |
| fxk3s-01 (tc01) | 3 | 13.21 ms | 296 | FAIL | 1.33 |
| fxk3s-02 (tc02) | 1 | 10.04 ms | 323 | FAIL (by 0.04 ms) | 0.84 |
| fxk3s-02 (tc02) | 2 | 8.56 ms | 301 | pass | 1.22 |
| fxk3s-02 (tc02) | 3 | 19.53 ms | 311 | FAIL | 1.25 |
| fxk3s-03 (akasha) | 1 | 30.24 ms | 262 | FAIL | 0.17 |
| fxk3s-03 (akasha) | 2 | 25.03 ms | 278 | FAIL | 0.30 |
| fxk3s-03 (akasha) | 3 | 68.71 ms | 211 | FAIL | 0.38 |

| Other rule | Reading | Result |
|---|---|---|
| (b) fxk3s-01 run-queue under 4.0 | window means 0.80 to 1.33 | PASS |
| (c) tc01 memory | `MemAvailable` 10,818,452 kB (10.32 GiB), so about 6.3 GiB after a 4 GiB VM | PASS (floor 6 GiB, margin 0.3 GiB) |
| tc01 load / PSI | load 3.23 / 3.00 / 3.56; CPU some avg300 14.0; io avg300 2.0; memory 0.00 | context |
| tc01 guests | fxk3s-01 and talos running; fxcompute-01 and template 7000 stopped | unchanged |

**Verdict: D3 FAILED. Rule (a) failed in 8 of 9 windows, on all three members. No VM was created; nothing was changed on tc01, tc02 or akasha; no retry was made.** Per D3, the supervisor now places the microVM host elsewhere or parks the live half.

What the numbers say, and do not say:
- The run-queue is low everywhere (under 1.4), so fxk3s-01's slow fsync is **not** CPU saturation on the guest. It was 11 to 16 ms before the settle window and is 13 to 22 ms after it, so the settle window did not help.
- fxk3s-02 on tc02 and fxk3s-03 on akasha are also slow, so the cause is not specific to tc01 or to fxcompute-01's shutdown. fxk3s-03 is the worst (25 to 69 ms) and lives on akasha, which is outside our grant.
- What is not measured: the cause (shared etcd write load, thin-LV or ZFS write latency, backups, or something else). Every window used an interval mean; a p99 was not read.
- Rule (c) passes narrowly: 0.3 GiB above the floor, with about 4.6 GiB of swap in use (swap free 13.1 GiB of 17.8 GiB), so a 4 GiB VM would eat most of the margin.
- Script quirk: the `rq_mean_max` column's second number (max run-queue) printed 0 in every window because of an awk comparison bug in [d3_member.sh](preflight/d3_member.sh); only the mean is valid.

### D3 diagnosis (2026-12-09 ~16:15 WIB, read-only, supervisor-approved while PARKED)

Question: is the slow WAL fsync write load, storage latency, or a backup window? Scripts: [diag_member.sh](preflight/diag_member.sh) (60 s etcd deltas per member), [diag_host.sh](preflight/diag_host.sh) (host disk deltas, backup schedules, running tasks, PSI, zpool).

| Reading | fxk3s-01 (tc01 thin-LVM) | fxk3s-02 (tc02 thin-LVM) | fxk3s-03 (akasha ZFS mirror) |
|---|---|---|---|
| WAL fsync mean (one 60 s window) | 15.95 ms (n=248) | 7.80 ms (n=257) | **63.02 ms** (n=301) |
| Backend commit mean (same window) | 6.12 ms | 4.56 ms | **101.82 ms** (n=191) |
| etcd client requests | 188/min | 495/min | 276/min |
| Host io PSI (avg10 / avg300, some) | 2.0 / 2.1 | 3.1 / 6.2 | **20.8 / 15.6** |
| Backup running now | none | none | none (cluster schedules: 01:00, 03:30, 04:30 nightly; weekly Sunday) |

Findings:

1. **Not a backup window.** No backup task is running on any host, and the cluster schedules are nightly/weekly. Nothing was running during the D3 windows either.
2. **Not etcd write load.** Client request rates are 3 to 8 per second on all members, and db sizes are tiny (17 to 19 MB). The fsyncs are small and rare, yet slow.
3. **It is the storage path, on all three hosts, worst on akasha.** fxk3s-03 shows both WAL fsync (63 ms) and backend commit (102 ms) slow, with akasha's io PSI spiking to 20% while its NVMe mirror does only ~90 to 190 write ops/s at 4 to 5 MB/s: the sync-write path is slow, not saturated. fxk3s-01 and fxk3s-02 sit at 8 to 22 ms fsync, elevated against their ~3.4 ms lifetime baseline, with LOW host io pressure (2 to 6%), meaning the hosts are not io-saturated; the latency is per-operation, invisible to throughput.
4. What this does **not** establish: the per-device cause (device health, write-cache state, other guests' writeback patterns, ZFS tunables on akasha, thin-LV allocation stalls on tc01/tc02). The 60 s windows sample means, not tails; a longer or p99-based measurement, or `iostat -x` await/util (sysstat absent), would be the next step if the owner ever wants the cause pinned further. All three hosts are different hardware with the same symptom, so no single bad disk explains it.
5. Operational read: the D3 stop was correct and stays. tc01/tc02 fsync is marginal-to-over budget even when idle-ish; akasha (which we hold anyway) is clearly pathological right now. Nothing was changed on any host.

## Out of scope for these lanes

Stellarc app deployment (concept §7.2), the Tart adapter, the gVisor adapter, a second node, Proxmox cluster/SDN/firewall changes, and anything in `docs/spikes/`, `docs/ui/`, `docs/design/` or the untracked `crates/castellan-store` and `crates/castellan-disk` work, which belongs to the thread that owns it.

## Live-host pre-flight, pve-tc01 (2026-12-08T21:37Z, read-only, measured)

Supervisor decision (21:35Z, relayed as an owner grant but not an owner statement): a dedicated nested VM on pve-tc01, at most 4 GiB RAM and 2 vCPU, nothing outside it. **Stop if memory headroom is under 6 GiB after the VM, or if etcd latency is up.**

| Reading | Value |
|---|---|
| `MemAvailable` | 7,443,332 kB (7.1 GiB); `MemFree` 5,004,852 kB (4.8 GiB); MemTotal 39.1 GiB |
| Headroom after a 4 GiB VM | about 3.1 GiB (`MemAvailable` minus 4 GiB) |
| Swap | 17.8 GiB total, 10.3 GiB free, so about 7.5 GiB in use |
| PSI avg300 (some): memory / io / cpu | 0.00 / 1.38 / 22.19 |
| Load | 4.67 / 4.19 / 4.29 on 4 threads |
| Guest memory caps | fxk3s-01 8 GiB, talos 16 GiB, fxcompute-01 16 GiB (balloon 8 GiB); balloon 0 on the first two |
| etcd fsync latency | **not measured**: the etcd metrics endpoint returned nothing from fxk3s-01 over the client-cert path |

**Result: FAIL, stop.** 3.1 GiB of headroom is under the 6 GiB floor. No VM was created and nothing was changed on the host. Raising headroom means shrinking another guest (talos or fxcompute-01) or moving work off tc01, and neither is inside the grant. Offline halves of every slice are unaffected.

## Open items carried by A4a (reviews 1 to 4)

| Item | What is open | Owner | Closing criterion |
|---|---|---|---|
| M11 | **Closed** (PR #10, ADR 0011 §5). The migration runs from a populated interim catalog, the migrated rows pass the tenant and state checks, and a failure rolls back with the interim file intact: `m11_interim_catalog_migration_populated_and_failed_preserves_file` in `crates/castellan-api/tests/api.rs`. Nothing holds A4a's proof row any more | A3 | nothing |
| P7a (N7b) | **Closed** (PR #12, ADR 0013 §1), by A7 rather than A1. `AdapterGate` caps concurrent adapter calls per isolate (`409 isolate_busy`) and globally (`503 adapter_saturated`), `Adapter::default_deadline` names the bound, and `DeadlineExceeded` carries a per-operation code (`crates/castellan-api/src/http.rs`, `adapter.rs`) | A7 | nothing |
| P7b | **Closed** (PR #10, ADR 0011 §4). `Capture` carries a consistency level and the catalog stores it in schema v4 (v3 was taken by A2's publication tables); older catalogs are refused, not migrated, and a crash-consistent capture is labelled as such (`migrations/0004_snapshot_consistency.sql`) | A3 | nothing |
| P2 (Q5) | **Closed, with the criterion restated to match ADR 0008 §13.** A guest behind a `failed` row is destroyed by exact id at startup and periodically (`sweep_failed`, `NotFound` accepted, a failure alerts). A row the reconcile moves follows §13: `creating` to `failed` is swept and destroyed; `snapshotting` to `stopped` is stopped, not destroyed, because it is the tenant's sandbox and not a failed one | A4b | The restated criterion stands unless the owner objects; then §13 is amended under its own review |
| Publication grant (A4b review 2 N3) | **Closed** (PR #9, ADR 0010 §7). A2 owns the publish route and the grant; publish refuses without a recorded human approval from the approval store, and the grant is single use (`image_publication_requires_human_approval_and_is_single_use`) | A2 | nothing |
| Inventory for a `destroyed` row (A4b review 2 R9 carried) | **Closed offline** (PR #12, ADR 0013 §2). `Adapter::inventory` lists every live guest with tenant and sandbox id, and the startup and periodic sweeps destroy a listed guest whose row is absent, destroyed or parked. Proven on `FakeAdapter` only | A4b live half | The live adapter answers `inventory` on a real guest, and a guest behind a `destroyed` row is found and destroyed on the host |
| m7 | **Half closed** (PR #6, ADR 0008 §18). The API sets a header-read timeout and a connection cap, both tested. The catalog connection is still `NoTls` (`crates/castellan-api/src/catalog.rs`), which ADR 0008 requires to become TLS before any non-loopback bind; the listener is loopback-only today | A6, before the first non-loopback bind | The catalog connection uses TLS, and the listener does not bind off loopback until it does |

Sources: [A4a review 1](../reviews/2026-12-09-a4a-review-1.md), [A4a review 2](../reviews/2026-12-09-a4a-review-2.md), [A4a review 3](../reviews/2026-12-09-a4a-review-3.md).

## Open items carried by A7 ([PR #12](https://github.com/NevrLabs/castellan/pull/12) reviews)

Persistence stays off in `serve` until all three close; only AE2 is still open. [ADR 0013](../adr/0013-a7-a8-park-resume-inventory-and-node-admission.md) requires AE1 and AE2; this map adds AE3.

| Item | What is open | Owner | Closing criterion |
|---|---|---|---|
| AE1 | **Closed offline** ([PR #14](https://github.com/NevrLabs/castellan/pull/14)). Before this, an expired persistent lease withdrew access but nothing parked the guest, and a persistent row left `creating` by a catalog failure waited for DELETE or startup | A7 builder | The expiry sweep parks the guest and settles a stuck `creating` row, and a check fails when the sweep skips either |
| AE2 | `FakeAdapter` keeps park bytes in process only; restore after losing the adapter is unproven | A7 live half | A parked sandbox resumes byte-identical through a fresh adapter process. A capture whose park never commits is removed from the backend, because the expiry sweep retries with a new capture on every pass. Overlapping parks are held to two uploads per node (concept §5.4) |
| AE3 | **Closed** ([PR #15](https://github.com/NevrLabs/castellan/pull/15)). Before this, the lost-reply checks published the row independently and no check dropped a real PostgreSQL connection at commit | A7 builder | A check cuts the connection around the commit and startup settles the row without destroying a committed guest |

## Open items carried by A0 (reviews 1 and 2)

A0's offline half first runs on Linux in the hosted guest gate (O4). Concept §8 row A1 already requires one full Linux test run, so these are acceptable for an offline slice **only as named open items**. Sources: [A0 review 2](../reviews/2026-12-09-a0-review-2.md), [A0 review 3](../reviews/2026-12-09-a0-review-3.md).

| Item | What must be shown | Gate |
|---|---|---|
| O1 (m7) | **First clause closed offline** ([PR #25](https://github.com/NevrLabs/castellan/pull/25)). Before it, nothing set `SO_SNDTIMEO`, so a node that stopped reading blocked the agent's reply forever. Every reply write is now bounded: exec replies by one absolute limit, the exec start plus the deadline plus 5 s, recomputed before each write call, so a stalled node ends the exec within about deadline + 5 s and a healthy slow reader still gets the complete `timed_out` outcome. Proven over a Unix socket pair by `a_stalled_node_ends_the_exec_within_deadline_plus_5s` and `a_slow_live_node_still_gets_the_timed_out_outcome`, each with a mutation (run 53109549188). Still open: vsock throughput is unmeasured and the 30 s client put/get budget is not sized against it; the bound is unproven over a real vsock connection; and a get or put reply has no overall limit (5 s per write, so a very slow reader can stretch one) | A1, live half for vsock |
| O2 (m8) | **Reaper closed offline** ([PR #25](https://github.com/NevrLabs/castellan/pull/25)). `exec::reap_in_background` is tested directly: a killed child handed to it leaves `/proc` and the test's own `waitpid` returns `ECHILD`, with a mutation. The handoff branch in `Group::reap` is reachable only with a child in uninterruptible sleep, which no gate can produce, so it stays proven by reading. **Accepted in writing as proven by reading (supervisor decision, 2027-01-01):** on the independent review of PR #25 at `f90b027`, whose reading found the branch sound; a live occurrence would show as `child not reapable; handed to a background reaper` in the agent's log | A1 |
| O3 (m10) | On A0 live, Firecracker host connections arrive from CID 2 and a guest-local connect (CID 1) is closed; the vsock peer check has only been compiled | A0 live, A1 |
| O4 | The whole suite runs on Linux, including `escapes::a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed`, the "leader exits first" case, `tests/spin.rs` and the two N2 trickle tests in `guards`. **Closed offline** ([PR #17](https://github.com/NevrLabs/castellan/pull/17)): the hosted guest gate runs all of it, plus the guard proofs | A1 |
| O5 (m9) | **Half closed** (PR #10, ADR 0011 §3). `FileIdentityHooks` implements `reset_identity` on two configured paths and is tested; the agent wires it when both paths are set and stays `Unwired` otherwise. Still open: concept §8 row A0's "identity-reset hook runs" is not true by default, and the hook has not run inside a booted microVM coupled to a branch record | A3, then A3 live |
| O7 (m5) | **Closed** (PR #10, ADR 0011 §3). A put syncs the parent directory after the rename and returns `IO` when that fails; the rule is in the README and a test covers it (`tests/channel.rs`) | A3 |
| O8 (N11, N12) | **Closed** (`d9faf69`, PR #3). The client closes its half when it fails, sets `O_NONBLOCK` itself while it works, and sends and receives with `MSG_DONTWAIT` | A0 |
| O9 (N14, N16) | **Half closed.** The macOS `MSG_DONTWAIT` probe and its log are committed (`probe-msg-dontwait.py`, `receipts/msg-dontwait-macos.log`). The 1.6 s measurement behind the non-blocking design still has no committed artifact; the PR #3 body item is moot since that PR merged | A1 builder (artifact) |
| O6 (M3 residual, N6) | cgroup v2 per exec with `cgroup.kill`, and the decision on whether the agent runs as PID 1. **Built offline** ([ADR 0015](../adr/0015-per-exec-cgroup-and-pid-1.md), PR #21): the child joins `exec-<pid>-<n>` before it execs, every exec ends with `cgroup.kill` and the cgroup is removed only once empty; a configured cgroup that cannot be emptied is reported `Uncertain`, never clean; `--require-cgroup` refuses instead of falling back; PID 1 is a minimal init, not the agent. The proof is the hosted guest gate on its PR (eight new tests; six `[cgroup]` mutations, plus the relative-root and refusal checks); receipts are on the PR. Still open: the live half below. The init binary is built (PR #22) but no image runs it as PID 1 yet | A1 |
| O6b | The exec ran as the same uid as the agent, so a root command in the guest could leave its cgroup (write its pid to another cgroup's `cgroup.procs`, or remount cgroupfs). A sub-cgroup under its own is killed and removed with the exec. Against a hostile root in the guest the microVM is the boundary, not the cgroup. **Decided by the owner (2027-01-01, verbatim): "Yes: execs under a dedicated unprivileged uid; amend concept §7.1".** Design in [ADR 0016](../adr/0016-exec-uid-and-orderly-stop.md), concept §7.1 r0.6.7. **Built offline** ([PR #29](https://github.com/NevrLabs/castellan/pull/29), opened from PR #27's branch after GitHub closed #27 with its base; merged `5965aad`; reviewed through three rounds to the APPROVE at `69deb56`, then two re-checks after the rebase, APPROVE at `ba6fe89` and at `486c983`): with `--exec-uid`/`--exec-gid` every exec joins its cgroup, clears supplementary groups, `setgid`, `setuid`, `chdir` into the working directory as that uid, then `PR_SET_NO_NEW_PRIVS`, with fds 1 and 2 owned by the exec uid; the file side of every put and get is an exec of the agent's own transfer mode through the same drop hook (never a bare fork; a transfer joins no cgroup), with `HOME` set from the uid's passwd entry for both; a root agent only (exit 1 otherwise); bad flags exit 2 (one flag alone, uid or gid 0, the agent's own uid or gid, `--require-exec-uid` without the pair); startup refuses a uid without a passwd home and probes that the exec uid can run the agent binary; each wait on a transfer child is bounded at the node's 30 s; an aborted put gets that bound to remove its temporary file, an aborted get 2 s after its kill. Receipts: the hosted guest gate at `69deb56` ran 102 tests and `73 mutations, 0 failures`, and at the merged head `486c983` 115 tests and 82 mutations, 0 failures, each red at its named test (an exec cannot write `cgroup.procs` outside its own cgroup, supplementary groups cleared, a setuid-root binary does not regain root, put creates the file owned by the exec uid, the transfer child drops too, the aborted transfer removes its temp file). Five more checks pass without a mutation of their own: an exec cannot signal the agent, `HOME` and the working directory after the drop, a dropped exec can write `/dev/stdout`, and a 520 MiB get fills its frames; the signal check's mutation is still open. The guarantee is that a transfer cannot reach anything the exec uid cannot reach, not that it stays inside the workspace. Supervisor decision (2027-01-01), under the owner's standing delegation: `NO_NEW_PRIVS` stays, so `sudo` inside the guest and installing system packages during a session stop working; the owner has not ruled on it. **Still open:** confining a transfer to the workspace itself (resolving every path beneath it, so a swapped link cannot lead elsewhere the exec uid can reach); whether the agent itself should run non-root (image lane); the real boot (L8); no test stops a running exec under the exec uid (only puts were proven that way); and two follow-ups from the approving review: the off-Linux build is read, not compiled by any gate, and the 30 s kill of a transfer child has no test. One test from this PR, `a_stop_before_put_end_aborts_the_put`, is timing-dependent: it failed once unmutated on the gate after the merge, and a fix that forces the order is in flight | Next: A2 image supplies the uid, the passwd entry, the workspace owner and a binary the uid can execute |

## Open items carried by A1 live half (A1 review 1)

The A1 offline library has never run with a real jailer or a real Firecracker. Concept §8 row A1 requires all of the following in the live half. Sources: [A1 review 1](../reviews/2026-12-09-a1-review-1.md), [A1 review 2](../reviews/2026-12-09-a1-review-2.md), [A1 review 3](../reviews/2026-12-09-a1-review-3.md).

| Item | What must be shown on the host | Gate |
|---|---|---|
| L1 | One full test run of `castellan-guest` and `castellan-microvm` on Linux, including the O4 cases and the `cfg(linux)` MSG_DONTWAIT deadline test (A1 review 3 N17). The hosted gates cover it on a stock Ubuntu kernel. **Still open:** the live host, and running the musl binaries that ship; the hosted guest and microVM tests are GNU builds. **Partly closed by L8h** (PR #32): the musl binaries that ship boot and run inside a real microVM on the hosted runner; the live host's own run is still open | A1 live |
| L2 | The real jailer launches the real Firecracker from the generated config and jailer argv; the config path resolves inside the chroot; the chroot is pre-populated as the live order requires. Preconditions to name in the receipt: jailer and Firecracker binary digests pinned, canonical (non-symlink) exec_file/chroot_base paths, host cgroup v2 controller availability, and N2's two-part cgroup form. `MEMORY_OVERHEAD_MIB=32` measured or corrected | A1 live |
| L3 | The real attestation evidence (`/proc/<pid>/fd`, `ip -d -j link`, per-thread seccomp, effective uid/gid and capabilities, cgroup, netns identity) captured from a running isolate, bound to its pid and start time, with the two required negative controls (an isolate given a tap, an isolate given a second Unix-socket peer) refused. Per-isolate vsock UDS naming (N11) and the node-identity peer check (N10) verified against live sockets; sock_diag peer pairs read on a real host (N14) | A1 live |
| L4 | Per-thread seccomp: Firecracker v1.18 loads filters per thread; every thread is read, and whether the filter permits `socket(AF_INET)` is measured, because it bears on the netns decision | A1 live |
| L5 | The network-namespace decision (ADR 0009, default: a new empty netns per isolate): creating one is host-level; do it under the A1 live grant only, inside the approved node, with no bridge, iptables, nftables or SDN change. Depends on the ADR 0009 corrections (tunnel-device sysctl is a separate owner decision; `/run/netns` mount and leaked-namespace cleanup named; A5 firewall-rules placement fixed) | A1 live, owner OK for the exact commands |
| L6 | The vsock peer model measured: with Firecracker's hybrid vsock every host connector appears as CID 2 in the guest, so the host-side check is on the Unix sockets the Firecracker process holds. **Guest side closed by L8h** (PR #32): a real vsock connection from CID 2 is accepted on the channel and on the stop port, and a peer inside the guest cannot reach either; the host-side check on the Firecracker process's sockets is still open | A1 live |
| L7 | Jailer cgroup limits (cpu, memory, swap, pids) actually enforced: a fork bomb and a memory hog from inside are contained. Deferred-from-README items also tracked here: the kernel/rootfs/image binary digests pinned per environment, unique uid/gid per isolate (no reuse across isolates or against host ids), and subuid/subgid separation for the isolate uid range (A1 review 3 N17) | A1 live, A8 |
| L8 | `castellan-init` as PID 1 of a booted microVM (PR #22, ADR 0015 decision 3). The image's command is the agent or a script ending in `exec castellan-agent`; a stop from the host ends with the init's `sync` and reboot, and the guest's last writes are on the disk after an orderly stop; the boot arguments keep `panic=1 reboot=k` as the backstop. Offline it is proven only as PID 1 of a child PID namespace, where `reboot` ends the namespace; the `sync` and a real Firecracker reset are unproven **The hosted half is row L8h below; this row keeps the production host's half** | A1 live |
| L8h | The first real boot, on GitHub's hosted runner ([ADR 0017](../adr/0017-hosted-boot-and-stop-request.md)). **Built and merged** ([PR #32](https://github.com/NevrLabs/castellan/pull/32), `0d4e066`; design reviewed through two rounds, code reviewed through two, APPROVE at `ebc155d`): a `verify (boot)` job that fails without KVM; the image assembled in one `fakeroot` session with `/init` (three mounts, four `/dev` links, `exec castellan-init`), the agent owned by `0:0` and started with `--require-cgroup --cgroup-root /sys/fs/cgroup/castellan --require-exec-uid --exec-uid 1000 --exec-gid 1000`, `/tmp` `1777`, `init=/init`; Firecracker v1.18.0 inside the chroot with the config bytes unchanged; a stop asked for on a second port of the same vsock device and delivered to the agent as a real `SIGTERM`. Receipts (hosted run 53171333225 on the merged head): the serial console shows the pinned 6.1.188+ kernel running `/init`, the agent on ports 1024 and 1025, `PID 1 exiting with code 0; syncing and rebooting`, and Firecracker exiting 0 with no panic; `boot_proves_l8h` green in 19.7 s (PID 1 is `castellan-init`, agent binary `0:0`, exec as uid 1000 with no groups in its cgroup under `NO_NEW_PRIVS`, writable `/tmp` and workspace, put and get owned `1000:1000`, a dropped and a wrong stop-port connection then a `STOP` ending the live exec with signal 9 and `timed_out` false in under 10 s, the un-fsynced marker read back from a copy of `root.raw` after `e2fsck -fy`, `sshd` absent and no `authorized_keys` by `debugfs`); four one-boot mutations red (agent as PID 1, no uid flags, no `sync` so the marker is gone, `STOP` without the signal so `timed_out` is true). Measured cost: boot job 6 min 18 s, about 3 min of it the image crate's dependency build. **Still open:** the jailer (L2); durability across a host power loss; the production node (row L8); the adapter's stop deadline (A1); and two repo-level items: `main` has no branch protection, so the boot job is not a required check, and a `changes` job that writes `boot=false` and then fails can still skip the boot job | Done; follow-ups in the next A1 adapter slice |
| L9 | The agent's orderly shutdown. Until PR #28 the agent handled no signal: a forwarded `SIGTERM` ended it at once and the init's sweep killed its execs, with no frame and no status. **Decided by the owner (2027-01-01, verbatim): "Yes: handle SIGTERM, end execs with cgroup.kill, exit inside the 5 s grace".** Design in [ADR 0016](../adr/0016-exec-uid-and-orderly-stop.md), concept §7.1 r0.6.7. **Built offline** ([PR #28](https://github.com/NevrLabs/castellan/pull/28), merged `6b9a79f`; reviewed through four rounds, the last an APPROVE at `4e963d0`): on `SIGTERM` or `SIGINT` the agent caps its remaining write limit at 3 s (the handlers wake a blocked write; no `SA_RESTART`; the pipe is polled, never drained), ends every live exec through its cgroup (the group kill and sweep where there is none) so its frame goes out to a node reading fast enough to drain about 40 KiB inside the 3 s (a calculated 14 KiB/s for the test's 16 KiB socket buffer; the test itself reads at 64 KiB/s; signal 9, `timed_out` false), refuses every further request, aborts a put in progress and removes its temporary file, aborts a get between chunks, and exits 0 as soon as none is live or 4 s after the signal at the latest, with a watchdog that holds the 4 s whatever the main thread is doing and ends the process with `_exit(0)`. Receipts: the hosted guest gate at `4e963d0` ran 96 tests green and `75 mutations, 0 failures`, every one red at its named test (a live exec ended with its frame sent, a slow reader, an idle agent, an agent blocked in a write, the main thread stuck with the signal sent to the watchdog thread, a stop during a put, an agent parked in a request read, a queued request refused). PR #29 added the proof a stop needs under the exec uid: a stop during a put under `--exec-uid` leaves no temp file, and a stop seen before the put commits aborts it. That second test, `a_stop_before_put_end_aborts_the_put`, is timing-dependent: it failed once unmutated on code identical to main, and a fix is in flight. **Still open:** the real boot (L8) shows the same inside a microVM, where the init forwards the signal and the agent's exit ends in sync and reboot; the vsock accept loop (the gate has no vsock device); the watchdog's 4 s against a child in uninterruptible sleep; no test stops a running exec under the exec uid (only puts were proven that way); and three follow-ups from the approving review: the stop check in a `get` has no test or mutation of its own, three texts still describe the old per-request live mark, and a faulty node reusing a request id can hold the agent for up to about 3 s before the stop check | Next: A2 image runs the agent under `castellan-init` and the uid flags; the live half waits for a host |
