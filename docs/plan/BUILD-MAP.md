# Castellan build map: agent-sandbox slices A0–A8

Created 2026-12-09 against [concept r0.6.6](../concept.md) §8, which stays the contract: the slice outcomes, proofs and dependencies live there, not here. This file only assigns work, names owners and records status. Every builder works in its own worktree and branch, opens a PR into `castellan/concept-r06` (stacked on PR #1), runs heavy gates on the MacBook under `~/.cache/hermes-verification.lock`, and is reviewed by a different model family before it counts as done. Nobody pushes `main`.

## Waves

| Wave | Slice | Part | Builder | Reviewer (after build) | Branch | Needs live host | Status |
|---|---|---|---|---|---|---|---|
| 1 | **A0** | guest-agent crate + node-side channel, offline half | `deepseek` (overflow) | `opus` (untrusted-guest boundary) | `castellan/a0-guest-agent` | no | PR #3 built on `deepseek` (devin-swe lane hung; overflow until the lane returns to native Devin after 05:01Z); `opus` review 3 **APPROVE** at head 1061153 (rounds: HOLD, HOLD, APPROVE); **MERGED to main** (main at ccf0f31); open items O1-O9 below |
| 1 | **A4a** | catalog, HTTP API, token auth, tenant scoping, fake adapter | `deepseek` | `fable` (authz and approval rules) | `castellan/a4a-catalog-api` | no | review 1 HOLD; review 2 HOLD (N1 fence, N2 snapshot semantics); `fable` review 4 **APPROVE** at head d9c2aa3 (rounds HOLD, HOLD, HOLD, APPROVE); **MERGED to main** (supervisor-authorized) |
| 2 | **A2** | image build tooling (offline), then live image run | `devin-swe` | `sonnet` | `castellan/a2-image-build` | live half | waits for A0 |
| 2 | **A1** | microVM adapter: launcher, jailer config, NIC-less attestation (offline half) | `deepseek` | `opus` | `castellan/a1-microvm-adapter` | live half | A0 approved; offline library half built on `deepseek` (PR #4 at head a95d6f4, stacked on PR #3: launch config, jailer argv, NIC-less attestation decider, admission limiter, O8; guest 65 tests / 43 mutations, microvm 45 tests / 15 mutations; macOS blocks AF_UNIX send even with MSG_DONTWAIT, so O_NONBLOCK re-assert is paired); `opus` review 1 HOLD (M1-M11); fix round built (head 5cbb350); `opus` review 2 HOLD (M3 vsock peers unfounded on real sockets, M8 chroot check misses hardlink/bind-mount identity, N1 line-boundary evidence cut passes, N2 golden jailer argv has an io.max= form the real v1.18 jailer rejects); fix round 2 built (head d6c285d: M3 host-feedable socket model, M8 chroot file identity, N1 evidence trailers + per-tid threads, N2 two-part cgroup args, ADR 0009 corrected; microvm 134 tests / 107 mutations, guest gate binds 128 inputs); `opus` review 3 HOLD at d6c285d (M3 as N10/N11); fix round 3 built (head 2809b4b); `opus` review 4 **APPROVE** at 2809b4b (rounds HOLD, HOLD, HOLD, APPROVE); **MERGED to main** (with PR #3 A0 at 1061153, review 3 APPROVE; main at bfa7e8e); minors N19-N24 land as a post-merge follow-up PR from main; ADR 0009 ready for acceptance review, Proposed until the owner approves L5; the Adapter-trait glue waits for A4a approval; live-half items L1-L7 below |
| 2 | **A4b** | approvals, leases, TTL, restart replay | `deepseek` | `fable` | `castellan/a4b-approvals-leases` | live half | `fable` review 1 HOLD at 77ea888 (R1, R2); fix round built (head ba3983f: R1/R2 closed on every guest-facing route, R3-R12 closed, 86 red receipts at head, gate 21 unit + 93 integration; branch now approval-gated and leased; R4(i) and the publication item answered by removal, judged in review 2); `fable` review 2 **APPROVE** at ba3983f; minors landed at c79a4ee; **MERGED to main** (supervisor-authorized 2026-12-09, with PR #1 at afe2576 and PR #2 at d9c2aa3, main at fbf9122); not done on its proof row: the publication item (A2) and the live items |
| 3 | **A3** | snapshot and branch, stopped | `devin-swe` | `sonnet` | `castellan/a3-snapshot-branch` | live | waits for A2 |
| 3 | **A5** | egress fence: rule generator and host-side harness | `devin-swe` | `neon` (fence strength) | `castellan/a5-egress-fence` | live | waits for A1, A3, A4b |
| 3 | **A6** | MCP / toolgw adapter over the HTTP API | `deepseek` | `sonnet` | `castellan/a6-tool-surface` | live | offline half built on `deepseek` (PR #6 at head ecc93fc, rebased target = main: 10 MCP tools over the HTTP API, m7 header timeout + connection cap in the API crate + ADR decision 18; no castellan-api dependency — tests spawn the shipped binary); `sonnet` review 1 HOLD at ecc93fc (N1-N7: session-ending UTF-8 exit, unbounded lines, unescaped path segments reaching tokens/approvals, colliding idempotency keys, proxy/redirect token leak, accept-loop fatality, unwitnessed serve values; Q1-Q11); fix round built (head ebec332: bytes framing, MAX_LINE 64 KiB, id validation + full encoding, nonce-based idempotency keys, no_proxy/no-redirect client, non-fatal accept errors, witnessed serve limits; tools gate 14 unit + 24 integration, api gate 26 unit + 103 integration; 30/30 red receipts at head); `sonnet` review 2 HOLD at ebec332 (R2-1: `http://127.0.0.1:80@evil.example/` bypasses the loopback guard via userinfo — token leak; R2-2..R2-8 minors); fix round 2 built (head 5fd5351: url-crate loopback guard + @ refusal, cap/EBADF reds fixed, connection-reuse witness, SIGTERM-during-write observed, README/log alignment; tools gate-4 15 unit + 27 integration, api gate-16 26 + 103; 36 reds at head); `sonnet` review 3 (delta) **APPROVE** at 5fd5351 (rounds HOLD, HOLD, APPROVE; minors R3-1..R3-6 named follow-ups); **MERGED to main** (standing authority: agent PRs to non-prod repos merge after gates pass; head re-verified unchanged since approval, main moved past it) |
| 4 | **A7**, **A8** | park/resume; concurrency, admission, isolation checklist | `devin-swe` | `opus` for A8 | per slice | live | waits for A3, A5 |

Rules for the table: one `devin-swe` lane at a time; `gpt` and `glm` are overflow only (both were rate-limited at the 2026-12-09 probe); reviewers are only dispatched for the three high-value boundaries (A0 guest channel, A4a/A4b authorisation, A5/A8 fence and isolation), other slices rely on their gate receipts. A wave starts when its dependencies' PRs are reviewed, not merely opened.

## Hosts for live slices (measured read-only, 2026-12-09 ~04:28 local)

| Host | `/dev/kvm` | SVM/VMX flags | RAM total / used | Load | Other guests |
|---|---|---|---|---|---|
| pve-tc01 | present | 8 | 39 GiB / 31 GiB | 3.97 | `fxk3s-01` (k3s control plane), `talos`, `fxcompute-01`, a stopped template |
| pve-tc02 | present | 8 | 31 GiB / 24 GiB | 1.52 | `fxk3s-02` (k3s control plane), `hasst`, `fxk3s-w2`, `rivet-spike-01`, plus Docker on the host |

Concept §6.1 prefers a thinkcentre node **that is not shared with other work**, and says to stop and ask if a precondition fails. Both nodes carry a k3s control-plane VM (etcd), and `fxcluster-homelab-operations` already says to keep sandbox load off those nodes. tc02 also runs Docker, whose `FORWARD DROP` is the exact hazard behind the 2026-11-15 outage. Neither node meets the "unshared" precondition, so **no live slice starts**. Supervisor decision D2 (below) allows a capped nested VM on tc01 only after a passing pre-flight; pre-flight 2 failed on etcd latency. Offline halves do not need one.

## Merge record (2026-12-09, supervisor-authorized)

The approved stack is merged to main in dependency order, pinned to reviewed heads: PR #1 (concept r0.6.6 + receipts, head afe2576) → PR #2 (A4a, head d9c2aa3, review 4 APPROVE) → PR #5 (A4b, head c79a4ee, review 2 APPROVE + authorized minors) → PR #3 (A0, head 1061153, review 3 APPROVE) → PR #4 (A1, head 2809b4b, review 4 APPROVE). Main is at bfa7e8e. Then PR #6 (A6, head 5fd5351, review 3 APPROVE) merged under the standing authority (agent PRs to non-prod repos merge after gates pass; head unchanged since approval; no dev branch exists in this repo, so no dev merge-push). Then PR #7 (A1 follow-ups, head 40c3344, delta re-check APPROVE) merged under the standing authority. Nothing open on the build loop except parked slices (A2 held on the store crate; A3/A5/A7/A8 parked) and the follow-up minors (A6 R3-1..R3-6, PR #7 nits). All PRs were retargeted to main before merging. No live hosts or VMs were touched.

## Merge record (2026-12-09, supervisor-authorized)

The approved stack is merged to main in dependency order, pinned to reviewed heads: PR #1 (concept r0.6.6 + receipts, head afe2576) → PR #2 (A4a, head d9c2aa3, review 4 APPROVE) → PR #5 (A4b, head c79a4ee, review 2 APPROVE + authorized minors) → PR #3 (A0, head 1061153, review 3 APPROVE) → PR #4 (A1, head 2809b4b, review 4 APPROVE). Main is at bfa7e8e. NOT merged: PR #6 (A6, review 1 HOLD, fix round built at ebec332, review 2 running; retargeted to main). PRs #2-#6 were retargeted from their stacked bases to main before merging. No live hosts or VMs were touched.

## Merge record (2026-12-09, supervisor-authorized)

The approved stack is merged to main in dependency order, pinned to reviewed heads: PR #1 (concept r0.6.6 + receipts, head afe2576) → PR #2 (A4a, head d9c2aa3, review 4 APPROVE) → PR #5 (A4b, head c79a4ee, review 2 APPROVE + authorized minors). Main is at fbf9122. NOT merged: PR #3 (A0, review 3 APPROVE — stacked under PR #4), PR #4 (A1, review 4 pending on opus), PR #6 (A6, review 1 HOLD, fix round running; retargeted to main). PRs #2/#5/#6 were retargeted from their stacked bases to main before merging. No live hosts or VMs were touched.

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

### Owner decision D4 (2026-12-10 ~19:35 WIB) — quoted, relayed by the supervisor

> "yea castellan can go for it. keep going."

Both parked gates lift:

1. **D3 host lift GRANTED.** Re-run the tc01 pre-flight per D3 as it stands (the settle window has long passed; measure now): three 60 s WAL-fsync windows on EACH of the three etcd members, all means <= 10 ms; fxk3s-01 run-queue < 4.0 across the windows; memory unchanged (VM <= 4 GiB / 2 vCPU, >= 6 GiB headroom after). If it passes: create the nested microVM host VM and proceed with the live halves. If etcd still fails: STOP, keep the numbers, report — no threshold relaxation, no host shopping without coming back.
2. **ADR 0009 netns commands APPROVED** for use inside the fence design as specified.

Standing caps and holds unchanged: no cluster/SDN/host-firewall changes, no akasha, no tc02, no EBS, secrets only via request_secret, never flash a field box. A2's untracked store crate: coordinate with the owning thread or agree a handover — it must not hold the live phase.

### D4 evidence (measurement on lift)

Measurement 2026-12-10 23:50-23:54 WIB (`d3_run.sh 60 3`, all three members in the same three windows; raw output [d3_run_d4.out](preflight/d3_run_d4.out)):

| Member | Window means (WAL fsync) | Rule (a) <= 10 ms | fxk3s run-queue |
|---|---|---|---|
| fxk3s-01 (tc01) | 11.55, 21.74, 12.27 ms | **FAIL** (3/3) | 0.56-1.45 |
| fxk3s-02 (tc02) | 7.46, 5.73, 5.52 ms | pass | 0.42-1.45 |
| fxk3s-03 (akasha) | 47.48, 8.13, 13.85 ms | **FAIL** (2/3) | 0.20-0.42 |

| Other rule | Reading | Result |
|---|---|---|
| (b) fxk3s-01 run-queue < 4.0 | 0.56-1.45 | PASS |
| (c) tc01 memory | `MemAvailable` 10,334,156 kB (9.86 GiB) → **5.86 GiB** after a 4 GiB VM | **FAIL** (floor 6 GiB, short by ~0.14 GiB) |
| tc01 load / PSI | 2.41 / 2.55 / 3.03; cpu some avg300 12.4; io avg300 2.1 | context |
| tc01 guests | fxk3s-01 and talos running; fxcompute-01 and template 7000 stopped | unchanged |

**Verdict: D4 measurement FAILED. Rule (a) failed on fxk3s-01 in all three windows and on fxk3s-03 in two of three; rule (c) also fails now (headroom slipped under the 6 GiB floor). STOP, per D4: no VM created, nothing changed, no thresholds relaxed, no host shopping.** Comparing with D3 (2026-12-09): fxk3s-02 improved (was 10.04/8.56/19.53), fxk3s-01 is still 11-22 ms, fxk3s-03 improved but still bursts to 47 ms — the per-operation storage latency is chronic, not transient. The decision back to the owner: accept a lower VM cap or a lower floor, accept the risk at current numbers, or leave the live half parked until the storage cause is fixed.

### D4 diagnostics: why fxk3s-01 fails while fxk3s-02 passes (read-only, 2026-12-11 00:10-00:20 WIB)

Setup: both etcd guests sit on **local-lvm thinpool → nvme0n1p3**, not Ceph RBD (Ceph OSDs live on separate `/dev/sda` SATA disks on each thinkcentre). Both NVMe drives are the same model (TEAM TM8FP6256G). Backup-window check: the in-script check in the first capture failed on a parser error, so it was **re-run standalone afterwards** - 75 recent cluster tasks scanned on each host, **0 intersections** with the D3 windows (2026-12-09/10 16:45-17:05Z) and the D4 diagnostic windows. Raw captures: [d3_run_d4.out](preflight/d3_run_d4.out) (D4 windows), scratch `d4e_*` (correlated window + SMART; copied into [preflight/d4e_diagnostics.md](preflight/d4e_diagnostics.md)).

| Evidence (correlated 60 s window, 17:19Z) | tc01 (fxk3s-01) | tc02 (fxk3s-02) |
|---|---|---|
| WAL fsync mean | **11.00 ms** (n=262) | **5.64 ms** (n=301) |
| Guest virtio write time per write (window 1) | 5.49 ms (1908 w) | 2.81 ms (2027 w) |
| NVMe writes in window / io_ticks | 3,257 w / 6,160 ms | 5,293 w / 5,976 ms |
| NVMe per-op service time | **2.17 ms/op** | **1.49 ms/op** |
| NVMe utilisation | 10.3 % | 10.0 % |
| NVMe SMART Percentage Used (wear) | **93 %** (6,207 h, 51 °C) | **67 %** (4,274 h, 54 °C) |
| Thermal throttle events / spare | 0 / 100 % | 0 / 100 % |
| Swap churn in window | ~4 pages/min | ~5 pages/min |
| Running VMs on host | fxk3s-01 8G, talos 16G | fxk3s-02 8G, fxk3s-w2 8G, hasst 4G, rivet-spike 3G |
| Ceph OSD writes in window (sda) | 110 MB/min (osd.3) | 172 MB/min (osd.2) |

**Verdict: hardware wear, not competing load.** tc01's NVMe serves each op ~1.5x slower than tc02's identical drive **while doing less work** (3,257 vs 5,293 writes) at equal utilisation (~10-12 %), and the whole stack tracks it: guest write time 2x, fsync 2x, across four independent windows on two days. SMART rules out throttling (0 events) and spare-block exhaustion (100 %), and points at wear: **93 % Percentage Used on tc01 vs 67 % on tc02** — the same drive model ageing differently. Load is exonerated as the discriminator: tc02 runs MORE VMs and MORE Ceph traffic yet passes; Ceph lives on sda (separate device); swap churn is trivial on both; no backups ran in any window. fxk3s-03 (akasha rpool) is mixed (8-47 ms; 16.94 ms in the correlated window).

**Could tc01 pass if the competing load moved? Unlikely.** At 10 % utilisation with almost no swap churn its per-op floor is already 11 ms; removing talos's 16 GiB would trim the burst spikes (the 21.7 ms window) but the wear-level gap is intrinsic to the device. The durable fix is replacing tc01's NVMe or retiring it from latency-sensitive duty — hardware spend, so it is an owner decision. Moving etcd's disk to the SATA SSD is not a fix (same class, and sda carries the OSD).

**Collateral findings (flagging, no action taken):** (1) tc02's drive is the same model at 67 % wear — the same degradation will likely appear there; plan NVMe replacement for the whole thinkcentre fleet. (2) Both drives show ~178 unsafe shutdowns. (3) The Ceph cluster is `HEALTH_WARN` on all three OSDs (slow BlueStore ops, 2 stalled BlueFS db reads) — separate issue, affects RBD users, not this gate. (4) `Vault-Proxmox` NFS is 96 % full. Nothing on any host was changed.

## Out of scope for these lanes

The following stay out of scope for these lanes.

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
| M11 | Concept §8's A4a proof includes the migration from the interim file catalog. That catalog does not exist until A2/A3 build it, so A4a is **not** marked done on that row. If the owner prefers, §8 is amended under its own review instead. Missing criteria: the migration must run from a **populated** interim catalog (not an empty one), and a **failed** migration must leave the interim files intact. It holds A4a's "done" verdict on its proof row. | A3 builder | A3 ships a check that migrates a real interim file catalog into the Postgres catalog and the migrated rows pass the A4a tenant and state checks. |
| P7a (N7b) | No API-side cap on concurrent adapter calls; the trait only bounds each call's duration. A saturation harness is the only proof. The trait must also name a bound the adapter can know, and `DeadlineExceeded` must get a per-operation code. | A1 builder | A1 adds a per-isolate and global limit in the adapter layer, with a saturation check that fails without it; the trait names the bound and the code. |
| P7b | `Capture` carries no consistency level; v1 produces `stopped` snapshots only and the catalog has no column for it. Schema policy set by A4b review 2: v1 catalogs are REFUSED, not migrated, so the level column lands as schema v3 with the same refusal rule. | A3 builder | A3 adds the level to the catalog and the trait (schema v3, refusal not migration), and a check that a non-quiesced capture is labelled as such. |
| P2 (Q5) | A guest behind a `failed` row (fence failed, destroy also failed, client gone) is only ever destroyed by the response path; a dropped request loses it. PR #2's body claims a BUILD-MAP item that did not exist. | A4b builder | At start and periodically, the guest of every `failed` row — and of every row the reconcile moved — is destroyed by exact id, `NotFound` accepted, a failure alerts. This holds the "usable for an agent" line; it is not A4b's start gate. |
| Publication grant (A4b review 2 N3) | The image-publication approval handoff had no committed owner: ADR decision 14 names A2 while concept §8's A2 row points back at A4b. Resolution: the A2 builder owns the publish route AND the publication grant, reusing A4b's approval store; concept §8 is amended under its own review when A2 lands. A4b's proof row stays open until this item closes. | A2 builder | A2's publish path refuses without a recorded human approval from the A4b approval store, with a check that fails when the grant is removed. |
| A1 follow-ups (review 4 N19-N24) | N19/N20: 22 mutations fail on the fault name only (label as backups); three fixtures unchanged from review 3; the peer-on-listener guard has no mutation; N21: control-byte check misses \n and trailing \r; N22: the peers capture is not bound to the requesting check (narrowed request undetectable, end-of-dump error ignored) and "one dump per netns" should read "one host-netns dump"; N23: the isolate id appears twice in the host socket path, so ids over ~34 chars exceed the 108-byte limit (fail-safe but the isolate can never be fenced); N24: ChrootPlan provenance wording and BUILD-MAP L2 wording. | A1 builder (post-merge PR from main) | N23: bound the id length at lease/admission time with a check; N22: bind the capture to the requesting check; N19/N20/N21/N24: labels, fixtures, wording, each with a mutation or a named backup. Landed on a post-merge PR; no full re-review needed beyond a delta check. **PR #7 built** at head e0aaa72 (144 mutations, 0 failures; builder honestly lists the remaining mutation-free parser guards as not-fixed); `opus` delta check HOLD at e0aaa72 (N25: the path-collision red still fails on the digest guard, not the collision guard — fixture order; N26/N27 minors); fix round built (head 40c3344: N25 fixture reordered + measured digest, N26 per-condition fixtures/mutations, N27 README §"Not covered"; 166 tests, 154 mutations / 0 failures, 137 verdict reds + 17 backups); `opus` delta re-check **APPROVE** at 40c3344 (N25, N26, N27 closed; regression scan clean; four non-blocking nits: PR body says seven cases not eight, two Not-covered bullets loose, gate.sh usage line lacks CASTELLAN_GATE_DIR, two backups remain); **MERGED to main** (standing authority: APPROVE + green at pinned head 40c3344; four non-blocking nits recorded for a future docs lane) |
| Inventory for a `destroyed` row (A4b review 2 R9 carried) | A guest behind a `destroyed` row can survive only if the adapter call was lost; proving cleanup needs an adapter inventory call. | A1 builder (trait) + A4b live half | A1's adapter glue exposes inventory; the A4b live half proves a guest behind a `destroyed` row is found and destroyed. |
| m7 | Header-read timeout and connection cap. The catalog connection is `NoTls`. Safe only because the listener is loopback-only and the DSN is env-only. | A6 builder (first non-loopback exposure) | A6 sets a hyper-util header-read timeout and a connection cap, and moves the catalog connection to TLS, before any non-loopback bind. |

Sources: [A4a review 1](../reviews/2026-12-09-a4a-review-1.md), [A4a review 2](../reviews/2026-12-09-a4a-review-2.md), [A4a review 3](../reviews/2026-12-09-a4a-review-3.md).

## Open items carried by A0 (reviews 1 and 2)

A0's offline half has never run on Linux. Concept §8 row A1 already requires one full Linux test run, so these are acceptable for an offline slice **only as named open items**. Sources: [A0 review 2](../reviews/2026-12-09-a0-review-2.md), [A0 review 3](../reviews/2026-12-09-a0-review-3.md).

| Item | What must be shown | Gate |
|---|---|---|
| O1 (m7) | On Linux, a stalled node ends the guest's exec within about deadline + 5 s (`SO_SNDTIMEO`, no test today); and the 30 s client budget now covers a whole put or get of up to 1 GiB (about 36 MB/s sustained), so vsock throughput must be measured and the budget sized (review 3 N13) | A1 |
| O2 (m8) | The background reaper path is tested, or accepted in writing as proven by reasoning only | A1 |
| O3 (m10) | On A0 live, Firecracker host connections arrive from CID 2 and a guest-local connect (CID 1) is closed; the vsock peer check has only been compiled | A0 live, A1 |
| O4 | The whole suite runs on Linux, including `escapes::a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed`, the "leader exits first" case, `tests/spin.rs` and the two N2 trickle tests in `guards` | A1 |
| O5 (m9) | Concept §8 row A0's "identity-reset hook runs" is not true while the hooks are `Unwired`; prove it in A3, or amend §8 under its own review | A3 |
| O7 (m5) | A put reports OK before the parent directory is fsynced after the rename; decide the durability rule for guest files (README and a code comment only today) | A3 |
| O8 (N11, N12) | The client closes its socket when it fails (an agent serving one connection stays blocked on a half-put otherwise), and sends and receives with `MSG_DONTWAIT` instead of relying on a non-blocking flag on the caller's socket. Done as the first commit of A1's branch, not on the approved A0 head | A1 |
| O9 (N14, N16) | The macOS 1.6 s measurement behind the non-blocking design has no committed artifact; PR #3's body still describes round 1 (52 tests, 29 mutations, the deleted EINVAL workaround) | A1 builder (artifact), supervisor (PR body) |
| O6 (M3 residual, N6) | cgroup v2 per exec with `cgroup.kill`, and the decision on whether the agent runs as PID 1 (orphan reaping) | A1 |

## Open items carried by A1 live half (A1 review 1)

The A1 offline library has never run on Linux, with a real jailer or a real Firecracker. Concept §8 row A1 requires all of the following in the live half. Sources: [A1 review 1](../reviews/2026-12-09-a1-review-1.md), [A1 review 2](../reviews/2026-12-09-a1-review-2.md), [A1 review 3](../reviews/2026-12-09-a1-review-3.md).

| Item | What must be shown on the host | Gate |
|---|---|---|
| L1 | One full test run of `castellan-guest` and `castellan-microvm` on Linux, including the O4 cases and the `cfg(linux)` MSG_DONTWAIT deadline test (A1 review 3 N17) | A1 live |
| L2 | The real jailer launches the real Firecracker from the generated config and jailer argv; the config path resolves inside the chroot; the chroot is pre-populated as the live order requires. Preconditions to name in the receipt: jailer and Firecracker binary digests pinned, canonical (non-symlink) exec_file/chroot_base paths, host cgroup v2 controller availability, and N2's two-part cgroup form. `MEMORY_OVERHEAD_MIB=32` measured or corrected | A1 live |
| L3 | The real attestation evidence (incl. the L3 rule from review 4: the node builds `Expected` from its LIVE descriptor on every check, so a reconnect refuses until recaptured) (`/proc/<pid>/fd`, `ip -d -j link`, per-thread seccomp, effective uid/gid and capabilities, cgroup, netns identity) captured from a running isolate, bound to its pid and start time, with the two required negative controls (an isolate given a tap, an isolate given a second Unix-socket peer) refused. Per-isolate vsock UDS naming (N11) and the node-identity peer check (N10) verified against live sockets; sock_diag peer pairs read on a real host (N14) | A1 live |
| L4 | Per-thread seccomp: Firecracker v1.18 loads filters per thread; every thread is read, and whether the filter permits `socket(AF_INET)` is measured, because it bears on the netns decision | A1 live |
| L5 | The network-namespace decision (ADR 0009, default: a new empty netns per isolate): creating one is host-level; do it under the A1 live grant only, inside the approved node, with no bridge, iptables, nftables or SDN change. Depends on the ADR 0009 corrections (tunnel-device sysctl is a separate owner decision; `/run/netns` mount and leaked-namespace cleanup named; A5 firewall-rules placement fixed) | A1 live, owner OK for the exact commands |
| L6 | The vsock peer model measured: with Firecracker's hybrid vsock every host connector appears as CID 2 in the guest, so the host-side check is on the Unix sockets the Firecracker process holds | A1 live |
| L7 | Jailer cgroup limits (cpu, memory, swap, pids) actually enforced: a fork bomb and a memory hog from inside are contained. Deferred-from-README items also tracked here: the kernel/rootfs/image binary digests pinned per environment, unique uid/gid per isolate (no reuse across isolates or against host ids), and subuid/subgid separation for the isolate uid range (A1 review 3 N17) | A1 live, A8 |
