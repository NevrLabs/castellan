# Castellan build map: agent-sandbox slices A0–A8

Created 2026-12-09 against [concept r0.6.6](../concept.md) §8, which stays the contract: the slice outcomes, proofs and dependencies live there, not here. This file only assigns work, names owners and records status. Every builder works in its own worktree and branch, opens a PR into `castellan/concept-r06` (stacked on PR #1), runs heavy gates on the MacBook under `~/.cache/hermes-verification.lock`, and is reviewed by a different model family before it counts as done. Nobody pushes `main`.

## Waves

| Wave | Slice | Part | Builder | Reviewer (after build) | Branch | Needs live host | Status |
|---|---|---|---|---|---|---|---|
| 1 | **A0** | guest-agent crate + node-side channel, offline half | `deepseek` (overflow) | `opus` (untrusted-guest boundary) | `castellan/a0-guest-agent` | no | PR #3 built on `deepseek` (devin-swe lane hung; overflow until the lane returns to native Devin after 05:01Z); `opus` review 1 HOLD (M1-M4); review 2 HOLD at fa3e890 (N1 busy-spin when one pipe is closed, N2 per-read timeout lets a trickling guest hold the node); fix round 2 built (head 1061153, 62 tests, 40 guard mutations; client transport now non-blocking with an absolute per-operation deadline); `opus` review 3 running; O1-O6 open items below |
| 1 | **A4a** | catalog, HTTP API, token auth, tenant scoping, fake adapter | `deepseek` | `fable` (authz and approval rules) | `castellan/a4a-catalog-api` | no | review 1 HOLD; review 2 HOLD (N1 fence, N2 snapshot semantics); review 3 HOLD at 04a82b6 (P1 ready-state sandbox is snapshotted without a stop); fix round 3 dispatched on `deepseek`; open items below |
| 2 | **A2** | image build tooling (offline), then live image run | `devin-swe` | `sonnet` | `castellan/a2-image-build` | live half | waits for A0 |
| 2 | **A1** | microVM adapter: launcher, jailer config, NIC-less attestation (offline half) | `deepseek` | `opus` | `castellan/a1-microvm-adapter` | live half | waits for A0 |
| 2 | **A4b** | approvals, leases, TTL, restart replay | `deepseek` | `fable` | `castellan/a4b-approvals-leases` | live half | waits for A4a |
| 3 | **A3** | snapshot and branch, stopped | `devin-swe` | `sonnet` | `castellan/a3-snapshot-branch` | live | waits for A2 |
| 3 | **A5** | egress fence: rule generator and host-side harness | `devin-swe` | `neon` (fence strength) | `castellan/a5-egress-fence` | live | waits for A1, A3, A4b |
| 3 | **A6** | MCP / toolgw adapter over the HTTP API | `deepseek` | `sonnet` | `castellan/a6-tool-surface` | live | waits for A4a, A4b |
| 4 | **A7**, **A8** | park/resume; concurrency, admission, isolation checklist | `devin-swe` | `opus` for A8 | per slice | live | waits for A3, A5 |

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

Settle start: 2026-12-09 17:01 WIB. A 5 s smoke sample at 17:01 (too short to count) read fxk3s-01 17.2 ms (n=23), fxk3s-02 3.5 ms (n=22), fxk3s-03 195 ms (n=8, on akasha); fxk3s-01 run-queue mean 2.2 (max 4); tc01 `MemAvailable` 10.4 GiB, CPU PSI avg300 20.3. The real measurement is scheduled for 17:32 WIB (`d3_run.sh 60 3`); its numbers and verdict are appended below. No VM exists until then.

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

## Open items carried by A4a (reviews 1 and 2)

| Item | What is open | Owner | Closing criterion |
|---|---|---|---|
| M11 | Concept §8's A4a proof includes the migration from the interim file catalog. That catalog does not exist until A2/A3 build it, so A4a is **not** marked done on that row. If the owner prefers, §8 is amended under its own review instead. | A3 builder | A3 ships a check that migrates a real interim file catalog into the Postgres catalog and the migrated rows pass the A4a tenant and state checks. |
| P7a (N7b) | No API-side cap on concurrent adapter calls; the trait only bounds each call's duration. A saturation harness is the only proof. | A1 builder | A1 adds a per-isolate and global limit in the adapter layer, with a saturation check that fails without it. |
| P7b | `Capture` carries no consistency level; v1 produces `stopped` snapshots only and the catalog has no column for it. | A3 builder | A3 adds the level to the catalog and the trait, and a check that a non-quiesced capture is labelled as such. |
| m7 | Header-read timeout and connection cap. The catalog connection is `NoTls`. Safe only because the listener is loopback-only and the DSN is env-only. | A6 builder (first non-loopback exposure) | A6 sets a hyper-util header-read timeout and a connection cap, and moves the catalog connection to TLS, before any non-loopback bind. |

Sources: [A4a review 1](../reviews/2026-12-09-a4a-review-1.md), [A4a review 2](../reviews/2026-12-09-a4a-review-2.md), [A4a review 3](../reviews/2026-12-09-a4a-review-3.md).

## Open items carried by A0 (reviews 1 and 2)

A0's offline half has never run on Linux. Concept §8 row A1 already requires one full Linux test run, so these are acceptable for an offline slice **only as named open items**. Source: [A0 review 2](../reviews/2026-12-09-a0-review-2.md).

| Item | What must be shown | Gate |
|---|---|---|
| O1 (m7) | On Linux, a stalled node ends the guest's exec within about deadline + 5 s (`SO_SNDTIMEO`, no test today) | A1 |
| O2 (m8) | The background reaper path is tested, or accepted in writing as proven by reasoning only | A1 |
| O3 (m10) | On A0 live, Firecracker host connections arrive from CID 2 and a guest-local connect (CID 1) is closed; the vsock peer check has only been compiled | A0 live, A1 |
| O4 | The whole suite runs on Linux, including `escapes::a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed` and the "leader exits first" case | A1 |
| O5 (m9) | Concept §8 row A0's "identity-reset hook runs" is not true while the hooks are `Unwired`; prove it in A3, or amend §8 under its own review | A3 |
| O6 (M3 residual, N6) | cgroup v2 per exec with `cgroup.kill`, and the decision on whether the agent runs as PID 1 (orphan reaping) | A1 |
