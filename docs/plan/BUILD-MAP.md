# Castellan build map: agent-sandbox slices A0–A8

Created 2026-12-09 against [concept r0.6.6](../concept.md) §8, which stays the contract: the slice outcomes, proofs and dependencies live there, not here. This file only assigns work, names owners and records status. Every builder works in its own worktree and branch, opens a PR into `castellan/concept-r06` (stacked on PR #1), runs heavy gates on the MacBook under `~/.cache/hermes-verification.lock`, and is reviewed by a different model family before it counts as done. Nobody pushes `main`.

## Waves

| Wave | Slice | Part | Builder | Reviewer (after build) | Branch | Needs live host | Status |
|---|---|---|---|---|---|---|---|
| 1 | **A0** | guest-agent crate + node-side channel, offline half | `deepseek` (overflow) | `opus` (untrusted-guest boundary) | `castellan/a0-guest-agent` | no | PR #3 built on `deepseek` (devin-swe lane hung; overflow until the lane returns to native Devin after 05:01Z); `opus` review 1 HOLD (M1-M4); fix round built (head fa3e890, 52 tests, 29 guard mutations; m7/m8/m10 unproven, Linux never executed); `opus` review 2 running |
| 1 | **A4a** | catalog, HTTP API, token auth, tenant scoping, fake adapter | `deepseek` | `fable` (authz and approval rules) | `castellan/a4a-catalog-api` | no | review 1 HOLD; review 2 HOLD (N1 fence_ok:false leaves the guest running, N2 snapshot/start/stop semantics); fix round 2 dispatched on `deepseek`; M11 and m7 open items below |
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

Concept §6.1 prefers a thinkcentre node **that is not shared with other work**, and says to stop and ask if a precondition fails. Both nodes carry a k3s control-plane VM (etcd), and `fxcluster-homelab-operations` already says to keep sandbox load off those nodes. tc02 also runs Docker, whose `FORWARD DROP` is the exact hazard behind the 2026-11-15 outage. Neither node meets the "unshared" precondition, so **no live slice starts**. Supervisor decision D1 (below) is: no host touched, offline only, pending an owner host decision. Offline halves do not need one.

## Supervisor decision D1 (2026-12-09): live halves parked, no host touched

These are **supervisor-sweep decisions, not owner statements**. The owner has since asked whether RAM is really that tight and wants a host made available; a host decision is pending. Until a message from the supervisor lifts it: **do not touch pve-tc01, pve-tc02 or akasha, and create no VM.** Offline halves of A0, A1, A2, A4a and A4b proceed; every live half is **parked**. The akasha HOLD stays in force. The 6 GiB headroom floor below was also a supervisor call, not an owner rule. The earlier tc01 nested-VM grant is superseded; nothing marked "live half" or "live" may start on the strength of it.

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
| m7 | Header-read timeout and connection cap. The catalog connection is `NoTls`. Safe only because the listener is loopback-only and the DSN is env-only. | A6 builder (first non-loopback exposure) | A6 sets a hyper-util header-read timeout and a connection cap, and moves the catalog connection to TLS, before any non-loopback bind. |

Sources: [A4a review 1](../reviews/2026-12-09-a4a-review-1.md), [A4a review 2](../reviews/2026-12-09-a4a-review-2.md).
