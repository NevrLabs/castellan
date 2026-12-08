# Castellan build map: agent-sandbox slices A0–A8

Created 2026-12-09 against [concept r0.6.6](../concept.md) §8, which stays the contract: the slice outcomes, proofs and dependencies live there, not here. This file only assigns work, names owners and records status. Every builder works in its own worktree and branch, opens a PR into `castellan/concept-r06` (stacked on PR #1), runs heavy gates on the MacBook under `~/.cache/hermes-verification.lock`, and is reviewed by a different model family before it counts as done. Nobody pushes `main`.

## Waves

| Wave | Slice | Part | Builder | Reviewer (after build) | Branch | Needs live host | Status |
|---|---|---|---|---|---|---|---|
| 1 | **A0** | guest-agent crate + node-side channel, offline half | `devin-swe` | `opus` (untrusted-guest boundary) | `castellan/a0-guest-agent` | no | dispatched |
| 1 | **A4a** | catalog, HTTP API, token auth, tenant scoping, fake adapter | `deepseek` | `fable` (authz and approval rules) | `castellan/a4a-catalog-api` | no | dispatched |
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

Concept §6.1 prefers a thinkcentre node **that is not shared with other work**, and says to stop and ask if a precondition fails. Both nodes carry a k3s control-plane VM (etcd), and `fxcluster-homelab-operations` already says to keep sandbox load off those nodes. tc02 also runs Docker, whose `FORWARD DROP` is the exact hazard behind the 2026-11-15 outage. Neither node meets the "unshared" precondition, so **no live slice starts** until the owner picks a host (owner decision D1 in the PR description). Offline halves do not need one.

## Out of scope for these lanes

Stellarc app deployment (concept §7.2), the Tart adapter, the gVisor adapter, a second node, Proxmox cluster/SDN/firewall changes, and anything in `docs/spikes/`, `docs/ui/`, `docs/design/` or the untracked `crates/castellan-store` and `crates/castellan-disk` work, which belongs to the thread that owns it.
