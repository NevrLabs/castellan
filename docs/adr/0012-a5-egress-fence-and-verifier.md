# ADR 0012: A5 offline egress fence — per-isolate nftables rules, tenant-bound egress proxy policy, host-side `fence_verify`, and branch quarantine flow

| Field | Value |
|---|---|
| Status | Proposed (offline half of slice A5; live Linux kernel/nftables/tap execution on a KVM node remains parked on the D4 host stop) |
| Date | 2026-12-18 |
| Slice | A5 — egress fence rule generator, proxy target policy, host-side verification decider, and branch quarantine state machine (concept §8 row A5, §9 "Fail closed" / "Egress" / "Hostile guest" / "Branch quarantine", ADR 0009) |
| Supersedes | nothing (answers the A5 placement note deferred by ADR 0009) |

## Context

Concept r0.6.6 §8 row A5 and §9 define Castellan's egress fence:
- **Deny by default:** no DNS at all (the proxy resolves names), no public IPs, no LAN, no node, no control plane, no S3, no metadata (`169.254.169.254`), no peer isolates, and no IPv6. Only the proxy address and port.
- **Proxy target discipline (F4):** the egress proxy resolves names, enforces a per-tenant allow-list (never a single global list without tenant identity — port-inventory X-9), and refuses any public name that resolves to a private, loopback, link-local, CGNAT, metadata, multicast, reserved, or operator-denied address (DNS rebinding / mixed A+AAAA attack).
- **Host-side `fence_verify` (F2 lesson):** a static policy check can pass while enforcement is off, and a tenant-controlled guest image can forge guest-side probes. `fence_verify` must therefore be decided from **host-side evidence** (live nftables ruleset JSON, host link state, and host-side counter deltas with a live control in the same verification window).
- **Branch quarantine:** a branch boots with no reachable network (in A5: a NIC on a deny-all tap whose link is administratively `DOWN`). Identity is reset first, then the link is brought `UP` and the fence verified, then the lease is admitted. Killing the fence stops the isolate and fails the lease.

## Decisions

1. **Per-isolate point-to-point interface and nftables table (`crates/castellan-fence::nft`).**
   - Answers ADR 0009's deferred A5 placement choice without weakening ADR 0009's empty per-isolate netns: each isolate with egress gets a dedicated host-owned point-to-point interface (no shared L2 bridge, no `br_netfilter`, no shared broadcast domain with peer isolates) and its own `table inet <table_name>` with `policy drop` on both `input` and `forward` hooks.
   - Two explicit modes:
     - `FenceMode::Quarantine`: both `input` and `forward` default `policy drop`, zero `accept` rules, explicit drop counters. Used during branch boot before identity reset (paired with interface link `DOWN`).
     - `FenceMode::ProxyOnly`: drops any packet from the isolate interface whose source IPv4 differs from `guest_ip` (anti-spoof against guest root changing addresses/routes), drops all IPv6 (`meta nfproto ipv6`), drops `ct state invalid`, accepts **only** TCP packets from `guest_ip` to exact `proxy_ip:proxy_port` (on the configured `ProxyPlacement` chain: `input` for `HostEndpoint` or `forward` for `RoutedEndpoint`; the opposite chain has zero `accept` rules for the isolate interface), and counts + drops everything else.
   - `verify_nft_json` structurally parses `nft -j list table inet <table_name>` JSON and fails closed on missing tables/chains, non-`drop` policies, unexpected `accept` statements, IPv6/UDP/DNS accepts, wrong source/destination IP/port, or malformed JSON.

2. **Tenant-bound egress proxy policy and DNS-rebinding refusal (`crates/castellan-fence::policy`).**
   - Every `EgressPolicy` is bound to an explicit `tenant_id` (refusing empty or mismatched tenant IDs; addresses port-inventory X-9 at the policy layer).
   - Evaluates `(tenant_id, host, port, resolved_ips)`:
     - Refuses IP literals by default (proxy resolves names; direct public IP connects are blocked unless explicitly opted in).
     - Enforces port allow-list (default `[443]`) and exact or left-label wildcard domain rules (`*.example.com` matches `api.example.com`, never `example.com` and never `evil-example.com`), rejecting non-ASCII/whitespace/control characters.
     - Refuses empty `resolved_ips` (fail closed).
     - Refuses if **any** resolved address is IPv6 (when `allow_ipv6 == false`, the v1 default), IPv4-mapped IPv6 (`::ffff:0:0/96`), loopback, RFC 1918 private, RFC 6598 CGNAT (`100.64.0.0/10`), link-local / metadata (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), multicast, broadcast/reserved, documentation/benchmark ranges, or any operator-configured extra deny CIDR (control plane, S3, node, peer-isolate subnets).

3. **Host-side `fence_verify` evidence decider (`crates/castellan-fence::verify`).**
   - `verify_host_fence(&spec, &evidence, now_ms)` decides the lease fence verdict purely from host-side observations bound to `(isolate_id, window_id, captured_at_ms, expires_at_ms)`:
     - Rejects expired, future-dated, or wrong-isolate evidence.
     - Verifies `evidence.nft_list_json` matches `FenceMode::ProxyOnly` structurally via `verify_nft_json`.
     - Verifies host-observed interface state (`ip -d -j link` JSON) shows the expected interface `UP`.
     - Requires a live control in the same window (`allow_proxy_packets_after > allow_proxy_packets_before`).
     - Requires every one of the 11 mandatory deny categories from concept §8 row A5 (`PublicIp`, `Lan`, `Metadata`, `S3Endpoint`, `NodeHost`, `ControlPlane`, `Ipv6`, `PeerIsolateListener`, `GuestRouteAndAddrTamper`, `DirectDns`, `PublicNameToPrivateIp`) to appear with `Outcome::Blocked` and positive host-side drop-counter deltas (or proxy private-IP refusal receipt for `PublicNameToPrivateIp`).
     - Guest probe summaries are stored as supplementary metadata only and can **never** pass `fence_verify` when host-side counters or nftables verification fail.

4. **Branch quarantine ordering state machine (`crates/castellan-fence::verify::BranchQuarantineFlow`).**
   - Enforces concept §9 "Branch quarantine" transitions strictly:
     1. `enter_quarantine`: verifies link `DOWN` and `FenceMode::Quarantine` nftables JSON.
     2. `record_identity_reset`: records non-empty distinct `machine_id_sha256`, `agent_id_sha256`, and `mac` matching `spec.guest_mac`.
     3. `verify_and_admit_lease`: refuses unless identity reset is recorded, link is `UP`, and `verify_host_fence` passes.
     4. `on_fence_killed`: transitions unconditionally to `TerminatedStopRequired` (caller must stop the isolate and fail the lease; no recovery back to admitted).

## Scope limits (not proven by A5 offline)

- **No live kernel/nftables/tap execution:** `nft -f`, `nft -j list`, `ip link`, live Firecracker TAP traffic, live peer-isolate listeners, and live guest route tampering require an enrolled Linux KVM node and remain **unmeasured** (parked on the D4 host stop; owner approved live A5 on an unshared thinkcentre node, not akasha).
- **No live proxy daemon:** `policy.rs` is the pure policy and DNS-rebinding decision engine; binding a live HTTP CONNECT proxy with per-tenant client authentication (Q6) is separate from this offline crate.
- Cross-build (`x86_64-unknown-linux-gnu`) proves compilation on macOS, not Linux runtime execution.
