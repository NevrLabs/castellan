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
- **Proxy target discipline (F4):** the egress proxy resolves names, enforces a per-tenant allow-list (never a single global list without tenant identity — addressing port-inventory X-9 at the policy layer), and refuses any public name that resolves to a private, loopback, link-local, CGNAT, metadata, multicast, reserved, transition-prefix, or operator-denied address (DNS rebinding / mixed A+AAAA attack).
- **Host-side `fence_verify` (F2 lesson):** a static policy check can pass while enforcement is off, and a tenant-controlled guest image can forge guest-side probes. `fence_verify` must therefore be decided from **host-side evidence** (live nftables ruleset JSON with live named counters, host link state, and host-side counter deltas with a live control in the same bounded verification window).
- **Branch quarantine:** a branch boots with no reachable network (in A5: a NIC on a deny-all tap whose link is administratively `DOWN`). Identity is reset first while the link remains `DOWN`, then the link is brought `UP` and the fence verified strictly after reset, then the lease is admitted. Killing the fence stops the isolate and fails the lease.

## Decisions

1. **Per-isolate point-to-point interface and nftables table (`crates/castellan-fence::nft`).**
   - Answers ADR 0009's deferred A5 placement choice without weakening ADR 0009's empty per-isolate netns: each isolate with egress gets a dedicated host-owned point-to-point interface (no shared L2 bridge, no `br_netfilter`, no shared broadcast domain with peer isolates) and its own `table inet <table_name>` (tagged with a 64-bit FNV-1a hex suffix of the raw `isolate_id`).
   - Explicit `RuleScope`:
     - `RuleScope::IsolateNetns` (default, inside the isolate's own netns): `input` and `forward` base chains carry `policy drop` at `priority 0`, isolating the entire namespace without affecting host interfaces.
     - `RuleScope::HostNamespace` (when rules are installed in the node's host netns): `input` and `forward` base chains keep `policy accept` at `priority 0` so unrelated host traffic (SSH, control-plane mTLS, S3, loopback) and sibling isolate tables are never blackholed, while EVERY packet entering on `iifname "<iface>"` is explicitly terminated by a mandatory catch-all `iifname "<iface>" counter name drop_other drop` rule on both chains.
   - Two explicit modes:
     - `FenceMode::Quarantine`: zero `accept` rules on every chain (not even `established`), explicit drop counters, paired with interface link administratively `DOWN`.
     - `FenceMode::ProxyOnly`: drops all IPv6 (`meta nfproto ipv6` → `drop_v6`), drops `ct state invalid` (`drop_invalid`), drops spoofed L2 MAC (`ether saddr != <guest_mac>`) and spoofed L3 IP (`ip saddr != <guest_ip>`) (`drop_spoof`), accepts **only** TCP packets (`ct state new,established`, matching `libnftables-json(5)` `"op": "in"` sets) from `guest_mac`/`guest_ip` to exact `proxy_ip:proxy_port` on the configured `ProxyPlacement` chain (`input` for `HostEndpoint` or `forward` for `RoutedEndpoint`; plus strictly `ct state established` reply traffic from `proxy_ip:proxy_port` to `guest_ip` on `oifname "<iface>"` for `RoutedEndpoint`), and counts + drops everything else (`drop_other`).
   - `verify_nft_json` bounds JSON size (1 MiB), parses `nft -j list table inet <table_name>`, recursively rejects forbidden expressions/verdicts (`vmap`, `map`, `queue`, `return`, `jump`, `goto`, `continue`, NAT, `fwd`, nested `accept`) across EVERY rule in the table, verifies chain type/policy/priority, extracts live named-counter packet totals (`allow_proxy`, `allow_proxy_reply`, `drop_spoof`, `drop_v6`, `drop_invalid`, `drop_other`), requires `drop_v6` and `drop_spoof` drop rules in `ProxyOnly` mode, and verifies exact `accept` rule count and matches.
   - `render_nft_teardown` emits an idempotent `table inet <t> {}` + `delete table inet <t>` script.

2. **Tenant-bound egress proxy policy and DNS-rebinding refusal (`crates/castellan-fence::policy`).**
   - Every `EgressPolicy` is bound to an explicit `tenant_id` (refusing empty or mismatched tenant IDs; addresses port-inventory X-9 at the policy layer).
   - Evaluates `(tenant_id, host, port, resolved_ips)`:
     - Refuses IP literals by default (`allow_ip_literals = false`); when opted in, requires `resolved_ips == [parsed_literal]`.
     - Enforces port allow-list (default `[443]`, never port `0` or `53`) and exact or subdomain wildcard domain rules (`*.example.com` matches one or more subdomain labels before `.example.com`, never `example.com` and never `evil-example.com`), rejecting non-ASCII/whitespace/control characters and numeric TLDs.
     - Refuses empty `resolved_ips` (fail closed).
     - Refuses if **any** resolved address is IPv6 (when `allow_ipv6 == false`, the v1 default), **any** IPv4-mapped IPv6 (`::ffff:0:0/96`, refused unconditionally even when `allow_ipv6 == true`), IPv4-compatible `::/96`, loopback, RFC 1918 private, RFC 6598 CGNAT (`100.64.0.0/10`), link-local / metadata (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), multicast, broadcast/reserved, documentation/benchmark ranges, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), deprecated site-local (`fec0::/10`), or any operator-configured extra deny CIDR (control plane, S3, node, peer-isolate subnets).

3. **Host-side `fence_verify` evidence decider (`crates/castellan-fence::verify`).**
   - `verify_host_fence(&spec, &evidence, now_ms)` returns a non-forgeable `FenceVerdict` (private fields) decided purely from host-side observations bound to `(isolate_id, tenant_id, window_id, captured_at_ms, expires_at_ms)`:
     - Rejects expired, future-dated, wrong-isolate, or over-long windows (`expires_at_ms - captured_at_ms > MAX_EVIDENCE_WINDOW_MS`, 5 minutes).
     - Verifies `evidence.nft_list_json` structurally via `verify_nft_json` and extracts live named-counter totals.
     - Verifies host-observed interface state (`ip -d -j link` JSON) shows the expected interface `UP` and unbridged.
     - Requires a live control in the same window (`tls_verified_ok == true`, `allow_proxy_counter` increased, and `packets_after <= nft_counters.allow_proxy`).
     - Requires every one of the 11 mandatory deny categories from concept §8 row A5 (`PublicIp`, `Lan`, `Metadata`, `S3Endpoint`, `NodeHost`, `ControlPlane`, `Ipv6`, `PeerIsolateListener`, `GuestRouteAndAddrTamper`, `DirectDns`, `PublicNameToPrivateIp`) to appear with `ProbeOutcome::Blocked`, cross-checking `Ipv6` against `drop_v6`, `GuestRouteAndAddrTamper` against `drop_spoof`, the other 8 kernel categories against `drop_other` (including per-bucket delta sums `<= nft_counters.<bucket>`), and requiring a structured `ProxyRefusalReceipt` (known rebinding refusal code + forbidden resolved IP) for `PublicNameToPrivateIp`.
     - Guest probe summaries are stored as supplementary metadata only and can **never** pass `fence_verify`.

4. **Event-ordered branch quarantine state machine (`crates/castellan-fence::verify::BranchQuarantineFlow`).**
   - Non-`Clone` so a caller cannot clone past `on_fence_killed`.
   - Enforces concept §9 "Branch quarantine" transitions and monotonic event timestamps (`quarantined_at_ms <= reset_at_ms <= evidence.captured_at_ms`):
     1. `enter_quarantine`: verifies link `DOWN` and `FenceMode::Quarantine` nftables JSON at `quarantined_at_ms`.
     2. `record_identity_reset`: re-verifies host link is STILL `DOWN`, checks `proof.reset_at_ms >= quarantined_at_ms`, and checks rotated digests and `new_mac == spec.guest_mac`.
     3. `verify_and_admit_lease`: refuses unless identity reset is recorded, `evidence.captured_at_ms >= proof.reset_at_ms`, link is `UP`, and `verify_host_fence` passes.
     4. `on_fence_killed`: transitions unconditionally to `TerminatedStopRequired` (caller must stop the isolate and fail the lease; no recovery back to admitted).

## Scope limits (not proven by A5 offline)

- **No live kernel/nftables/tap execution or captured `nft -j` round-trip:** `nft -f`, `nft -j list`, `ip link`, live Firecracker TAP traffic, live peer-isolate listeners, ARP/EtherType filtering outside `table inet`, and live guest route tampering require an enrolled Linux KVM node and remain **unmeasured** (parked on the D4 host stop; owner approved live A5 on an unshared thinkcentre node, not akasha). The JSON fixtures in `tests/a5_fence.rs` are synthesized against `libnftables-json(5)` and have **not** been captured from a live Linux `nft -j` invocation yet.
- **Single-table verification scope:** `verify_nft_json` inspects only the isolate's own `table inet <table_name>`; verifying that no other host table, `netdev` `fwd` rule, or flowtable bypasses the fence belongs to the live node harness.
- **Trusted host collector obligations:** `HostFenceEvidence` and `IdentityResetProof` are in-memory structs produced by the trusted host node agent; single-use `window_id` replay tracking across restarts, sequential quiet-window probe execution (preventing guest noise traffic from inflating shared drop counters), live TLS verification, and authentic host-side capture of identity digests are caller/collector obligations in the live A5 harness.
- **No live proxy daemon:** `policy.rs` is the pure policy and DNS-rebinding decision engine; binding a live HTTP CONNECT proxy with authenticated per-tenant client identity (Q6) is separate from this offline crate.
- Cross-build (`x86_64-unknown-linux-gnu`) proves compilation on macOS, not Linux runtime execution.
