# ADR 0009: a new empty network namespace per isolate

**Status: Proposed (fix round 1 for A1 review 1, finding M9).** Applies [CAST-CONCEPT-001 r0.6.6](../concept.md) §8 row A1 and §9. Does not amend ADR 0007 (the substrate). This is a design change: it needs its own reviewer before it is Accepted, and creating a namespace on a host is A1 live item L5, which needs the owner's OK for the exact commands.

## Context

A1's fence result is a **host-side attestation of zero network devices**. The first A1 offline build let the jailer run without `--netns`, which means Firecracker ran in the **host's** network namespace. That was presented as "no network namespace" — a boundary property — when it actually means "shares the node's network stack". An escaped VMM would then be limited only by Firecracker's own seccomp filter, and whether that filter permits `socket(AF_INET)` is unmeasured (A1 live item L4).

The concept requires neither choice. §9's wording ("the host namespace") presumes the host namespace is where the tap and rules would live in A5, and §8 row A1 asks for a NIC-less isolate, not for a namespace.

## Decision

**Each isolate gets a new, empty network namespace containing only `lo`.** The node creates it before the jailer runs and passes it with the jailer's `--netns <path>`. The jailer builder **requires** a netns path and refuses `None`.

The attestation checks the namespace as evidence, not as a comment:

1. `/proc/<pid>/ns/net` must equal the inode the node recorded for that namespace, and must differ from the host's inode. A capture that shows the host's namespace, or a namespace other than the isolate's, is refused.
2. `ip -d -j link` is run **inside** that namespace and must contain exactly `lo` (`link_type: loopback`), decided by kind. Nothing else is attributable to an A1 isolate.
3. The evidence header carries the namespace inode, so a link capture taken in another namespace cannot be substituted.

## Why

| Reason | Evidence |
|---|---|
| The default must be the safer one. With the host namespace, a Firecracker or seccomp slip reaches the node's network stack, the control plane's mTLS endpoint and every peer isolate | concept §9 "No-network phase"; A1 review 1 M9 |
| An empty namespace makes the link probe decidable: "exactly `lo`" needs no baseline, no name matching and no "a host running Docker fails closed" ceiling | `crates/castellan-microvm/src/attest.rs`, `link_faults` |
| Nothing in the concept or the A5 fence design needs the isolate in the host namespace. A5's tap and its nftables rules live in the *host* namespace and attach to a tap the host creates; the microVM side can be a private namespace | concept §8 row A5, §9 |
| The cost is one `setns`-able namespace per isolate: no bridge, no veth, no address, no route | this ADR |

## Host-level work, and what it does not touch

Creating and destroying namespaces is **host-level** and is not part of the offline crate. It is A1 live item L5 and needs the owner's OK for the exact commands. Intended shape, one per isolate:

```sh
ip netns add castellan-<id>        # creates /var/run/netns/castellan-<id>, empty, only lo
# jailer: --netns /var/run/netns/castellan-<id>
ip netns del castellan-<id>        # after the isolate is destroyed
```

Explicitly **not** done: no bridge, no veth pair, no `ip link add`, no address or route, no iptables, nftables or `br_netfilter` change, no SDN or cluster change, no `vmware`/macvlan SLAAC. `ip netns add` needs `CAP_SYS_ADMIN`, which the node agent already has to run the jailer at all.

## Consequences

- The jailer builder now refuses `None` for `netns`, so a caller cannot silently fall back to the host namespace.
- The attestation gains a `netns` probe and a binding on its inode; the link probe's allowlist becomes "exactly `lo`".
- `/proc/<pid>/net/unix` is per-namespace, so in an empty namespace the unix-socket table is the isolate's own. That is what makes "the sockets this process holds" a complete statement.
- If a future slice needs a NIC (A5), the tap is created in the host namespace and moved into the isolate's namespace with `ip link set <tap> netns <id>`; the namespace decision does not change. That is an A5 review, not this one.
- Whether Firecracker's seccomp filter permits `socket(AF_INET)` remains unmeasured (L4); the namespace is defence in depth, not a substitute for the filter.

## Alternatives

| Option | Rejected because |
|---|---|
| Share the host network namespace (the A1 first build) | A slip lands on the node's stack; the link probe cannot distinguish an isolate's tap from any other link; "no network namespace" was presented as a boundary while being the opposite |
| A namespace with `lo` down and an empty set, but created by the jailer | The v1.18 jailer only *joins* a namespace (`--netns <path>`); it does not create one, and a creation step inside a privilege-dropping tool is a larger change |
| A netns per node shared by all isolates | Peer isolates would share a network namespace, which defeats §9's "no peer isolates" rule |
| Defer to A5 and keep the host namespace until the egress fence exists | Leaves the whole A1 window (A0–A4) with the host stack, which is exactly the window this slice is for |
