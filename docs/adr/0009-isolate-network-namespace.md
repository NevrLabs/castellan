# ADR 0009: a new empty network namespace per isolate

**Status: Proposed (fix round 3 for A1 review 3, findings N16 and N4).** Applies [CAST-CONCEPT-001 r0.6.6](../concept.md) §8 row A1 and §9. Does not amend ADR 0007 (the substrate). This is a design change: it needs its own reviewer before it is Accepted, and creating a namespace on a host is A1 live item L5, which needs the owner's OK for the exact commands.

## Context

A1's fence result is a **host-side attestation of zero network devices**. The first A1 offline build let the jailer run without `--netns`, which means Firecracker ran in the **host's** network namespace. That was presented as "no network namespace" — a boundary property — when it actually means "shares the node's network stack". An escaped VMM would then be limited only by Firecracker's own seccomp filter, and whether that filter permits `socket(AF_INET)` is unmeasured (A1 live item L4). The v1.18 musl filter allows `socket` only for `AF_UNIX`/`SOCK_STREAM` on the vmm and api threads and has none on the vcpu threads, which is the source-level expectation L4 measures.

The concept requires neither choice. §9's "host namespace" names the guest-side host that owns the tap and its rules (§4.2, §9 "Network-rule boundary"), not "the node's own netns"; §8 row A1 asks for a NIC-less isolate, not for a namespace.

## Decision

**Each isolate gets a new, empty network namespace containing only `lo`.** The node creates it before the jailer runs and passes it with the jailer's `--netns <path>`. The jailer builder **requires** a netns path and refuses `None`.

The attestation checks the namespace as evidence, not as a comment:

1. `/proc/<pid>/ns/net` must equal the inode the node recorded for that namespace, and must differ from the host's inode. A capture that shows the host's namespace, or a namespace other than the isolate's, is refused.
2. `ip -d -j link` is run **inside** that namespace and must contain exactly one entry: `ifindex` 1, `link_type: loopback`, and neither `info_kind` nor a slave kind. Nothing else is attributable to an A1 isolate.
3. The evidence header carries the namespace inode, so a link capture taken in another namespace cannot be substituted.

The link probe is in the isolate's namespace rather than in the host's, as §9's literal `ip link` wording would have it, and the two are equivalent for a fence: a tap or any other network path in the *host's* namespace is of no use to the guest unless the process also holds a tun descriptor, and the `fd` probe refuses a tun by device number (`10:200`, and its unlinked form by the `(deleted)` suffix). Conversely a tap moved into the isolate's namespace is refused by the link probe itself. So "the isolate's namespace holds exactly `lo`" **and** "the process holds no tun" together cover every path §9 asks about, and each is decided by a kind or a device number, never by a name.

## Why

| Reason | Evidence |
|---|---|
| The default must be the safer one. With the host namespace, a Firecracker or seccomp slip reaches the node's network stack, the control plane's mTLS endpoint and every peer isolate | concept §9 "No-network phase"; A1 review 1 M9 |
| An empty namespace makes the link probe decidable: "exactly `lo`" needs no baseline, no name matching and no "a host running Docker fails closed" ceiling | `crates/castellan-microvm/src/attest.rs`, `link_faults` |
| The namespace decision does not constrain the A5 egress fence. Which side of the boundary owns the tap and its rules is an **A5 decision**: either the tap stays in the host namespace and the rules attach there, or the tap moves into the isolate's namespace and the per-isolate rules live there too. §9 defines "host namespace" as the guest-side host that owns the tap and the rules (the nested VM on Proxmox, the node itself on bare metal), so a tap and its rules in the isolate's namespace are still the rule owner's own per-isolate rules. A1 is NIC-less either way | concept §8 row A5, §9 "Network-rule boundary"; A1 review 2 N4 |
| The cost is one `setns`-able namespace per isolate: no bridge, no veth, no address, no route | this ADR |

## Host-level work, and what it does not touch

Creating and destroying namespaces is **host-level** and is not part of the offline crate. It is A1 live item L5 and needs the owner's OK for the exact commands. Intended shape, one per isolate:

```sh
ip netns add castellan-<id>        # creates /var/run/netns/castellan-<id>, empty, only lo
# jailer: --netns /var/run/netns/castellan-<id>
ip netns del castellan-<id>        # on every exit path after the isolate is destroyed
```

`ip netns add` bind-mounts an nsfs file at `/var/run/netns/<name>` and, on first use, turns `/run/netns` into a **shared** mount so the mount survives into other namespaces. Both are host state that outlives a crashed node, so L5 must include:

```sh
ip netns list | grep '^castellan-'          # at node start: orphaned namespaces from a crash
ip netns del castellan-<id>                 # one per orphan, before accepting leases
findmnt /run/netns                          # the shared mount, once, expected
```

The alternative that avoids the mount entirely is for the node to hold the namespace in a **separate helper process** (or a long-lived helper thread) that calls `unshare(CLONE_NEWNET)`, stays alive for the isolate's lifetime, and is the namespace the jailer is pointed at with `--netns /proc/<helper pid>/ns/net`. `unshare` moves the **calling** thread into the new namespace, so the node's own main thread must not call it: the host's netns is where the node's half of the vsock model lives (`/proc/self/net/unix` holds the accepted socket), and a node that moved itself would read the wrong table. A `/proc/<node pid>/task/<tid>/ns/net` path works only if that specific thread is the one that unshared. It leaks nothing on a crash, because the namespace dies with the helper (and with the node). L5 decides between the two with the owner, and neither is done until then.

Explicitly **not** done: no bridge, no veth pair, no `ip link add`, no address or route, no iptables, nftables or `br_netfilter` change, no SDN or cluster change, no `vmware`/macvlan SLAAC. `ip netns add` needs `CAP_SYS_ADMIN`, which the node agent already has to run the jailer at all.

## Consequences

- The jailer builder now refuses `None` for `netns`, so a caller cannot silently fall back to the host namespace.
- The attestation gains a `netns` probe and a binding on its inode; the link probe's allowlist becomes "exactly `lo` at ifindex 1".
- **A namespace's Unix-socket table is not the isolate's alone.** `/proc/<pid>/net/unix` is per-namespace, but it lists *every* socket created in that namespace: sockets a process that joined the namespace created, and accepted sockets created in the connector's namespace (`unix_stream_connect` puts the server-side socket in `sock_net(connector)`). So the fence does not claim the table is complete for one process; it requires **every socket in the table to be one Firecracker holds**, and it checks the host's table for the sockets Firecracker accepted. See `attest.rs`'s module docs and ADR review 2, M3.
- **One UDS name per isolate.** The accepted socket carries the listener's own in-chroot name, and the host's table is node-wide, so a shared name (`/vsock.sock`) makes two isolates' channels indistinguishable and would refuse every node that runs two. The name is therefore derived from the isolate id (`/vsock-<id>.sock`, `launch::vsock_uds`), the launch generator refuses any other, and the attestation is told to expect exactly that one.
- **A new namespace is not necessarily empty.** With `net.core.fb_tunnels_only_for_init_net = 0` (the kernel default), a freshly created namespace gets the fallback tunnel devices (`tunl0`, `gre0`, `sit0`, …) of any loaded tunnel module. The link probe refuses them, so this is an availability defect, not a safety one: an isolate on such a node cannot be fenced. Setting that sysctl is a **host network change and a separate owner decision**; this ADR names it and does not grant it. L5 measures the sysctl's value and the link list before an isolate is admitted.
- A future slice that needs a NIC (A5) decides between a host-namespace tap and a tap inside the isolate's namespace, and the rules follow the tap (see "Why"). Either way the namespace decision does not change. That is an A5 review, not this one.
- Whether Firecracker's seccomp filter permits `socket(AF_INET)` remains unmeasured (L4); the namespace is defence in depth, not a substitute for the filter.

## Alternatives

| Option | Rejected because |
|---|---|
| Share the host network namespace (the A1 first build) | A slip lands on the node's stack; the link probe cannot distinguish an isolate's tap from any other link; "no network namespace" was presented as a boundary while being the opposite |
| A namespace with `lo` down and an empty set, but created by the jailer | The v1.18 jailer only *joins* a namespace (`--netns <path>`); it does not create one, and a creation step inside a privilege-dropping tool is a larger change |
| A netns per node shared by all isolates | Peer isolates would share a network namespace, which defeats §9's "no peer isolates" rule |
| Defer to A5 and keep the host namespace until the egress fence exists | Leaves the whole A1 window (A0–A4) with the host stack, which is exactly the window this slice is for |
