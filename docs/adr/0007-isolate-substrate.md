# ADR 0007: isolate substrate

**Status: Accepted (owner decision 2026-12-09).** Applies [CAST-CONCEPT-001 r0.6](../concept.md) §4, r0.6.6. Does not amend storage decisions in ADR 0001. The owner answered concept §11 Q10: a hidden microVM satisfies "steer clear from VMs".

## Decision

A tenant-visible **isolate** runs, by default, in a hidden **Firecracker microVM** with the jailer. `gvisor` is a second adapter behind the same contract, and `tart` is an optional adapter — disabled, Linux only until Q12, macOS only after it. The Proxmox VM/LXC adapters are retired from the default path. V8 isolates, WASM/WASI and Linux namespaces + Landlock are not tenant boundaries. Adapters are disk-backed only.

## Why

| Reason | Evidence |
|---|---|
| Agents need a real shell, filesystem and toolchains; V8 and WASI cannot provide them, and namespaces share the kernel with the host. R1, R2 and R4 are unmeasured for every candidate | concept §4.1 |
| The measured snapshot pipeline operates on a raw disk image, which is a microVM's unit. The measurements were taken on an arm64 GPT disk on the MacBook, not on a microVM root | [storage spike v4](../spikes/2026-11-18-storage/RESULTS.md) |
| The full round trip from S3, including the kernel, to a booted microVM is proven on akasha nested on Proxmox; 9.8 s restore plus a 4.0 s boot sample | [P2 Firecracker](../spikes/2026-11-19-p2-proxmox/RESULTS.md) F-FC-1..4 |
| Hardware virtualisation is the strongest boundary we can offer a tenant without a physical machine — a judgement, not a measurement. The **jailer was not used in the spike**, so the fence is proposed, not proven | P2 RESULTS FC-L2; A1 proves the jailer |

## Host wrapper

Bare-metal KVM first, on a node that is not shared with other work. On a Proxmox node the microVM runs inside a small nested VM (`cpu: host`), which is the measured path.

A privileged LXC with `/dev/kvm` passed through works in principle, but it is **not chosen**: the container shares the Proxmox host kernel, so a microVM escape lands on a cluster node; the passthrough edits raw `lxc.*` host configuration, which needs its own OK; and it is unmeasured. This wrapper is not the retired `proxmox-lxc` adapter — that ran the workload in a container, this runs the microVM inside one.

## Consequences

- The isolate contract, not the backend, is the public object. No VMID, cloud-init, installer or VM lifecycle appears in the API, CLI or console.
- A host must provide KVM. Nested KVM is proven on akasha and unverified on the thinkcentre nodes; **every measured run was nested**, so a bare-metal KVM node is preferable for production until A1 measures the target.
- A Firecracker process and a jailer exist per isolate, so density and cold-start need measurement (concept §8 A8).
- gVisor cannot be selected until its toolchain compatibility and snapshot materialisation are measured (concept §11 Q3).
- The Stellarc-app consumer's substrate is open (concept §11 Q11); this ADR decides consumer 1 only.
- The host wrapper is packaging, not a product object: bare metal, or a nested VM on Proxmox.
- Q10 is answered: the owner confirmed on 2026-12-09 that a hidden microVM satisfies "steer clear from VMs". Reversing that would reverse the storage plan too, so it would be a new owner decision, not a tuning change.

## Alternatives

| Option | Rejected because |
|---|---|
| gVisor default | Syscall compatibility for arbitrary agent toolchains is unmeasured; its snapshot unit is unproven; a Sentry bug is a host-kernel path |
| V8 / WASM / WASI | No processes, no general filesystem, no `exec`; fails the agent workload |
| Namespaces + Landlock/seccomp | Shared kernel; one LPE escapes the tenant |
| Proxmox VM/LXC as the default | VM management is the abstraction the owner rejected; LXC shares the host kernel |
