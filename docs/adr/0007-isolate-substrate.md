# ADR 0007: isolate substrate

**Status: Proposed.** Applies [CAST-CONCEPT-001 r0.6](../concept.md) §4. Does not amend storage decisions in ADR 0001.

## Decision

A tenant-visible **isolate** runs, by default, in a hidden **Firecracker microVM** with the jailer. `gvisor` is a second adapter behind the same contract, `tart` an optional macOS-only adapter, and the Proxmox VM/LXC adapters are retired from the default path. V8 isolates, WASM/WASI and Linux namespaces + Landlock are not tenant boundaries.

## Why

| Reason | Evidence |
|---|---|
| Agents need a real shell, filesystem and toolchains; V8 and WASI cannot provide them, and namespaces share the kernel with the host | concept §4.1 |
| The measured snapshot pipeline is a raw disk image (3 GiB / 1.19 GiB allocated → 273 MB packed; +200 MiB → 210 MB; +100 MiB branch → 105 MB; sparse restore 1.74 s, byte-identical), and a microVM root is a raw disk image | [storage spike v4](spikes/2026-11-18-storage/RESULTS.md) |
| The full round trip from S3, including the kernel, to a booted microVM is already proven on akasha nested on Proxmox | [P2 Firecracker](spikes/2026-11-19-p2-proxmox/RESULTS.md) F-FC-1..4 |
| Hardware virtualisation plus the jailer is the strongest fence available to a tenant without a physical machine | concept §4.2 |

## Consequences

- The isolate contract, not the backend, is the public object. No VMID, cloud-init, installer or VM lifecycle appears in the API, CLI or console.
- A host must provide KVM; nested KVM is proven on akasha and unverified on the thinkcentre nodes.
- A Firecracker process and a jailer exist per isolate, so density and cold-start need measurement (concept §8 A8).
- gVisor cannot be selected until its toolchain compatibility and snapshot materialisation are measured (§11 Q3).
- If the owner intends "no hardware virtualisation anywhere", this decision reverses the storage plan as well; it is Q10 in the concept and an owner decision, not an implementation detail.

## Alternatives

| Option | Rejected because |
|---|---|
| gVisor default | Syscall compatibility for arbitrary agent toolchains is unmeasured; its snapshot unit is unproven; a Sentry bug is a host-kernel path |
| V8 / WASM / WASI | No processes, no general filesystem, no `exec`; fails the workload |
| Namespaces + Landlock/seccomp | Shared kernel; one LPE escapes the tenant |
| Proxmox VM/LXC as the default | VM management is the abstraction the owner rejected; LXC shares the host kernel |
