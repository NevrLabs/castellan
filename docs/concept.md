# Castellan: initial concept

| Field | Value |
|---|---|
| Document | CAST-CONCEPT-001 r0.1 (draft for review) |
| Owner | NevrLabs |
| Intended use | Agree the concept and the spike scope before implementation. Not an implementation spec |
| Status | Draft. Storage engine evidenced by [spike 2026-11-18](spikes/2026-11-18-storage/RESULTS.md); everything else is design intent |

## 1. What Castellan is

Castellan runs **long-lived machines** for agents and people on many kinds of hardware. It stores their disks in S3-compatible object storage as **deduplicated snapshots that keep only needed data**. New machines can **branch** from any snapshot or template.

Stellarc and other clients use Castellan as **one compute provider**, through its CLI or HTTP API. Castellan knows nothing about Stellarc internals.

**Goals**
1. Leases: give a client a machine or a session on a machine, for a bounded time, and take it back cleanly.
2. Disk snapshots: cheap, incremental, encrypted, in R2 or SeaweedFS. Old ones are easy to purge.
3. Branching: start a machine from a template or from any snapshot, on any compatible provider.
4. Provider-neutral: Firecracker microVMs, Proxmox VM, Proxmox LXC, Tart on macOS (Linux and macOS guests), with more later.

**Non-goals (for now)**
- Memory snapshots, live migration, or forking a running VM. Disk snapshots only (owner decision).
- Windows guests.
- Public ingress. The relay/edge is a later Cloudflare-based layer.
- Being an orchestrator for agents. Castellan runs machines; the agent runtime runs agents.

## 2. Glossary

| Term | Meaning |
|---|---|
| **Tenant** | The isolation and billing unit. It owns machines, disks, snapshots and one storage repository with its own key |
| **Machine** | A long-lived VM or container with one or more disks. It can stop, park, and wake for months |
| **Session** | One client's use of a machine. Many sessions can share one machine (for example, one bot with many conversations). Each session gets its own OS user |
| **Lease** | A time-bounded grant of a machine or session to a client, with an expiry, renewal and release |
| **Disk** | A named block device belonging to a machine |
| **Snapshot** | An immutable, point-in-time copy of a disk, stored in the tenant's repository |
| **Template** | A snapshot published as a starting point (for example "debian-13-base") |
| **Branch** | A new machine whose disk starts from a snapshot or template |
| **Provider** | A way of running machines: `firecracker`, `proxmox-vm`, `proxmox-lxc`, `tart` |
| **Node** | One host that runs a node agent and one or more providers |
| **Park** | Stop a machine, snapshot its disk and drop its local copy. Wake = restore and start |
| **Pin** | A "do not purge" mark on a disk or snapshot |

## 3. Architecture

```mermaid
flowchart LR
  ST[Stellarc] --> API
  CLI[castellan CLI] --> API
  subgraph CP[Control plane]
    API[HTTP API]
    SCH[Scheduler and placement]
    POL[Policy engine: retention, purge, quotas]
    KMS[Tenant key store]
    DB[(Postgres)]
  end
  subgraph Node[Node, one per host]
    NA[Node agent]
    PR[Providers: firecracker, proxmox-vm, proxmox-lxc, tart]
    Q[Snapshot queue]
    CACHE[(Pack and index cache)]
  end
  S3[(S3: R2 or SeaweedFS, one repo per tenant)]
  GA[Guest agent in each machine]

  API --> SCH
  API --> POL
  API --> KMS
  API --- DB
  SCH -->|place, lifecycle| NA
  POL -->|snapshot and purge jobs| NA
  KMS -.->|per-job key| NA
  NA -->|status, results| API
  NA --> Q
  Q -->|packs| S3
  S3 -->|restore| CACHE
  CACHE --> NA
  NA --> PR
  PR <-->|vsock or virtio-serial| GA
```

| Component | Responsibility | Notes |
|---|---|---|
| Control plane | Tenants, machines, sessions, leases, snapshots, templates, branches, permissions, audit, policy | Rust. Postgres (several nodes from the start). The only component clients talk to |
| Node agent | Runs machines through providers. Moves disks between local storage and S3. Applies network fences | Rust, one per host. Never trusts the guest |
| Providers | Translate create/start/stop/destroy/attach-disk/export-disk into the platform's API | One adapter each; they share a contract and conformance tests |
| Storage engine | Chunk, deduplicate, compress, encrypt, pack and upload disk data; retention and prune | `rustic_core` (library), see §5 |
| Guest agent | Exec, file transfer, session users, filesystem freeze before a snapshot, identity reset after a branch | Small static binary. vsock on Firecracker; virtio-serial or SSH elsewhere |
| Network fence | Default-deny per machine; egress only through the allow-list proxy | Generalises the CT1130 fence and the Softnet fence built in the homelab |

## 4. Providers

| Provider | Runs | Isolation boundary | Disk format at runtime | Enabled by |
|---|---|---|---|---|
| `firecracker` | Linux microVMs on Linux hosts with KVM (first target: Proxmox VM with nested virtualisation) | VM plus jailer (chroot, seccomp, cgroups, unprivileged uid) | Raw root-partition image plus host-supplied kernel | node config |
| `proxmox-vm` | Full Linux VMs | VM | Proxmox volume (LVM-thin/Ceph), written thin | node config |
| `proxmox-lxc` | System containers | **Shared host kernel (weaker)** | Raw ext4 rootfs volume | `providers.proxmox_lxc.enabled` (default **false**) **and** tenant flag `allow_lxc` |
| `tart` | Linux and macOS VMs on Apple silicon | VM (Virtualization.framework) plus Softnet fence | Raw sparse disk file (APFS clone) | node config |

Provider contract (each adapter implements all of these, and the conformance suite runs on every one):
`create(machine_spec) · start · stop · destroy · export_disk(disk) -> raw stream · import_disk(raw stream, format) · health · capabilities()`.

`capabilities()` declares what the provider can do: supported guest OS, `discard`, hot-attach, max vCPU/RAM, isolation class. The scheduler places machines only where the declared capabilities match. **LXC is never chosen for a tenant without `allow_lxc`.**

## 5. Storage model

### 5.1 Engine and layout
- **Engine:** `rustic_core` (Apache-2.0/MIT). Content-defined deduplication, zstd, AES-256-CTR/Poly1305 encryption, pack files, index, `forget`/`prune`, and an S3 backend via OpenDAL.
- **One repository per tenant** (`s3://<bucket>/<tenant-id>/`), each with its own key. Tenants never share chunks, so nobody can probe whether another tenant holds a particular file.
- **Chunking: fixed 1 MiB.** It aligns with GPT partitions (1 MiB-aligned by convention, verified on the Debian image), so any partition is a byte range of the stored disk.
- **Packs: about 32 MiB target** (configurable). A snapshot costs about 10 S3 PUTs, not one per chunk. This is the first layer of pooling.
- **Stored unit:** one file per disk snapshot, `disk.raw`, tagged `machine=<id> disk=<name> parent=<snapshot-id>`.

### 5.2 Only needed data
| Mechanism | Effect | Evidence |
|---|---|---|
| Zero ranges dedup to one zero chunk | A 3 GiB disk with 1.2 GiB of data stores 272 MB | spike step 1 |
| Guest `fstrim` before a snapshot (via the guest agent; every provider must pass discard through) | Deleted files stop costing storage | design: verify per provider in the spike |
| Incremental by content | gen2 with 200 MiB changed stored 210 MB | spike step 2 |
| Branches share their parent's chunks | A 100 MiB-different branch stored 105 MB | spike step 3 |
| Sparse restore (`by-content`) | Restored file uses 1.2 GiB, not 3 GiB | spike verification |

### 5.3 One stored copy, many runtime formats
Export reads the provider's disk as a raw stream into the engine. Import builds the provider's format from the snapshot:

| Target | Built from the snapshot by |
|---|---|
| Firecracker / LXC rootfs | The byte range of the root partition (GPT read from the first MiB) |
| Proxmox VM | Raw stream written into a thin volume. Zero chunks are skipped |
| Tart | Sparse raw file on APFS |
| Other (later) | `qemu-img convert` from the raw stream |

Cross-provider branching of Linux disks needs one shared disk layout: GPT, ESP, and an ext4 root with a cloud-init-style first boot. macOS disks stay on `tart`.

### 5.4 Snapshot triggers and pooling (configurable)
| Setting | Default |
|---|---|
| Snapshot on stop/park | on |
| Snapshot on idle | after 30 min idle |
| Scheduled snapshot | daily, for running machines |
| On-demand | API/CLI |
| Upload queue: max concurrent uploads per node | 2 |
| Batch window for non-urgent snapshots | 5 min (repeated changes to the same disk collapse into one snapshot) |
| Priority | park/stop and on-demand jump the queue |
| Prune window | nightly per tenant, staggered |

Consistency: before a running machine's snapshot, the guest agent runs `fsfreeze`, the node agent reads the disk, then `thaw`. Machines without a guest agent are snapshotted only when stopped.

### 5.5 Retention and purge (configurable per tenant, disk or snapshot)
| Policy | Default |
|---|---|
| Keep snapshots | last **7 daily + 4 weekly** per disk |
| Idle purge | disks unused for **90 days** |
| Warning | at day 76, to the tenant/owner |
| Trash grace | **7 days** after purge (manifest kept, restorable) |
| Pin | a pinned disk or snapshot is never purged and is exempt from keep rules |

Flow: purge removes the snapshots from the catalog, then `forget`, then the nightly `prune` frees packs no remaining snapshot uses. Purging a snapshot never breaks another snapshot or branch, because each snapshot references its own chunk list (spike step 8).

```mermaid
stateDiagram-v2
  [*] --> Running
  Running --> Stopped: stop
  Stopped --> Running: start
  Stopped --> Parked: park
  Running --> Parked: idle
  Parked --> Running: wake
  Parked --> Trash: purge
  Trash --> Parked: undo
  Trash --> [*]: expire
```

| Transition | What happens |
|---|---|
| park / idle | Snapshot the disk, then drop the local copy |
| wake | Restore from the snapshot, then start |
| purge | Unused for 90 days and not pinned |
| undo | Restore during the 7-day grace period |
| expire | Grace period over: `forget`, then the nightly `prune` |

## 6. Security model

| Boundary / threat | Control |
|---|---|
| Machine ↔ machine | The VM is the boundary. LXC is allowed only when the operator enables it **and** the tenant is flagged trusted |
| Tenant ↔ tenant storage | Separate repo and key per tenant. No cross-tenant dedup. S3 credentials scoped to the tenant prefix where the provider supports it |
| Object store compromise | It holds only encrypted packs; keys live in the control plane key store and are released to a node per job |
| Sessions on a shared machine | Each session is its own OS user, with short-lived credentials issued per lease, revoked on release. Sessions on the same machine are declared mutually trusting |
| Branch from snapshot | New identity on first boot: SSH host keys, machine-id, hostname, MAC, cloud-init instance-id. Source session users and credentials removed. Firecracker VMGenID signals the clone |
| Snapshot contents | A snapshot carries every secret on the disk. Private to its owner by default; sharing or templating is an explicit permission and audited |
| Guest compromise | The node agent treats guest output as untrusted (bounded I/O, strict pinned host keys, no guest-initiated control). Lessons from the homelab Castellan |
| Egress | Default-deny fence; allow-list proxy only |

## 7. Client interface (sketch)

```
castellan machine create --tenant T --template debian-13-base --provider auto --disk 20G
castellan machine branch --from-snapshot S [--provider firecracker]
castellan machine stop|start|park|wake|destroy M
castellan session open M --ttl 2h   -> {user, credentials, endpoint}
castellan session close SID
castellan snapshot create|list|pin|unpin|delete --disk D
castellan template publish --snapshot S --name NAME
castellan policy set --tenant T retention.daily=7 retention.weekly=4 purge.idle_days=90
```

The HTTP API mirrors the CLI one-to-one. Stellarc calls it as a provider.

## 8. Relationship to the homelab Castellan (infra-scripts PR #10)

The existing Rust gateway in `IEatCodeDaily/infra-scripts` (PR #10) is the **proof of the provider layer**. Reusable pieces, to be ported here after this concept is approved:
- bounded child I/O (`exec.rs`);
- strict pinned-host-key SSH with per-lease mux and a fail-closed socket guard;
- Proxmox driver (slot ranges, `still_ours` before destructive calls, warm pool, memory admission);
- Tart driver plus Softnet fence;
- CT1130 nft fence;
- egress proxy;
- live smoke harnesses and receipts discipline.

PBS-backed named disks are **superseded** by §5 and are not ported.

## 9. Spike plan (next)

| Step | Pass criterion |
|---|---|
| P1 Node agent links `rustic_core` (not the CLI) | Fixed 1 MiB chunker, backup, restore, forget and prune all through the library. Byte-identical restore |
| P2 Provider adapters `firecracker`, `proxmox-vm`, `proxmox-lxc`, `tart` (Linux + macOS) | Conformance suite: create → exec → snapshot → destroy → branch → exec on every provider |
| P3 Cross-provider branch (Linux) | A snapshot from `proxmox-vm` boots on `firecracker` and `tart`. Its rootfs runs on `proxmox-lxc` |
| P4 Only-needed-data | After `fstrim`, deleting 1 GiB of files shrinks the next snapshot's referenced data by ≥ 0.9 GiB on every provider |
| P5 Park/wake and purge | Park → wake restores a byte-identical disk. Purge plus prune reclaims ≥ 95 % of the purged disk's unique bytes. Other branches still restore |
| P6 Pooling | ≤ 15 S3 PUTs per snapshot of a 3 GiB disk with ≤ 200 MiB changed; queue collapses repeated changes |
| P7 Security | LXC refused when disabled or tenant untrusted. Branch gets a new identity (host keys, machine-id differ). Cross-tenant key cannot read the repo |
| P8 R2 run | Repeat P5/P6 on R2. Record latency and request counts |

Firecracker nodes run as nested VMs on the existing Proxmox cluster. The Mac provides `tart`.

## 10. Open questions and risks

| ID | Item | Plan |
|---|---|---|
| Q1 | Template storage is duplicated per tenant (about 272 MB per Debian base per tenant) | Accept for v1. Revisit with a shared, read-only template repo if tenant count makes it material |
| Q2 | Lazy boot (start before the whole disk is restored) | Not v1. Evaluate overlaybd/ublk on Firecracker nodes, or an NBD server over `rustic_core` range reads |
| Q3 | Repository lock contention at many concurrent backups + prune | Measure in P6 (spike S-4) |
| Q4 | SeaweedFS space reclaim after deletes | Tune vacuum (spike S-1) |
| Q5 | Firecracker discard support per version | Pin a Firecracker version that passes P4 |
| Q6 | Key custody (who can decrypt a tenant's repo) | Control plane key store. Design the KMS boundary before any external tenant |
| Q7 | Disk resize across snapshots | Grow-only in v1 |
