# Castellan: initial concept

| Field | Value |
|---|---|
| Document | CAST-CONCEPT-001 r0.5 (approved with changes in review round 4; changes applied, see §11) |
| Owner | NevrLabs |
| Intended use | Agree the concept and the spike scope before implementation. Not an implementation spec |
| Status | Draft. Storage engine evidenced by [spike 2026-11-18](spikes/2026-11-18-storage/RESULTS.md) (run v4, all assertions passed, one local sample); everything else is design intent |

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
| **Lease** | A time-bounded grant of a machine (machine lease) or of a session on a machine (session lease) to a client, with an expiry, renewal and release (§5.8) |
| **Disk** | A named block device belonging to a machine |
| **Snapshot** | An immutable, point-in-time copy of a disk, stored in the tenant's repository |
| **Machine generation** | One capture of a whole machine: the snapshots of **all** its disks plus its platform bundle, taken from one capture and published together or not at all (§5.5) |
| **Template** | A snapshot published as a starting point (for example "debian-13-base") |
| **Branch** | A new machine whose disk starts from a snapshot or template |
| **Provider** | A way of running machines: `firecracker`, `proxmox-vm`, `proxmox-lxc`, `tart` |
| **Node** | One host that runs a node agent and one or more providers |
| **Park** | Stop a machine, snapshot its disk and drop its local copy. Wake = restore and start |
| **Pin** | A "do not purge" mark on a machine, disk or machine generation; it always protects whole machine generations (§5.6) |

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
    PR[Providers: firecracker in nested VM, proxmox-vm, proxmox-lxc, tart]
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
  PR <-->|vsock, virtio-serial or SSH| GA
```

| Component | Responsibility | Notes |
|---|---|---|
| Control plane | Tenants, machines, sessions, leases, snapshots, templates, branches, permissions, audit, policy | Rust. Postgres (several nodes from the start). The only component clients talk to |
| Node agent | Runs machines through providers. Moves disks between local storage and S3. Applies network fences | Rust, one per host. Enrolled with its own identity (§6). Never trusts the guest |
| Providers | Translate create/start/stop/destroy/attach-disk/export-disk into the platform's API | One adapter each; they share a contract and conformance tests |
| Storage engine | Chunk, deduplicate, compress, encrypt, pack and upload disk data; retention and prune | `rustic_core` (library), see §5 |
| Guest agent | Exec, file transfer, session users, best-effort quiesce before a snapshot, identity reset after a branch | Small static binary. vsock on Firecracker; virtio-serial or SSH elsewhere. Untrusted: nothing it reports is a safety decision |
| Network fence | Default-deny per machine; egress only through the allow-list proxy | Generalises the CT1130 fence and the Softnet fence built in the homelab |

## 4. Providers

| Provider | Runs | Isolation boundary | Arch | Disk at runtime | Enabled by |
|---|---|---|---|---|---|
| `firecracker` | Linux microVMs inside a Linux VM with nested KVM on Proxmox (the "Firecracker host") | microVM plus jailer (chroot, seccomp, cgroups, unprivileged uid); the Firecracker host VM is a second boundary | x86_64 | Raw root-filesystem image plus a **host-supplied kernel** (§5.3) | node config |
| `proxmox-vm` | Full Linux VMs | VM | x86_64 | Proxmox volume via managed import | node config |
| `proxmox-lxc` | System containers | **Shared host kernel (weaker)** | x86_64 | Proxmox rootfs volume (one filesystem, UID mapping for unprivileged) | `providers.proxmox_lxc.enabled` (default **false**) **and** tenant flag `allow_lxc` |
| `tart` | Linux and macOS VMs on Apple silicon | VM (Virtualization.framework) | arm64 | Raw sparse disk file plus platform state (NVRAM/EFI store, hardware model, machine identifier) (§5.1) | node config |

**Provider contract.** Each adapter implements all of the following, and the conformance suite (§9) runs on every one:

`create(spec) · start · stop · destroy · capture(disks) -> handle · export(handle) -> raw stream · import(raw stream, descriptor) · release(handle) · fence_apply · fence_verify · health · capabilities()`

- `capture` returns a **host-enforced, immutable view** of every disk of the machine (§5.4). `export` reads from that view, never from the live disk.
- `capabilities()` declares: guest OS, CPU architecture, boot modes, `platform` (for Tart: the supported hardware models), `discard` (verified, see §5.2), consistent capture, session teardown (verified per guest OS, §6), max vCPU/RAM, isolation class.
- The scheduler places a machine only where capabilities match the machine's **disk descriptor** (§5.3). LXC is never chosen for a tenant without `allow_lxc`, or when the operator switch is off. Both checks happen in the control plane, at placement time and again at create time.

## 5. Storage model

### 5.1 Engine and layout
- **Engine:** `rustic_core` 0.14.0 plus `rustic_backend` 0.8.0 (OpenDAL S3), both Apache-2.0 OR MIT. Provides:
  - deduplication, zstd compression;
  - **AES-256-CTR with Poly1305-AES** authenticated encryption;
  - pack files, index, retention (`ForgetGroups`/`KeepOptions` → exact snapshot IDs → `delete_snapshots`) and two-phase `prune`;
  - byte-range reads (`Repository::open_file` / `read_file_at`).

  All of this was verified against upstream source by review round 1. Library-level use is still to be exercised (P1).
- **One repository per tenant** (`s3://<bucket>/<tenant-id>/`), each with its own master key (§6). Tenants never share chunks, so nobody can probe whether another tenant holds a particular file.
- **Chunking: fixed 1 MiB.** It aligns with 1 MiB-aligned GPT partitions, which keeps partitions in whole chunks. Range reads do not depend on alignment.
- **Packs: 32 MiB fixed** (`--set-datapack-size 32MiB --set-datapack-growfactor 0`). Without a growfactor of 0, pack size grows with the repository. Each backup still finalises its own packs, index and snapshot objects. S3 calls therefore scale with changed compressed bytes plus a per-snapshot constant, not with the chunk count (§5.4).
- **Stored unit:** one file per disk per generation, `disk.raw`. It is backed up with the stable host field `disk-<disk-id>` and tags `machine=<id> gen=<n>`. The host field keeps rustic's parent detection stable per disk, never tied to a node hostname or path. A machine's disks are always captured, published, retained and restored together as one **machine generation** (§5.5). Retention is decided in the catalog per machine generation and executed as exact-ID `forget`s, never by rustic's own grouping.
- **Platform bundle** stored once per machine generation, as a small file `platform.json`:
  - the disk descriptor of every member disk (§5.3);
  - the machine's NIC identities (MAC address per NIC), for every provider;
  - for `tart`, the NVRAM/EFI variable store, hardware model and machine identifier.

  Restoring a generation needs nothing from the node that made it.

### 5.2 Only needed data
| Mechanism | Effect | Evidence |
|---|---|---|
| Full zero chunks dedup to **one** compressed/encrypted zero blob plus references | Unwritten space costs almost nothing | spike v4: 3 GiB disk with 1.19 GiB allocated stored 273 MB packed |
| Incremental by content | gen2 with 200 MiB of incompressible changes stored 210 MB | spike v4 |
| Branches share their parent's chunks | A branch with 100 MiB of its own changes stored 105 MB | spike v4 |
| Sparse restore (`--sparse by-content`) | Restored file allocates only the non-zero data | spike v4 S5: restore without client cache byte-identical, 1.25 GiB allocated of 3 GiB apparent (source 1.19 GiB) |
| Discard/TRIM before a snapshot | Deleted files stop costing storage, **only where verified** | per-provider matrix below, P4 |

**Discard matrix.** A provider advertises `discard` only after P4 has verified it on its pinned configuration. P4 checks that discarded ranges read back as zero from the raw export, and that the next snapshot's newly packed bytes drop. Unverified providers still work but are marked `reclaim=false`. Their snapshots grow until the disk is rewritten.

| Provider | Path to verify |
|---|---|
| `firecracker` | Firecracker ≥ v1.17 with discard enabled on a writable **Sync** drive. The file backend punches holes. Guest `fstrim` |
| `proxmox-vm` | `discard=on` on a thin-capable storage (LVM-thin or RBD). Guest `fstrim` |
| `proxmox-lxc` | Host-side `pct fstrim` on the CT volume |
| `tart` (Linux) | Guest `fstrim` through Virtualization.framework onto an APFS sparse file. **Verified, `reclaim=true`** ([spike P4 Tart](spikes/2026-11-18-p4-tart/RESULTS.md) F-P4T-1) |
| `tart` (macOS) | macOS deletion/UNMAP path. **Measured, `reclaim=false`**: in two runs the next generation grew 147–151 MB, and the deleted file's blocks read zero in one run but 2,986 stayed nonzero in the other ([spike P4 Tart](spikes/2026-11-18-p4-tart/RESULTS.md) F-P4T-2, F-P4T-3) |

### 5.3 One stored copy, many runtime formats

Every Linux generation stores a **canonical full disk** (GPT, ESP, ext4 root) plus a versioned **disk descriptor**:
- CPU architecture;
- sector size;
- partition table with offsets, types and UUIDs;
- boot mode (UEFI, or a direct kernel for Firecracker);
- kernel, initrd and command-line identity for direct boot;
- LXC UID/GID mapping when the source was a container.

Partition bounds read from the disk are **untrusted input**: they are validated against the disk size and checked for overlap before use.

| Target | Import |
|---|---|
| `proxmox-vm` | Managed import into a newly allocated thin volume (`qm disk import` or the storage API). Zero ranges are skipped **only** on a freshly allocated, guaranteed-zero volume |
| `firecracker` | Byte range of the validated root partition, plus the descriptor's kernel/initrd from the node's pinned kernel set |
| `proxmox-lxc` | Root partition as the CT rootfs volume. UID/GID shift for unprivileged CTs |
| `tart` | Sparse raw file on APFS plus the platform bundle |

**Export back to canonical:** a Firecracker or LXC generation exports only its root filesystem. The node agent re-wraps it into the canonical layout:
- the stored GPT and ESP of its source generation;
- the new root partition contents;
- its own descriptor.

The round trip therefore never loses the boot partition.

**Tart platform identity.**

| Field | Wake (same machine) | Branch (new machine) |
|---|---|---|
| Hardware model | Preserved | Preserved; the target node must report it as supported (`capabilities().platform`) |
| NVRAM/EFI variable store (auxiliary storage) | Preserved | Copied from the source generation; it is bound to the hardware model, which is unchanged |
| Machine identifier (macOS ECID; Tart Linux stores none and its DMI UUID differed on every observed boot, so its identity is in-disk) | Preserved (macOS) | Regenerated |
| MAC address (stored in the platform bundle, §5.1) | Preserved | Regenerated |

A macOS guest boots with a regenerated machine identifier plus copied auxiliary storage: measured in [spike P2 Tart](spikes/2026-11-18-p2-tart/RESULTS.md) (F-P2T-2). A Tart Linux guest showed a different DMI UUID on every observed boot (F-P2T-1). Guest agents address member disks by a stable label, never by enumeration order (F-P2T-3, a design rule).

**Placement compatibility:** a generation can branch onto a provider only if the architecture matches, the boot mode is supported and, for Tart, the hardware model is supported on the target node. x86_64 Linux runs on `firecracker`, `proxmox-vm` and `proxmox-lxc`. arm64 Linux runs on `tart`. macOS runs only on `tart`. Converting between architectures is out of scope.

### 5.4 Capture, triggers and pooling

**Consistency levels** (recorded on every generation):

| Level | How | When |
|---|---|---|
| `stopped` | Machine confirmed stopped by the provider, then capture | stop, park, and any machine without a responsive guest agent |
| `fs-quiesced` | Guest agent best-effort `fsfreeze` across **all** disks, then a host capture (short pause plus provider snapshot/clone), then thaw at once from an independent watchdog with a hard deadline (default 10 s) | running machines with a responsive agent |
| `crash` | Host capture without quiesce. Used when the agent hangs, lies or times out | fallback; never labelled better than `crash` |

The upload always reads the immutable captured view, so the freeze lasts only for the capture, not the upload. A guest cannot raise its own consistency level. If the agent fails, the level drops to `crash` or the job fails; it is never certified `fs-quiesced`.

**Triggers (configurable)**
| Setting | Default |
|---|---|
| Snapshot on stop/park | on (`stopped`) |
| Snapshot on idle | after 30 min idle |
| Scheduled snapshot | daily, for running machines |
| On-demand | API/CLI |

**Pooling (configurable).** Pooling works at three separate levels:
1. **In-backup packing:** chunks travel in 32 MiB packs, so a snapshot's S3 PUTs track changed compressed bytes ÷ 32 MiB plus a few metadata objects (spike v4: 12/10/7 PUTs for 260/200/100 MiB packed, SeaweedFS server metric).
2. **Same-machine coalescing:** non-urgent triggers for one machine inside a batch window (default 5 min) collapse into one machine generation.
3. **Node upload queue:** at most N concurrent uploads per node (default 2), with park, stop and on-demand jobs first.

Separate generations are never merged into shared packs. Request budgets are measured per workload in P6/P8, not assumed constant.

### 5.5 Catalog, jobs and fencing (several nodes)
- **Postgres is the source of truth** for tenants, machines, disks, generations, pins, trash and leases. The repository holds data; the catalog decides what exists.
- **Every snapshot job** captures a whole machine and carries `{job_id, tenant, machine_id, generation, member disk_ids, node_id, fencing_token}`. It goes through `staged → repo-committed → catalog-committed`:
  1. The node uploads every member disk and the platform bundle, and gets one rustic snapshot ID per member (repo-committed only when **all** members are).
  2. The control plane records the machine generation, with its member snapshot IDs, in one transaction, but only if the job's fencing token is still current.
  3. Only then may local disks be dropped (for park), and only all of them together.
- **A failed member fails the generation.** No machine generation is published, every local disk is kept, and the member snapshots that did upload are orphans for reconciliation. Wake and branch always restore one complete machine generation; disks from different generations are never mixed.
- **Per-machine writer lease** in Postgres, with a monotonically increasing fencing token. A node whose lease expired must stop. If it still uploads, the catalog refuses its result and reconciliation forgets the orphan snapshots by exact ID.
- **Reconciliation** runs on start and periodically:
  - repository snapshots with no catalog record, older than the maximum job age, are forgotten by exact ID;
  - catalog records whose repository snapshot is missing are flagged `lost` and alerted, never silently dropped.
- **Maintenance owner:** one fenced lease per tenant runs `forget` and `prune`. Nobody else deletes.

### 5.6 Retention, purge and prune safety (configurable per tenant, machine or generation)

| Policy | Default |
|---|---|
| Keep snapshots | last **7 daily + 4 weekly** machine generations per machine |
| Idle purge | machines (including detached ones, see `destroy` below) unused for **90 days** |
| Warning | at day 76, to the tenant/owner |
| Trash grace | **7 days**, fully restorable |
| Pin | a pinned machine, disk or machine generation is never purged and is exempt from keep rules. **The unit is always the whole machine generation:** pinning a disk pins every generation that contains it; pinning a generation keeps all its member snapshots and its platform bundle |

**Lifecycle rules**
- **The recovery unit is the machine generation** (§5.5). Retention, pin, purge, trash, undo and expire all act on whole machine generations; no operation ever removes one member snapshot while another member of the same generation is kept.
- **Purge** is a catalog **tombstone only**, at one of two scopes: **idle purge** tombstones a whole machine (all its unpinned generations); **generation delete** (`snapshot delete`, or retention dropping a generation) tombstones one machine generation. Both keep every member snapshot and the platform bundle, respect pins and readers, and can be **undone** for 7 days with no data movement.
- **Expire** happens after the grace, under the tenant maintenance lease. In one catalog transaction it computes the set of machine generations to remove, drops any generation that is pinned, not in trash or has an in-flight reader (restore, branch, upload), and only then `forget`s the exact member snapshot IDs of the generations left in the set.
- **Prune** is two-phase:
  1. Unused packs are marked.
  2. They are deleted only after `keep_marked` (rustic default **23 h**).

  `--instant-delete` is never used while any job can access the repository.
- **Job deadline:** every backup, restore or branch job has a hard maximum age of **12 h**, well under `keep_marked`. A job past its deadline is fenced and its result refused.
- **Reclaim timing:**
  - logical space is free one prune cycle plus `keep_marked` after expire;
  - SeaweedFS frees physical space only after its own `volume.vacuum` compaction;
  - R2 bills deleted objects immediately.

```mermaid
stateDiagram-v2
  [*] --> Running
  Running --> Stopped: stop
  Stopped --> Running: start
  Stopped --> Parking: park
  Running --> Parking: park or idle
  Parking --> Parked: generation committed
  Parking --> Stopped: capture or upload failed
  Parked --> Waking: wake
  Waking --> Running: restored, verified, started
  Waking --> Parked: restore or start failed
  Parked --> Trash: purge
  Trash --> Parked: undo
  Trash --> [*]: expire
  Running --> Parked: destroy
  Stopped --> Parked: destroy
  Parked --> Trash: destroy --with-disks
  note right of Running
    stop failed: stays Running, no capture
  end note
  note right of Stopped
    start failed: stays Stopped
  end note
```

| Transition | What happens |
|---|---|
| park / idle | Stop, capture (`stopped`), upload, commit the machine generation to the catalog. Local disks are dropped **only after** the commit |
| stop failed | The provider cannot confirm the stop (including during park): the machine stays `Running`, the job fails and is alerted. Nothing is captured as `stopped` and no local data is touched |
| start failed | Stays `Stopped`; local disks untouched |
| capture or upload failed | Stays `Stopped` with every local disk intact |
| wake | Admission check (§5.7), restore the whole machine generation, verify hashes, then start |
| restore or start failed | Stays `Parked`. Partial local restores are removed; the repository copy is untouched |
| purge | Idle purge: whole machine unused for 90 days with no pinned generation, catalog tombstone only; pinned generations stay visible and the machine stays out of trash. A generation delete or retention drop tombstones that one generation the same way, without changing the machine's state |
| undo | Within 7 days: visible again, no data movement |
| destroy | Provider resources and local disks removed; the machine generations remain, so the machine is `Parked` (detached). With `--with-disks` it goes straight to `Trash` |
| expire | Recheck pins and readers per generation, `forget` the exact member IDs of whole generations only, two-phase prune |

`destroy` removes the machine's runtime (provider resources, local disks). Its machine generations stay in the catalog as a **detached machine**, which is in state `Parked`: still wakeable (onto any compatible node) or branchable as a whole, following the idle purge clock. `destroy --with-disks` purges the detached machine straight into trash. A parked machine cannot be `start`ed; it must be woken.

### 5.7 Wake capacity (full restore, no lazy boot in v1)

| Limit | Default |
|---|---|
| Max disk size | 100 GiB apparent |
| Max used data | 50 GiB |
| Local reserve | restore admitted only if free space ≥ 1.2 × the disk's used data + 10 GiB |
| Concurrent restores per node | 2 |
| Aggregate reserve | admission subtracts the reservations of every in-flight restore on the node before checking free space |
| Pack/index cache per node | 20 GiB, LRU (provisional, unmeasured) |
| Restore bandwidth per node | shared fairly across in-flight restores; cap set from P8 (unmeasured) |
| Partial restores | written to a temp path and removed on failure |
| Pin during restore | the generation being restored is a reader, so expire cannot remove it |

If capacity is short, the wake is refused and the machine stays parked; nothing is lost. Cold wake time is measured in P5/P8 against targets set after the first R2 run, for a Linux and a macOS machine.

### 5.8 Leases

| | Machine lease | Session lease |
|---|---|---|
| Grants | Exclusive use of a whole machine (management access, all sessions) | One OS user on a shared machine (§6) |
| Expiry or release | All of the lease's credentials are revoked and its open streams closed at once. Then the machine is **parked** (default) or **stopped** (per lease option). The disks are always kept, and no data is deleted | The session is torn down (§6); the machine keeps running for its other sessions |
| Persistent data | Stays on the machine's disks; the next lease of the same machine sees it | The user's home directory stays on the disk until the machine is destroyed or the session user is removed by policy |
| After a control-plane or node restart | Expiries are stored in Postgres. Missed expiries are replayed on start before any new lease is issued | The guest agent replays pending teardowns on start (§6) |
| Relation to idle purge | None. Purge follows the 90-day idle clock of §5.6, not lease expiry | None |

Session leases are issued by the holder of the machine lease, or directly by the control plane on a machine the operator marked shared. When a machine lease ends, every session opened under it ends with it.

## 6. Security model

| Boundary / threat | Control |
|---|---|
| Client → API | Every client authenticates as a principal. Every action is authorised against the resource's tenant; a tenant ID in a request is never trusted on its own |
| Node → control plane | Each node is enrolled with its own identity and talks over mutually authenticated TLS. Jobs are bound to `{tenant, machine, generation, member disks, node, fencing token}` and are idempotent; replays and stale nodes are refused (§5.5) |
| Machine ↔ machine | The VM is the boundary. LXC needs the operator switch **and** tenant `allow_lxc` |
| Tenant ↔ tenant storage | Separate repository and master key per tenant; no cross-tenant dedup. S3 credentials are scoped per tenant prefix. Where the store cannot scope prefixes, use a **separate bucket and credential per tenant** or a scoped broker; never one global key in nodes. Delete permission is held only by the maintenance owner where the store allows |
| Key custody | Each tenant repository has a long-lived master key. Holders: the control plane key store (wrapped by a root key) and, **while a job runs**, the executing node. Either can decrypt the whole tenant repository while it holds the key. "Per-job" means delivery and authorisation, not a cryptographically expiring key. The node keeps keys in memory only: never on disk, in logs or in the cache. Rotation rewraps the key file; it does not re-encrypt data. **No external tenant until the Q6 acceptance criteria pass** |
| Object-store compromise | Confidentiality and integrity are detected through authenticated encryption. **Not** protected: availability, deletion, or rollback to older valid objects. Mitigation is a second copy (Q8) |
| Shared-machine sessions | **Invariant (every guest OS):** each session is its own OS user, and on release or expiry no process of that user survives, its credentials are revoked and its streams are closed. **Linux:** the user's processes run in its own systemd scope (cgroup); the guest agent kills the scope, escalating to SIGKILL after 10 s. **macOS:** the guest agent runs `launchctl bootout user/<uid>`, then SIGKILLs any remaining process of the uid; this is unverified, so the Tart macOS provider declares session teardown unsupported and **shared sessions on macOS are refused** until P7 passes there. The agent checks that no process of the uid remains and replays pending teardowns after its own restart. Sessions on one machine are declared mutually trusting; a session with root could recreate access, so **shared sessions never get root** |
| Branch from snapshot | The clone boots **quarantined**: no network except the management path, no lease. Before networking or services start, trusted first-boot provisioning resets the SSH host keys, machine-id, hostname, MAC and cloud-init instance-id, removes the source's session users and agent credentials, and pins the new management identity. The lease is issued only after the node verifies the new host key and that the source credentials are refused. VMGenID only signals the clone; it scrubs nothing |
| Snapshot contents | A snapshot carries every secret on its disk; sanitation covers only the management identity. Sharing or publishing a snapshot as a template needs the owner's explicit approval, with the retained-secrets warning shown, and is audited. Deleting a guest file is not secure erasure: deleted data may remain in older generations and, on `reclaim=false` providers, in later ones too (P4 Tart macOS, F-P4T-3). Removing Castellan's copies needs every referencing generation expired, then prune and backend reclaim to complete (§5.6); independent copies are out of reach |
| Guest compromise | Guest output is untrusted: bounded I/O, strict pinned host keys, no guest-initiated control. A guest cannot raise a snapshot's consistency level or influence placement |
| Network | A per-provider fence is applied **before boot**. Default deny. Allowed: management channels **initiated by the node agent** toward the guest (table below), return traffic for them only, the egress proxy address and port, and constrained DNS. Connections initiated by the guest toward the node, the control plane or a hypervisor API are denied. IPv6 is filtered the same way or disabled. Blocked: other guests on the same or other nodes, node and control-plane hosts, the hypervisor API, S3, metadata, private and overlay ranges, and direct public IPs. On Tart, Softnet runs with explicit block-all plus allow rules; its defaults allow public IPv4 and are not used. The nested Firecracker host VM has its own fence. `fence_verify` with known-live controls must pass before the machine is handed to a client. The fence is enforced **outside** the guest, so guest root changing routes or addresses does not widen it. If the fence's process or ruleset is missing (for example Softnet exits), the node stops the machine and the lease fails closed |

**Management channels** (the only connections the fence allows into a guest, all initiated by the node agent):

| Provider | Node agent runs on | Channel to the guest | Platform API (guest never reaches it) | Where the fence attaches (outside the guest) |
|---|---|---|---|---|
| `firecracker` | Inside the Firecracker host VM | vsock to the guest agent; no IP path | Firecracker API socket on the host VM. The control plane reaches the node agent over mTLS | **Inner:** nftables in the host VM on each microVM's tap device (forward and input chains): default drop, allow only the proxy address:port and the resolver, no input from the tap to the host VM. **Outer:** the host VM is a **trusted node**, not a tenant guest, so the tenant-guest rules of §6 do not apply to it. Its own fence (Proxmox firewall on its tap, policy DROP) allows: control plane ↔ node agent mTLS, node agent → tenant S3 endpoints for jobs, and node → proxy/resolver; it denies everything else, including any traffic arriving from microVM taps |
| `proxmox-vm` | The Proxmox node | virtio-serial (QEMU guest agent), plus SSH from the node agent to the guest's fenced address for sessions | Proxmox API on the node, called by the node agent only | The guest NIC sits on a dedicated SDN vnet whose only gateway is the Castellan router (nftables, default deny; the homelab CT1130 pattern), plus the Proxmox firewall on the VM's tap with policy DROP and the same allow rules |
| `proxmox-lxc` | The Proxmox node | `pct exec` from the host; no network path | Proxmox API on the node | The CT's veth on the same vnet and router as `proxmox-vm`, plus the Proxmox firewall on the veth with policy DROP |
| `tart` | The Mac | SSH from the Mac to the guest, admitted by the Softnet rule `in proto tcp @host port 22` | `tart` CLI on the Mac | Softnet on the Mac: `--net-softnet-block 0.0.0.0/0` plus allow rules for SSH in and the proxy address:port out. Softnet forwards IPv4 and ARP only, so IPv6 is dropped |

At every attachment point IPv6 is dropped unless filtered by the same rules, and DNS is allowed only to the fence's own resolver. Exact commands and versions are fixed in P7.

Return traffic for these connections is allowed statefully; every connection a guest opens toward the node, the host VM, the control plane or a platform API is dropped.

## 7. Client interface (sketch)

```
castellan machine create --tenant T --template debian-13-base --provider auto --disk 20G
castellan machine branch --from-snapshot S [--provider firecracker]
castellan machine stop|start|park|wake M
castellan machine destroy M [--with-disks]
castellan machine lease M --ttl 24h | renew L | release L
castellan session open M --ttl 2h   -> {user, credentials, endpoint}
castellan session close SID
castellan snapshot create|list|pin|unpin|delete --machine M    # whole machine generations; delete = purge of one generation
castellan disk list|pin|unpin D                             # pins every generation containing D
castellan machine purge|undo M                              # whole machine (detached or parked)
castellan template publish --snapshot S --name NAME     # owner approval, retained-secrets warning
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

Each fence is re-verified against §6 before reuse. PBS-backed named disks are **superseded** by §5 and are not ported.

## 9. Spike plan

Status: **P1 passed** ([spike P1 2026-11-18](spikes/2026-11-18-p1-library/RESULTS.md); findings F-P1-1 to F-P1-4). **P2 passed for Tart Linux and Tart macOS**, including a coordinator restart that reconciles from the persisted catalog ([spike P2 Tart](spikes/2026-11-18-p2-tart/RESULTS.md); F-P2T-1 to F-P2T-5; review [spikes P1/P2/P4](reviews/2026-11-18-spikes-review-p1-p2-p4.md) applied); **P4 run for Tart** ([spike P4 Tart](spikes/2026-11-18-p4-tart/RESULTS.md)): Linux `reclaim=true`, macOS `reclaim=false`. **P2 passed for proxmox-vm, proxmox-lxc and firecracker** ([spike P2 Proxmox + Firecracker](spikes/2026-11-19-p2-proxmox/RESULTS.md); F-PVE-1 to F-PVE-4, F-LXC-1 to F-LXC-4, F-FC-1 to F-FC-4). Key points: a CT member is verified as a tree manifest, not a volume hash; CT readiness is "systemd settled"; the Firecracker kernel lives in the platform member; branch identity reset is a P7 provisioning step on every provider. All four providers have now passed P2. P4 on Proxmox and Firecracker is next (homelab scratch guests approved 2026-11-19). P3, P5–P8 are planned.

| Step | Pass criterion |
|---|---|
| P1 Library | Through `rustic_core` (not the CLI):<br>• init with fixed 1 MiB chunks and fixed 32 MiB packs<br>• backup, cold restore byte-identical (SHA-256)<br>• exact-ID forget, two-phase prune<br>• range reads that cross chunk and partition boundaries match the source bytes |
| P2 Providers | On every provider, **including Tart Linux and Tart macOS**, with a machine of **two disks**: create → exec → capture → destroy **all local state** (including Tart NVRAM/config) → restore the machine generation from S3 alone → SHA-256 of every restored disk equals the captured one **before** boot → boot → exec. Wake: every NIC's MAC (and, on Tart, the machine identifier) equals the stored platform bundle. Branch: the clone gets new MACs (and, on Tart, a new machine identifier), on both Tart guest OSes. Failure case: kill the upload of one member disk; no machine generation is published, both local disks remain, and a restart reconciles the orphan snapshot |
| P3 Cross-provider | x86_64: `proxmox-vm` → `firecracker` → back to canonical → `proxmox-vm`, and `proxmox-vm` → `proxmox-lxc` → back. arm64: `tart` Linux round trip. Each hop boots and passes exec, and the descriptor survives |
| P4 Only-needed-data | On a machine at rest, take generation g0. Write a unique, incompressible, fsynced 1 GiB file and take g1 (adds ≥ 1 GiB packed). Delete the file, trim (per §5.2) and take g2. Pass: the raw export of g2 reads zero over the file's former ranges, and g2 adds < 50 MiB packed over g1. Expire g1 and prune: the 1 GiB becomes logically free. Run per provider; a failure marks `reclaim=false` |
| P5 Park/wake/purge | Park then wake: every disk byte-identical before boot. Machine lease **release and expiry** each park the machine (or stop it, per option), close its streams, end its detached jobs and sessions, and keep its disks; both also hold across a control-plane restart and a node restart during the operation. Two-disk generation {A, B}: pinning A keeps B and the platform bundle through expire; purge then undo of the machine restores both disks; a detached machine (after `destroy`) wakes as a whole. Purge then undo on day 6.9 restores. A pinned disk racing expire is not deleted. Kill node or control plane at each step: no data loss, reconcile is clean. After expire + `keep_marked` + prune, ≥ 95 % of the purged disk's unique packed bytes are logically free. On SeaweedFS, physical space returns after vacuum |
| P6 Pooling + concurrency | 3 GiB disk with ≤ 200 MiB changed: ≤ 15 PUTs per snapshot (cold and warm cache, retries counted). Forced overlap of 4 backups with 2 prune runs in which **at least one pack is marked, one repacked and one marked pack deleted** during the backups (receipts from `repoinfo --json` and S3 DELETE counts): all rc 0, `check --read-data` clean, every generation restores byte-identical. Also: a backup stalled past the job deadline is fenced and its upload refused; a cancelled backup leaves no catalog record and its orphan is forgotten by reconciliation; a restore reader that outlives its deadline is refused; a backup that re-uses a pack marked by a concurrent prune makes the next prune **recover** that pack (receipt: `recover` count ≥ 1, pack still present, restore byte-identical); a fault-injected retry of a snapshot job publishes exactly one machine generation, and the attempts are counted. A stale writer (expired token) is refused |
| P7 Security | • LXC refused when switch off or tenant not trusted<br>• wrong-tenant API call refused<br>• cross-prefix S3 DELETE denied<br>• replayed job refused<br>• branch: source credentials refused during first boot, new host key differs, lying/failed agent keeps the clone quarantined<br>• session **close and expiry** kill existing streams and detached processes, on Linux and (before macOS sessions are enabled) on macOS, also when the guest agent, the node agent or the control plane restarts during the teardown<br>• fence on **tenant guests**: every blocked route in §6 denied with known-live controls; every management channel in §6 works; a guest-initiated connection to the node is dropped; guest root changing its routes and addresses gains nothing; killing the fence process (for example Softnet) stops the machine<br>• Firecracker outer host: its allow list (mTLS, tenant S3, proxy/resolver) works, everything else is denied, and traffic from a microVM tap to the host is dropped |
| P8 R2 | Repeat P5 and P6 on R2: ≥ 5 cold and 5 warm samples, each for a Linux and a macOS machine, with the node's pack cache emptied for cold samples. Record p50/p95 wake time, request counts and node bandwidth; set the v1 budgets and the §5.7 provisional limits from them |

Firecracker hosts run as nested VMs on the existing Proxmox cluster. The Mac provides `tart`.

## 10. Open questions and risks

| ID | Item | Plan |
|---|---|---|
| Q1 | Template storage is duplicated per tenant (about 273 MB per Debian base per tenant, spike v4, one sample) | Accept for v1. Revisit with a shared read-only template repo if tenant count makes it material |
| Q2 | Lazy boot (start before the whole disk is restored) | Not v1. Evaluate overlaybd/ublk on Firecracker nodes, or an NBD server over `rustic_core` range reads |
| Q3 | Concurrency safety and maintenance ownership at many concurrent jobs | Job deadline below `keep_marked`, one fenced maintenance owner per tenant (§5.5–5.6). Prove in P6 |
| Q4 | SeaweedFS physical reclaim after deletes | Schedule `volume.vacuum`; measure in P5 |
| Q5 | Firecracker discard per version | Pin the release that passes P4 (≥ v1.17, Sync engine) |
| Q6 | Key custody, root-key backup and recovery | **Hold:** no external tenant until all pass: (1) root key backed up offline in two places, and a drill restores a tenant repository from the catalog backup plus the root-key backup alone on a new control plane; (2) revoking a node removes its enrolment, refuses its jobs within 1 min and fences its writer leases; (3) a leaked key-file password is handled by `key add` + `key remove` (rewrap) plus rotating the tenant's S3 credentials, with the old password refused afterwards; a leaked **master key** cannot be revoked by rewrap, so the drill copies the tenant to a new repository with a new master key (`rustic copy`) and deletes the old one; (4) loss of a tenant key without a backup is declared as loss of that tenant's data, and the owner signs this off |
| Q7 | Disk resize across snapshots | Grow-only in v1 |
| Q8 | Second copy against object-store loss or rollback | Optional `rustic copy` to a second store per tenant, after v1 |

## 11. Review record

| Round | Reviewed | Verdict | Disposition |
|---|---|---|---|
| 1 | `3187bb8` (r0.1) | HOLD: 1 BLOCKER, 17 MAJOR, 2 MINOR | Applied in r0.2; closure map below |
| 2 | `6d4d683` (r0.2) | HOLD: 0 BLOCKER, 6 MAJOR, 4 MINOR | Applied in r0.3; closure map below |
| 3 | `c0c3b5a` (r0.3) | HOLD: 0 BLOCKER, 2 MAJOR, 4 MINOR | Applied in r0.4; closure map below |
| 4 | `da17ae7` (r0.4) | **APPROVE-WITH-CHANGES**: 0 BLOCKER, 0 MAJOR, 5 MINOR | The five listed edits applied in r0.5; closure map below |

| Finding | Closed in |
|---|---|
| F01 job deadline vs prune grace | §5.6 job deadline, two-phase prune, no instant delete; §5.5 maintenance owner; P6 |
| F02 S3 calls not constant | §5.1 fixed packs (growfactor 0); §5.4 three-level pooling; P6/P8 budgets |
| F03 zero-chunk wording, crates, crypto name | §5.1, §5.2 |
| F04–F06 spike evidence overstated | Spike v2 re-run with assertions; superseded in r0.3 by strict v3 (R2-01); v1 claims without a log marked narrated |
| F07 cross-provider boot contract | §4 arch column, §5.3 descriptor, canonical disk, round trip, bounds validation, managed Proxmox import; P3 |
| F08 Tart platform state | §4, §5.1 platform bundle; P2 destroys all local state |
| F09 TRIM per provider | §5.2 discard matrix and `reclaim=false`; P4 |
| F10 capture consistency | §4 `capture` contract; §5.4 consistency levels, watchdog thaw, untrusted agent |
| F11 purge vs trash (BLOCKER) | §5.6 tombstone purge, expire rechecks, two-phase prune; state diagram; P5 |
| F12 catalog atomicity, fencing, retention grouping | §5.1 stable disk host field; §5.5 jobs, fencing tokens, reconciliation |
| F13 key custody | §6 key custody row; Q6 hold |
| F14 wake capacity | §5.7 |
| F15 client/node authority, S3 scope | §6 first rows, storage row, object-store row; P7 |
| F16 network fence | §6 network row; `fence_apply`/`fence_verify` in §4; P7 |
| F17 session teardown | §6 shared-machine sessions; P7 |
| F18 clone sanitation gate | §6 branch row (quarantine); P7 |
| F19 pass criteria | §9 rewritten, labelled planned |
| F20 diagrams/contract/states | §3 diagram (SSH, nested host), §4 contract, §5.6 state diagram and destroy semantics, Q3 renamed |

**Round 2** (`6d4d683`, r0.2): HOLD, 0 BLOCKER, 6 MAJOR, 4 MINOR; round-1 closure 8 CLOSED, 12 PARTIAL. Report: [reviews/2026-11-18-concept-review-r2.md](reviews/2026-11-18-concept-review-r2.md). Applied in r0.3:

| Finding | Severity | Closed in |
|---|---|---|
| R2-01 v2 harness masks failures | MAJOR | Spike v3 (`spike3.sh`): every rustic rc checked, per-command stdout/stderr kept, exact-ID absence, phase-1 mark / phase-2 delete asserted from `repoinfo --json` and S3 DELETEs, fatal tenant-empty check. Run exit 0. RESULTS rewritten from v3; v2 kept as superseded |
| R2-02 stale 22-pack summary, wrong log lines, tarball hash | MINOR | RESULTS setup cites `spike3.log:4-19`; tarball hash now logged; pack size called a target; ADR uses v3's 23 pack files and labels v1's 22 |
| R2-03 counter windows, "exact" reclaim, 1.7 GiB bound | MINOR | RESULTS reports per-operation and per-step S3 counts separately; freed bytes are exact live-index bytes with the 4,031,628 B pre-existing unused part named; bound stated as 1,700,000 KiB |
| R2-04 multi-disk machine generation | MAJOR | Glossary "machine generation"; §5.1 stored unit and platform bundle; §5.4 same-machine coalescing; §5.5 all-members commit, failed member fails the generation, per-machine writer lease; §5.6 retention per machine generation, transition table; §6 node row; §7 CLI; P2 two-disk partial-upload case |
| R2-05 machine-lease take-back | MAJOR | Glossary; new §5.8 leases (expiry parks or stops, disks kept, restart replay, no link to idle purge); §6 sessions never get root; §7 CLI; P5 |
| R2-06 Tart wake vs branch identity | MAJOR | §5.3 Tart platform identity table (preserve on wake, regenerate machine ID and MAC on branch, hardware model must be supported); `capabilities().platform` in §4; placement rule; P2 covers Tart Linux and macOS |
| R2-07 Linux-only session teardown | MAJOR | §6 sessions: portable invariant, Linux and macOS mechanisms, macOS shared sessions refused until P7 passes; `capabilities()` session teardown; P7 |
| R2-08 management initiator | MAJOR | §6 network row (node-agent-initiated channels only, guest-initiated dropped, fence outside the guest, fail closed on fence loss) and management-channel table per provider; P7 allowed-path, route-change and fence-kill cases |
| R2-09 capacity and key-recovery gates | MINOR | §5.7 aggregate reserve, cache and bandwidth limits (provisional, unmeasured), Linux and macOS wake samples; Q6 acceptance criteria; P8 |
| R2-10 P4/P6 predicates, state diagram | MINOR | P4 generations defined; P6 requires mark, repack and delete during overlap plus stalled, cancelled and expired-reader cases; diagram `park or idle`, `stop failed`, `restore or start failed` with table rows |

**Round 3** (`c0c3b5a`, r0.3): HOLD, 0 BLOCKER, 2 MAJOR, 4 MINOR. R2 closure: 2 CLOSED, 8 PARTIAL. Report: [reviews/2026-11-18-concept-review-r3.md](reviews/2026-11-18-concept-review-r3.md). Applied in r0.4. The partial R2 items close through these R3 fixes:

| Finding | Severity | Closed in |
|---|---|---|
| R3-01 v3 parse/metrics fail-open, aggregate phase checks | MAJOR | Spike v4: `spike4_check.py` (selftest with 14 negative controls runs first; residual gaps in round 4, R4-01, recorded as limit L13), metrics endpoint and body validated, forget checks absence plus kept IDs, phase 1/2 asserted on exact pack-ID sets and marked IDs, S7 prune through `run`. Exit 0. RESULTS rewritten from v4; v3 marked superseded with its gaps named (also closes R2-01) |
| R3-02 pins/trash can split a machine generation | MAJOR | Glossary pin; §5.5 writer lease; §5.6 unit = machine generation for retention, pin, purge, trash, undo, expire; expire computes the whole set in one transaction; `destroy` leaves a detached machine (Parked), not orphan disks; transition table; §7 CLI; P5 two-disk pin/undo/detached cases (also closes R2-04) |
| R3-03 release/restart and recovered-pack/retry cases | MINOR | P5 machine release and expiry with control-plane and node restarts; P6 recovered pack and fault-injected retry; P7 session close and expiry across guest-agent, node-agent and control-plane restarts (also closes R2-05, R2-07, R2-10) |
| R3-04 MAC has no durable home | MINOR | §5.1 platform bundle stores every NIC's MAC; §5.3 table points to it; P2 compares on wake, differs on branch (also closes R2-06) |
| R3-05 payload vs objects, HEAD metric, narrated attempts | MINOR | RESULTS: live payload and pack objects reported separately; pending bytes labelled indexed payload; counter source named, HEAD=0 called a metric gap (L11); final, baseline and delta stated; failed v3 attempts marked narrated; ADR states both payload and object bytes (also closes R2-03) |
| R3-06 per-provider fence attachment | MINOR | §6 management table gains "where the fence attaches" (inner and outer Firecracker, vnet router plus Proxmox firewall on tap or veth, Softnet), with IPv6 and DNS rules (also closes R2-08) |

**Round 4** (`da17ae7`, r0.4): APPROVE-WITH-CHANGES, 0 BLOCKER, 0 MAJOR, 5 MINOR. Report: [reviews/2026-11-18-concept-review-r4.md](reviews/2026-11-18-concept-review-r4.md). The reviewer's five exact edits are applied in r0.5:

| Finding | Severity | Applied |
|---|---|---|
| R4-01 checker accepts bad metrics and trailing JSON junk | MINOR | RESULTS: the fail-closed claim is qualified, the checker scope is stated (JSON, metrics, forget, pack sets; other assertions inline), new limit L13; the fix moves to the P1 harness. v4's files are unchanged so they still match the log |
| R4-02 purge scope; destroy missing from the diagram | MINOR | §5.6 two purge scopes (idle purge of a machine, delete of one generation), both keep all members and the bundle through undo; diagram and table gain `destroy → Parked` and `destroy --with-disks → Trash` |
| R4-03 Firecracker outer-host exception | MINOR | §6 table: the outer host is a trusted node with its own explicit allow list, and the stale "admits only" wording is removed; P7 separates tenant-guest checks from outer-host checks |
| R4-04 provenance wording | MINOR | RESULTS: v3's S7 issue described as wrapper wording; v3/v4 comparison states the gen1 delta (+1 raw MiB, +600,532 packed B); L6 says "coincided with"; Q1 now 273 MB (v4) |
| R4-05 11 blobs, not 12; 4,031,546 B source | MINOR | RESULTS S9 and L5: 11 blobs; 4,031,546 B cited as a live-payload subtraction, S7's 4.4 MiB reported separately |

Per the review loop, the reviewer's clearance was conditional on exactly these edits, so no further review round is required for them. The concept is approved to drive the planned spikes P1–P8 (concept stage, not a production release).

**Spike review (P1, P2 Tart, P4 Tart)** ([report](reviews/2026-11-18-spikes-review-p1-p2-p4.md): HOLD, 2 MAJOR, 8 MINOR). The two MAJOR findings were fixed in the harnesses and the P2/P4 Tart lanes rerun; the MINOR findings were applied as wording, provenance logging or new oracles.

| Finding | Severity | Closure |
|---|---|---|
| S-01 restart reconciliation untested | MAJOR | P2 harness: persisted `catalog.json`, coordinator as its own process group killed with SIGKILL mid-upload, a new process reconciles; rerun on Linux and macOS |
| S-02 cleanup beyond own resources | MAJOR | P2/P4: per-run `mkdtemp` workspace is the only deleted directory, disks created exclusively. P1: the runner owns a fresh `run-*` dir and the program refuses an existing work root (P1 rerun). Probe script deleted. `test_harness.py` exercises the real P2/P4 refusal paths with stubbed Tart (re-check PARTIAL → closed) |
| S-03 wrappers exit 0 | MINOR | P1/P2 wrappers exit with the child rc; P1 not rerun (log `exit=` is authoritative) |
| S-04 L12 overclaim | MINOR | P1 RESULTS and storage L12: det1/det2 counts only, "plausible, inferred". The P1 rerun measured 13 duplicates (run 3: 5) over the same 1,083 distinct blobs, which strengthens the explanation without proving the v3/v4 history |
| S-05 provenance | MINOR | run.sh logs rustc, source and platform-file sizes; P1 unlogged facts marked narrated |
| S-06 units and scaling | MINOR | P2 F-P2T-5 uses exact KiB/GB and marks scaling inferred |
| S-07 prune membership | MINOR | P2/P4 report prune by counts; exact sets only claimed for P1 |
| S-08 stale-content oracle | MINOR | P4 now compares former blocks with original digests; rerun found 0 stale on both OSes |
| S-09 mechanism claims | MINOR | Hole punching, encryption, "every boot" and disk-numbering wording marked inferred/narrated |
| S-10 erasure wording | MINOR | §6 snapshot-contents row distinguishes expiry, prune and backend reclaim |

Re-check ([report](reviews/2026-11-18-spikes-review-p1-p2-p4-recheck.md): 9 CLOSED, 1 PARTIAL, 2 new MINOR). S-02's remainder was fixed as above. N-01: the harness reaps the coordinator's process group before any abort cleanup, covered by `test_harness.py` with a negative control. N-02: 32.16 GB. The re-check's verdict was conditional on these exact fixes, so no further round is required.
