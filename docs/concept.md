# Castellan: initial concept

| Field | Value |
|---|---|
| Document | CAST-CONCEPT-001 r0.2 (draft; review round 1 applied, see §11) |
| Owner | NevrLabs |
| Intended use | Agree the concept and the spike scope before implementation. Not an implementation spec |
| Status | Draft. Storage engine evidenced by [spike 2026-11-18](spikes/2026-11-18-storage/RESULTS.md) (v2, all assertions passed, one local sample); everything else is design intent |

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
- `capabilities()` declares: guest OS, CPU architecture, boot modes, `discard` (verified, see §5.2), consistent capture, max vCPU/RAM, isolation class.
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
- **Stored unit:** one file per disk per generation, `disk.raw`. It is backed up with the stable host field `disk-<disk-id>` and tags `machine=<id> gen=<n>`. Retention groups by that host field, i.e. by stable disk identity, never by node hostname or path.
- **Platform bundle** stored next to the disk in the same generation, as a second small file `platform.json`:
  - the disk descriptor (§5.3);
  - for `tart`, the NVRAM/EFI variable store, hardware model and machine identifier.

  Restoring a generation needs nothing from the node that made it.

### 5.2 Only needed data
| Mechanism | Effect | Evidence |
|---|---|---|
| Full zero chunks dedup to **one** compressed/encrypted zero blob plus references | Unwritten space costs almost nothing | spike: 3 GiB disk with 1.2 GiB allocated stored 272 MB packed |
| Incremental by content | gen2 with 200 MiB of incompressible changes stored 210 MB | spike |
| Branches share their parent's chunks | A branch with 100 MiB of its own changes stored 105 MB | spike |
| Sparse restore (`--sparse by-content`) | Restored file allocates only the non-zero data | spike v2 S5: cold restore byte-identical, 1.25 GiB allocated of 3 GiB apparent (source 1.19 GiB) |
| Discard/TRIM before a snapshot | Deleted files stop costing storage, **only where verified** | per-provider matrix below, P4 |

**Discard matrix.** A provider advertises `discard` only after P4 has verified it on its pinned configuration. P4 checks that discarded ranges read back as zero from the raw export, and that the next snapshot's newly packed bytes drop. Unverified providers still work but are marked `reclaim=false`. Their snapshots grow until the disk is rewritten.

| Provider | Path to verify |
|---|---|
| `firecracker` | Firecracker ≥ v1.17 with discard enabled on a writable **Sync** drive. The file backend punches holes. Guest `fstrim` |
| `proxmox-vm` | `discard=on` on a thin-capable storage (LVM-thin or RBD). Guest `fstrim` |
| `proxmox-lxc` | Host-side `pct fstrim` on the CT volume |
| `tart` (Linux) | Guest `fstrim` through Virtualization.framework onto an APFS sparse file |
| `tart` (macOS) | macOS deletion/UNMAP path; unverified, `reclaim=false` until proven |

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

**Placement compatibility:** a generation can branch onto a provider only if the architecture matches and the boot mode is supported. x86_64 Linux runs on `firecracker`, `proxmox-vm` and `proxmox-lxc`. arm64 Linux runs on `tart`. macOS runs only on `tart`. Converting between architectures is out of scope.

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
1. **In-backup packing:** chunks travel in 32 MiB packs, so a snapshot's S3 PUTs track changed compressed bytes ÷ 32 MiB plus a few metadata objects (spike v2: 12/10/7 PUTs for 260/200/100 MiB packed).
2. **Same-disk coalescing:** non-urgent triggers for one disk inside a batch window (default 5 min) collapse into one generation.
3. **Node upload queue:** at most N concurrent uploads per node (default 2), with park, stop and on-demand jobs first.

Separate generations are never merged into shared packs. Request budgets are measured per workload in P6/P8, not assumed constant.

### 5.5 Catalog, jobs and fencing (several nodes)
- **Postgres is the source of truth** for tenants, machines, disks, generations, pins, trash and leases. The repository holds data; the catalog decides what exists.
- **Every snapshot job** carries `{job_id, tenant, disk_id, generation, node_id, fencing_token}`. It goes through `staged → repo-committed → catalog-committed`:
  1. The node uploads and gets the rustic snapshot ID (repo-committed).
  2. The control plane records the ID, but only if the job's fencing token is still current.
  3. Only then may the local source be dropped (for park).
- **Per-disk writer lease** in Postgres, with a monotonically increasing fencing token. A node whose lease expired must stop. If it still uploads, the catalog refuses its result and reconciliation forgets the orphan snapshot by exact ID.
- **Reconciliation** runs on start and periodically:
  - repository snapshots with no catalog record, older than the maximum job age, are forgotten by exact ID;
  - catalog records whose repository snapshot is missing are flagged `lost` and alerted, never silently dropped.
- **Maintenance owner:** one fenced lease per tenant runs `forget` and `prune`. Nobody else deletes.

### 5.6 Retention, purge and prune safety (configurable per tenant, disk or snapshot)

| Policy | Default |
|---|---|
| Keep snapshots | last **7 daily + 4 weekly** per disk (grouped by stable disk ID) |
| Idle purge | disks unused for **90 days** |
| Warning | at day 76, to the tenant/owner |
| Trash grace | **7 days**, fully restorable |
| Pin | a pinned disk or snapshot is never purged and is exempt from keep rules |

**Lifecycle rules**
- **Purge** is a catalog **tombstone only**. Every repository snapshot is kept, so **undo** restores visibility instantly for 7 days.
- **Expire** happens after the grace, under the tenant maintenance lease. It rechecks pin, trash state and in-flight readers (restores, branches, uploads), then `forget`s the exact snapshot IDs.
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
  Running --> Parking: idle
  Parking --> Parked: generation committed
  Parking --> Stopped: capture or upload failed
  Parked --> Waking: wake
  Waking --> Running: restored and verified
  Waking --> Parked: restore failed
  Parked --> Trash: purge
  Trash --> Parked: undo
  Trash --> [*]: expire
```

| Transition | What happens |
|---|---|
| park / idle | Stop, capture (`stopped`), upload, commit to the catalog. The local copy is dropped **only after** the commit |
| capture or upload failed | Stays `Stopped` with the local disk intact |
| wake | Admission check (§5.7), restore, verify hash, then start |
| restore failed | Stays `Parked`. The repository copy is untouched |
| purge | Unused for 90 days and not pinned: catalog tombstone only |
| undo | Within 7 days: visible again, no data movement |
| expire | Recheck pins and readers, `forget` exact IDs, two-phase prune |

`destroy` deletes the machine. Its disks become **orphaned disks** that follow the idle purge clock, unless `destroy --with-disks` is used, which purges them straight into trash. A parked machine cannot be `start`ed; it must be woken.

### 5.7 Wake capacity (full restore, no lazy boot in v1)

| Limit | Default |
|---|---|
| Max disk size | 100 GiB apparent |
| Max used data | 50 GiB |
| Local reserve | restore admitted only if free space ≥ 1.2 × the disk's used data + 10 GiB |
| Concurrent restores per node | 2 |
| Partial restores | written to a temp path and removed on failure |
| Pin during restore | the generation being restored is a reader, so expire cannot remove it |

If capacity is short, the wake is refused and the machine stays parked; nothing is lost. Cold wake time is measured in P5/P8 against targets set after the first R2 run.

## 6. Security model

| Boundary / threat | Control |
|---|---|
| Client → API | Every client authenticates as a principal. Every action is authorised against the resource's tenant; a tenant ID in a request is never trusted on its own |
| Node → control plane | Each node is enrolled with its own identity and talks over mutually authenticated TLS. Jobs are bound to `{tenant, disk, generation, node, fencing token}` and are idempotent; replays and stale nodes are refused (§5.5) |
| Machine ↔ machine | The VM is the boundary. LXC needs the operator switch **and** tenant `allow_lxc` |
| Tenant ↔ tenant storage | Separate repository and master key per tenant; no cross-tenant dedup. S3 credentials are scoped per tenant prefix. Where the store cannot scope prefixes, use a **separate bucket and credential per tenant** or a scoped broker; never one global key in nodes. Delete permission is held only by the maintenance owner where the store allows |
| Key custody | Each tenant repository has a long-lived master key. Holders: the control plane key store (wrapped by a root key) and, **while a job runs**, the executing node. Either can decrypt the whole tenant repository while it holds the key. "Per-job" means delivery and authorisation, not a cryptographically expiring key. The node keeps keys in memory only: never on disk, in logs or in the cache. Rotation rewraps the key file; it does not re-encrypt data. **No external tenant until key custody, root-key backup and a recovery drill are designed and tested** (hold, Q6) |
| Object-store compromise | Confidentiality and integrity are detected through authenticated encryption. **Not** protected: availability, deletion, or rollback to older valid objects. Mitigation is a second copy (Q8) |
| Shared-machine sessions | Each session is its own OS user, run in its own cgroup and systemd scope. On release or expiry the guest agent closes the session's streams, revokes its credentials and kills the scope, escalating to SIGKILL after 10 s. Sessions on one machine are declared mutually trusting; nothing stops a session with root from recreating access, so root is not granted by default |
| Branch from snapshot | The clone boots **quarantined**: no network except the management path, no lease. Before networking or services start, trusted first-boot provisioning resets the SSH host keys, machine-id, hostname, MAC and cloud-init instance-id, removes the source's session users and agent credentials, and pins the new management identity. The lease is issued only after the node verifies the new host key and that the source credentials are refused. VMGenID only signals the clone; it scrubs nothing |
| Snapshot contents | A snapshot carries every secret on its disk; sanitation covers only the management identity. Sharing or publishing a snapshot as a template needs the owner's explicit approval, with the retained-secrets warning shown, and is audited |
| Guest compromise | Guest output is untrusted: bounded I/O, strict pinned host keys, no guest-initiated control. A guest cannot raise a snapshot's consistency level or influence placement |
| Network | A per-provider fence is applied **before boot**. Default deny. Allowed: management traffic initiated by the control plane, the egress proxy address and port, and constrained DNS. IPv6 is filtered the same way or disabled. Blocked: other guests on the same or other nodes, node and control-plane hosts, the hypervisor API, S3, metadata, private and overlay ranges, and direct public IPs. On Tart, Softnet runs with explicit block-all plus allow rules; its defaults allow public IPv4 and are not used. The nested Firecracker host VM has its own fence. `fence_verify` with known-live controls must pass before the machine is handed to a client |

## 7. Client interface (sketch)

```
castellan machine create --tenant T --template debian-13-base --provider auto --disk 20G
castellan machine branch --from-snapshot S [--provider firecracker]
castellan machine stop|start|park|wake M
castellan machine destroy M [--with-disks]
castellan session open M --ttl 2h   -> {user, credentials, endpoint}
castellan session close SID
castellan snapshot create|list|pin|unpin|delete --disk D
castellan disk list|pin|unpin|purge|undo D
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

## 9. Spike plan (all **planned**, none executed)

| Step | Pass criterion |
|---|---|
| P1 Library | Through `rustic_core` (not the CLI):<br>• init with fixed 1 MiB chunks and fixed 32 MiB packs<br>• backup, cold restore byte-identical (SHA-256)<br>• exact-ID forget, two-phase prune<br>• range reads that cross chunk and partition boundaries match the source bytes |
| P2 Providers | On every provider: create → exec → capture → destroy **all local state** (including Tart NVRAM/config) → restore from S3 → SHA-256 of the restored disk equals the captured one **before** boot → boot → exec |
| P3 Cross-provider | x86_64: `proxmox-vm` → `firecracker` → back to canonical → `proxmox-vm`, and `proxmox-vm` → `proxmox-lxc` → back. arm64: `tart` Linux round trip. Each hop boots and passes exec, and the descriptor survives |
| P4 Only-needed-data | Write a unique, incompressible, fsynced 1 GiB file, snapshot, delete it, trim (per §5.2), snapshot again. The raw export reads zero over the freed range, and generation n+2 adds < 50 MiB packed when its data is rewritten. Run per provider; failures mark `reclaim=false` |
| P5 Park/wake/purge | Park then wake: byte-identical before boot. Purge then undo on day 6.9 restores. A pinned disk racing expire is not deleted. Kill node or control plane at each step: no data loss, reconcile is clean. After expire + `keep_marked` + prune, ≥ 95 % of the purged disk's unique packed bytes are logically free. On SeaweedFS, physical space returns after vacuum |
| P6 Pooling + concurrency | 3 GiB disk with ≤ 200 MiB changed: ≤ 15 PUTs per snapshot (cold and warm cache, retries counted). Forced overlap of 4 backups with 2 prune generations: all rc 0, `check --read-data` clean, every generation restores byte-identical. A stale writer (expired token) is refused |
| P7 Security | • LXC refused when switch off or tenant not trusted<br>• wrong-tenant API call refused<br>• cross-prefix S3 DELETE denied<br>• replayed job refused<br>• branch: source credentials refused during first boot, new host key differs, lying/failed agent keeps the clone quarantined<br>• session expiry kills existing streams and detached processes<br>• fence: every blocked route in §6 denied with known-live controls |
| P8 R2 | Repeat P5 and P6 on R2: ≥ 5 cold and 5 warm samples. Record p50/p95 wake time and request counts; set the v1 budgets from them |

Firecracker hosts run as nested VMs on the existing Proxmox cluster. The Mac provides `tart`.

## 10. Open questions and risks

| ID | Item | Plan |
|---|---|---|
| Q1 | Template storage is duplicated per tenant (about 272 MB per Debian base per tenant) | Accept for v1. Revisit with a shared read-only template repo if tenant count makes it material |
| Q2 | Lazy boot (start before the whole disk is restored) | Not v1. Evaluate overlaybd/ublk on Firecracker nodes, or an NBD server over `rustic_core` range reads |
| Q3 | Concurrency safety and maintenance ownership at many concurrent jobs | Job deadline below `keep_marked`, one fenced maintenance owner per tenant (§5.5–5.6). Prove in P6 |
| Q4 | SeaweedFS physical reclaim after deletes | Schedule `volume.vacuum`; measure in P5 |
| Q5 | Firecracker discard per version | Pin the release that passes P4 (≥ v1.17, Sync engine) |
| Q6 | Key custody, root-key backup and recovery | **Hold:** no external tenant until designed and drilled |
| Q7 | Disk resize across snapshots | Grow-only in v1 |
| Q8 | Second copy against object-store loss or rollback | Optional `rustic copy` to a second store per tenant, after v1 |

## 11. Review record

| Round | Reviewed | Verdict | Disposition |
|---|---|---|---|
| 1 | `3187bb8` (r0.1) | HOLD: 1 BLOCKER, 17 MAJOR, 2 MINOR | Applied in r0.2; closure map below |

| Finding | Closed in |
|---|---|
| F01 job deadline vs prune grace | §5.6 job deadline, two-phase prune, no instant delete; §5.5 maintenance owner; P6 |
| F02 S3 calls not constant | §5.1 fixed packs (growfactor 0); §5.4 three-level pooling; P6/P8 budgets |
| F03 zero-chunk wording, crates, crypto name | §5.1, §5.2 |
| F04–F06 spike evidence overstated | Spike v2 re-run with assertions, exit 0, logs archived; RESULTS rewritten from the logs; v1 claims without a log marked narrated; limits L1–L10 listed |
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
