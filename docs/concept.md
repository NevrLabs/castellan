# Castellan: concept

| Field | Value |
|---|---|
| Document | CAST-CONCEPT-001 **r0.6.8** (r0.6.7 at `c7faf8b` recorded two owner decisions on exec in §7.1, 2027-01-01; r0.6.8 adds the stop port to §9, 2027-01-01, a supervisor decision under delegation; r0.6.6 at `da123e4` recorded the owner decisions of 2026-12-09 correctly; r0.6 at `9155663`, r0.6.1 at `b5c286f`, r0.6.2 at `0a7ae0a`, r0.6.3 at `ec0c8d2`, r0.6.4 approved at `a6c48f9`) |
| Owner | NevrLabs |
| Intended use | Agree what Castellan is, what an isolate runs on, and the first consumer slice. Not an implementation spec |
| Status | Draft for re-review. Storage numbers measured in [spike 2026-11-18](spikes/2026-11-18-storage/RESULTS.md) (run v4); provider numbers from the P2 spikes. Everything else is design intent or labelled unmeasured |
| Supersedes | r0.5 (machine-centric). The r0.5 text and its closure maps remain at `b5dfcbe:docs/concept.md`; verdicts are summarised in §12 |

## 1. What Castellan is

Castellan is the **abstraction layer for branchable, snapshotable, image-based sandboxes and isolates** — ephemeral or persistent — that people and agents lease on our own hardware. Later, it also deploys Stellarc-managed apps.

Owner direction, verbatim (2026-12-09):

> "Castellan is the abstraction layer. should allow people to manage their infra for a branchable, snapshotable, image based, ephemereal sandbox and persistent sandbox/isolates. it will later also be used for deploying stellarc managed apps. we steer clear from VM and containers to make it easier to deploy and run apps. so isolates or sandbox is definitely better."

The driving need behind this revision: *"I really need it working so we can actually have some sandbox/vm for agents."*

So the primary object is the **isolate**: a leased unit of compute with its own filesystem, network identity and lifecycle, created from an image or a snapshot. It is not a machine you administer, and it is not a container you orchestrate. An isolate has no installer, no cloud-init, no VMID, no SSH-by-default and no user account to manage; it has an ID, a parent image or snapshot, a root filesystem, a policy, a lease and an owner. Backends — microVM or macOS VM — are hidden, disk-backed adapters behind one contract (§6).

**Goals**
1. Create an isolate from an image and exec into it. On the only path measured so far this is a **9.8 s restore plus 4.0 s boot** (two samples, not one end-to-end measurement), nested and loopback; that is the working budget until A1 measures it on the target host.
2. Keep every isolate's filesystem as deduplicated, encrypted S3 snapshots, so a snapshot costs only its changes and a branch costs only its differences.
3. Hold a hostile workload inside one fence: no network by default, no host access, no cross-tenant path.
4. Lease ephemeral isolates (bounded TTL, destroyed at the end) and persistent isolates (parked, not destroyed, and resumed later).
5. Expose all of it through one CLI, one HTTP API and one console; later expose a subset as an MCP/toolgw integration for agents.

**Non-goals (v1)**
- Memory snapshots, live migration, or forking a running isolate. Filesystem snapshots of a **stopped** isolate only (§5.4).
- Windows guests.
- Public ingress. The relay/edge is a later Cloudflare layer, and only for the Stellarc-app consumer.
- Being an agent runtime. Castellan provides sandboxes and tools; the agent loop lives in the agent.
- Kubernetes, Helm or a pod abstraction. That is Stellarc's side of the line.
- Users administering VMs or containers. If an operator has to think about a VMID or a container runtime, the abstraction has failed.
- Interactive PTY sessions in v1. Exec is non-interactive with a bounded stream; a PTY is a later item (§11 Q7).

## 2. Glossary

| Term | Meaning |
|---|---|
| **Tenant** | The isolation and billing unit. Owns images, isolates, snapshots, approvals and one S3 repository with its own key |
| **Image** | An immutable, named root filesystem plus boot metadata, published from a snapshot and implicitly pinned. The unit you create an isolate from (`ubuntu-24.04-agent`, `node-22`) |
| **Isolate** | The compute unit. One tenant, one root filesystem, one policy, one lifecycle. Ephemeral or persistent |
| **Ephemeral isolate** | Has a TTL. On expiry its access is revoked, it is stopped, then destroyed; its filesystem is discarded unless `snapshot_on_end` succeeds |
| **Persistent isolate** | Has no destroy-on-expiry. On lease end it is **parked** (snapshotted stopped, local copy dropped) and can be resumed later |
| **Snapshot** | An immutable point-in-time capture of an isolate's members, published atomically. In v1 the members are the root filesystem and the platform bundle (§5.1) |
| **Branch** | Creating a new isolate whose filesystem starts from a snapshot or image. The new isolate gets a fresh identity and boots with no reachable network (§9) |
| **Lease** | A time-bounded grant of an isolate to a client, with expiry, renewal and release. Renewal can be refused by policy; expiry always wins: access is revoked and the isolate stopped first, and the outcome after that is bounded (§5.6) |
| **Policy** | The tenant-level or isolate-level rules: egress allow-list, TTL ceiling, resource class, snapshot retention, approval requirement, sensitive capabilities, local-disk quota |
| **Approval** | A grant issued by an authenticated **human** that authorises creating isolates for a named image and resource class, up to a concurrent and lifetime count and a TTL, until an expiry. An agent credential can never mint or widen one |
| **Backend** | A way of running an isolate: `firecracker` (default), `gvisor` (second), `tart` (optional). Disk-backed, hidden behind the adapter contract (§6) |
| **Node** | One enrolled host that runs backend adapters and moves filesystem images between local storage and S3 |
| **Guest agent** | The small bootstrap program inside every isolate that serves exec, file transfer, identity reset and quiesce over vsock. Untrusted: nothing it reports is a safety decision |
| **Park** | Snapshot a persistent isolate **stopped** and drop its local copy. Resume = restore and start. Memory is not preserved, so background services die |
| **Generation** | One atomic snapshot set: every member of an isolate, published together or not at all (§5.5) |
| **Pin** | A "do not purge" mark on a snapshot generation. Pins protect whole generations, never single members |

## 3. Object model and lifecycle

```mermaid
flowchart LR
  subgraph Tenant
    IMG[Image]
    ISO[Isolate]
    SNAP[Snapshot]
    POL[Policy]
  end
  IMG -->|create| ISO
  SNAP -->|branch| ISO
  ISO -->|snapshot| SNAP
  ISO --- POL
  API[HTTP API and CLI] --> ISO
  AGENT[MCP and toolgw, later] --> API
  ST[Stellarc, later] --> API
  CP[Control plane] --> API
  CP --> DB[(Postgres catalog)]
  CP -->|job| NA[Node agent]
  NA --> BE[Backend adapter]
  NA --> GA[Guest agent over vsock]
  NA --> S3[(S3, one repo per tenant)]
```

| Object | Is | From r0.5 |
|---|---|---|
| Tenant | Isolation and billing unit, one repository and key | Survives |
| Image | Named root filesystem plus boot metadata, published from a snapshot | Replaces **template**; storage is a snapshot plus a pin |
| Isolate | The leased compute unit | Replaces **machine**; `session` is dropped |
| Snapshot | Atomic generation of every member, immutable | Replaces **machine generation**; same atomicity rules |
| Branch | Operation that creates an isolate from a snapshot with a new identity | Survives, now the main way to reuse work |
| Lease | Grant with expiry, renewal, release | Survives; expiry semantics differ by isolate kind (§5.6) |
| Policy | Egress, TTL, resources, retention, approvals, quotas, capabilities | Survives and gains approvals, quotas and capabilities |
| Volume | A separately attachable data disk | **Deferred** (§11 Q5). v1 has exactly one root filesystem |
| Session | A second OS user on a shared machine | **Dropped.** One tenant per isolate, no shared-machine use |
| Provider | Firecracker, Proxmox VM, Proxmox LXC, Tart | Becomes **backend adapter**; Proxmox adapters leave the default path (§6) |

```mermaid
stateDiagram-v2
  [*] --> Creating: create from image or snapshot
  Creating --> Ready: restored, fence verified, identity pinned
  Creating --> Failed: restore or fence failed
  Creating --> Destroyed: create abandoned or refused
  Failed --> Destroyed: cleanup
  Ready --> Running: exec or service start
  Ready --> Stopped: stop before first exec
  Ready --> Snapshotting: snapshot before first exec
  Ready --> Destroyed: ephemeral expiry before first exec
  Running --> Stopped: stop
  Stopped --> Running: start
  Running --> Snapshotting: stop then snapshot
  Stopped --> Snapshotting: snapshot or park
  Snapshotting --> Running: committed, was running
  Snapshotting --> Stopped: committed, was stopped
  Snapshotting --> Parked: park, local copy dropped
  Snapshotting --> Stopped: snapshot failed, local copy kept
  Snapshotting --> Destroyed: expiry or destroy
  Parked --> Creating: resume on any compatible node
  Running --> Destroyed: destroy or ephemeral expiry
  Stopped --> Destroyed: destroy or ephemeral expiry
  Parked --> Destroyed: destroy
  Destroyed --> [*]
```

Lifecycle rules that do not bend:
- **Destroy keeps published snapshots** until retention, the destroyed-isolate policy (§5.5) or an explicit delete removes them. Image publication is an implicit pin.
- **Ephemeral expiry revokes, stops, then destroys.** If `snapshot_on_end` is set and fails, the node retries at most twice, then destroys and alerts — unless the tenant policy sets `keep_on_failed_snapshot`, which keeps the local root subject to the tenant local-disk quota. A TTL is never advisory.
- **Persistent expiry parks.** Lease end never destroys a persistent isolate. It stops, snapshots `stopped`, and drops the local copy. The idle-purge clock (§5.5) applies.
- **A failed snapshot of a running isolate keeps local state.** No local disk is dropped until the generation is committed. This does not apply to expiry, which follows the bounded rule above. A root retained after a failed final snapshot is a `retained-local` row with a 7-day TTL (§5.7): destroyed and alerted at expiry, never counted as a live root.
- **Branch always regenerates identity.** Guest-agent credentials, machine-id and MAC are replaced before the fence is verified and before any lease (§9).
- **Park does not preserve processes.** There is no memory snapshot: every background service dies at park and must be restarted on resume. Long-lived services belong to the later Stellarc-app consumer, which needs its own restart contract.
- **Resume is not migration.** A parked isolate resumes on any node whose backend advertises the required capabilities.

## 4. What an isolate is underneath

Six requirements drive the choice. The candidate is judged against all six; macOS decides whether Tart is a *need* or an *option*. No candidate has a measurement for R1, R2 or R4 in this repository; the measured items are named explicitly.

| # | Requirement |
|---|---|
| R1 | Runs a real shell, a real filesystem tree, and real toolchains (git, node, python, go, rust, package managers) for coding agents |
| R2 | Can host long-lived services for the Stellarc-app consumer (a server process, its listen port, graceful stop). **The substrate here is open (§11 Q11)** |
| R3 | Snapshots and branches cheaply, in the storage model we already measured |
| R4 | Fences a hostile agent: the workload may be actively trying to escape |
| R5 | Needs no macOS guest for v1 |
| R6 | Operable on the homelab: akasha Proxmox cluster, thinkcentre Linux nodes, MacBook |

### 4.1 Comparison

| Criterion | Firecracker microVM | gVisor / `runsc` | V8 isolate | WASM / WASI | Namespaces + Landlock/seccomp |
|---|---|---|---|---|---|
| R1 real shell and toolchains | Yes in principle (own Linux kernel, standard userland). **Unmeasured: the spike ran marker commands, not toolchains** | Usually yes: user-space kernel implements the Linux ABI; some syscalls, block-device filesystems and KVM-in-sandbox are unsupported ([compat doc](https://gvisor.dev/docs/user_guide/compatibility/), DOC, read 2026-12-09) | **No**: no processes, no filesystem, no `exec`; JS only | **No**: no `fork`/`exec`, no general shell; WASI is capability-based syscalls for a module | Yes: same host kernel and userland |
| R2 long-lived services | Yes in principle, unmeasured | Yes, unmeasured here | Not in consumer 1's shape; consumer 2 open | Possible for narrow services, not a general app with shell tooling | Yes |
| R3 snapshot unit | Raw ext4 root image + platform bundle: the measured pipeline's unit | Root filesystem tree or its own image; the host-visible writable layer must be materialised into a snapshot — unproven here | Heap snapshot, not a filesystem | Module plus preopened dirs | Directory tree |
| R4 fence vs hostile agent | Hardware virtualisation; **jailer untested** (the spike ran without it, RESULTS FC-L2). "Strongest available" is a judgement, not a measurement | Syscall interception in user space (`systrap` default since mid-2023, `kvm`; `ptrace` deprecated): strong, but a Sentry bug is a host-kernel path | In-process heap isolation; a V8 bug is a host-process path | Module sandbox plus capability discipline; no process boundary | **Weakest**: shared kernel; Landlock restricts filesystem and some network access, not kernel attack surface |
| KVM needed | Yes. **Every measured run was nested**, and gVisor's docs warn that nested virtualisation is slow and "historically a cause of security issues … not recommended for production" (DOC) | No; `systrap` works in a VM without nested virt | No | No | No |
| R5 macOS guest | No (Linux guests only) | No (Linux only) | n/a | n/a | n/a |
| R6 homelab operability | One `firecracker` process per isolate plus a jailer; nested path proven on akasha, bare-metal KVM on thinkcentre unverified | One `runsc` per isolate; simplest host footprint, no kernel images | New host platform | New host platform | Trivial to run, hardest to defend |
| Key risk | Kernel and Firecracker CVEs; more moving parts per host | Syscall gaps for arbitrary agent toolchains; snapshot path unproven for us | Cannot run the workload at all | Cannot run the workload at all | One kernel LPE escapes the tenant |

Measured evidence we already hold:
- Firecracker round trip **from S3 including the kernel** on akasha nested on Proxmox (exit 0), with restart reconciliation ([P2 Firecracker](spikes/2026-11-19-p2-proxmox/RESULTS.md), F-FC-1..4; the live P2 preflight is still HOLD in [MAP](plan/MAP.md), not on the round trip). Restore **9.8 s** plus a separate **4.0 s** boot sample; platform member **12,155,753 packed bytes** ([p2-fc.log:17-19,37-38](spikes/2026-11-19-p2-proxmox/p2-fc.log); historical log). The jailer was **not** used ([RESULTS FC-L2 as committed at `0a7ae0a`](spikes/2026-11-19-p2-proxmox/RESULTS.md)), and every run was nested.
- Firecracker generation members: root 2 GiB → **109,613,969 B** packed, data 1 GiB → **8,389,594 B**, generation commit **10.0 s** ([p2-fc.log:14-20](spikes/2026-11-19-p2-proxmox/p2-fc.log)).
- Storage engine on a **Debian 13 genericcloud arm64 GPT disk on the MacBook**: 3 GiB apparent / 1.19 GiB allocated → **272,807,570 B** packed; +200 MiB → **209,770,361 B**; +100 MiB branch → **104,903,541 B**; sparse restore **1.74 s** wall, **1.25 GiB** allocated of 3 GiB apparent, byte-identical ([storage spike v4](spikes/2026-11-18-storage/RESULTS.md), S2–S5). Same engine and chunking as the microVM path; **not measured on a microVM root**, and the host, image and disk layout differ.
- gVisor, V8 and WASI have **no measurement in this repository**. Their rows rest on vendor documentation (DOC) and the shape of the workload.

### 4.2 Decision (owner-approved 2026-12-09)

**Default backend: a hidden Firecracker microVM.** The owner answered Q10 on 2026-12-09: a hidden microVM is compatible with "steer clear from VMs", because no VM, VMID or guest OS is part of the product surface. The owner approved live work for A0, A1 and A5 on a thinkcentre node (§9); every other live slice still needs its own OK.

1. It is the only candidate whose R1 and R4 case is not already ruled out by shape; gVisor is the open alternative (Q3). V8 and WASI cannot run the workload, and namespaces share the host kernel. That is a capability argument, not a measurement: R1, R2 and R4 are unmeasured for every candidate.
2. The measured storage pipeline operates on a raw disk image, which is what a microVM boots. The measurements were taken on a different disk (arm64 GPT on the MacBook), so the transfer is *same engine, same unit shape*, not the same bytes; A3 measures it on a microVM root.
3. The round trip from S3 to a booted microVM is proven on the hardware we have, including the kernel member. Nested KVM works on akasha; the measured path is nested, and a bare-metal KVM node is preferable for production until A1 measures the target.
4. The proposed fence is hardware virtualisation plus the jailer (chroot, seccomp, cgroups, unprivileged uid). The jailer is **unmeasured** in our spikes; A1 proves it.
5. The cost of the choice is operational: one Firecracker process plus jailer per isolate, and a host that provides KVM.

**"You said steer clear of VMs."** The owner confirmed on 2026-12-09 that this means the product surface: a microVM behind the isolate contract is "VMs at most a hidden backend", with no VMID, no cloud-init, no installer and no guest OS to administer.

**Second adapter: `gvisor`.** Same contract, no KVM requirement. Not in the first slices: its snapshot path (materialising the writable layer) is unproven, its toolchain compatibility for arbitrary agent images is unmeasured, and it must not host-mount a tenant-controlled image — unpack in an unprivileged sandbox first. The jailer's "strongest available" claim is a judgement, not a measurement.

**macOS: no for v1.** Tart stays as an optional adapter for the one case it uniquely serves, disabled by default and not built in the first slices.

**Rejected for consumer 1:** V8-style isolates and WASM/WASI, because they fail R1 for an agent workload. The consumer-2 substrate is **open**: Stellarc app definitions do not exist yet, and a narrow app might legitimately run on WASI (§11 Q11). Namespaces + Landlock are a development convenience (running the node agent's own tests), never a tenant boundary.

## 5. Storage model (carried from r0.5, renamed)

### 5.1 Engine and stored layout
- **Engine:** `rustic_core` 0.14.0 + `rustic_backend` 0.8.0 (OpenDAL S3), Apache-2.0 OR MIT: dedup, zstd, AES-256-CTR + Poly1305-AES, pack files, two-phase prune, byte-range reads. The bounded-read follow-up passed the locked gate and P1 is accepted on the reviewed baseline, with credentialed integration still held (store handback, untracked in this branch).
- **One repository per tenant**, its own master key. No cross-tenant dedup, so chunk existence cannot leak between tenants.
- **Fixed 1 MiB chunks, fixed 32 MiB packs** (`--set-datapack-growfactor 0`), so S3 calls track changed compressed bytes plus a per-snapshot constant.
- **Stored unit (one definition):** `root.raw` — the isolate's ext4 root filesystem, which Firecracker boots directly — plus the **platform member**: a small `platform.json` (arch, sector size, boot mode, kernel/initrd/cmdline reference, MAC) and the pinned kernel/initrd artefacts it names. The kernel **is** a generation member (the measured platform member is 12,155,753 B packed and includes the 45,188,080 B `vmlinux`), so it is captured, published, retained and restored with the root. Stable host field per member, tags `isolate=<id> gen=<n>`.
- **Canonical GPT/ESP layout and cross-provider re-wrap are deferred.** They existed in r0.5 to convert one provider's disk into another's. Under r0.6 there is one backend on the default path, so v1 stores the bootable root directly. A second backend that needs a different layout (Tart, gVisor) adds its own conversion, and the descriptor crate is deferred with it (§11 Q12).
- **A snapshot is one generation:** all members captured, published, retained and restored together, or not at all.

### 5.2 Only needed data (measured)

| Mechanism | Effect | Evidence |
|---|---|---|
| Full zero chunks dedup to one blob | Unwritten space costs almost nothing | 3 GiB disk / 1.19 GiB allocated → 273 MB packed (arm64 GPT, MacBook) |
| Incremental by content | +200 MiB stored 210 MB | storage spike v4, S3 |
| Branches share the parent's chunks | +100 MiB branch stored 105 MB | storage spike v4, S4 |
| Sparse restore (`--sparse by-content`) | Restored file allocates only non-zero data | 1.25 GiB of 3 GiB, byte-identical, 1.74 s loopback |
| Sparse microVM members | 2 GiB root → 109.6 MB, 1 GiB data → 8.4 MB packed | P2 Firecracker, p2-fc.log:14-20 |
| Discard/TRIM before a snapshot | Deleted files stop costing storage where verified | Tart Linux `reclaim=true`; Tart macOS `reclaim=false` ([P4 Tart](spikes/2026-11-18-p4-tart/RESULTS.md)) |

Firecracker discard exists (`discard` per drive, off by default, `Sync` I/O engine only, vendor DOC) but is **not measured here**. Until A3 measures it with `discard` set and the Firecracker version and engine pinned, a `firecracker` backend advertises `reclaim=false`: snapshots grow until the filesystem is rewritten.

### 5.3 Boot metadata
`platform.json` carries the kernel/initrd/cmdline reference from a pinned kernel inventory, the boot mode, the architecture and the MAC. Kernel artefacts are content-addressed in the tenant repository; cross-image kernel dedup is not measured. Partition bounds read from any disk are untrusted input and validated before use.

### 5.4 Capture consistency and triggers
Every generation records its level:

| Level | How | v1 |
|---|---|---|
| `stopped` | The isolate is confirmed stopped by the backend, then captured | **The only level v1 produces.** Snapshot-on-park and snapshot-on-demand both stop first |
| `fs-quiesced` | Guest agent `fsfreeze`, host capture of an immutable view, watchdog thaw | Planned. Needs a host-side CoW view of a running root (reflink, LVM or equivalent) that Firecracker does not give us for a plain file today |
| `crash` | Host capture without quiesce | Fallback only; never labelled better than `crash` |

The guest cannot raise its own consistency level: the level is decided by the node from what it actually did. A3 proves `stopped` capture and records the level on the generation.

Triggers in v1: snapshot on stop/park (on) and on demand. **On-demand on a running isolate stops it first and restarts it after the snapshot, so its processes die** — the agent must treat a snapshot as a checkpoint of a stopped workspace. Scheduled daily and idle-after-30-minutes triggers are **deferred until `fs-quiesced`** exists; they would otherwise stop a running workspace on a timer. Same-isolate triggers inside a 5-minute window coalesce into one generation; a node runs at most 2 uploads at once.

### 5.5 Catalog, jobs, retention and purge
- **Postgres is the source of truth** for tenants, images, isolates, snapshots, members, pins, trash, leases, approvals and jobs. Before A4a exists, A2/A3 run on an **interim file catalog** in the spike's shape; A4a replaces it and proves the migration.
- **Every snapshot job** carries `{job_id, tenant, isolate_id, generation, member ids, node_id, fencing_token}` and goes `staged → repo-committed → catalog-committed`. Local state is dropped only after the catalog commit, with the fencing token still current.
- **A failed member fails the generation.** Nothing is published, every local disk is kept, uploaded members are orphans reconciled by exact ID.
- **Per-isolate writer lease** with a monotonically increasing fencing token. A stale node's result is refused; reconciliation forgets its orphans by exact ID.
- **Reconciliation** on start and periodically: repository snapshots with no catalog record are forgotten by exact ID; catalog records whose bytes are missing are flagged `lost` and alerted.
- **One fenced maintenance owner per tenant** runs forget and prune. Nobody else deletes.

| Policy | Default |
|---|---|
| Snapshots of a live isolate | last 7 daily + 4 weekly generations per isolate, counted over parked and on-demand generations (no running capture in v1) |
| Snapshots of a **destroyed** isolate | keep 3 generations or 7 days, whichever is longer, then expire unless pinned (bounds ephemeral churn) |
| Published images | implicitly pinned for as long as the image exists; deleting the image unpins |
| Idle purge | persistent isolates unused for 90 days, warning at day 76 |
| Trash grace | 7 days, fully restorable; trashed bytes still count against the tenant quota until expire |
| Tenant quota | 50 GiB packed per tenant by default, configurable; over quota refuses new snapshots and never deletes (provisional, unmeasured). An operator override may exceed it for a bounded window |

Purge is a catalog tombstone; expire rechecks pins and readers, then forgets exact member IDs; prune is two-phase with `keep_marked` ≥ 23 h and never `--instant-delete` while a job can reach the repository. Job deadline 12 h.

### 5.6 Leases
| | Ephemeral isolate | Persistent isolate |
|---|---|---|
| Grants | Exclusive use for a TTL ≤ the policy ceiling | Exclusive use, renewing |
| Expiry or release | Revoke credentials and close streams, **stop**, then **destroy**; `snapshot_on_end` may take one `stopped` generation first | Revoke credentials, close streams, **park** (stop, snapshot `stopped`, drop local); nothing deleted |
| Data after | Discarded, or kept as the final snapshot | Kept as the parked generation; resume restores it |
| Restart | Expiries are in Postgres and replayed before any new lease | Same |
| Idle purge | Not applicable | 90-day clock, unchanged |

A failed final snapshot follows §3: two retries, then destroy and alert, unless `keep_on_failed_snapshot` keeps the local root inside the tenant's local-disk quota.

**Persistent isolates are created only from A7.** Until park/resume exists, a create request for a persistent isolate is refused; A4b tests that refusal.

### 5.7 Capacity (provisional, unmeasured for microVMs)
| Limit | Default |
|---|---|
| Max root filesystem, apparent | 100 GiB |
| Max used data | 50 GiB |
| Restore admission | free space ≥ 1.2 × used data + 10 GiB, minus every in-flight reservation |
| Concurrent restores per node | 2 |
| Pack/index cache per node | 20 GiB LRU |
| Local-disk quota per tenant (retained state) | 2 × the **allocated** bytes of the tenant's live roots + 20 GiB, provisional; over quota, a failed snapshot's retained root is destroyed and alerted, never kept |
| Retained local root after a failed snapshot | tracked as a `retained-local` row with a 7-day TTL, then destroyed and alerted; it is not a "live root" and does not raise its own quota |
| Pin during restore | the generation being restored is a reader; expire cannot remove it |

A refused start leaves the isolate parked; nothing is lost. These are r0.5 numbers carried forward and must be re-measured on the microVM path (A8). Restore admission matters: at 2 concurrent restores a burst of agent creates queues.

## 6. Backend adapters

Adapters are **disk-backed only**. A backend that cannot export and import a root filesystem cannot conform, and is not an adapter.

| Adapter | Runs | Isolation | Status |
|---|---|---|---|
| `firecracker` | Linux microVM in a host with KVM (nested on Proxmox proven) | microVM; jailer **unmeasured** | **Default**, first slices |
| _(host wrapper)_ | The microVM runs on bare metal, or on Proxmox inside a small nested VM (§6.1) | not a tenant boundary | This is **not** the retired `proxmox-lxc` adapter: that ran the workload in a container; the wrapper here only hosts the microVM, and the rejected variant is the privileged LXC in §6.1 |
| `gvisor` | OCI root filesystem under `runsc` | user-space kernel + host seccomp | Second, after its own spike |
| `tart` | Linux VM on Apple silicon (macOS only with the deferred NVRAM member, Q12) | Virtualization.framework + Softnet | Optional, disabled, not built |
| `proxmox-vm` | Full VM on Proxmox | VM | **Retired from the default path** |
| `proxmox-lxc` | System container | Shared host kernel | **Retired.** Never offered for hostile workloads |

Contract (each adapter implements all of it; conformance tests run per adapter):

`create(spec) · start · stop · destroy · export_root() -> raw stream · import_root(raw stream, descriptor) · snapshot_members() · release · fence_apply · fence_verify · health · capabilities()`

- Exec and file transfer are **not** adapter calls in v1: the node speaks to the guest agent over the backend's control channel (vsock on Firecracker). The adapter only provides the channel.
- `capabilities()` declares arch, boot modes, reclaim, max vCPU/RAM, isolation class and supported guest OS. Placement matches capabilities to the image descriptor.
- `export_root` reads a host-enforced immutable view of a **stopped** isolate, never a live filesystem.
- Adapters never touch Postgres and never decide tenant policy.

### 6.1 Where the microVM runs (host wrapper)

| Host | Wrapper | Status |
|---|---|---|
| thinkcentre bare metal | the node itself | **Preferred.** No nested layer, no cluster change. Preconditions: `/dev/kvm` present, SVM/VMX exposed to the host, and a node that is not shared with other work. If any fails, **stop and ask**; do not silently fail over |
| akasha Proxmox node | a **small nested VM** (`cpu: host`), which is exactly the measured path | Proven: the P2 round trip ran in VM 7104. **Not approved for live slices**: akasha still needs an accepted preflight and a separate OK |
| akasha Proxmox node | a **privileged LXC** with `/dev/kvm` passed through (`lxc.cgroup2.devices.allow: c 10:232 rwm`, bind-mount of `/dev/kvm`) | **Not chosen.** It works in principle, but the container shares the Proxmox host kernel, so an escape lands on a cluster node; the passthrough edits raw `lxc.*` host configuration, which needs its own OK; and it is unmeasured here |

The microVM plus its jailer is the tenant boundary. The wrapper is packaging, not a tenant-facing object. The choice is about blast radius if the microVM fence fails: with a nested VM the escape lands in a disposable VM; with a privileged LXC it lands on the Proxmox node; on bare metal it lands on the node. Nested VM is therefore chosen on Proxmox, at the cost of one extra kernel layer.

## 7. Consumers

### 7.1 Agent sandboxes (first)

An agent wants a workspace: create from an image, run commands, move files, checkpoint, fork the checkpoint, throw it away.

```
castellan isolate create --image ubuntu-24.04-agent --ttl 4h --approval APR-123
castellan isolate exec ISO -- /bin/sh -lc 'cargo test'
castellan isolate put ISO ./src /workspace/src
castellan isolate get ISO /workspace/report.json -o ./report.json
castellan isolate snapshot ISO --name before-refactor
castellan isolate branch SNAP --ttl 2h --approval APR-124
castellan isolate destroy ISO
```

Rules:
- **Create and branch are approval-gated.** Approvals are issued by authenticated humans only; agent credentials can never mint or widen one. An approval names the tenant, image, resource class, maximum TTL and both a concurrent and a lifetime count; each create atomically consumes one. **Resume re-checks the concurrent count but consumes no approval**; **renew is capped by the approval's maximum TTL and its expiry, not by one lease's TTL**, so renewing forever is refused. A persistent isolate whose approval expired cannot be resumed until a new approval is issued (or the tenant policy drops the gate).
- **Exec is bounded and streamed** over vsock to the guest agent: output capped before any parse, stderr drained, one deadline, kill then reap, exit code and truncation flag reported. No PTY in v1.
- **Exec runs unprivileged** (owner decision, 2027-01-01). Every exec of a published image, which passes `--require-exec-uid` and `--require-cgroup`, runs under a dedicated uid and gid that cannot write cgroupfs or signal the agent, and so does every file transfer; the agent runs as root and drops each one to that uid. A command inside the guest cannot leave its exec cgroup. The microVM stays the boundary; this is defence in depth. [ADR 0016](adr/0016-exec-uid-and-orderly-stop.md).
- **Stop is orderly** (owner decision, 2027-01-01). The guest agent handles the stop signal itself: it ends its live execs (their cgroup, or the process sweep where there is none), aborts a transfer in progress, and exits inside the init's 5 s grace whatever it was doing. [ADR 0016](adr/0016-exec-uid-and-orderly-stop.md).
- **Files are the API, not SSH.** Transfer goes through the node agent and the guest agent; an isolate has no NIC until A5 and is never reachable from the network by default.
- **Sensitive capabilities are per-policy**: no KVM inside, no host mounts, no device passthrough, no inbound.
- **Reachability later:** the same verbs as an MCP tool set behind toolgw, with the approval gate intact. Until the HTTP API is stable there is no MCP surface.

### 7.2 Stellarc app deployment (later, not built in these slices)

Needs: a long-lived persistent isolate, a declared listen port, ingress through the relay/edge, a rollout that creates a new generation, health-checks it, shifts traffic, then destroys the old one, plus a persistent data path and a restart contract (park does not preserve processes). Stellarc owns app definition, traffic and rollout policy. The substrate for this consumer is **open** (§11 Q11); nothing in §8 builds it.

## 8. Minimal slices for agent sandboxes on the homelab

Each slice ends in a falsifiable proof and keeps the previous slice usable. **Where it runs**: *offline* = MacBook under the shared verification lock; *live* = an enrolled Linux KVM host (a thinkcentre node is approved for A0/A1/A5; akasha needs an accepted preflight), with the shared lock extended to that host for the duration. **Approval** means the owner must authorise live work; offline slices need none.

**Usable for an agent** means A0–A5 including token auth and tenant scoping (A4a). Until A5 is green the system is **offline, trusted-workload development only**: every isolate has **no NIC at all**, only vsock, and the lease's fence result is the node's host-side attestation of zero network devices.

| Slice | Outcome | Where | Proof | Approval |
|---|---|---|---|---|
| **A0** Guest agent and vsock channel | A guest agent and a node-side channel: bounded exec stream, put/get, identity-reset hook, quiesce hook (defined and unit-tested; its first consumer is `fs-quiesced`). Launched by a bare `firecracker --config-file` launcher (unjailed) on a scratch host. **Base:** the upstream Firecracker-CI squashfs `ubuntu-24.04.squashfs`, 98,885,632 B, sha256 `3b142d0a524a6f85c1c3ffad5fe03af2f05e9d12c058126a3336b9db5fb6578d`, plus `vmlinux-6.1.188`, 45,188,080 B, sha256 `c7f899cbd24b856bca2a6db1736a48f90b4fe1f75cd3f53e775f36d8e8b00a40` ([p2-fc-host.log:7-8](spikes/2026-11-19-p2-proxmox/p2-fc-host.log), [p2-fc.log:2](spikes/2026-11-19-p2-proxmox/p2-fc.log)). A0 **derives** the bootable ext4 from that squashfs with sshd and `authorized_keys` removed and the guest agent installed, and **records the derived image's digest as the build record** (a `mke2fs -d` rebuild is not bit-reproducible, so the rebuild check is that the image boots and passes the assertions, not digest equality) | offline: guest-agent crate build. Live: on a **thinkcentre KVM node**, rootfs assembly (`unsquashfs` + `mke2fs -d`, no mount) and boot. The akasha nested VM needs an accepted preflight and a separate OK (see §9) | Inside one booted microVM with no NIC: exec `uname -a`, file round trip, output overflow and deadline negative tests, identity-reset hook runs, quiesce hook's unit test passes. **Fail-if-absent checks: the squashfs digest and the kernel digest match the pins before assembly; in the derived image `sshd` is absent from `PATH`, `/root/.ssh/authorized_keys` does not exist, and the guest agent's binary runs.** **First measured vsock round trip** | **Approved 2026-12-09** for a thinkcentre node. The owner delegated the host choice; this document selects thinkcentre first. Akasha is not covered by that grant |
| **A1** MicroVM adapter with jailer | create/exec/files/stop/destroy for one Firecracker isolate, on **A0's derived ext4 image** and the same pinned kernel | live | Receipt: create → exec → put/get → destroy. **Jailer checks: unprivileged uid, seccomp filter loaded, cgroup present, and the A8 checklist's boundary probes run from inside.** **NIC-less fence attestation from the running process**, recorded as the lease's fence result: no `/dev/net/tun` fd in `/proc/<pid>/fd`, no tap or veth for the isolate in the host namespace (`ip link`), no vsock peer besides the node; config absence is a secondary line. **The attestation has a negative control: an isolate deliberately given a tap, and one given a second vsock peer, are both refused.** A1 re-checks the derived image digest before boot. One full test run on Linux (never executed before) | **Approved 2026-12-09** with A0 (thinkcentre only) |
| **A2** Store and image build | `image build` from the **same pinned squashfs + kernel as A0** to ext4, booted, snapshotted to the tenant repo, published as `ubuntu-24.04-agent`; local base cache optional. A Debian base is added later with its own pin | offline build, live run | Build `ubuntu-24.04-agent`; wipe local state; create from the image alone; exec succeeds; a corrupted download is refused before build; **a wrong-prefix S3 credential is refused and a node credential cannot delete outside its tenant prefix**; publication needs an explicit recorded operator confirmation (the full approval gate arrives in A4b) | Live; **not** covered by the 2026-12-09 grant |
| **A3** Snapshot and branch (stopped) | Generation atomic over root + platform (kernel included); branch with identity reset; orphan reconcile | live | Stop, snapshot `stopped`, destroy local state, branch; root bytes equal **before boot**; new agent identity after boot. Kill the upload of one member: no generation published, local kept, restart reconciles the orphan. **Kill a restore mid-way: no partial file at the final path.** `reclaim` measured with `discard` on and Firecracker version + engine pinned, or recorded as a failure | Live; **not** covered by the 2026-12-09 grant |
| **A4a** Catalog, API, token auth, tenant scoping | Postgres catalog, HTTP API and CLI; tokens with a **principal type (`human` \| `agent`)**; every action authorised against the resource's tenant; runs against a fake adapter. Replaces the interim file catalog A2/A3 use | offline | Wrong-tenant and unauthenticated reads, execs and deletes refused; token issue, use and revoke; **an agent principal cannot mint or widen an approval**; catalog invariants hold; the migration from the interim file catalog is proved | None |
| **A4b** Approvals, leases, TTL, replay | Approval gate, lease/TTL, ephemeral destroy (**persistent create refused until A7**), restart replay | offline + live | No approval → refused; expired, over-count, wrong-image and wrong-resource-class approvals refused; an agent credential minting an approval is refused; a concurrent create race consumes exactly one; **a persistent create is refused**; **publishing an image without a human approval is refused**; TTL revokes then destroys; restart mid-create reconciles without leaking a microVM | Live part; **not** covered by the 2026-12-09 grant |
| **A5** Egress fence | Deny-all by default, allow-list proxy, applied before boot, verified before lease; branches get their NIC here | live | **Host-side evidence** (tap counters or capture on the node, live control in the same window): public IP, LAN, metadata, S3, node, control plane, IPv6, a peer isolate with a listener, guest root changing routes and addresses, DNS, a public name that resolves to a private address, and the allowed proxy path. **Traffic from a microVM tap to anything but the fence's allowed destinations is refused on the host VM.** A branch: identity reset, THEN the deny-all tap is brought up, THEN the lease. Killing the fence stops the isolate and fails the lease | **Approved 2026-12-09** for a thinkcentre node's own per-isolate rules; the host/cluster boundary is stated once in §9 and akasha is not covered |
| **A6** Agent tool surface | MCP/toolgw adapter over the stable HTTP API | live | An agent creates, edits and tests a repo in a sandbox through the tool surface; approval still enforced; exec returns bounded output | Live; **not** covered by the 2026-12-09 grant |
| **A7** Persistent park/resume | Park stopped, drop local, resume days later on any compatible node | live | Park → resume byte-identical, exec succeeds, identity preserved; a background process is gone after park, as documented; **resume re-checks the approval's concurrent count** | Live; **not** covered by the 2026-12-09 grant |
| **A8** Concurrency, admission, isolation | N isolates per node with capacity admission, memory admission and tenant isolation | live | 3 concurrent isolates. Fixed escape checklist: jailer uid, seccomp, no `/dev/kvm`, no host paths, no other vsock CIDs, no NIC before A5. Cross-tenant read/exec/delete refused. Over-capacity refused. Admission refuses on stale or missing memory telemetry | Live; **not** covered by the 2026-12-09 grant |

Dependencies: A1 needs A0; A2 needs A0, the store crate and builds the **interim file catalog**; A3 needs A2 and that catalog; A4a replaces the interim catalog and proves the migration; A4b's live half needs A4a and A1, and its publish-refusal proof needs A2's publish path; A5 needs A1, A3 (branch) and A4b (it reports a lease verdict); A6 needs A4a and A4b; A7 needs A3 and A4b; A8 needs A4a and A5. **A0's live boot is the first slice that needs a host**; A0's guest-agent build is offline today. Node enrolment, mTLS key delivery and the writer-lease fencing tokens exist as rules (§5.5, §9) but **no second node is admitted until the fencing path is tested**; one node is the v1 deployment.

## 9. Security and safety defaults

| Rule | Default |
|---|---|
| **Fail closed** | Missing or failed fence → stop the isolate and fail the lease. A stop is asked for on the isolate's stop port (a second port on the same vsock device, delivered to the agent as a signal; [ADR 0017](adr/0017-hosted-boot-and-stop-request.md)) and confirmed when the microVM process has exited. An unconfirmed stop escalates: kill the jailed process, quarantine the node from new leases, alert — a TTL is never advisory. Unreadable ownership record → not absence; keep everything |
| **Egress** | Deny by default: **no DNS at all** (the proxy resolves names), no public IPs, no LAN, no node, no control plane, no S3, no metadata, no peer isolates, no IPv6. Only the proxy address and port. The proxy must also deny a public name that resolves to a private address. Per-tenant egress identity is required before a second tenant exists (§11 Q6) |
| **No-network phase (A0–A4)** | An isolate with no NIC has no egress fence to verify, so the lease's fence result is a **host-side attestation taken from the running process**: no `/dev/net/tun` fd in `/proc/<pid>/fd`, no tap or veth for the isolate in the host namespace (`ip link`), and no vsock peer besides the node. Config absence is a secondary line, because a written config is not an enforced fact |
| **Sensitive capabilities** | Off by default: no KVM in the isolate, no host mounts, no raw sockets, no privileged mode, no device passthrough, no nested containers, no inbound connections |
| **Tenant isolation** | Separate repository and key per tenant, and S3 credentials scoped per tenant prefix (a separate bucket and credential where the store cannot scope prefixes; never one global key in a node). Delete permission is held only by the maintenance owner. Every action authorised against the resource's tenant. Cross-tenant reads, execs, snapshots and deletes are refused in tests, not by convention |
| **Image publication** | A snapshot carries every secret on its disk. Publishing an image needs the owner's explicit approval, shows the retained-secrets warning, and is audited |
| **Hostile guest** | Guest output is untrusted: bounded I/O, strict pinned agent identity, no guest-initiated control. **`fence_verify` is decided from host-side evidence** (tap counters or capture on the node, with a live control in the same window); the guest probe is supplementary and can be forged by a tenant-controlled image |
| **Branch quarantine** | A branch boots with **no reachable network** and no lease: before A5 no NIC at all; after A5 a NIC on a deny-all tap whose link is administratively down. Identity is reset first, then the link is brought up and the fence verified, then the lease |
| **Nested host fence** | On the nested path the Firecracker host VM is a **trusted node, not a tenant guest**: its own fence allows only control-plane mTLS, the node's S3 endpoint and the proxy/resolver, and denies everything else, including traffic arriving from microVM taps |
| **Object store** | Authenticated encryption detects tampering and gives confidentiality, but **not availability, deletion, or rollback to older valid objects**. Mitigation is the optional second copy (Q13) |
| **Partial restores** | A partial restore is written to a temp path and removed on failure; the repository copy is never touched |
| **Runtime evidence** | Every lease has a fence-verify result; every snapshot has a job record, member hashes and a consistency level; every exec has a bounded receipt. A green build is not evidence of a running system |
| **Keys** | A node receives the tenant key and its job-scoped S3 credentials over mTLS, in memory, per job; never on disk, in logs or in the cache. (The operator tooling's `request_secret` is how *we* handle credentials during build-out; it is not a Castellan mechanism) |
| **Key custody** | No external tenant and no second tenant until all four pass: (1) the root key is backed up offline in two places and a drill restores a tenant repository from the catalog backup plus the root key alone on a new control plane; (2) revoking a node removes its enrolment, refuses its jobs within 1 minute and fences its writer leases; (3) a leaked key-file password is handled by `key add` + `key remove`, and a leaked master key by copying the tenant to a new repository (`rustic copy`) and deleting the old one; (4) losing a tenant key without a backup is declared loss of that tenant's data, signed off by the owner |

**Standing HOLDs (owner approval required before any live change):**
- **P2 live custody/preflight HOLD stands for akasha.** The scratch preflight packet is still not accepted for cluster-wide reservation and volume custody ([MAP](plan/MAP.md)). **The owner approved A0/A1/A5 live work on 2026-12-09 for a thinkcentre node** and delegated the host choice; that grant does not extend to akasha, which needs an accepted preflight and a separate OK.
- **Network-rule boundary, stated once.** The owner approved the **enrolled node's own per-isolate rules** for A5 on a **thinkcentre node**: a tap, its nftables rules and the egress proxy on it. The same rules on the akasha nested VM are not covered by that grant. Everything else needs its own OK: Proxmox host or cluster firewall, SDN apply, bridges, and `br_netfilter`. "Host namespace" means the guest-side host that owns the tap and the rules — the nested VM on Proxmox, the node itself on bare metal.
- No EBS create, resize or delete.
- No flashing or reconfiguring field hardware.

## 10. Relationship to the predecessor gateway

The homelab gateway (`~/work/castellan-pr`, branch `feat/castellan`, 6.5k lines) is Castellan's **predecessor**, not a separate product. Under r0.6 most of it no longer maps onto the primary object, because it managed Proxmox VMs and Tart VMs. The per-file re-disposition is [port-inventory §12](plan/port-inventory.md#12-re-disposition-under-concept-r06-isolate-model).

Live-proven assets worth carrying, with their status:

| Asset | Why it survives | Where it goes |
|---|---|---|
| Proxmox router fence (F1) | **Partially** live-proven: default deny, reboot proof and established-flow revocation, but the canonical verdict was HOLD with 4 HOLD rows, 8 UNVERIFIED and N8/N10/N11 untested | Rule shape for the host fence around microVM taps |
| Per-VM Proxmox firewall check (F2) | Shows a static policy check passing while enforcement was off (the datacenter switch) | The reason `fence_verify` must be host-side and live |
| Softnet fence on Tart (F3) | Live-proven deny/allow matrix on macOS guests only; no Tart Linux run | Tart adapter only |
| Egress proxy (F4) | Live-proven allow-list, private-range deny, verified TLS; one global allow-list, no tenant identity | Shared egress proxy; tenant identity is a gate before a second tenant |
| Bounded child I/O (`exec.rs`) | Overflow, deadline, process-group pitfalls with receipts; **never executed on Linux** ([inventory §1 item 6](plan/port-inventory.md)) | Node transport; the vsock stream layer is new (A0) |
| Warm pool (Proxmox) | 1.265 s best case on a quiet host, 2.845 s under load, p50 1.95 s in the first receipt; measures the first command after claiming a pre-booted spare, not a create | **Deferred.** Revisit if A1's measured start misses the agent's need |
| Memory admission (`mem_guard`, `pressure_ok`) | Refuses on stale or missing telemetry; charges work in flight | Node agent, used by A8 |
| PBS named-disk lessons | Record before the side effect, custody by recorded fact, restore-then-hash, two-phase delete, exact IDs | Every snapshot and destroy path |

Everything else in the gateway — Proxmox slot/VMID allocation, linked clones, reapers that destroy on lease end, local-directory ownership, process-wide statics, the loopback bearer API, PBS disks — conflicts with r0.6 and does not port.

## 11. Open questions and risks

| ID | Item | Plan |
|---|---|---|
| Q1 | Template duplication per tenant (~273 MB per base image per tenant, measured once on an arm64 GPT image, not a microVM root; the microVM root figure is 109.6 MB) | Accept for v1. A shared read-only image repo would break the no-cross-tenant-dedup rule, so it is a security trade-off, not a free optimisation |
| Q2 | Lazy boot / copy-on-write restore for a faster branch | Not v1. Ephemeral create equals a **full restore** today (9.8 s + 4.0 s measured, nested, loopback); budget for it and revisit only if A1 measures worse |
| Q3 | gVisor toolchain compatibility and its snapshot materialisation | Its own spike before the adapter is selectable; unpack tenant images in an unprivileged sandbox, never mount them on the host |
| Q4 | Is there any real macOS need? | Not for consumer 1. Revisit only if Xcode/iOS work appears |
| Q5 | Attachable data volumes | Deferred. v1 has one root filesystem; snapshots provide persistence across branches |
| Q6 | Key custody, per-tenant egress identity, second tenant | The four custody criteria in §9 must pass, and the egress proxy needs per-tenant identity, before a second tenant |
| Q7 | PTY / interactive terminal | After A6; a stream-contract issue, not a safety one |
| Q8 | MicroVM density and cold start on the real cluster | Measure in A1/A8; the 9.8 s / 4.0 s numbers are two nested samples |
| Q9 | Firecracker discard / `reclaim` | Measure in A3 with `discard` on and the version and engine pinned; until then `reclaim=false` |
| Q10 | Owner intent behind "steer clear from VMs" | **Answered 2026-12-09: yes.** A hidden microVM satisfies the direction; no VM appears in the product surface. Recorded in ADR 0007 |
| Q11 | Substrate for the Stellarc-app consumer | Open. Consumer 1's choice does not decide it; a narrow app may suit WASI |
| Q12 | Canonical GPT/ESP descriptor and cross-provider re-wrap | Deferred with the second disk-backed backend. The descriptor crate is kept, not deleted |
| Q13 | Second copy against object-store loss, deletion or rollback | Optional `rustic copy` to a second store per tenant, after v1. Pins, destroyed-isolate expiry clocks and quota carry over unchanged when a tenant is copied after a key leak |

## 12. Review record

| Round | Reviewed | Verdict |
|---|---|---|
| r0.1–r0.5 | `3187bb8`, `6d4d683`, `c0c3b5a`, `da17ae7` + P2 disposition edits | Four rounds: 1 BLOCKER, 25 MAJOR, 15 MINOR total, all applied. Closure maps in `b5dfcbe:docs/concept.md` §11 |
| Spike reviews | P1/P2/P4 Tart, P2 Proxmox + Firecracker, store, disk | P1 accepted on the reviewed baseline; Tart measured; Proxmox and Firecracker P2 **HOLD** on custody/qualification (round trip exit 0). Inputs, not clearances |
| r0.6 round 1 | `9155663` | **HOLD**: 2 BLOCKER, 14 MAJOR, 13 MINOR. [Report](reviews/2026-12-09-concept-r06-review.md) |
| r0.6.1 | `b5c286f` | **APPROVE-WITH-CHANGES**: 21/29 closed, 8 partial, 0 open; 4 new MAJOR, 11 new minor. [Report](reviews/2026-12-09-concept-r06-r2-review.md) |
| r0.6.2 | `0a7ae0a` | **APPROVE-WITH-CHANGES**: round-2 set 21/23 closed, 2 partial; 1 new MAJOR, 10 new minor. [Report](reviews/2026-12-09-concept-r06-r3-review.md) |
| r0.6.3 | `ec0c8d2` | **APPROVE-WITH-CHANGES**: B2, N16 and N9 CLOSED; 5 new minor. [Delta report](reviews/2026-12-09-concept-r06-r4-delta-review.md) |
| r0.6.4 | `a6c48f9` | **APPROVE**: closes the delta minors; m1–m5 5/5 closed, no regressions, no further round required. [Confirm report](reviews/2026-12-09-concept-r06-r5-confirm-review.md). Four non-gating slice-entry notes are recorded there (A0's `sshd` check, the negative-control fixture, where A0's derived-digest record lives, and whether rootfs assembly runs as root); no normative text changed after this approval |
| r0.6.5 | `2d579de` | **HOLD**: 8 findings (3 MAJOR, 5 minor) — the akasha fallback lost its preflight gate, the network-rule boundary was stated three ways, and the LXC rationale missed the shared kernel. [Report](reviews/2026-12-09-concept-r06-r6-owner-decisions-review.md) |
| r0.6.6 | `da123e4` | **APPROVE**: F1–F8 8/8 closed, and the three minor wording regressions (m1–m3) applied by the author on the reviewer's instruction to ship after those edits. [Confirm report](reviews/2026-12-09-concept-r06-r7-confirm-review.md) |
| r0.6.8 | PR #32 | **A supervisor decision, not an owner decision.** §9's fail-closed rule names the stop port: a stop is asked for on a second port of the same vsock device and confirmed when the microVM process has exited; the escalation is unchanged ([ADR 0017](adr/0017-hosted-boot-and-stop-request.md)). |
| r0.6.7 | PR #26 | **Owner decisions, not a review round.** Two decisions given by the owner on 2027-01-01 and recorded verbatim in [ADR 0016](adr/0016-exec-uid-and-orderly-stop.md): exec runs under a dedicated unprivileged uid (§7.1, closes the design half of O6b); the agent stops in order on the stop signal (§7.1, L9). The build-map rows carry the exact words. |

The r0.5 sections that r0.6 rewrites without changing a decision: §1–§4 (machine → isolate, provider → backend), §7 (client interface), §8 (gateway relationship), §9 (spike plan → slice list). Decisions carried unchanged: storage engine, chunk and pack sizes, generation atomicity, fencing tokens, retention and purge mechanics, fence oracles, key-custody criteria. Demoted: canonical GPT re-wrap and the descriptor (Q12), Proxmox and LXC adapters, shared-machine sessions, volumes, `fs-quiesced` capture, and the scheduled and idle snapshot triggers (deferred until `fs-quiesced`).
