# Castellan: concept

| Field | Value |
|---|---|
| Document | CAST-CONCEPT-001 **r0.6** |
| Owner | NevrLabs |
| Intended use | Agree what Castellan is, what an isolate runs on, and the first consumer slice. Not an implementation spec |
| Status | Draft for review. Storage claims measured in [spike 2026-11-18](spikes/2026-11-18-storage/RESULTS.md) (run v4) and the provider spikes named in §5. Everything else is design intent or labelled unmeasured |
| Supersedes | r0.5 (machine-centric). The r0.5 text and its closure maps remain in git history (`b5dfcbe:docs/concept.md` §11); its verdicts are summarised in §12 |

## 1. What Castellan is

Castellan is the **abstraction layer for branchable, snapshotable, image-based sandboxes and isolates** — ephemeral or persistent — that people and agents lease on our own hardware. Later, it also deploys Stellarc-managed apps.

Owner direction, verbatim (2026-12-09):

> "Castellan is the abstraction layer. should allow people to manage their infra for a branchable, snapshotable, image based, ephemereal sandbox and persistent sandbox/isolates. it will later also be used for deploying stellarc managed apps. we steer clear from VM and containers to make it easier to deploy and run apps. so isolates or sandbox is definitely better."

The driving need behind this revision: *"I really need it working so we can actually have some sandbox/vm for agents."*

So the primary object is the **isolate**: a leased unit of compute with its own filesystem, network identity and lifecycle, created from an image or a snapshot in seconds. It is not a machine you administer, and it is not a container you orchestrate. An isolate has no installer, no cloud-init, no VMID, no SSH-by-default and no user account to manage; it has an ID, a parent image or snapshot, a root filesystem, a policy, a lease and an owner. Backends — microVM, container-runtime, or macOS VM — are hidden adapters behind one contract (§6).

**Goals**
1. Create an isolate from an image in seconds, exec into it, move files, snapshot it, branch it, destroy it.
2. Keep every isolate's filesystem as deduplicated, encrypted S3 snapshots, so a snapshot costs only its changes and a branch costs only its differences.
3. Hold a hostile workload inside one fence: no egress by default, no host access, no cross-tenant path.
4. Lease ephemeral isolates (bounded TTL, destroyed at the end) and persistent isolates (parked, not destroyed, and resumed later).
5. Expose all of it through one CLI, one HTTP API and one console; later expose a subset as an MCP/toolgw integration for agents.

**Non-goals (v1)**
- Memory snapshots, live migration, or forking a running isolate. Filesystem snapshots only (owner decision, unchanged).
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
| **Image** | An immutable, named root filesystem plus boot metadata, published from a snapshot. The unit you create an isolate from (`debian-13-agent`, `node-22`) |
| **Isolate** | The compute unit. One tenant, one root filesystem, one policy, one lifecycle. Ephemeral or persistent |
| **Ephemeral isolate** | Has a TTL. On lease end or expiry it is destroyed and its filesystem is discarded, unless the policy takes a final snapshot |
| **Persistent isolate** | Has no destroy-on-expiry. On lease end it is **parked** (snapshotted, local copy dropped) and can be resumed later |
| **Snapshot** | An immutable point-in-time capture of an isolate's members, published atomically. In v1 the members are the root filesystem and the platform bundle (§5.1) |
| **Branch** | Creating a new isolate whose filesystem starts from a snapshot or image. The new isolate gets a fresh identity and boots quarantined (§9) |
| **Lease** | A time-bounded grant of an isolate to a client, with expiry, renewal and release. Renewal can be refused by policy; expiry always wins |
| **Policy** | The tenant-level or isolate-level rules: egress allow-list, TTL ceiling, resource class, snapshot retention, approval requirement, sensitive capabilities |
| **Approval** | A recorded human or delegated grant that authorises creating isolates for a named image and resource class, up to a count and a TTL, until an expiry |
| **Backend** | A way of running an isolate: `firecracker` (default), `gvisor`, `tart` (optional). Hidden behind the adapter contract (§6) |
| **Node** | One enrolled host that runs backend adapters and moves disks between local storage and S3 |
| **Park** | Snapshot a persistent isolate and drop its local copy. Resume = restore and start |
| **Generation** | One atomic snapshot set: every member of an isolate, published together or not at all (§5.4) |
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
  NA --> S3[(S3, one repo per tenant)]
```

| Object | Is | From r0.5 |
|---|---|---|
| Tenant | Isolation and billing unit, one repository and key | Survives |
| Image | Named root filesystem plus boot metadata, published from a snapshot | Replaces **template**; same storage, no separate machinery |
| Isolate | The leased compute unit | Replaces **machine**; `session` is dropped |
| Snapshot | Atomic generation of every member, immutable | Replaces **machine generation**; same atomicity rules |
| Branch | Operation that creates an isolate from a snapshot with a new identity | Survives, now the main way to reuse work |
| Lease | Grant with expiry, renewal, release | Survives; expiry semantics differ by isolate kind (§5.6) |
| Policy | Egress, TTL, resources, retention, approvals, capabilities | Survives and gains approvals and capabilities |
| Volume | A separately attachable data disk | **Deferred** (§11 Q5). v1 has exactly one root filesystem |
| Session | A second OS user on a shared machine | **Dropped.** One tenant per isolate, no shared-machine sessions |
| Provider | Firecracker, Proxmox VM, Proxmox LXC, Tart | Becomes **backend adapter**; Proxmox adapters leave the default path (§6) |

```mermaid
stateDiagram-v2
  [*] --> Creating: create from image or snapshot
  Creating --> Ready: restored and fence verified
  Creating --> Failed: restore or fence failed
  Ready --> Running: exec or service start
  Running --> Stopped: stop
  Stopped --> Running: start
  Running --> Snapshotting: snapshot or park
  Stopped --> Snapshotting: snapshot or park
  Snapshotting --> Running: snapshot committed, still running
  Snapshotting --> Parked: park, local copy dropped
  Snapshotting --> Stopped: snapshot failed, local copy kept
  Parked --> Creating: resume on any compatible node
  Running --> Destroyed: destroy, ephemeral expiry
  Stopped --> Destroyed: destroy, ephemeral expiry
  Parked --> Destroyed: destroy
  Destroyed --> [*]
```

Lifecycle rules that do not bend:
- **Destroy keeps snapshots.** Destroying an isolate removes backend resources and local disks; published snapshots remain until retention or an explicit delete.
- **Ephemeral expiry destroys.** The filesystem is discarded unless `snapshot_on_end` is set, which takes one final generation first.
- **Persistent expiry parks.** Lease end never destroys a persistent isolate. It parks, and the idle-purge clock (§5.7) applies.
- **A failed snapshot keeps local state.** No local disk is dropped until the generation is committed in the catalog. There is no "clean up anyway".
- **Branch always regenerates identity.** Host keys, machine-id, MAC, agent credentials are replaced before the fence is verified and before any lease (§9).
- **Resume is not migration.** A parked isolate resumes on any node whose backend advertises the required capabilities; it does not move a running one.

## 4. What an isolate is underneath

Six requirements drive the choice. Each candidate is judged against all six; only the first five matter for the default backend, and macOS decides whether Tart is a *need* or an *option*.

| # | Requirement |
|---|---|
| R1 | Runs a real shell, a real filesystem tree, and real toolchains (git, node, python, go, rust, package managers) for coding agents |
| R2 | Runs long-lived services for the Stellarc-app consumer (a server process, its listen port, graceful stop) |
| R3 | Snapshots and branches cheaply, in the storage model we already measured |
| R4 | Fences a hostile agent: the workload may be actively trying to escape |
| R5 | Needs no macOS guest for v1 |
| R6 | Operable on the homelab: akasha Proxmox cluster, thinkcentre Linux nodes, MacBook |

### 4.1 Comparison

| Criterion | Firecracker microVM | gVisor / `runsc` | V8 isolate | WASM / WASI | Namespaces + Landlock/seccomp |
|---|---|---|---|---|---|
| R1 real shell and toolchains | Yes: own Linux kernel, standard userland | Usually yes: user-space kernel implements the Linux ABI; some syscalls, block-device filesystems and KVM-in-sandbox are unsupported (gVisor compatibility doc, DOC) | **No**: no processes, no filesystem, no `exec`; JS only | **No**: no `fork`/`exec`, no general shell; WASI is capability-based syscalls for a module | Yes: same host kernel and userland |
| R2 long-lived services | Yes | Yes | Not in the workload's shape | Possible for narrow services, not for a general app with shell tooling | Yes |
| R3 snapshot unit | Raw ext4 root image + platform bundle: **exactly the measured pipeline** | Root filesystem tree or its own image; the host-visible writable layer must be materialised into a snapshot — unproven here | Heap snapshot, not a filesystem | Module plus preopened dirs | Directory tree |
| R4 fence vs hostile agent | **Hardware virtualisation + jailer**: strongest available without a second machine | Syscall interception in user space (`systrap`, `kvm`, `ptrace` platforms): strong, but a Sentry bug is a host-kernel path | In-process heap isolation; a V8 bug is a host-process path | Module sandbox plus capability discipline; no process boundary | **Weakest**: shared kernel; Landlock restricts filesystem and some network access, not kernel attack surface |
| KVM needed | Yes (nested KVM proven on akasha) | No (systrap works in a VM without nested virt) | No | No | No |
| R5 macOS guest | No (Linux guests only) | No (Linux only) | n/a | n/a | n/a |
| R6 homelab operability | One `firecracker` process per isolate plus a jailer; nested path proven on akasha, thinkcentre KVM unverified | One `runsc` per isolate; simplest host footprint, no kernel images | Needs a host JS runtime fabric; new platform to build | Needs a WASI runtime fabric; new platform to build | Trivial to run, hardest to defend |
| Key risk | Kernel and Firecracker CVEs; more moving parts per host | Syscall compatibility gaps for arbitrary agent toolchains; its snapshot path is unproven for us | Cannot run the workload at all | Cannot run the workload at all | One kernel LPE escapes the tenant |

Measured evidence we already hold, which the table depends on:
- A Firecracker microVM round trip **from S3 including the kernel** completed on akasha nested on Proxmox (exit 0), with restart reconciliation ([P2 Firecracker](spikes/2026-11-19-p2-proxmox/RESULTS.md), F-FC-1..4). Cold wake restored in **9.8 s** and a separate boot sample settled in **4.0 s**; the platform member was **12,155,753 packed bytes** ([inner log](spikes/2026-11-19-p2-proxmox/p2-fc.log), lines 17–19, 37–38; historical log, review HOLD on custody, not on the round trip).
- A 3 GiB raw disk with 1.19 GiB allocated stored **272,807,570 packed bytes**; a +200 MiB generation stored 209,770,361 B; a +100 MiB branch stored 104,903,541 B; a sparse restore took **1.74 s** wall and was byte-identical ([storage spike v4](spikes/2026-11-18-storage/RESULTS.md), S2–S5). That unit is a **raw block image**, which is what a microVM boots and what our store already handles.
- gVisor, V8 and WASI have **no measurement in this repository**. Their rows above rest on vendor documentation (labelled DOC) and on the shape of the workload.

### 4.2 Decision

**Default backend: a hidden Firecracker microVM.**

1. It is the only candidate that satisfies R1–R4 without qualification. Agents need a real shell and a real toolchain set; V8 and WASI cannot provide that at all. Namespaces share the host kernel, which is the wrong fence for code that may be adversarial.
2. The measured storage pipeline is a raw disk image. MicroVM root filesystems are raw disk images, so the 273 MB-for-3 GiB result, the branch cost, and the sparse restore apply without a new storage design. Every other candidate needs a new snapshot unit and a new measurement to prove it.
3. The round trip is already proven from S3 to a booted microVM on exactly the hardware we have, including the kernel member [P2 FC]. Nested KVM works on akasha; that is the hardest environmental assumption in this document, and it is measured.
4. The fence is hardware virtualisation plus the jailer (chroot, seccomp, cgroups, unprivileged uid). That is the strongest boundary we can offer a tenant without a physical machine per tenant.
5. The cost of the choice is operational, not architectural: one Firecracker process per isolate and a host that must provide KVM.

**"You said steer clear of VMs."** The directive is about what Castellan *is* and what operators touch, not about the instruction set used to isolate. A microVM behind the isolate contract is precisely "VMs at most a hidden backend": no VMID, no cloud-init, no installer, no guest OS to administer, no VM lifecycle in the API. If the owner instead means "no hardware virtualisation anywhere", that reverses this decision and the whole storage plan with it, because the measured snapshot pipeline assumes a raw disk image; it is recorded as a decision for the owner in §10 and ADR 0007.

**Second adapter: `gvisor`.** Same contract, no KVM requirement, so it covers a host where nested virtualisation is unavailable and offers higher density. It is not in the first slice list because its snapshot path (materialising the writable layer into the stored unit) is unproven and its toolchain compatibility for arbitrary agent images is unmeasured. It must pass its own spike before it becomes selectable.

**macOS: no for v1.** Tart stays in the tree as an optional adapter for the one case it uniquely serves (a macOS guest, later), disabled by default and not built in the first slices. Nothing in the agent-sandbox consumer needs macOS.

**Rejected:** V8-style isolates and WASM/WASI as the default substrate, because they fail R1 outright. Linux namespaces + Landlock + seccomp are retained as a **development convenience only** (running the node agent's own tests), never as a tenant boundary for untrusted code.

## 5. Storage model (carried from r0.5, renamed)

The engine, dedup and purge rules are unchanged and measured; only the object names moved.

### 5.1 Engine and stored layout
- **Engine:** `rustic_core` 0.14.0 + `rustic_backend` 0.8.0 (OpenDAL S3), Apache-2.0 OR MIT: dedup, zstd, AES-256-CTR + Poly1305-AES, pack files, two-phase prune, byte-range reads. Library-level use is proven for the crate's bounded read path; the full P1 criterion is accepted on the reviewed baseline ([store handback](plan/handback/store.md)).
- **One repository per tenant**, its own master key. No cross-tenant dedup, so chunk existence cannot leak between tenants.
- **Fixed 1 MiB chunks, fixed 32 MiB packs** (`--set-datapack-growfactor 0`), so S3 calls track changed compressed bytes plus a per-snapshot constant.
- **Stored unit:** `root.raw` (ext4, the isolate's filesystem) and `platform.json` (arch, sector size, partition table, boot mode, kernel/initrd/cmdline reference for direct-boot backends, MAC, and later Tart NVRAM as its own member). Stable host field per member, tags `isolate=<id> gen=<n>`.
- **A snapshot is one generation:** all members captured, published, retained and restored together, or not at all.

### 5.2 Only needed data (measured)

| Mechanism | Effect | Evidence |
|---|---|---|
| Full zero chunks dedup to one blob | Unwritten space costs almost nothing | 3 GiB disk, 1.19 GiB allocated → 273 MB packed |
| Incremental by content | +200 MiB stored 210 MB | storage spike v4, S3 |
| Branches share the parent's chunks | +100 MiB branch stored 105 MB | storage spike v4, S4 |
| Sparse restore (`--sparse by-content`) | Restored file allocates only non-zero data | 1.25 GiB allocated of 3 GiB apparent, byte-identical, 1.74 s loopback |
| Discard/TRIM before a snapshot | Deleted files stop costing storage where verified | Tart Linux `reclaim=true`; Tart macOS `reclaim=false` ([P4 Tart](spikes/2026-11-18-p4-tart/RESULTS.md)) |

Firecracker discard is **not measured**. Until it is, a `firecracker` backend advertises `reclaim=false`: snapshots grow until the filesystem is rewritten. The spike's `fstrim` + hole-punch path is the candidate to measure (§8 A3).

### 5.3 One stored copy, many runtime formats
Every Linux isolate stores a canonical full disk (GPT, ESP, ext4 root) plus a versioned descriptor. Partition bounds read from the disk are untrusted input and validated before use. Targets:
- `firecracker`: the validated root-partition byte range, plus kernel/initrd/cmdline from the platform member and a pinned kernel inventory.
- `gvisor`: the same canonical disk, mounted or unpacked as the sandbox root (materialisation unproven, §11 Q3).
- `tart`: sparse raw file plus platform state, macOS only.

### 5.4 Catalog, jobs and fencing
- **Postgres is the source of truth** for tenants, images, isolates, snapshots, members, pins, trash, leases, approvals and jobs. The repository holds bytes; the catalog decides what exists.
- **Every snapshot job** carries `{job_id, tenant, isolate_id, generation, member ids, node_id, fencing_token}` and goes `staged → repo-committed → catalog-committed`. Local state is dropped only after the catalog commit, only for that isolate, and only with the fencing token still current.
- **A failed member fails the generation.** Nothing is published, every local disk is kept, uploaded members are orphans reconciled by exact ID.
- **Per-isolate writer lease** with a monotonically increasing fencing token. A stale node's result is refused; reconciliation forgets its orphans by exact ID.
- **Reconciliation** on start and periodically: repository snapshots with no catalog record are forgotten by exact ID; catalog records whose bytes are missing are flagged `lost` and alerted.
- **One fenced maintenance owner per tenant** runs forget and prune. Nobody else deletes.

### 5.5 Retention and purge (per tenant, image or snapshot)
Defaults unchanged from r0.5: last 7 daily + 4 weekly generations per isolate; idle purge for persistent isolates unused for 90 days, with a warning at day 76; 7-day trash; pins protect whole generations. Purge is a catalog tombstone; expire rechecks pins and readers, then forgets exact member IDs; prune is two-phase with `keep_marked` ≥ 23 h and never `--instant-delete` while a job can reach the repository. Job deadline 12 h.

### 5.6 Leases
| | Ephemeral isolate | Persistent isolate |
|---|---|---|
| Grants | Exclusive use for a TTL ≤ the policy ceiling | Exclusive or shared-by-approval use, renewing |
| Expiry or release | Revoke credentials, close streams, **destroy** the isolate; optionally one final snapshot | Revoke credentials, close streams, **park** the isolate; nothing deleted |
| Data after | Discarded, or kept as the final snapshot | Kept as the parked generation; resume restores it |
| Restart | Expiries are in Postgres and replayed before any new lease | Same |
| Idle purge | Not applicable | 90-day clock, unchanged |

### 5.7 Capacity (provisional, unmeasured for microVMs)
Restore is admitted only when free space ≥ 1.2 × the isolate's used data + 10 GiB, minus the reservations of in-flight restores; at most 2 concurrent restores per node; a 20 GiB LRU pack cache. These are r0.5 numbers carried forward as provisional limits and must be re-measured on the microVM path (§8 A8). A refused start leaves the isolate parked; nothing is lost.

## 6. Backend adapters

| Adapter | Runs | Isolation | Status |
|---|---|---|---|
| `firecracker` | Linux microVM in a host with KVM (nested on Proxmox proven) | microVM + jailer, host VM as second boundary | **Default**, first slices |
| `gvisor` | OCI root filesystem under `runsc` | user-space kernel + host seccomp | Second, after its own spike |
| `tart` | Linux or macOS VM on Apple silicon | Virtualization.framework + Softnet | Optional, disabled, not built |
| `proxmox-vm` | Full VM on Proxmox | VM | **Retired from the default path.** Predecessor driver is input to the port plan only |
| `proxmox-lxc` | System container | Shared host kernel | **Retired.** Never offered for hostile workloads |

Contract (each adapter implements all of it; conformance tests run per adapter):

`create(spec) · start · stop · destroy · exec · put_file · get_file · export_root() -> raw stream · import_root(raw stream, descriptor) · snapshot_members() · release · fence_apply · fence_verify · health · capabilities()`

- `capabilities()` declares arch, boot modes, reclaim, max vCPU/RAM, isolation class, and supported guest OS. Placement matches capabilities to the image descriptor.
- `export_root` reads a host-enforced immutable view, never a live filesystem.
- Adapters never touch Postgres and never decide tenant policy.

## 7. Consumers

### 7.1 Agent sandboxes (first)

The first consumer is an agent that wants a workspace: create from an image, run commands, move files, checkpoint, fork the checkpoint, throw it away.

```
castellan isolate create --image debian-13-agent --ttl 4h --approval APR-123
castellan isolate exec ISO -- /bin/sh -lc 'cargo test'
castellan isolate put ISO ./src /workspace/src
castellan isolate get ISO /workspace/report.json -o ./report.json
castellan isolate snapshot ISO --name before-refactor
castellan isolate branch SNAP --ttl 2h --approval APR-124
castellan isolate destroy ISO
```

Rules:
- **Create is approval-gated.** A create is admitted only when the tenant policy allows the image and resource class *and* a matching approval exists (tenant, image, max TTL, max count, expiry). Agents receive narrow approvals; a human issues them through the console or CLI. The approval ID is recorded in the audit row and the job.
- **Exec is bounded and streamed.** Output is capped before any parse, stderr is drained, one deadline, kill then reap. Exit code and truncation flag are reported. No PTY in v1.
- **Files are the API, not SSH.** Transfer goes through the node agent and the backend channel (vsock for Firecracker); the isolate is not reachable from the network by default.
- **Reachability later:** the same verbs as an MCP tool set behind toolgw, with the approval gate intact. Until the HTTP API is stable there is no MCP surface, so the tool contract cannot fork.

### 7.2 Stellarc app deployment (later, not built in these slices)

A Stellarc app needs: a long-lived persistent isolate, a declared listen port, ingress through the relay/edge, a rollout that creates a new generation, health-checks it, shifts traffic, then destroys the old one, plus a persistent data path. Castellan provides the compute and snapshot primitives; Stellarc owns app definition, traffic and rollout policy. Nothing in §8 builds this, and nothing in the isolate contract blocks it.

## 8. Minimal slices for agent sandboxes on the homelab

Each slice is sized for one builder session, ends in a named proof, and keeps the previous slice usable. A slice marked **approval** needs explicit owner OK for live work before it runs.

| Slice | Outcome | Proof | Approval |
|---|---|---|---|
| **A1** MicroVM adapter | `castellan` node code can create, exec in, put/get files on, and destroy one Firecracker isolate on a KVM host | Receipt: create → exec `uname -a` and a file write → get_file → destroy; no leaked tap/jail on destroy | **Yes**: first live run on akasha scratch (or a thinkcentre node) |
| **A2** Image build | `image build` runs a base rootfs to ext4, boots it, snapshots it to S3, publishes a named image | Build `debian-13-agent`; wipe local state; create an isolate from the image alone; exec succeeds | **Yes**: live host, image base download |
| **A3** Snapshot and branch | `isolate snapshot` / `isolate branch` through the store | Snapshot a running isolate, destroy local state, branch from the snapshot, root bytes equal before boot, new host key and machine-id after boot; `reclaim` measured or explicitly `false` | **Yes**: live host |
| **A4** Control plane, CLI, approval gate, leases | One CLI over the HTTP API with Postgres catalog: create/exec/files/snapshot/branch/destroy, approvals, TTL expiry destroys ephemeral and parks persistent, restart replay | Create without approval is refused; with approval succeeds; TTL expiry destroys; restart mid-create reconciles without leaking a microVM | **Yes**: live host |
| **A5** Egress fence | Deny-all by default, allow-list proxy, fence applied before boot, verified before lease | `fence_verify` deny rows with live controls (public IP, LAN, metadata, S3, node, control plane), allowed proxy path, killing the fence stops the isolate and fails the lease | **Yes**: network rules on the host; standing HOLD §9 applies |
| **A6** Agent tool surface | HTTP API stable for create/exec/files/snapshot/branch/destroy with token auth, then an MCP/toolgw adapter | An agent creates, edits and tests a repo in a sandbox through the tool surface; approval is still enforced | **Yes**: live host |
| **A7** Persistent park/resume | Park a persistent isolate, drop local state, resume days later on any compatible node | Park → resume byte-identical, exec succeeds, identity preserved | **Yes**: live host |
| **A8** Concurrency and admission | N isolates per node with capacity admission and tenant isolation | 3 concurrent isolates, one hostile test (escape, egress, cross-tenant read), admission refuses the over-capacity request, no cross-tenant path | **Yes**: live host load |

**Usable when A1, A2 and A4 are green** (create from an image, exec, files, destroy, approval). A3 and A5 are what make it safe and cheap; A6 is what makes it reachable by an agent; A7/A8 scale it. A1 is the only slice that can start today, and it is the one the driving need waits on.

## 9. Security and safety defaults

| Rule | Default |
|---|---|
| **Fail closed** | Missing or failed fence → stop the isolate and fail the lease. Unconfirmed stop → stays running, job fails and alerts. Unreadable ownership record → not absence; keep everything |
| **Egress** | Deny by default: no DNS unless the fence's resolver, no public IPs, no LAN, no node, no control plane, no S3, no metadata, no peer isolates. Only the proxy address and port, and only through the allow-list |
| **Sensitive capabilities** | Off by default: no KVM in the isolate, no host mounts, no raw sockets, no privileged mode, no device passthrough, no nested containers, no inbound connections |
| **Tenant isolation** | Separate repository and key per tenant. Every API action authorized against the resource's tenant; a tenant ID in a request is never trusted on its own. Cross-tenant reads, execs, snapshots and deletes are refused in tests, not by convention |
| **Hostile guest** | Guest output is untrusted: bounded I/O, strict pinned host keys, no guest-initiated control. A guest cannot raise its snapshot's consistency level or influence placement |
| **Branch quarantine** | A branch boots with no network except the management path and no lease; identity is reset before anything else; the lease is issued only after the new identity is verified |
| **Runtime evidence** | Every lease has a fence-verify result; every snapshot has a job record and member hashes; every exec has a bounded receipt. A green build is not evidence of a running system |
| **Secrets** | Never in chat, logs or files. Requested through `request_secret`; held in memory by the node only while a job runs |
| **Key custody** | No external tenant until the r0.5 Q6 acceptance criteria pass (root-key backup and restore drill, node revocation, leaked-key drill) |

**Standing HOLDs (owner approval required before any live change):**
- No Proxmox host or cluster networking mutation: SDN apply, host firewall, bridges, iptables/nftables on the host, `br_netfilter`. Per-isolate fences inside our own host namespace are in scope only after the owner approves the A5 live run.
- No EBS create, resize or delete.
- No flashing or reconfiguring field hardware.

## 10. Relationship to the predecessor gateway

The homelab gateway (`~/work/castellan-pr`, branch `feat/castellan`, 6.5k lines, 619 cited lines in the port inventory) is Castellan's **predecessor**, not a separate product. Under r0.6 most of it no longer maps onto the primary object, because it managed Proxmox VMs and Tart VMs. The per-file re-disposition is [port-inventory §12](plan/port-inventory.md#12-re-disposition-under-concept-r06-isolate-model).

Live-proven assets worth carrying, with their status:

| Asset | Why it survives | Where it goes |
|---|---|---|
| Proxmox router fence (F1, nftables default-deny + jump account) | Only live-proven egress fence with reboot and leak sampling | Rule shape for the host fence around microVM taps; unchanged if it is ever reused for Proxmox |
| Per-VM Proxmox firewall check (F2) | Static ownership and policy check, including the datacenter-switch gap it exposes | Pattern for "the fence is verified, not assumed" |
| Softnet fence on Tart (F3) | Live-proven deny/allow matrix and probe verdict logic | Tart adapter only |
| Egress proxy (F4) | Live-proven allow-list, private-range deny, TLS check | Shared egress proxy for every backend |
| Bounded child I/O and SSH exec (`exec.rs`) | Overflow, deadline, process-group and mux pitfalls with receipts | Node transport module; SSH matters only for Tart |
| Warm pool (Proxmox) | 1.3 s median claim in predecessor receipts; not re-measured here | **Deferred.** Revisit only if measured microVM start misses the agent's need |
| PBS named-disk lessons | Record-before-side-effect, exact custody, restore-then-hash, two-phase delete | Applicable to every destructive path; the PBS tier itself is retired |
| Fence oracles (live control in the same window, "refused means a live host was reached", fence loss stops the isolate) | Correct oracles are the hard part | Reused verbatim |

Everything else in the gateway — Proxmox slot/VMID allocation, linked clones, reapers that destroy on lease end, local-directory ownership, process-wide statics, the loopback bearer API, PBS disks — conflicts with r0.6 and does not port.

## 11. Open questions and risks

| ID | Item | Plan |
|---|---|---|
| Q1 | Template duplication per tenant (~273 MB per base image per tenant, measured once) | Accept for v1; shared read-only image repo if tenant count makes it material |
| Q2 | Lazy boot / copy-on-write restore for a faster branch | Not v1. The measured restore is already 1.74 s for 3 GiB on loopback; measure on the real store first |
| Q3 | gVisor toolchain compatibility and its snapshot materialisation | Its own spike before the adapter is selectable |
| Q4 | Is there any real macOS need? | Not for the agent consumer. Revisit only if Xcode/iOS work appears |
| Q5 | Attachable data volumes (a volume that outlives an isolate and attaches to another) | Deferred. v1 has one root filesystem; snapshots already provide persistence across branches |
| Q6 | Key custody and root-key recovery | r0.5 Q6 hold stands: no external tenant until the drill passes |
| Q7 | PTY / interactive terminal for agents | After A6; not a safety issue, a stream-contract issue |
| Q8 | MicroVM density and cold-start on the real cluster | Measure in A8; the 9.8 s / 4.0 s numbers are one historical nested sample |
| Q9 | Firecracker discard / `reclaim` | Measure in A3; until then `reclaim=false` and storage grows |
| Q10 | Owner intent behind "steer clear from VMs" | ADR 0007 records the default; reverse only by an explicit owner decision, because it reverses the storage plan too |

## 12. Review record

| Round | Reviewed | Verdict |
|---|---|---|
| r0.1–r0.5 | `3187bb8`, `6d4d683`, `c0c3b5a`, `da17ae7` + P2 disposition edits | Four rounds: 1 BLOCKER, 23 MAJOR, 13 MINOR total, all applied. Detailed closure maps are kept in the r0.5 text (`b5dfcbe:docs/concept.md` §11) |
| Spike reviews | P1/P2/P4 Tart, P2 Proxmox + Firecracker, store, disk | P1 accepted; Tart measured; Proxmox and Firecracker P2 **HOLD** on custody/qualification, round trip exit 0. These remain inputs, not clearances |
| r0.6 round 1 | pending | pending |

The r0.5 sections that r0.6 rewrites without changing a decision: §1–§4 (machine → isolate, provider → backend), §7 (client interface), §8 (gateway relationship), §9 (spike plan → slice list). Sections whose decisions are carried unchanged: storage engine and layout, generation atomicity, fencing tokens, retention and purge, leases (with expiry semantics split by isolate kind), fence oracles, key-custody hold.
