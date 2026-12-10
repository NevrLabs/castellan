# Independent review: Castellan concept r0.6

| Field | Value |
|---|---|
| Reviewed | `9155663823398cf0dda4fe18e3850f5cf00b3978` (HEAD confirmed), branch `castellan/concept-r06` |
| Scope | `AGENTS.md`, `docs/concept.md`, `docs/adr/0007-isolate-substrate.md`, `docs/plan/port-inventory.md` (§2, §3, §5, §7, §12), `docs/plan/MAP.md` (top note), `README.md`; cited evidence in the storage, P2 Proxmox/Firecracker and P4 Tart RESULTS files |
| Method | Read-only. Line numbers are working-tree lines of the five in-scope files. Those files equal HEAD except where finding m4 says otherwise. Two vendor facts (gVisor platforms, Firecracker discard) were re-read from vendor docs on 2026-12-09 |
| Out of scope | Untracked and uncommitted work (crates/, docs/design/, docs/ui/, ADRs 0002–0006, spike edits) |

**Short answer on the substrate.** A Firecracker microVM is a defensible *default for the agent-sandbox consumer*. Its one real advantage is the already-measured raw-image pipeline. It is **not** shown to be the right substrate for the Stellarc-app consumer. Three headline claims are stated without evidence: the jailer fence, "strongest available", and "satisfies R1–R4 without qualification". The slice plan would also let isolates run before the fence, auth or a guest agent exists.

**Verified correct** (no action): the carried storage numbers match [storage RESULTS](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/RESULTS.md) exactly. These are 272,807,570 B, 209,770,361 B, 104,903,541 B, 1.74 s, 1.25 GiB allocated of 3 GiB apparent, 1.19 GiB source and byte-identical restore. The Firecracker figures match [p2-fc.log:17-19,37-38](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/p2-fc.log): 12,155,753 B platform member, 9.8 s restore, 4.0 s boot. Reclaim is correctly set to `reclaim=false` until measured. Capacity is correctly marked provisional. The [§10 anchor](/home/rpw/projects/castellan/docs/concept.md:307) resolves. The §12 disposition rows count 7 + 16 = 23, which equals §2 plus §3.1.

## Counts

| Severity | Count |
|---|---|
| BLOCKER | 2 (B1, B2) |
| MAJOR | 14 (M1–M14) |
| MINOR | 13 (m1–m13) |
| **Total** | **29** |

---

## BLOCKERS

### B1 — "Usable when A1+A2+A4" ships isolates before the fence, auth and tenant proof — VERIFIED
- [concept.md:284](/home/rpw/projects/castellan/docs/concept.md:284) declares the system usable at A1+A2+A4.
- The egress fence is A5 ([:279](/home/rpw/projects/castellan/docs/concept.md:279)), token auth first appears in A6 ([:280](/home/rpw/projects/castellan/docs/concept.md:280)), and the first tenant-isolation and hostile test is A8 ([:282](/home/rpw/projects/castellan/docs/concept.md:282)).
- [§9:290-293](/home/rpw/projects/castellan/docs/concept.md:290) makes fail-closed fence, deny-by-default egress and tested tenant isolation defaults.
- The network state of an isolate in A1–A4 is never stated. The only measured Firecracker network was a host-only tap on a host that shipped `ip_forward=1` (F-FC-3, [HEAD RESULTS:148](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/RESULTS.md)).
- R1 and [A1's `cargo test` example](/home/rpw/projects/castellan/docs/concept.md:251) need package managers, which need the A5 allow-list proxy.
- A4's HTTP API has no auth slice, so "tenant" is unprovable until A8.

**Correction:**
- State that A1–A4 isolates have no NIC (vsock only).
- Redefine "usable" as A1+A2+A3+A4 plus A5 plus auth and tenant scoping (move token auth and per-tenant authorization into A4).
- Until then, label the system "offline, trusted-workload dev only".

### B2 — A1 is not buildable as scoped: the guest agent and vsock channel are unplanned and unmeasured — VERIFIED
- [§7.1:262](/home/rpw/projects/castellan/docs/concept.md:262) and A1's proof ([:275](/home/rpw/projects/castellan/docs/concept.md:275)) require exec and `put_file`/`get_file` over vsock with no SSH.
- r0.6 has no guest agent. `grep -i 'guest agent'` on `concept.md` returns nothing; r0.5 had one ([r0.5 :90](/home/rpw/projects/castellan/docs/concept.md), `b5dfcbe`) for exec, files, quiesce and identity reset.
- The only measured exec channel is SSH over a tap ([p2_fc.py:39-44](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/p2_fc.py), [HEAD RESULTS:127](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/RESULTS.md)). The inventory records "vsock: none" ([port-inventory.md:515](/home/rpw/projects/castellan/docs/plan/port-inventory.md:515)). Concept [§9:121](/home/rpw/projects/castellan/docs/concept.md:121) and A3 need an in-guest identity reset.
- A1 needs a rootfs containing that agent, but images only arrive in A2.
- [port-inventory §12 S4](/home/rpw/projects/castellan/docs/plan/port-inventory.md:546) says `exec.rs` "ports to the node transport (used by Firecracker vsock exec and file transfer)". `exec.rs` is SSH argv and child-process I/O. It contains no vsock or file-transfer code (`grep` over the file: none; its `execute` builds `ssh_mux` at `src/exec.rs:389-390`). `capture` and `bounded_output` work on child pipes, not sockets. The claim is overstated.

**Correction:**
- Add a slice ahead of A1 for the guest agent and vsock protocol. It covers a bounded exec stream, put/get, an identity-reset hook, and a quiesce hook for M4. It needs its own proof, including a measured vsock round trip.
- Name the base rootfs A1 uses.
- Reword S4's target: bounded child I/O only, plus a new stream layer.

---

## MAJOR

### M1 — The jailer and "strongest fence" claims are unmeasured and unlabelled; the nested-virt "second boundary" is unsupported — VERIFIED
- [concept.md:144,162,229](/home/rpw/projects/castellan/docs/concept.md:144) and [ADR 0007:7,16](/home/rpw/projects/castellan/docs/adr/0007-isolate-substrate.md:7) say "microVM + jailer", "strongest available" and "host VM as second boundary", with no DOC or unmeasured label.
- The spike ran `--no-api --config-file` **without the jailer**, with FC-L2 "no jailer, no cgroup or seccomp" ([HEAD RESULTS:129,154](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/RESULTS.md)). The current RESULTS says "jailer operation untested" ([RESULTS:35](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/RESULTS.md:35)).
- Every measured Firecracker run is nested. gVisor's own docs call nested virtualization "poor performance … historically a cause of security issues … not recommended for production" ([gvisor.dev platforms](https://gvisor.dev/docs/user_guide/platforms/)). That is a fact against the proven path, and the comparison omits it. The "host VM as second boundary" framing turns it into an advantage. The thinkcentre KVM path is labelled unverified.
- [§4.2:159](/home/rpw/projects/castellan/docs/concept.md:159) "only candidate satisfying R1–R4 without qualification": R1, R2 and R4 have no measurement for any candidate, including Firecracker. The spike ran marker commands, not toolchains.

**Correction:**
- Label R1/R2/R4 for Firecracker as "DOC/unmeasured".
- Add to A1's proof a jailer-launched microVM with checks for the unprivileged uid, the seccomp filter and the cgroup, plus a negative probe.
- Drop "second boundary".
- State whether production hosts are bare-metal KVM or accept nested risk by owner decision.

### M2 — Owner-intent gate sits after the work it gates; the V8/WASM rejection is not shown for consumer 2; the contract assumes raw disks — VERIFIED
- The owner said "steer clear from VM … isolates or sandbox is definitely better" ([:17](/home/rpw/projects/castellan/docs/concept.md:17)). [Q10:337](/home/rpw/projects/castellan/docs/concept.md:337) records only "reverse only by explicit owner decision", while A1 builds the Firecracker adapter. [ADR 0007:3](/home/rpw/projects/castellan/docs/adr/0007-isolate-substrate.md:3) is *Proposed*, yet [README:9](/home/rpw/projects/castellan/README.md:9) states the default as settled.
- V8 and WASM are rejected on R2 as "not in the workload's shape" ([:141-143](/home/rpw/projects/castellan/docs/concept.md:141)). The Stellarc app workload is undefined here (§7.2 says Stellarc owns the app definition). The rejection is proven only for consumer 1.
- The [§6 contract](/home/rpw/projects/castellan/docs/concept.md:237) requires `export_root() -> raw stream` and `import_root(raw stream, …)`. A non-disk backend (V8, WASM, gVisor overlay) cannot conform, so "named adapters" is narrower than claimed.

**Correction:**
- Make an owner answer to Q10 a precondition for A1 live work.
- Scope the rejection to consumer 1 and mark the consumer-2 substrate open.
- Say in §6 that adapters are disk-backed only.
- Fix the README wording to "proposed default".

### M3 — "Create in seconds" contradicts the Firecracker measurements; two restore figures are mixed — VERIFIED
- Goal 1 ([:24](/home/rpw/projects/castellan/docs/concept.md:24)) says "in seconds". The microVM path measured a 9.8 s restore followed by 4.0 s to systemd ([p2-fc.log:37-38](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/p2-fc.log)). The serial rerun gave 8.5 s plus 3.3 s ([RESULTS:25](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/RESULTS.md:25)). That is about 12–14 s end to end (a sum of two samples, not a single measurement).
- [Q2:329](/home/rpw/projects/castellan/docs/concept.md:329) argues from 1.74 s. That figure is the MacBook arm64 loopback 3 GiB sample, with SeaweedFS and OS caches warm ([storage L1](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/RESULTS.md:91)). It is a different host, image and path.
- The 9.8 s is also a loopback SeaweedFS restore, but [§4.1:151](/home/rpw/projects/castellan/docs/concept.md:151) calls it "cold wake".
- Every `create` is a full restore: there is no local base-image cache or copy-on-write clone in the model, only a 20 GiB pack cache ([:223](/home/rpw/projects/castellan/docs/concept.md:223)). At most 2 concurrent restores per node queues an agent burst.
- [§12 item 6](/home/rpw/projects/castellan/docs/plan/port-inventory.md:579) defers the warm pool on "may be enough", citing those same numbers.

**Correction:**
- Restate Goal 1 with the measured range and label it unmeasured on real hardware.
- Use the Firecracker figures in Q2.
- Either specify a local cached base image plus reflink/CoW clone for ephemeral create (A2/A3), or state that ephemeral create equals full restore and budget for it.

### M4 — Consistency levels and quiesce were dropped, and snapshotting a running isolate has no mechanism — VERIFIED
- r0.5 §5.4 defined `stopped` / `fs-quiesced` / `crash` consistency levels (r0.5 :191-199, `b5dfcbe`), with a watchdog thaw and "a guest cannot raise its own level". r0.6 §12 lists carried rules but not these.
- [§9:294](/home/rpw/projects/castellan/docs/concept.md:294) still says "A guest cannot raise its snapshot's consistency level". No such concept is defined in r0.6.
- A3 snapshots a **running** isolate ([:277](/home/rpw/projects/castellan/docs/concept.md:277)). Every measured capture was a **stopped** capture ([RESULTS:35](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/RESULTS.md:35)). Firecracker has no host-side CoW view of a running virtio-blk file, and [§6:240](/home/rpw/projects/castellan/docs/concept.md:240) only says `export_root` reads an "immutable view". Park and resume imply `stopped`.

**Correction:**
- Restore the consistency levels in §5 and record the level on every generation.
- Define park as `stopped`.
- For A3, either limit v1 snapshots to stopped or paused isolates, or name the capture mechanism (for example reflink or LVM snapshot of the backing file plus guest `fsfreeze`) and make its level part of the proof.

### M5 — Ephemeral destroy contradicts "failed snapshot keeps local state"; the state machine has holes — VERIFIED
- [:50](/home/rpw/projects/castellan/docs/concept.md:50) says "expiry always wins". [:118](/home/rpw/projects/castellan/docs/concept.md:118) says ephemeral expiry destroys, optionally after one final snapshot. [:120](/home/rpw/projects/castellan/docs/concept.md:120) says a failed snapshot keeps local state with "no clean up anyway".
- If `snapshot_on_end` fails, the text requires both destroy and keep. A guest can influence this failure (fill its disk, hang the agent). The isolate would then survive expiry with no lease and no owner, so the TTL becomes advisory.
- The diagram ([:97-114](/home/rpw/projects/castellan/docs/concept.md:97)) gives `Failed` no outgoing edge and no destroy path. It has no `Creating`/`Snapshotting` → `Destroyed` edge and no ephemeral edge for the final snapshot.

**Correction:**
- On expiry always revoke credentials and stop the VM first.
- For a failed final snapshot, define a bounded retry and then destroy with an alert, unless a policy flag keeps it.
- Add the missing edges (Failed → Destroyed, Creating → Destroyed, Snapshotting → Destroyed).
- Add a per-tenant local-disk quota so "kept on failure" is bounded.

### M6 — Approval semantics are under-specified and A4's proof does not test the gate — VERIFIED
- [:52](/home/rpw/projects/castellan/docs/concept.md:52) allows a "human **or delegated** grant". Nothing prevents an agent-to-agent chain or self-issue, and [§7.1:260](/home/rpw/projects/castellan/docs/concept.md:260) says only "a human issues them".
- "Max count" is undefined: lifetime or concurrent, and consumed atomically or not.
- Branch needs an approval (`APR-124`). Resume goes through `Creating` ([:109](/home/rpw/projects/castellan/docs/concept.md:109)), and lease renewal is gated by neither rule. Whether resume needs an approval is unstated: a requirement can strand a parked isolate, a waiver bypasses the gate.
- A4's proof ([:278](/home/rpw/projects/castellan/docs/concept.md:278)) covers only "without refused, with succeeds".

**Correction:**
- Approvals are issued by authenticated humans only; an agent token can never mint or widen one.
- Define count as concurrent plus lifetime, with an atomic decrement.
- State the gate for branch, resume and renew.
- Add negative proofs for expired, over-count, wrong image or class, and a concurrent create race.

### M7 — Retention, purge and images do not cover destroyed isolates, ephemeral churn or published images — SUSPECTED (text is silent; restic-style counting inferred)
- [:117](/home/rpw/projects/castellan/docs/concept.md:117) keeps snapshots after destroy "until retention". [§5.5:211](/home/rpw/projects/castellan/docs/concept.md:211) keeps the last 7 daily + 4 weekly *per isolate*, with idle purge only for **persistent** isolates. A destroyed ephemeral isolate has no clock, so its snapshots are never purged. Agent churn makes that unbounded.
- An image is "published from a snapshot" ([:44](/home/rpw/projects/castellan/docs/concept.md:44)). Nothing says publishing pins the generation, so retention could drop it and break every create from that image.
- No per-tenant snapshot or storage quota exists.

**Correction:**
- Define an age and count policy for snapshots of destroyed isolates.
- Make image publication an implicit pin.
- Add a tenant quota.

### M8 — The stored unit is defined two ways, and the carried numbers come from a different disk — VERIFIED
- [§5.1:181](/home/rpw/projects/castellan/docs/concept.md:181) stores `root.raw` (ext4). [§5.3:197-198](/home/rpw/projects/castellan/docs/concept.md:197) stores a canonical full disk (GPT, ESP, ext4) and has Firecracker boot "the validated root-partition byte range". A builder cannot implement both. The second needs a range-export step that A1–A3 do not list.
- The numbers in [§4.1:152](/home/rpw/projects/castellan/docs/concept.md:152) and [§4.2.2:160](/home/rpw/projects/castellan/docs/concept.md:160) come from a **Debian 13 genericcloud arm64 GPT disk on an M3 MacBook** ([storage RESULTS:31,37](/home/rpw/projects/castellan/docs/spikes/2026-11-18-storage/RESULTS.md:37)). The microVM path is x86_64 with a bare ext4 root. §4.2.2's "apply without a new storage design" is overstated.
- The Firecracker-specific numbers that exist ([p2-fc.log:14-20](/home/rpw/projects/castellan/docs/spikes/2026-11-19-p2-proxmox/p2-fc.log)) are not carried. They are root 2 GiB → 109,613,969 B, data 1 GiB → 8,389,594 B, and generation commit 10.0 s.
- r0.5 §5.7 limits were silently dropped: max disk 100 GiB, max used data 50 GiB, "pin during restore" (r0.5 :296-297, :305).

**Correction:**
- Choose one stored unit for the Firecracker path and delete the other.
- Label the 273 MB set "same engine, arm64 GPT image, not measured on a microVM root".
- Carry the Firecracker figures.
- Restore the dropped limits as provisional.

### M9 — `fence_verify` from a guest-side probe conflicts with "guest output is untrusted" — VERIFIED
- [port-inventory §12 C14](/home/rpw/projects/castellan/docs/plan/port-inventory.md:563) keeps `tart_fence_probe.py` as "the guest-side probe and verdict logic".
- [concept §9:294](/home/rpw/projects/castellan/docs/concept.md:294) says guest output is untrusted. Isolates come from tenant-controlled images and snapshots ([:44](/home/rpw/projects/castellan/docs/concept.md:44)), so the guest can forge "denied".
- The inventory's own oracle P-63 ([:406](/home/rpw/projects/castellan/docs/plan/port-inventory.md:406)) already says host capture is authoritative for no-listener targets.

**Correction:** specify host-side evidence (tap counters or capture on the node, with a live control in the same window) as the authoritative `fence_verify` verdict. The guest probe is supplementary only.

### M10 — A5's proof omits the conditions the inventory says have no oracle — VERIFIED
- A5 ([:279](/home/rpw/projects/castellan/docs/concept.md:279)) lists public IP, LAN, metadata, S3, node and control plane.
- Missing:
  - IPv6 (N7, [inventory:228](/home/rpw/projects/castellan/docs/plan/port-inventory.md:228)).
  - A peer isolate with a live listener (N8, [:229](/home/rpw/projects/castellan/docs/plan/port-inventory.md:229); [§10 item 9:526](/home/rpw/projects/castellan/docs/plan/port-inventory.md:526)).
  - Guest root changing routes or addresses (N11, [:232](/home/rpw/projects/castellan/docs/plan/port-inventory.md:232)).
  - The DNS row. [§9:291](/home/rpw/projects/castellan/docs/concept.md:291) allows "the fence's resolver" but no slice builds one.
  - Per-tenant proxy identity (X-9). [§12:570](/home/rpw/projects/castellan/docs/plan/port-inventory.md:570) admits it is still a gap, so one tenant's allow-list entry opens it to all.

**Correction:** add those rows to A5's proof, or declare them known gaps with an owner decision.

### M11 — The standing-HOLD list omits the live P2 custody HOLD, and A1 live work falls inside it — VERIFIED
- [§9:300-303](/home/rpw/projects/castellan/docs/concept.md:300) lists three HOLDs.
- [MAP.md:55](/home/rpw/projects/castellan/docs/plan/MAP.md:55) still records "Live P2 preflight — HOLD, not ready for an owner decision". The spike results say "P2 remains on HOLD" (custody, VMID/storage exclusivity R-01/R-02). Concept [§12:344](/home/rpw/projects/castellan/docs/concept.md:344) calls it a historical input.
- A1's first live run is on "akasha scratch" ([:275](/home/rpw/projects/castellan/docs/concept.md:275)), which means creating VMs on the Proxmox cluster. [:284](/home/rpw/projects/castellan/docs/concept.md:284) says A1 "can start today".
- "Our own host namespace" ([:301](/home/rpw/projects/castellan/docs/concept.md:301)) does not say whether it means the nested host VM or a bare node.

**Correction:**
- Add the P2 custody/preflight HOLD to §9.
- State that A1 live work needs the accepted preflight packet plus owner OK.
- Reword "can start today" to "offline build can start today".
- Define "host namespace".

### M12 — Slice sizing, dependencies and proofs — VERIFIED
- A4 ([:278](/home/rpw/projects/castellan/docs/concept.md:278)) bundles the Postgres catalog, HTTP API, CLI, approvals, leases, TTL expiry and restart replay. That is more than one builder session. Its outcome also says "parks persistent", which is A7's work.
- A2 "snapshots it to S3" needs the store path that A3 introduces ("through the store"). The dependency is undeclared.
- A3's "`reclaim` measured or explicitly `false`" cannot fail. It also omits the P2 failure case (kill the upload mid-flight, reconcile the orphan), which was the key property the spike proved.
- A8's "one hostile test (escape, egress, cross-tenant read)" does not say what "escape" is, so it is not falsifiable.
- All 8 slices are marked **Yes** for approval, so the column carries no information. A4's catalog and approval logic can be proven offline against a fake adapter.

**Correction:**
- Split A4 into A4a (catalog, API, auth, tenant scoping; offline) and A4b (approvals, leases, replay).
- Move park out of A4's outcome.
- Declare the A2 → store dependency.
- Make A3 require a `reclaim` number or a recorded failure.
- Define A8's escape probe as a fixed host-boundary checklist (uid, seccomp, `/dev/kvm`, host FS, other vsock CIDs).
- Mark live only the steps that touch a host.

### M13 — Verification venue is unspecified; the Linux-untested caveat vanished — VERIFIED
- [AGENTS.md](/home/rpw/projects/castellan/AGENTS.md) runs heavy builds and tests on the MacBook under the shared lock. Firecracker needs Linux with KVM, and the MacBook cannot host it.
- The slices do not say where A1 tests run or how the lock extends to the Linux host.
- The inventory says no gateway run on Linux exists ([§1 item 6:64](/home/rpw/projects/castellan/docs/plan/port-inventory.md:64); `Group` Linux branch, [:85](/home/rpw/projects/castellan/docs/plan/port-inventory.md:85); [§10 item 8:525](/home/rpw/projects/castellan/docs/plan/port-inventory.md:525)). [§12 item 5:578](/home/rpw/projects/castellan/docs/plan/port-inventory.md:578) nevertheless calls bounded exec a live-proven asset. [§12 C4/C15](/home/rpw/projects/castellan/docs/plan/port-inventory.md:553) reuse the macOS gate.

**Correction:**
- Add a "where it runs" column: offline tests on the MacBook, live proofs on a named Linux KVM host.
- Carry the "never executed on Linux" caveat into S4, C4 and C15.
- Add one Linux test run as an A1 gate.

### M14 — Every `concept.md:N` citation in port-inventory §§0–11 now points at the wrong content — VERIFIED
- [§0:18](/home/rpw/projects/castellan/docs/plan/port-inventory.md:18) defines `concept.md:N` as `/home/rpw/projects/castellan/docs/concept.md`, which is now r0.6. The 42 citations in lines 1–534 (22 distinct ranges) were written against r0.5.
- 15 of them point past r0.6's end (347 lines): lines 348, 376, 380, 382, 391, 394 and 396.
- The rest land on different content. `concept.md:316` is now the F4 row, not lease expiry. `concept.md:337` is now Q10, not the fence rule. `concept.md:344` is now a review-record row.
- Check B's "unresolved=[]" ([:474](/home/rpw/projects/castellan/docs/plan/port-inventory.md:474)) is now false. The §1 summary counts ([:54-55](/home/rpw/projects/castellan/docs/plan/port-inventory.md:54)) and "Status: COMPLETE" are r0.5 and unmarked. §12 has no r0.6 count table.

**Correction:**
- Pin the root in §0 to `b5dfcbe:docs/concept.md` (r0.5).
- Add a banner at the top of §§1–11 saying the dispositions are superseded by §12.
- Add a short count table to §12.

---

## MINOR

- **m1 — VERIFIED.** [concept.md:119](/home/rpw/projects/castellan/docs/concept.md:119) says "idle-purge clock (§5.7)". Idle purge is §5.5 ([:211](/home/rpw/projects/castellan/docs/concept.md:211)); §5.7 is Capacity.
- **m2 — VERIFIED.** [concept.md:343](/home/rpw/projects/castellan/docs/concept.md:343) says "1 BLOCKER, 23 MAJOR, 13 MINOR". The r0.5 review table (`b5dfcbe`:docs/concept.md:418-421) sums to 1 BLOCKER, 17+6+2+0 = **25** MAJOR, 2+4+4+5 = **15** MINOR.
- **m3 — VERIFIED.** Terminology leftovers contradict "files not SSH" and the isolate vocabulary:
  - [concept.md:294](/home/rpw/projects/castellan/docs/concept.md:294) ("strict pinned host keys") and [:121](/home/rpw/projects/castellan/docs/concept.md:121) ("host keys").
  - [:54](/home/rpw/projects/castellan/docs/concept.md:54) ("moves disks").
  - [README:7](/home/rpw/projects/castellan/README.md:7) ("compute provider") and [README:11](/home/rpw/projects/castellan/README.md:11) ("sample machines, … disks").
  - [concept.md:8](/home/rpw/projects/castellan/docs/concept.md:8): "provider spikes named in §5" — they are named in §4.1.
  - [inventory §12 C9](/home/rpw/projects/castellan/docs/plan/port-inventory.md:558): "jump-only account", an SSH-jump concept.
  - [inventory §12 C5](/home/rpw/projects/castellan/docs/plan/port-inventory.md:554): "belongs to this VMID".
  - [inventory §12 S1](/home/rpw/projects/castellan/docs/plan/port-inventory.md:543): "retire" but with a "W8 successor" target. The W-wave references (W6/W8/W11) are historical per the MAP note.
- **m4 — VERIFIED.**
  - At HEAD, [MAP.md:5](/home/rpw/projects/castellan/docs/plan/MAP.md:5) links `concept.md` and an anchor relative to `docs/plan/`, and [ADR 0007:14-15](/home/rpw/projects/castellan/docs/adr/0007-isolate-substrate.md:14) links `spikes/...` relative to `docs/adr/`. Both are broken.
  - The fixes exist only as an **uncommitted** diff (`git diff HEAD` shows both files). They must be committed.
  - MAP [Destination](/home/rpw/projects/castellan/docs/plan/MAP.md:9) still says "concept §9 gates P1–P8". §9 is now Security.
  - [concept.md:178](/home/rpw/projects/castellan/docs/concept.md:178) (`plan/handback/store.md`), [README:11](/home/rpw/projects/castellan/README.md:11) (`docs/ui/index.html`, ADR 0002, ADR 0003) point at **untracked** files. They are dead links on a clean checkout.
- **m5 — VERIFIED.**
  - [concept.md:144](/home/rpw/projects/castellan/docs/concept.md:144) lists `ptrace` as a gVisor platform. gVisor's platform guide says systrap replaced ptrace as default in mid-2023 and ptrace "is no longer supported and is expected to eventually be removed" ([gvisor.dev](https://gvisor.dev/docs/architecture_guide/platforms/)).
  - The "gVisor compatibility doc, DOC" label ([:141](/home/rpw/projects/castellan/docs/concept.md:141)) has no version, date or URL.
- **m6 — SUSPECTED.** Firecracker's current docs say virtio-blk discard exists, is per drive via `discard`, is off by default, and works only for writable devices on the `Sync` IO engine ([block-discard.md, main](https://github.com/firecracker-microvm/firecracker/blob/main/docs/api_requests/block-discard.md)). The pinned version and the spike's engine are not recorded. [§5.2:194](/home/rpw/projects/castellan/docs/concept.md:194) is right to hold `reclaim=false`. A3's measurement must set `discard` and pin the engine.
- **m7 — VERIFIED.** The warm-pool "1.3 s median" ([concept.md:318](/home/rpw/projects/castellan/docs/concept.md:318), [inventory §12:579](/home/rpw/projects/castellan/docs/plan/port-inventory.md:579)) is the best case. The receipts show p50 1.95 s (`proxmox-warm-20261117/RECEIPT.md:8`), 1.784 s improved to 1.265 s on a quiet host (`c5-claim-path-20261118/RECEIPT.md:1,32`), and 2.845 s under load (`:38`). It measures first command after claiming a pre-booted spare, not a create.
- **m8 — VERIFIED.** [concept.md:313-316](/home/rpw/projects/castellan/docs/concept.md:313) and [§12 item 1](/home/rpw/projects/castellan/docs/plan/port-inventory.md:574) call F1 "the only live-proven egress fence". [Inventory §5.1:235](/home/rpw/projects/castellan/docs/plan/port-inventory.md:235) records the canonical verdict as HOLD, with 4 HOLD rows, 8 UNVERIFIED rows and N8/N10/N11 as "N". F3 is macOS-only with no Tart Linux run ([:263](/home/rpw/projects/castellan/docs/plan/port-inventory.md:263)). F4 has the tenancy gap. Say "partially live-proven".
- **m9 — VERIFIED.** The live-proven memory admission (`mem_guard`, `pressure_ok`, [P-34](/home/rpw/projects/castellan/docs/plan/port-inventory.md:377)) sits under S5/S7, which §12 defers. A8 needs capacity admission, and §12 maps it nowhere. Carry it to the node agent.
- **m10 — VERIFIED.**
  - [§9:298](/home/rpw/projects/castellan/docs/concept.md:298) and [Q6:333](/home/rpw/projects/castellan/docs/concept.md:333) point to "r0.5 Q6 acceptance criteria", which exist only in git history (`b5dfcbe`, r0.5 :410). The four criteria are root-key backup drill, node revocation within 1 min, leaked-key drill, and the signed loss declaration. Restate them.
  - [§9:297](/home/rpw/projects/castellan/docs/concept.md:297) names Hermes's `request_secret` as the secret mechanism. That is agent tooling, not a Castellan mechanism. Define how a node receives tenant keys and S3 credentials.
- **m11 — SUSPECTED.** [§5.3:199](/home/rpw/projects/castellan/docs/concept.md:199) lets the gVisor adapter mount a tenant-controlled ext4 image on the host. That exposes the host kernel's filesystem parser to a hostile image. Require unpack in an unprivileged sandbox before the gVisor spike.
- **m12 — VERIFIED.**
  - [§5.6:216](/home/rpw/projects/castellan/docs/concept.md:216) allows "shared-by-approval" use of a persistent isolate. [§3:93](/home/rpw/projects/castellan/docs/concept.md:93) drops sessions ("one tenant per isolate, no shared-machine sessions"). Define who shares or delete the clause.
  - Park stops the VM, since there is no memory snapshot ([:31](/home/rpw/projects/castellan/docs/concept.md:31)). Every background process, including services (R2), dies on park. Say so.
- **m13 — VERIFIED.** A2's proof ([:276](/home/rpw/projects/castellan/docs/concept.md:276)) has no digest pin or hash check on the downloaded base rootfs and kernel. Inventory pitfall P-50 and the spike's partial-download failure (N-03) both apply. [Q1:328](/home/rpw/projects/castellan/docs/concept.md:328) floats a shared read-only image repo, which would break the "no cross-tenant dedup" guarantee ([:179](/home/rpw/projects/castellan/docs/concept.md:179)). Record that as a security trade-off.

---

## Verdict: HOLD

**Minimum set to clear:**
1. **B1.** Define network-less A1–A4 isolates, move auth and tenant scoping into A4, and redefine "usable".
2. **B2.** Add the guest-agent and vsock slice before A1, and name A1's rootfs.
3. **M1.** Label the jailer and "strongest" claims as unmeasured, and put the jailer into A1's proof.
4. **M2.** Make the Q10 owner answer a precondition for A1 live work, and scope the V8/WASM rejection.
5. **M4.** Restore consistency levels, or restrict v1 snapshots to stopped isolates.
6. **M5.** Resolve the ephemeral destroy versus failed-snapshot contradiction and complete the state machine.
7. **M11.** Add the P2 custody HOLD to §9.

M3, M6–M10 and M12–M14 can follow, but each must be closed before the slice it touches starts. M14 must be closed before anyone builds from port-inventory.

VERDICT: HOLD — B2 M14 m13 — /home/rpw/projects/castellan/docs/reviews/2026-12-09-concept-r06-review.md
