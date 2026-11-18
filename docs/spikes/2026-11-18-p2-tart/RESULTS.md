# Spike P2 (Tart) 2026-11-18: machine generation round trip on Tart Linux and Tart macOS

**Question (concept §9 P2, Tart part).** With a two-disk machine, does this round trip work?
1. create → exec → capture.
2. Destroy **all** local state (VM directory with disk, `config.json` and NVRAM, plus the data disk).
3. Restore the machine generation from S3 alone and check every member's SHA-256 **before** boot.
4. Boot → exec.

Also tested:
- Wake keeps the MAC (and on macOS the machine identity).
- Branch gets a new MAC (and on macOS a new identity).
- Failure case: the coordinator is killed while one member uploads, so no generation is published. A **restarted** coordinator (a new process reading the persisted catalog) then reconciles the orphan.

**Verdict: passed on both guest OSes** (`exit=0` in [p2-linux.log](p2-linux.log) and [p2-macos.log](p2-macos.log)). The concept's open question, whether macOS boots with a regenerated machine identifier plus copied NVRAM, is **answered: yes**. Proxmox VM, Proxmox LXC and Firecracker are the rest of P2 and are not covered here.

Review [spikes P1/P2/P4](../../reviews/2026-11-18-spikes-review-p1-p2-p4.md) (HOLD, S-01..S-10) was applied by changing the harness and rerunning, not by rewording:
- restart reconciliation is now real (S-01);
- cleanup is limited to the run's own workspace (S-02);
- wrappers propagate the exit code (S-03);
- provenance is logged (S-05).

## Evidence

| File | What |
|---|---|
| [p2_tart.py](p2_tart.py) | The harness (Python 3.9 stdlib). Every check raises. Each run creates a fresh `run-*` workspace with `mkdtemp` and deletes only that workspace plus the Tart VMs it created; a VM is recorded as created only after its clone or install succeeded. Disks are created with `open(…, "xb")`, so an existing path is refused. The catalog stand-in is `catalog.json`, rewritten atomically, in the workspace (outside the VM and its disks) |
| [test_harness.py](test_harness.py) | A local check with Tart and S3 calls stubbed. It asserts that:<br>• an existing disk path is refused and its bytes are kept;<br>• the real P2 and P4 `main` refuse an existing VM, delete nothing outside their workspace (foreign node/stage/restore sentinels survive) and issue no `tart stop/delete`;<br>• an abort with a live coordinator reaps its process group before cleanup;<br>• child roles skip the parent cleanup.<br>A negative control (reap disabled) makes it fail. It passes on the workstation and the Mac. The reap on abort (re-check N-01) was added after the retained runs and touches only the abort path |
| [snap/](snap/) | `snap`, a minimal node-agent storage CLI on `rustic_core =0.14.0` / `rustic_backend =0.8.0` (no rustic CLI) |
| [run.sh](run.sh) | Takes `~/.cache/hermes-verification.lock`, runs `cargo fmt`, `build --release` and `clippy -D warnings` (logged rc=0), starts SeaweedFS 4.54 in a fresh `sw-*` directory, runs the harness and exits with its rc. It logs the binary SHA-256, `rustc -vV` and source SHA-256s (`:9-16`) |
| [p2-linux.log](p2-linux.log), [p2-macos.log](p2-macos.log) | The final runs on the MacBook, 2026-11-18, Linux first. snap binary `e91b43be…7f99dc1a4`; rustc 1.100.0 on aarch64-apple-darwin; logged source hashes equal the committed files |
| (removed) `probe-macos.sh` | A one-off probe of the macOS guest commands on a scratch clone; its output was *narrated*. Deleted after review because it did not prove VM ownership before deleting (S-02); it remains in git history at `5b68549` |

Environment:
- Tart 2.41.1, Softnet fence on every boot (`--net-softnet-block 0.0.0.0/0`, allow only host→guest tcp/22). `tart exec` goes through the guest agent, not the network.
- Images pinned by digest: `cirruslabs/debian@sha256:e3dae8c6…` (20 GB raw) and `cirruslabs/macos-sequoia-base@sha256:8386ef67…` (50 GB raw).
- The data disk is a 1 GiB sparse file attached with `--disk`.
- The InternetSharing plist SHA-256 was the same before and after each run.

Earlier attempts on 2026-11-18 are *narrated*: their logs were overwritten or superseded. Each fixed the harness, not the claim.
1. Linux: the "killed" upload had finished before the kill.
2. macOS: `tart exec` timed out while the agent was starting.
3. macOS: the NIC list was empty, because `sudo sh -c` in the guest lacks `/sbin` and `/usr/sbin` on PATH.
4. macOS: the wake readback used `/dev/rdisk0`, but the data disk came back under another number.
5. Complete runs at commit `831391c` passed every check except restart reconciliation. They used an in-memory catalog and killed only the upload child (review S-01).

## Results

| Step | Linux (`p2-linux.log`) | macOS (`p2-macos.log`) |
|---|---|---|
| Boot to agent ready (fenced): create / wake / branch | 8.1 / 4.8 / 4.7 s | 28.8 / 22.1 / 22.2 s |
| Guest write reached the host data file after stop | PASS (`:25`) | PASS |
| Generation 1 capture (VM stopped), committed to the catalog | 15.2 s. Root 20 GB logical → 368,203,540 B packed (1,279 blobs); data 8,389,721 B; platform 1,629 B packed from `config.json` 279 B + `nvram.bin` 131,072 B (`:29-35`) | 117.7 s. Root 50 GB logical → 22,710,572,542 B packed (30,669 blobs); data 8,389,729 B; platform 587,127 B packed from `config.json` 587 B + `nvram.bin` 33,579,164 B (`:29-35`) |
| Kill: the coordinator process group gets SIGKILL during the data-member upload | Coordinator and its `snap` upload both killed; gen 2 root had completed with 0 B added (parent match); no gen 2 in the persisted catalog; both local disks byte-identical (`:38-42`) | same (`:38-42`) |
| Restart: a new reconciler process reads `catalog.json` | Forgot exactly 1 orphan (the completed gen 2 root) by ID; repository snapshots = catalog (`:43-45`) | same (`:43-45`) |
| Destroy all local state | VM dir and data disk gone; `tart list` empty for the name | same |
| Wake: restore 4 members from S3, hashes equal before boot | 11.3 s; root 1,403,380 KiB allocated of 19,531,250 KiB | 54.1 s; root 31,401,696 KiB allocated of 48,828,125 KiB |
| Wake: root-fs marker and data-disk marker equal inside the guest | PASS | PASS |
| Wake: MAC | preserved `66:73:79:cf:c2:07` | preserved `86:44:0f:12:49:26` |
| Wake: machine identity | DMI product UUID differed (`798ee3bd…` → `cbe91d65…`), see F-P2T-1 | serial and platform UUID **preserved** (`ZFQYR4XYHG`, `50DCC3EF…`) |
| Branch (`tart set --random-mac`, macOS also `--random-serial`) | new MAC `62:b6:4f:dd:69:42`; markers equal | new MAC `6e:22:29:39:9e:61`; config ECID changed; guest serial/UUID `Z7QYFV0NCT` / `474A622A…`; booted with copied NVRAM; markers equal |
| `check --read-data` | no errors; 5 packs of the killed upload unreferenced (warnings) | same, 5 packs |
| Prune called with `keep_marked` 23 h, then 0 h | pack files 21 → 16; check clean afterwards (`:69-72`). Counts only: the exact marked/deleted sets are not asserted here (P1 asserts them) | 679 → 674; check clean |
| Workspace and VMs left after the run | workspace removed; no VMs | same |

## Findings

| ID | Finding | Effect on Castellan |
|---|---|---|
| F-P2T-1 | **The Tart Linux guest showed a different DMI product UUID on each of the 3 boots observed in this run** (create, wake and branch: `:22,55,62`). Tart stores no machine identifier for Linux VMs: there is no `ecid` in `config.json`. That it is regenerated on every start, and that Virtualization.framework does it, is *inferred* | §5.3: the "machine identifier" row applies to macOS only. A Linux guest's durable identity lives on its disk (`/etc/machine-id`, SSH host keys) and round-trips with the root disk. Branch must still regenerate those in-guest (first-boot provisioning, §5.8 / P7) |
| F-P2T-2 | **macOS branch works with copied NVRAM and a regenerated identity.** `tart set --random-serial` rewrites the ECID; the guest then reports a new serial and platform UUID and boots normally | Closes the "unmeasured" note in §5.3 |
| F-P2T-3 | **macOS disk numbering is not a stable address.** In an earlier attempt (*narrated*, log not retained), the data disk was `/dev/rdisk0` on first boot and had another number after the restore. The harness now finds the disk by its exact size on every boot. That works for a single test disk; it is not a production rule | Design rule: the guest agent identifies member disks by a label or serial written at create time, and refuses ambiguous matches before writing |
| F-P2T-4 | **An interrupted upload leaves unreferenced pack files**: 5 per kill in each retained run; earlier attempts saw 4–6 (*narrated*). `check` warns; nothing is corrupted. The normal prune removes them | Crash recovery is: on restart, reconcile the catalog (forget orphan snapshots by exact ID), then the scheduled prune. No extra repair step |
| F-P2T-5 | **Sparse allocation keeps captures small.** macOS: 50 GB raw, 32.16 GB allocated in the restored file (31,401,696 KiB), 22.7 GB packed, 117.7 s capture / 54.1 s restore on loopback. Linux: 20 GB raw, 1.44 GB allocated, 368 MB packed, 15.2 s. Two different images: how cost scales with allocated vs logical size is *inferred*, not measured | Sizing input for §5.7 only; P8 measures real budgets |

## Limits

| ID | Limit | Next proof |
|---|---|---|
| P2T-L1 | Capture only with the VM stopped; no live (running) capture | P3/P4 |
| P2T-L2 | One node, loopback SeaweedFS, no network cost. S3 request counts were not collected here | P6 / P8 with R2 |
| P2T-L3 | The Softnet fence was only applied, not tested; fence acceptance is P7 | P7 |
| P2T-L4 | One run per OS on the final script; boot timings are single samples | P8 |
| P2T-L5 | The catalog is a JSON file, not Postgres, and there is no job fencing; restart reconciliation was proven for one orphan | P5 / P6 |
| P2T-L6 | Proxmox VM, Proxmox LXC and Firecracker are not covered | P2 homelab part (needs owner approval) |
