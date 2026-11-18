# Spike P2 (Tart) 2026-11-18: machine generation round trip on Tart Linux and Tart macOS

**Question (concept §9 P2, Tart part).** With a two-disk machine, does this round trip work?
1. create → exec → capture.
2. Destroy **all** local state (VM directory with disk, `config.json` and NVRAM, plus the data disk).
3. Restore the machine generation from S3 alone and check every member's SHA-256 **before** boot.
4. Boot → exec.

Also tested:
- Wake keeps the MAC (and on macOS the machine identity).
- Branch gets a new MAC (and on macOS a new identity).
- Killing one member's upload publishes no generation, and reconciliation cleans up.

**Verdict: passed on both guest OSes** (`exit=0` in [p2-linux.log](p2-linux.log) and [p2-macos.log](p2-macos.log)). The concept's open question, whether macOS boots with a regenerated machine identifier plus copied NVRAM, is **answered: yes**. Proxmox VM, Proxmox LXC and Firecracker are the rest of P2 and are not covered here.

## Evidence

| File | What |
|---|---|
| [p2_tart.py](p2_tart.py) | The harness. Every check raises; it deletes only the Tart VMs it created; Python 3.9 stdlib |
| [snap/](snap/) | `snap`, a minimal node-agent storage CLI on `rustic_core =0.14.0` / `rustic_backend =0.8.0` (no rustic CLI). Fixed 1 MiB chunks, fixed 32 MiB packs, restores with no cache and sparse by content, exact-ID forget, two-phase prune. Binary SHA-256 `6d6dfc36…00f5e710` (both logs `:9`). These logs came from the source at commit `831391c`; the later `stats` subcommand (added for P4) changes no code path used here |
| [run.sh](run.sh) | Takes `~/.cache/hermes-verification.lock`, runs `cargo fmt`, `build --release` and `clippy -D warnings` (all rc=0), starts a fresh loopback SeaweedFS 4.54 and runs the harness |
| [p2-macos.log](p2-macos.log), [p2-linux.log](p2-linux.log) | The final runs on the MacBook, 2026-11-18, macOS first. Script, run.sh and snap sources hashed equal on the Mac and in the repo |
| (log quirk) | The closing line reads `DONE all P2 tart-linux assertions passed` in both logs, because the string is hard-coded. In `p2-macos.log` it ends the macOS run (image digest on `:11`) |
| [probe-macos.sh](probe-macos.sh) | A one-off probe of the macOS guest commands on a scratch clone, which it deleted afterwards. Its output is *narrated* (not retained) |

Environment:
- Tart 2.41.1, Softnet fence on every boot (`--net-softnet-block 0.0.0.0/0`, allow only host→guest tcp/22). `tart exec` goes through the guest agent, not the network.
- Images pinned by digest: `cirruslabs/debian@sha256:e3dae8c6…` (20 GB raw) and `cirruslabs/macos-sequoia-base@sha256:8386ef67…` (50 GB raw).
- The data disk is a 1 GiB sparse file attached with `--disk`.
- The InternetSharing plist SHA-256 was the same before and after both runs.

Earlier attempts on 2026-11-18 are *narrated* (logs overwritten); each fixed the harness, not the claim:
1. Linux run 1 passed, but the "killed" upload had finished before the kill (rc=0). The harness now writes 512 MiB of new data first and asserts the process is still running and dies by SIGKILL.
2. macOS: `tart exec` timed out (20 s) while the agent was starting. A timeout now counts as "not ready yet".
3. macOS: the NIC list was empty, because `sudo sh -c` in the guest lacks `/sbin` and `/usr/sbin` on PATH. PATH is now set.
4. macOS: wake-time readback used `/dev/rdisk0`, but the data disk came back as a different `/dev/diskN` after boot (F-P2T-3). The disk is now found again on every boot.

## Results

| Step | Linux (`p2-linux.log`) | macOS (`p2-macos.log`) |
|---|---|---|
| Boot to agent ready (fenced) | 8.7 s / 5.2 s wake / 7.0 s branch | 24.7 s / 30.7 s wake / 28.0 s branch |
| Guest write reached the host file after stop | PASS | PASS |
| Generation 1 capture (VM stopped): root, data, platform bundle (`config.json` + `nvram.bin`) | 15.8 s total. Root 20 GB logical → 368,200,818 B packed (1,278 blobs); data 8,389,719 B; platform 1,623 B | 132.9 s total. Root 50 GB logical → 22,701,182,551 B packed (30,745 blobs); data 8,389,723 B; platform 587,065 B (32 MiB NVRAM) |
| Gen 2, unchanged root | 0 B added (parent match) | 0 B added |
| Killed data-member upload (SIGKILL, rc=-9) | No generation 2; both local disks byte-identical; 1 orphan snapshot (the finished root) forgotten by exact ID; repo = catalog | same |
| Destroy all local state | VM dir and data disk gone; `tart list` empty for the name | same |
| Wake: restore 4 members from S3, hashes equal before boot | 12.2 s; root 1,405,428 KiB allocated of 19,531,250 KiB | 66.1 s; root 31,479,520 KiB allocated of 48,828,125 KiB |
| Wake: root-fs marker and data-disk marker equal inside the guest | PASS | PASS |
| Wake: MAC | preserved `66:73:79:cf:c2:07` | preserved `86:44:0f:12:49:26` |
| Wake: machine identity | DMI product UUID **changed** (`91e3ee8b…` → `bdd6466b…`), see F-P2T-1 | serial + platform UUID **preserved** (`ZFQYR4XYHG`, `50DCC3EF…`) |
| Branch (`tart set --random-mac`, macOS also `--random-serial`) | new MAC `9e:41:f4:53:d7:07`; markers equal | new MAC `96:d8:b6:dc:a6:2a`; ECID in config changed; guest serial/UUID `ZD34H67N2R` / `5F2382C9…`; booted with copied NVRAM; markers equal |
| `check --read-data` | no errors; 4 packs of the killed upload unreferenced (warnings) | same, 4 packs |
| Two-phase prune (23 h, then 0 h) | 4 unreferenced packs marked, then deleted (20 → 16 pack files); check clean | same (677 → 673) |
| VMs left after the run | none | none |

## Findings

| ID | Finding | Effect on Castellan |
|---|---|---|
| F-P2T-1 | **Tart Linux guests get a new DMI product UUID on every boot.** Tart stores no machine identifier for Linux VMs (no `ecid` in `config.json`), and Virtualization.framework generates one per start. Wake therefore cannot preserve a hypervisor-level identity on Tart Linux | §5.3 Tart identity table: the "machine identifier" row applies to macOS only. A Linux guest's durable identity is in-disk (`/etc/machine-id`, SSH host keys), so it round-trips with the root disk. Branch must still regenerate those in-guest (first-boot provisioning, §5.8 / P7) |
| F-P2T-2 | **macOS branch works with copied NVRAM and a regenerated identity.** `tart set --random-serial` rewrites the ECID; the guest then reports a new serial and platform UUID and boots normally | Closes the "unmeasured" note in §5.3 |
| F-P2T-3 | **Guest disk numbering is not stable across boots** (macOS: the data disk was `/dev/rdisk0` on first boot and another number after restore). A guest agent must address disks by stable identity (size plus a Castellan label or serial), never by enumeration order | Agent contract: identify member disks by a label written at create time |
| F-P2T-4 | **An interrupted upload leaves unreferenced pack files** (4–6 per kill here). `check` warns; nothing is corrupted. The normal two-phase prune marks and then deletes them | Crash recovery is: forget orphan snapshots by exact ID (catalog reconcile), then the scheduled prune. No extra repair step is needed |
| F-P2T-5 | **Capture/restore cost tracks the allocated size, not the logical size.** macOS 50 GB raw with ~31.5 GB allocated cost 22.7 GB packed and 132.9 s to capture, 66.1 s to restore on loopback. Linux 20 GB raw with ~1.4 GB allocated cost 368 MB packed / 15.8 s | Wake-time budget (§5.7): macOS wakes are ~1 min plus ~30 s boot on this Mac; first capture of a macOS template is the expensive step, later ones dedup (gen 2 root added 0 B) |

## Limits

| ID | Limit | Next proof |
|---|---|---|
| P2T-L1 | Capture only with the VM stopped; no live (running) capture | P3/P4 |
| P2T-L2 | One node, loopback SeaweedFS, no network cost. The S3 request counts were not collected here | P6 / P8 with R2 |
| P2T-L3 | The Softnet fence was only applied, not tested; fence acceptance is P7 | P7 |
| P2T-L4 | One run per OS on the final script; boot timings are single samples | P8 |
| P2T-L5 | Proxmox VM, Proxmox LXC and Firecracker are not covered | P2 homelab part (needs owner approval) |
