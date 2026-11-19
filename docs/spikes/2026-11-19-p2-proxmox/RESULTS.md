# Spike P2 (proxmox-vm) 2026-11-19: machine generation round trip on Proxmox VE

**Question (concept §9 P2, `proxmox-vm` part).** Does the same two-disk round trip as [P2 Tart](../2026-11-18-p2-tart/RESULTS.md) work on a Proxmox VM? The steps:
- create, exec and capture;
- destroy **all** local state (VM config, both volumes, the cloud-init volume, the per-VM firewall file);
- restore the generation from S3 alone and check every volume's SHA-256 **on the imported volume itself, before boot**;
- boot and exec;
- wake keeps the MAC and SMBIOS identity;
- branch gets a new VMID, MAC and SMBIOS UUID;
- kill the coordinator mid-upload and reconcile from a restart.

**Verdict: passed** (`exit=0`, [p2-pve.log](p2-pve.log)). Both scratch VMs were destroyed, and the free-VMID check confirmed both IDs (7100, 7101) were free again.

## Evidence

| File | What |
|---|---|
| [p2_pve.py](p2_pve.py) | The harness, run **on** the Proxmox node akasha as root (Python 3.13 stdlib). Each run works in its own `mkdtemp` workspace and runs a loopback SeaweedFS there with throwaway random credentials (mode 0600, never printed). Deleting a VM takes three steps: re-check that it is ours (name and pool membership); destroy it with `--destroy-unreferenced-disks 0`; prove it is gone (VMID free, no volume left on the storage, no firewall file). Harness SHA-256 `38194e01…11eb87` (`p2-pve.log:2`) |
| [launch.sh](launch.sh) | Detached start (`setsid nohup`); the log ends with `exit=<rc>` |
| `snap` (Linux x86_64) | The same [snap](../2026-11-18-p2-tart/snap/) source, plus a stdin backup mode (`snap backup <root> - <host> <tag> <name>`) that reads a block device directly. Cross-built on the MacBook with `cargo zigbuild` for `x86_64-unknown-linux-gnu`, after `fmt` and `clippy -D warnings`. SHA-256 `e0c01c23…74e6d` (`:2`). SeaweedFS 4.54 `linux_amd64`, SHA-256 `7c1a4514…25773` |
| [p2-pve.log](p2-pve.log) | The passing run, 2026-11-19 09:17–10:00 +07 |
| [p2-pve-attempt1.log](p2-pve-attempt1.log), [p2-pve-attempt2.log](p2-pve-attempt2.log) | Two failed attempts, retained (F-PVE-1) |

Setup:
- **Node:** akasha (Ryzen 5 3400G, PVE 9.2.21). VMIDs 7100/7101 in pool `castellan`, on storage `local-zfs-vms`.
- **Template:** 7000 (`castellan-linux-template`, Debian 13, 8 GiB) lives on thinkcentre-01. That node was saturated, at load ~39 and CPU pressure ~80 % (`:5-6`). So instead of cloning there, its disk was **streamed once** over SSH into the run's workspace on akasha and imported (`:9`). Runtime load on thinkcentre-01 was therefore avoided.
- **Fence:** every VM carries the template's NIC on `cast0` with `firewall=1`, plus the template's per-VM firewall file: default-drop both ways, inbound only tcp/22 from the router 10.62.0.1. This is asserted before first boot.
- **Exec:** goes through the QEMU guest agent (`qm guest exec`), not the network.

## Results

| Step | Measured (`p2-pve.log`) |
|---|---|
| Create 7100: template stream + import of 8 GiB root, new 4 GiB data disk | 97.6 s stream, 156.3 s total; imported root volume hash equal to the stream before boot (`:9-11`) |
| Fence before first boot | `cast0`, `firewall=1`, firewall file present (`:10`) |
| Boot to guest agent ready | 134.2 s create / 129.7 s wake / 133.8 s branch (F-PVE-2) |
| Guest write reached the host data volume after stop | PASS (`:15`) |
| Generation 1 capture (stopped; volumes read as block devices through stdin) | 47.3 s. Root 8 GiB → 445,190,649 B packed (1,471 blobs); data 4 GiB → 8,389,611 B; platform 1,290 B from `config.json` 929 B + `firewall.fw` 166 B (`:19-25`) |
| Kill: the coordinator process group gets SIGKILL during the data-member upload | Coordinator and its upload killed; no generation 2 in the persisted catalog; both local volumes byte-identical (`:31-32`) |
| Restart: a new reconciler process | Forgot exactly 1 orphan (the completed gen 2 root); repository = catalog (`:33-34`) |
| Destroy all local state | VMID free, no volume on `local-zfs-vms`, no firewall file (`:36-38`) |
| Wake into the same VMID from S3 alone | 4 members restored byte-identical; both **imported volumes** hash equal to the capture, with fence in place, **before boot**; 82.4 s restore + import (`:41-43`) |
| Wake: markers in the guest | equal (`:45`) |
| Wake: identity | MAC `bc:24:11:75:9b:b4`, SMBIOS/DMI UUID and machine-id **preserved** (`:46`) |
| Branch into VMID 7101 | volumes hash-verified before boot; new MAC `bc:24:11:71:61:7f`; new DMI UUID `65233510…`; markers equal (`:51-55`) |
| Branch: machine-id | **unchanged** (`219f343d…`), see F-PVE-3 |
| `check --read-data`, then prune called with `keep_marked` 23 h, then 0 h | 3 unreferenced packs from the killed upload; pack files 22 → 19; check clean (`:61-64`). Counts only |
| Left after the run | workspace removed; no VMs 7100/7101 (`:66-68`) |

## Findings

| ID | Finding | Effect on Castellan |
|---|---|---|
| F-PVE-1 | **`qm set --scsiN <vol> --delete unusedN` fails on ZFS storage** with `timeout: no zvol device link … after 10 sec`, even though the link exists. This was reproduced by hand on scratch VMID 7100. Attaching a volume already removes its `unusedN` entry, so the combined `--delete` is wrong; in the failing case it also asked Proxmox to free the volume. The fix is to attach without `--delete` and assert that `unusedN` is gone. Attempts 1 and 2 failed here, and each cleaned up correctly (VMID free, no volumes) | The Proxmox driver attaches imported volumes with `qm set` alone and verifies the config afterwards. It never combines attach with `--delete unusedN`, which can free the volume being attached |
| F-PVE-2 | **Boot to guest agent takes ~130 s.** That is slow next to Tart Linux (5–9 s). *Inferred*: cloud-init in a fenced guest waits on network/datasource timeouts, because the fence lets the guest reach nothing but the router on tcp/22 | Wake budget (§5.7) for proxmox-vm. The P8 measurement must separate cloud-init wait from boot. Fix candidates: a NoCloud seed with a static network config, or cloud-init disabled after first boot |
| F-PVE-3 | **On branch, machine-id stays the same while the SMBIOS UUID changes.** In the template, machine-id was generated on first boot. Its value equals the DMI UUID without dashes, so it came from the SMBIOS UUID (*inferred*). After that it lives on disk and is copied with the disk | Confirms the concept rule: branch identity reset (machine-id, SSH host keys, cloud-init instance-id) is a first-boot provisioning step (§5.8 / P7), not a side effect of new hypervisor identifiers |
| F-PVE-4 | **The storage stack works unchanged on Linux x86_64.** The same `snap` source, cross-built, captured raw block devices through stdin (fixed 1 MiB chunks), and restores imported byte-identically through `qm disk import` | Closes P1-L1 (macOS-only library run) for the capture/restore path |

## Limits

| ID | Limit | Next proof |
|---|---|---|
| PVE-L1 | Capture only with the VM stopped | P3/P4 |
| PVE-L2 | Loopback SeaweedFS on the same node; no network or S3 request costs | P6 / P8 |
| PVE-L3 | The fence was applied (config and firewall file asserted), not tested | P7 |
| PVE-L4 | One run; boot timings are single samples dominated by F-PVE-2 | P8 |
| PVE-L5 | The catalog is a JSON file; restart reconciliation was proven for one orphan | P5 / P6 |
| PVE-L6 | Only `local-zfs-vms` on one node; no Ceph/LVM-thin target, no cross-node wake | P3 |

---

# Spike P2 (proxmox-lxc) 2026-11-19: the same round trip for an unprivileged container

**Verdict: passed** (`exit=0`, [p2-lxc.log](p2-lxc.log)). Both scratch CTs (7102, 7103) were destroyed and their VMIDs are free again (`:47,59`).

**Shape.**
- **Container:** a two-volume unprivileged CT (rootfs 8 GiB plus `mp0` 2 GiB at `/data`) on `local-zfs-vms`, built from `debian-13-standard_13.6-1`. It runs with id shift 100000. Its NIC is on `cast0` with `firewall=1` and no IP, and it carries the template VM's per-guest firewall file. Exec goes through `pct exec`.
- **Capture:** a CT volume is a ZFS dataset, not a block device. So each volume is stored as a raw ext4 image of its tree, created with `mke2fs -d` and the root owner kept (`-E root_owner`). The image is streamed to `snap` through stdin, with the CT stopped.
- **Restore:** the image goes S3 → loop mount, read-only → `cp -a` into a fresh subvol.
- **Check before boot:** a numeric manifest of each restored volume must equal the captured one. The manifest records every entry's path, mode, host-side uid/gid, size and SHA-256.
- Harness [p2_lxc.py](p2_lxc.py) imports the helpers of `p2_pve.py`. SHA-256s: harness `e52223ff…b4b122`, helpers `38194e01…11eb87`, snap the same as above (`:2`).

| Step | Measured (`p2-lxc.log`) |
|---|---|
| Create (unprivileged, fenced before first boot) | 11.0 s (`:7-8`) |
| Boot to exec / to systemd settled | 1.1 s / 3.2 s create, 2.1 s wake, 2.0 s branch. systemd reports `degraded` (`:9-10,42-43,53-54`). The failing unit was not recorded |
| Guest write on host volume, owned by shifted uid/gid 101234 | PASS (`:13`) |
| Generation 1 capture (stopped) | 34.9 s. Root tree: 22,030 entries, image 8 GiB → 178,256,848 B packed. Data image 2 GiB → 8,398,514 B. Platform 1,010 B (`:16-23`) |
| Kill + restart reconcile | Coordinator group killed during the data upload; no generation 2; volumes unchanged; the new process forgot exactly 1 orphan; repository = catalog (`:29-32`) |
| Destroy all local state | VMID free, no volumes, no firewall file (`:35-36`) |
| Wake into 7102 | 4 members byte-identical; both **tree manifests equal before boot**; 39.1 s restore + install; markers equal and `/data` files owned 1234:1234 inside the guest; MAC and machine-id preserved (`:39-45`) |
| Branch into 7103 | Manifests equal before boot; 131.0 s restore + install; markers and ownership equal; new MAC `bc:24:11:27:fa:4b`; machine-id unchanged, as for proxmox-vm (`:50-57`) |
| Integrity + prune | 3 unreferenced packs from the killed upload; pack files 17 → 11; check clean (`:62-65`) |

| ID | Finding | Effect on Castellan |
|---|---|---|
| F-LXC-1 | **A CT member is a filesystem tree, so "same bytes" means the same tree, not the same image.** The image SHA-256 proves only that S3 round-tripped the image. Correctness is the manifest check on the restored subvol. The manifest covers path, mode, numeric uid/gid as stored on the host (shifted), size and content hash. It does not cover xattrs, ACLs, file capabilities or timestamps (*not checked*) | The proxmox-lxc driver's verify-before-boot step is a tree manifest, not a volume hash. Capture must keep shifted ids as stored; the manifest proved it does. xattrs/ACLs/fcaps must be added to the manifest before production (`ping`, for example, depends on file capabilities) |
| F-LXC-2 | **`mke2fs -d` gives the image's root directory the caller's owner (0:0), not the source's (100000:100000).** Attempts 1 and 2 failed on exactly this one manifest line ([attempt 2](p2-lxc-attempt2.log), diff at `:40-41`). Fixed with `-E root_owner=<uid>:<gid>` | Pin `root_owner` (or use a tar/stream format that records the root entry) in the CT capture path |
| F-LXC-3 | **`pct exec` works before systemd's first boot finishes.** Attempt 3 read machine-id as `uninitialized` on first boot, and the real value only after wake ([attempt 3](p2-lxc-attempt3.log) `:43`). Fixed by waiting for `systemctl is-system-running --wait` | Readiness for CTs is "systemd settled", not "exec answers". The driver's wake readiness and P8 timing use the settled time |
| F-LXC-4 | **CT wake is fast:** 2.0–3.2 s to systemd settled. Restore + install took 39.1 s once and 131.0 s once on the same node, so the spread is large (*not explained*; one sample each) | Wake budget for proxmox-lxc; the restore variance belongs to the P8 measurement |

| ID | Limit | Next proof |
|---|---|---|
| LXC-L1 | Restore is a file copy into a new subvol, not block-exact. An ext4 image of a ZFS tree is a format translation; whether to store the tree directly (rustic file backup of the mounted subvol) is open | P3 decision |
| LXC-L2 | xattrs, ACLs, file capabilities, timestamps and hard links not in the manifest | before the driver ships |
| LXC-L3 | `systemd degraded` in this template not investigated | P7 |
| LXC-L4 | PVE-L1..L6 apply unchanged | as above |
