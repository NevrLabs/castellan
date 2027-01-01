# ADR 0017: the first real boot runs on the hosted gate, and a stop reaches the guest as a request

| Field | Value |
|---|---|
| Status | Proposed (2027-01-01) |
| Date | 2027-01-01 |
| Slice | L8 (a booted microVM) on GitHub's hosted runner; the node-to-guest stop carrier (concept §7.1 "Stop is orderly", ADR 0015 decision 3, ADR 0016 decision 1) |
| Supersedes | nothing; narrows nothing the owner decided |

## Context

Every guest guarantee so far is proven without a boot: the agent, the init (as PID 1 of a child PID
namespace), the cgroup per exec, the exec uid and the orderly stop all run as test processes on the
hosted gate. Nobody has booted the image. The live host is parked behind the D4 measurement stop
(`docs/plan/BUILD-MAP.md`), and the MacBook is gone, so "wait for a host" has meant "wait
indefinitely". Row L8's closing criterion needs a booted microVM, and rows L1, L2 and L6 need a real
jailer, a real Firecracker and a real vsock.

GitHub's x64 hosted Ubuntu runners expose `/dev/kvm` (third-party measurements on
2026-12-22 across `ubuntu-22.04`, `ubuntu-24.04` and `ubuntu-26.04`, on both cloud backends;
the job must first make the device writable with GitHub's own udev step). A hosted runner is not
a service deployment and not the production host; a boot there proves the guest stack, the launch
config and the kernel, not the production node's isolation.

Two gaps block that boot today:

1. **The image has no init.** `castellan-image`'s assembly plan strips `sshd` and installs the
   agent, then builds ext4 with `mke2fs -d` and no host mount. It installs neither
   `castellan-init` nor the exec uid's passwd entry, workspace or mount points. The init needs
   `/proc`, and the agent needs `/dev/vsock` and a mounted cgroup v2, so something must mount them
   before the init runs.
2. **Nothing carries a stop into the guest.** The node cannot signal a process inside a microVM.
   The init forwards `SIGTERM` and `SIGINT` to the agent, but only a root process inside the guest
   can send them, and the only root process is the agent itself. Firecracker's `SendCtrlAltDel`
   action reaches PID 1 as `SIGINT` only when the guest kernel has `i8042` and `atkbd` built in;
   whether the pinned 6.1.188 kernel does is unmeasured. Closing the vsock connection is not a stop
   today: the agent returns from `serve` and live execs keep running until their deadline.

## Decision

Supervisor decisions, taken under the owner's standing delegation of 2027-01-01 ("stop asking for
my decisions unless it's actually blocking"); the owner has not ruled on them.

1. **A boot gate runs on the hosted runner, as a required check on every PR that touches the guest,
   the image or the microVM crate.** It runs on `ubuntu-24.04` (x64 only; the ARM labels have no
   KVM), makes `/dev/kvm` writable with GitHub's udev rule, and **fails, never skips, when the
   device is missing or not writable**. It downloads the pinned squashfs and kernel
   (`castellan-image::pins`), and Firecracker v1.19.0 pinned by the SHA-256 of its x86_64 release
   archive, verifying every digest before any step uses a file. It builds `castellan-init` and
   `castellan-agent` for `x86_64-unknown-linux-musl` (the self-contained target, so the gate needs
   no system musl), assembles the rootfs without root, and boots it with the launch config the
   microVM crate already produces. The serial console and Firecracker's log are uploaded as the
   job's artifact on every outcome.
2. **The image gets the pieces the boot needs, and the init stays minimal.** The assembly installs
   `castellan-init` and `castellan-agent` under `/usr/local/bin`, a small `/init` shell script that
   mounts `proc`, `sysfs`, `devtmpfs` and `cgroup2` and then **execs** `castellan-init` (so the
   init is PID 1 and the shell is gone before the agent starts), the exec uid's passwd entry and
   home, and a workspace owned by that uid. The init's command is the agent with
   `--require-cgroup --require-exec-uid --exec-uid N --exec-gid N`. The assembly remains a plan
   of commands that the crate emits and the gate runs; nothing mounts anything on the host.
3. **A stop is a request on the channel, and CtrlAltDel is the forced reboot.** The node sends a
   new `STOP` request over the agent's vsock connection. The agent runs the same orderly stop the
   signal starts (`stop`: end live execs through their cgroup, abort transfers, refuse new work,
   exit 0 inside the grace), and the init then syncs and reboots the machine as it does for any
   agent exit. The request needs no guest kernel driver and no root process inside the guest, and
   it works for a persistent guest whose node reconnects: a connection ending is **not** a stop.
   The node may still send `SendCtrlAltDel` when the agent does not answer inside the grace; the
   gate measures whether the pinned kernel delivers it (PID 1's `SIGINT`, `dmesg`'s `i8042` lines)
   and records the answer in the row either way.
4. **What the gate proves, each as a test that fails when its guard is removed:**
   - the machine boots and PID 1 is `castellan-init` (`/proc/1/comm` over an exec);
   - the agent answers over vsock and an exec runs as the exec uid with no supplementary groups,
     in its own cgroup, under `NO_NEW_PRIVS`, on the pinned kernel (`uname -r`);
   - a put then a get round-trips, and the file is owned by the exec uid;
   - a `STOP` with a live exec ends it (`EXEC_EXIT`, signal 9), the agent exits 0, the init prints
     its exit code, syncs and reboots, and Firecracker reports the guest reboot;
   - the bytes written before the stop are in the host's `root.raw` afterwards (read back with
     `debugfs`, no mount), which is the proof that the sync reached the block device before the
     reboot;
   - the forced reboot: `SendCtrlAltDel` on a guest whose agent ignores nothing, measured and
     reported, asserted only when the kernel is found to support it.
   Three mutations run against the boot: the image without the init (the agent as PID 1), the
   agent started without the uid flags, and the agent started without `--require-cgroup`; each must
   turn the matching test red.

## Why

- **A hosted boot now beats a production boot never.** It is the same kernel, the same jailer
  argv, the same launch config and the same binaries the production node will run, and it turns
  L8 and the offline halves of L1, L2 and L6 from reading into receipts. What it does not prove is
  the production node's isolation and load; those stay in the live rows.
- **A request over the channel is the smallest carrier that is correct for every guest.** It uses
  the peer check the agent already has, it needs nothing from the guest kernel, and it keeps a
  connection ending what it should be for a persistent guest: a reconnect, not a reboot.
  CtrlAltDel stays as the backstop, as `panic=1 reboot=k` is the backstop for the init.
- **The shell wrapper keeps the init what ADR 0015 made it.** Four mounts and an `exec`; the init
  never learns to mount, and a guest that boots a different image still fails closed at the init's
  own checks.

## Consequences

- Every PR touching the guest, image or microVM crate pays a boot job: about a minute of downloads
  and musl builds, then seconds per boot.
- The pinned kernel's `atkbd` support becomes a measured fact, recorded in row L8.
- The protocol gains a request kind; the node's `Client` gains `stop()`. ADR 0016's "stop signal"
  is read as the signal the agent handles, however it is delivered.
- The D4 stop on the production host is unchanged: no VM is created on any homelab host.

## Not closed by this

- The production node: jailer cgroup limits under load, the netns decision, attestation captured
  from a running isolate (L2 to L7).
- A persistent guest's resume after a node restart (A7), which the `STOP` request now leaves alone.
- The jailer itself: the hosted gate launches Firecracker directly, with the jailer argv checked
  as text, until a jailed launch is wired.

## Proofs the build must show

Hosted run on the PR's exact head with the boot job green; the three boot mutations red at their
named tests with the serial console in the artifact; the `debugfs` read-back of the pre-stop bytes;
and the measured CtrlAltDel answer.
