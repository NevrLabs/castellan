# ADR 0017: the first real boot runs on the hosted gate, and a stop reaches the guest as a signal on its own port

| Field | Value |
|---|---|
| Status | Accepted (2027-01-01; revised the same day after its design review, and once more after the build). Built and merged in PR #32 (`0d4e066`): the hosted boot job, the stop port, the image assembly and the boot test. Closes row L8h of `docs/plan/BUILD-MAP.md` on the hosted runner; the production host's half (row L8) stays open |
| Date | 2027-01-01 |
| Slice | L8 (a booted microVM) on GitHub's hosted runner; the node-to-guest stop carrier (concept §7.1 "Stop is orderly", §9 "Fail closed", ADR 0015 decision 3, ADR 0016 decision 1) |
| Supersedes | nothing; narrows nothing the owner decided |

## Context

Every guest guarantee so far is proven without a boot: the agent, the init (as PID 1 of a child PID
namespace), the cgroup per exec, the exec uid and the orderly stop all run as test processes on the
hosted gate. The derived image has never been booted; the P2 spike booted the same pinned kernel and
base squashfs under systemd on a Proxmox host. The live host is parked behind the D4 measurement
stop (`docs/plan/BUILD-MAP.md`), and the MacBook is gone, so "wait for a host" has meant "wait
indefinitely". Row L8's closing criterion needs a booted microVM.

GitHub's x64 hosted Ubuntu runners expose `/dev/kvm` (third-party measurements on 2026-12-22
across `ubuntu-22.04`, `ubuntu-24.04` and `ubuntu-26.04`, on both cloud backends; the job must first
make the device writable with GitHub's own udev step). GitHub does not officially support nested
virtualisation there. A hosted runner is not a service deployment and not the production host; a
boot there proves the guest stack, the launch config and the kernel, not the production node's
isolation or load.

Three gaps block that boot:

1. **The image has no init.** `castellan-image`'s assembly plan strips `sshd` and installs one
   agent binary, then builds ext4 with `mke2fs -d` and no host mount. It installs neither
   `castellan-init` nor the exec uid's home, workspace or `/tmp` mode, and unpacked by an ordinary
   user every file would belong to that user. The init needs `/proc`, and the agent needs a mounted
   cgroup v2 under a root it may use.
2. **Nothing carries a stop into the guest.** The node cannot signal a process inside a microVM,
   and the init forwards `SIGTERM` and `SIGINT` only to the agent, which is the only process that
   could send them. A request on the channel is not read while an exec is live: `serve` handles one
   request at a time and the exec loop polls only the child's pipes, so a stop would wait for the
   exec to end, up to an hour. Firecracker's `SendCtrlAltDel` is no backstop: the launch contract
   runs with `--no-api`, and the pinned kernel reboots at once on it, without a sync.
3. **The launch config is chroot-relative.** Every path the microVM crate emits is relative to the
   chroot, and no job has ever laid that chroot out and started Firecracker in it.

## Decision

Supervisor decisions, taken under the owner's standing delegation of 2027-01-01; the owner has not
ruled on them.

1. **A boot gate runs on the hosted runner.** On `ubuntu-24.04` (x64 only; the ARM labels have no
   KVM), it makes `/dev/kvm` writable with GitHub's udev rule and **fails, never skips, when the
   device is missing or not writable**. It downloads the pinned squashfs and kernel
   (`castellan-image::pins`) and Firecracker **v1.18.0**, the version the P2 spike booted this
   kernel with (`firecracker-v1.18.0-x86_64.tgz`, SHA-256
   `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd`), verifying every digest
   before any step uses a file. It builds `castellan-init` and `castellan-agent` for
   `x86_64-unknown-linux-musl`, which the guest gate already does in seconds. One VM runs at a
   time. The job runs for every PR through a job-level condition on the paths it covers, never a
   workflow-level `paths:` filter (a required check skipped that way stays pending for ever); it
   becomes a required check only when `main` gets branch protection. The serial console and
   Firecracker's log are uploaded as the job's artifact on every outcome. The image crate has
   never run on this gate; the plan it emits is run by a small binary from that crate, and its cost
   is unmeasured until the first run.
2. **The image gets what the boot needs, and the init stays minimal.** The assembly runs in one
   `fakeroot` session (unpack, `chown`, `chmod`, `mke2fs -d`) so the owners in the image are the
   real ones. It installs `/usr/local/bin/castellan-init` and `/usr/local/bin/castellan-agent`
   owned by `0:0`, a `/init` shell script that mounts `proc`, `sysfs` and `cgroup2` (the kernel
   already mounts `devtmpfs`; mounting it again is `EBUSY`), creates the `/dev/fd`, `/dev/stdin`,
   `/dev/stdout` and `/dev/stderr` links, and then **execs** `castellan-init` (so the init is PID 1
   and the shell is gone before the agent starts); it keeps `set -e`, so a failed mount fails
   closed. The exec uid is the image's own `ubuntu` user (`1000:1000`, home `/home/ubuntu`), its
   workspace is owned by it, and `/tmp` is `1777`. The init's command is the agent with
   `--require-cgroup --cgroup-root /sys/fs/cgroup/castellan --require-exec-uid --exec-uid 1000
   --exec-gid 1000`. The boot arguments gain `init=/init`, in `BOOT_ARGS` and in the golden
   `fixtures/config.json`. The owners are asserted from inside the guest, not assumed.
3. **A stop is asked for on a second port of the same vsock device and delivered to the agent as a real `SIGTERM`.**
   Firecracker gives a microVM one vsock device, so the stop is a second **port** on that device:
   the node connects to the same Unix socket on a different port number, and the launch config
   does not change for it. The agent binds the stop port beside the channel (same host-CID check)
   and exits at startup if it cannot bind it or start its thread; the thread keeps accepting until
   it reads one valid bounded `STOP` frame (a broken connection uses nothing up), writes `OK`, and
   calls `kill(getpid(), SIGTERM)`. The process-directed signal usually lands on the stop-port
   thread itself; the main thread observes it through its 20 ms stop poll in the exec loop, inside
   the 4 s watchdog, which is why it is a signal and not a flag that only the handler sets. The
   signal, not a flag: the 3 s write cap
   depends on it interrupting a blocked write with `EINTR`, and every ADR 0016 proof stays valid
   and literally inside the owner's "handle SIGTERM". `serve`, `drive`, `run_put` and `run_get`
   do not change. The node side is a free function that opens its own connection, not a method on
   `Client`, whose `exec` holds the client until the exec ends. A connection ending on the channel
   is **not** a stop: a node restart must not reboot a persistent guest, and lease expiry and the
   host-side kill handle a node that never comes back. The fence attestation allows exactly one
   accepted connection per isolate, so no attestation is captured while the stop connection is
   open. **The backstop is concept §9's escalation, not CtrlAltDel:** the stop is confirmed when
   the Firecracker process has exited; if it has not exited by the adapter's stop deadline, sized
   above the agent's 4 s, the init's 5 s sweep and an allowance for the `sync` (which has no bound),
   the node kills the process, and unsynced writes may be lost.
4. **Firecracker runs inside the chroot the crate computes, with the config bytes unchanged.** The
   job lays out the chroot the launch builder names, creates `/dev/kvm` in it, and runs
   `sudo chroot <root> /firecracker --no-api --config-file /config.json`. This proves the shipped
   musl binaries run and that a real vsock connection from CID 2 is accepted, the guest side of
   row L6. It does not run the jailer; row L2 gains nothing here.
5. **What one boot proves, each as a test that fails when its guard is removed:**
   - the machine boots and PID 1 is `castellan-init` (`/proc/1/comm` over an exec), and the agent
     binary is owned by `0:0`;
   - an exec runs as uid 1000 with no supplementary groups, in its own cgroup, under
     `NO_NEW_PRIVS`, on the pinned kernel (`uname -r` reports `6.1.188+`), and can write `/tmp` and the workspace;
   - a put then a get round-trips, and the file is owned by `1000:1000`;
   - one exec writes the marker **without an `fsync`**, prints `ready`, then sleeps: the agent
     serves one request at a time, so this is the long silent exec that is live when the stop
     comes (a `put` syncs its file and directory, so it would prove nothing); a `STOP` ends the
     exec with `EXEC_EXIT` signal 9 and `timed_out` false, its deadline set well above the test's
     bound so the deadline's own signal 9 cannot pass for the stop, the agent exits 0, the console
     shows `PID 1 exiting with code 0` and no `Kernel panic`, and Firecracker exits;
   - the marker is readable from the host afterwards: a copy of `root.raw` is taken after the
     process exits, its journal replayed with `e2fsck -fy`, and the file read with `debugfs`, no
     mount. That proves the bytes left the guest's page cache and reached the backing file; it
     does not prove they reached the host's disk (the drive's default cache mode offers no flush
     to the guest), so a host power loss is not covered;
   - `sshd` is absent from `PATH` and no `authorized_keys` exists (concept §8 row A0, nearly free
     here).
   The live-exec test keeps its output small: the channel's vsock buffers are not the socketpair's,
   and the README's last-frame bound is not claimed here.
6. **Four mutations, one boot each:** the agent as PID 1 (no init); the agent started without all
   three uid flags; the `sync` removed from the init (red by the marker's content, since an empty file can
   survive); the `STOP` handler answering without raising the signal (red because the exec ends
   at its deadline with `timed_out` true). Each must turn its named test red for the stated reason.
   There is no
   `--require-cgroup` mutation: with a working root the flag changes nothing, and the offline gate
   already proves the refusal.

## Why

- **A hosted boot now beats a production boot never.** It is the same kernel, the same launch
  config bytes, the same binaries and the same vsock path the production node will use, and it
  turns L8 and part of L1 and L6 from reading into receipts. What it does not prove stays in the
  live rows: the jailer under load, the netns decision, attestation from a running isolate, the
  production node's isolation.
- **A signal on its own port is the smallest carrier that is correct in every state.** It needs
  nothing from the guest kernel, no in-band read, no API socket in the jail (which would change the
  launch contract), and it keeps a connection ending what it should be for a persistent guest.
- **The shell wrapper keeps the init what ADR 0015 made it.** Three mounts, four links and an
  `exec`; the init never learns to mount, and a guest that boots a different image still fails
  closed at the init's own checks.

## Consequences

- Every PR covering the guest, image or microVM crate pays a boot job. Measured on the hosted
  runner on 2027-01-01 (run 53171333225): 6 min 18 s for the boot job, of which about 3 min is
  the image crate's dependency build for the assembly tool; the green boot test 19.7 s; the four
  mutation boots 12 s to 69 s each.
- The protocol gains a second port on the vsock device, the node a `stop` function, and concept §9 one sentence; the launch config is unchanged.
- The image's assembly needs `fakeroot` (preinstalled on `ubuntu-24.04`); `squashfs-tools` is
  installed by the job.
- The console line is best effort: the init's stderr is non-blocking and the reboot follows at
  once, so the line can in principle be lost; a flake there is this, not the stop.
- The D4 stop on the production host is unchanged: no VM is created on any homelab host.

## Not closed by this

- The production node: jailer cgroup limits under load, the netns decision, attestation captured
  from a running isolate (L2 to L7). Running the real jailer on the runner needs cgroup
  controllers and a netns there; it is a follow-up.
- What systemd used to provide for real workloads: `/dev/pts`, `/dev/shm`, an up `lo`.
- Durability of the guest's writes across a host power loss.
- A persistent guest's resume after a node restart (A7), which the stop port leaves alone.

## Proofs shown

Hosted run 53171333225 on PR #32's merged head `ebc155d`: the boot job green (`boot_proves_l8h`,
19.7 s); the four boot mutations red at their named assertions (PID 1, uid 1000, the marker gone
without the `sync`, `timed_out` true without the signal); the `debugfs` read-back of the un-fsynced
marker after `e2fsck -fy`; the owners and `/tmp` mode compared as exact stat records; the stop
bounded under 10 s; one dropped and one wrong stop-port connection before the real `STOP`. The
probe (run 53162665955) first booted the unmodified base image to a console line under systemd.

Still open after the merge: the adapter's stop deadline has no number yet (A1's adapter, not this
slice); `main` has no branch protection, so the boot job is not yet a required check; the
`changes` job writing `boot=false` and then failing in a later step can still skip the boot job
(its own job is red, so the PR is red).
