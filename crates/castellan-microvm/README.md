# castellan-microvm (slice A1, offline half)

Pure, host-free pieces of the Firecracker adapter: the launch config, the jailer invocation, the
NIC-less fence attestation and the adapter's admission limiter. **No** live boot, **no** `/proc`
read, **no** jailer exec, **no** `Adapter` impl — the `castellan-api` trait is corrected in A4a and
the thin glue lands after it.

Contract: [concept r0.6.6](../../docs/concept.md) §8 row A1, §9; [ADR 0007](../../docs/adr/0007-isolate-substrate.md).
Assignments: [BUILD-MAP](../../docs/plan/BUILD-MAP.md) A1 and open items O8/P7a.

## What each piece proves

| Piece | What it does | What proves it |
|---|---|---|
| `launch::config_json` | The exact `--config-file` JSON from a typed spec: kernel + rootfs with digests, vCPUs, memory, one vsock, **no** network interface. Paths are emitted chroot-relative. | `tests/launch.rs` golden against `fixtures/config.json`; one refusal test per rule (network interface, second vsock, writable extra drive, path outside the chroot, missing digest, mismatched digest, reserved CID, vCPU/memory bounds) |
| `jailer::invocation` | argv/env for `jailer`: unprivileged uid/gid, `--cgroup-version 2` with real `cpu.max`/`memory.max`, `--chroot-base-dir`, `--new-pid-ns`, no `--netns`, no `--daemonize`, an empty environment, and `--no-api --config-file <in-chroot path>` forwarded after `--`. | `tests/jailer.rs` golden against `fixtures/jailer.invocation.json`; refusal tests for root uid/gid, an existing chroot, an unbounded cgroup, a netns, `Seccomp::Disabled`, a missing PID namespace, a bad id and a config outside the chroot |
| `attest::decide` | The lease's fence result over captured evidence: `/proc/<pid>/fd` link targets, `ip -j link`, the vsock peer list, `/proc/<pid>/status`, `/proc/<pid>/cgroup`. `Fenced` only when every probe answered and none saw anything. | `tests/attestation.rs` with `fixtures/attest/`: one clean case and the required negative controls — a tap, a veth, a second vsock peer, a guest-local CID, a root uid, a missing seccomp line, a seccomp mode that is not 2, malformed `ip -j link`, a process in the root cgroup, and **absent evidence in every probe** (five faults, never `Fenced`) |
| `admit::Admission` | Per-isolate slot plus a hard global cap; saturation is **refused**, never queued. | `tests/admission.rs`: same-isolate refusal, global cap, and a burst of 8 callers against a cap of 2 in which exactly 2 are admitted and 6 refused |

Every guard is load-bearing: `red-guards.py` removes one at a time and shows the named test fail
(15 mutations, receipt in `receipts/red-guards.log`).

## What is *not* proven here

- **Nothing has run on Linux.** This crate has never been executed on a Linux host; the offline
  gate runs on the MacBook. A1's "one full Linux test run" is still open (BUILD-MAP O4).
- **No real jailer.** The argv is built and refused-on, never executed. The jailer is unmeasured
  in our spikes (concept §4.1, P2 RESULTS FC-L2), so "unprivileged uid + seccomp + cgroup + new
  PID ns" is still a *proposal* until A1's live half runs it.
- **No real Firecracker.** The config has never been fed to `firecracker --config-file`.
- **No host evidence.** The attestation inputs are fixtures; nothing has read a real
  `/proc/<pid>/fd`, `ip -j link`, vsock peer list or cgroup.
- **The `Adapter` trait is not implemented.** No lease, no fence verdict recorded on a resource:
  that is the thin glue, after A4a.

## Deliberate ceilings

- **`ip -j link`: any tap or veth in the host namespace refuses the fence**, not only the
  isolate's. A1 creates neither, and an unattributable link is not evidence of absence. Upgrade
  path: match by `ifname`/`master` against the isolate's known link set once the node owns a
  baseline (a host running Docker fails closed today).
- **Path containment is textual.** `..`, sibling isolates and non-prefixed paths are refused, but
  a symlink planted inside the chroot by the operator is not followed by this check — the jailer
  creates the root, so building anything else in it is a bug in the caller.
- **One cgroup per isolate, numeric only.** `cpu.max` may be `quota period`; both halves must be
  digits. Memory, pids or io keys beyond these are passed through and must be numeric.
- **Admission is a counter, not a queue.** A refused caller retries or fails on its own deadline;
  nothing waits behind a full adapter.

## Running the gate

Everything heavier than editing runs on the MacBook under the shared verification lock:

```bash
rsync -a --delete --exclude target --exclude receipts \
    crates/castellan-microvm/ macbook:castellan-work/microvm/
ssh macbook 'bash -s -- gate' < crates/castellan-microvm/gate.sh \
    > crates/castellan-microvm/receipts/gate.log 2>&1
ssh macbook 'bash -s -- red'  < crates/castellan-microvm/gate.sh \
    > crates/castellan-microvm/receipts/red-guards.log 2>&1
```

`gate` = `fmt --check`, `clippy -D warnings`, the tests, and a musl cross build; `red` = the
mutation receipt. Both print the sha256 of every input at the top, so a receipt is bound to a
tree.
