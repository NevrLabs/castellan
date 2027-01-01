# castellan-microvm (slice A1, offline half)

Pure, host-free pieces of the Firecracker adapter: the launch config, the jailer invocation, the
NIC-less fence attestation and the adapter's admission limiter. This crate has **no** live boot
path of its own, **no** `/proc` read, **no** jailer exec, **no** `Adapter` impl — the
`castellan-api` trait is corrected in A4a and the thin glue lands after it. The hosted boot gate
runs this crate's `LaunchSpec`/`config_json` bytes under Firecracker (L8h, ADR 0017); see
"Hosted boot" below.

Contract: [concept r0.6.6](../../docs/concept.md) §8 row A1, §9; [ADR 0007](../../docs/adr/0007-isolate-substrate.md);
[ADR 0009](../../docs/adr/0009-isolate-network-namespace.md) for the network namespace.
Assignments: [BUILD-MAP](../../docs/plan/BUILD-MAP.md) A1 and the A1 live-half items L1-L7.

## What each piece proves

| Piece | What it does | What proves it |
|---|---|---|
| `launch::config_json` | The exact `--config-file` JSON from a typed spec: kernel + rootfs with digests, vCPUs, memory, one vsock, **no** network interface, **one** drive. Paths are emitted chroot-relative, and the vsock socket must be the isolate's own (`/vsock-<id>.sock`, from `vsock_uds`), because that name is how the attestation attributes an accepted socket. | `tests/launch.rs` golden against `fixtures/config.json`; one refusal test per rule (network interface, second vsock, a path outside the chroot, a `..`, a sibling isolate, a non-UTF-8 component, missing or mismatched digest, reserved or `VMADDR_CID_ANY` CID, vCPU and memory bounds, an id that is not a path component, a UDS name that is not the isolate's), plus a test that two isolates' names differ |
| `jailer::invocation` | argv/env for `jailer`: uid and gid from the isolate range, `--cgroup-version 2` with an allowlisted, bounded cgroup set, `--parent-cgroup castellan` (so the cgroup is `/castellan/<id>`), `--chroot-base-dir`, `--new-pid-ns`, `--netns` (required), no `--daemonize`, an empty environment, and `--no-api --config-file <in-chroot path>` forwarded after `--`. The config argument is derived from the same `LaunchSpec` the launch crate wrote, and the cgroup bounds from that same spec's vCPU and memory numbers. | `tests/jailer.rs`: a hand-written golden `fixtures/jailer.invocation.json`, plus one refusal per rule (root/system/host/out-of-range id in both uid and gid, missing netns, relative path, missing/unknown/duplicate cgroup key, a value carrying `=`, a key that is a path, non-zero swap, a non-digit value, `memory.max` below the machine / above the ceiling, `cpu.max` quota above the vCPUs / period out of range, `pids.max` out of range, a chroot file that is missing/duplicated/extra/not a regular file/hard-linked/on another filesystem/group-writable/setuid/not owned by the isolate uid/in another group, a parent that is not a directory/is writable/owned by the isolate, a plan checked against another isolate's ids, `--no-api` absent or duplicated, `--no-seccomp`/`--seccomp-filter`/`--api-sock`/`--daemonize`, a host config path, a bad jail id, `Seccomp::Disabled`), and a direct test that every `--cgroup` argument splits into exactly two parts |
| `attest::decide` | The lease's fence result over seven captured probes, each bound to the isolate and complete: `fd` (`stat -L` mode and device number per descriptor), `links` (`ip -d -j link` in the isolate netns), `unix` (two `/proc/net/unix` tables: `isolate` and `host`), `peers` (the node's full-dump `unix_diag_req` and its raw reply, hex), `status` (every thread's `/proc/<pid>/task/<tid>/status`), `cgroup`, `netns`. `Fenced` only when every probe is bound, whole and clean, and the one accepted socket's peer is **the node's own socket inode**. | `tests/attestation.rs` against `fixtures/attest/`: one clean capture and a negative control for every rule that has a fixture here ("Not covered" lists those without one), including a tap **named** `fc0`, a link named `lo` that is not the loopback, a loopback at the wrong `ifindex`, every kind (tap, veth, macvtap, macvlan, ipvlan, bridge, vxlan, geneve, wireguard, tun, unknown), an entry with no `linkinfo`, a bridge port with only a slave kind, a malformed and a non-array and an empty link list, an entry with no `ifname`, a tun device and a **deleted** tun node, vhost-net, vhost-vsock, `/dev/tap7`, a directory descriptor and an unknown anonymous inode (the fail-closed arm), a vCPU descriptor with no id / above the machine / repeated, a non-AF_UNIX socket, an extra UDS, a socket in the isolate's table the process does not hold, a second listener, a held socket that is not the listener, a host-side socket on the vsock name the process does not hold, a missing vsock listener, **a missing connection**, **a second process connected to the listener**, **a lone stranger as the only peer**, **a second isolate's connection (which must not refuse this one)**, a dangling peer, a peer on the listener, a peer pairing two held descriptors, a peer that is its own peer, a dump that does not finish, a message of the wrong family, a message that runs past the capture, text instead of a dump, a unix name with a control byte / too long / a repeated inode, root/effective-root/gid-0 ids, a retained capability, `NoNewPrivs: 0`, one vCPU thread with `Seccomp: 0`, one-thread evidence, a repeated thread block, a `Threads:` count that disagrees with the blocks, a duplicate `Uid:`, a supplementary group, a main thread not named `firecracker`, a cgroup line that is garbage or cgroup-v1 or a session scope, a shared, a foreign and a host-recorded network namespace, evidence that is stale, future, pre-configuration, another pid's, another isolate's, a recycled pid's or another probe's, a section **truncated at a line boundary**, a section with no trailer, a trailer that names another probe — plus **all seven probes absent** (seven faults, never `Fenced`) |
| `admit::Admission` | Per-isolate slot plus a hard global cap; saturation is **refused**, never queued. | `tests/admission.rs`: same-isolate refusal, the global cap, a cap of zero, and a burst of 8 callers against a cap of 2 in which exactly 2 are admitted and 6 refused |

`red-guards.py` is the complete mutation list for this crate, and it refuses to run when a mutation
names a test that does not exist or its target string is not unique. At this revision there are
**166 tests** across the four test binaries and **154 mutations**, counted in `receipts/gate.log`
and `receipts/red-guards.log`. **137** mutations turn the case `Fenced` (or make the refused call
succeed), which is the proof that the guard is load bearing. The other **17** are **labelled
backups** (`backup:` prefix): removing the guard leaves the case refused by a named backstop, so the
named test fails on the fault rather than on the verdict. They are listed here so nobody counts them
as independent proofs:

| Labelled-backup mutation | What still refuses the case |
|---|---|
| a cgroup value carrying `=` | the key allowlist (`io.max` is `unknown cgroup`) or the value parser (`cpu.max` with `=` is `unbounded cgroup`) |
| a cgroup key that is a path | the key allowlist (`memory/max` is `unknown cgroup`) |
| an entry with no kind (`links`) | the single-loopback rule: any second link is `HostLink` even without a kind |
| a link list that does not parse | an empty array is `Missing("the host link list")` |
| a tun device, by device number | the character-device allowlist (`UnknownFd`, `10:200` is not on it) |
| a deleted device node | the same allowlist (`10:238`/`10:200`, or `TunFd` for a deleted tun) |
| exactly one accepted connection | node identity: the second connector's peer is not the node's inode (`ExtraPeer`) |
| the expected ids themselves (range, zero) | the per-thread `Uid:`/`Gid:` comparison (`WrongId`) |
| `max_age` is a bounded window | `bind` refuses every probe as older than the bound (`Unbound`) |
| `configured_at` is not after `now` | `bind` refuses every probe as predating the marker (`Unbound`) |
| a `sock_diag` message fits in the capture | the dump is then unfinished and the peer list empty (`Malformed`/`Missing`) |
| a `sock_diag` attribute fits in its message | the same unfinished-dump and missing-peer faults |
| a socket is not its own peer | the two-held-ends rule (`ExtraPeer`) |
| a peer list with no pairs | the accepted-socket peer check (`Missing("the peer of a vsock connection")`) |
| the process identity in `Expected` is not empty | the header binding refuses every probe as another pid's capture |
| the node's socket identity in `Expected` is not empty | the node-identity check (`ExtraPeer`) |
| the machine has at least one vCPU | the vCPU descriptor range check (`UnknownFd`, "vCPU 0 of 0") |

**The rule for demoted reds (N20).** When a new guard would refuse a case before an older one, the
fixture is rebuilt so the **old** guard decides alone — the jailer identity tests build their plan
for the same bad ids, the identity-of-expected test uses a status that matches every field it is
given, and the path-collision test gives the colliding pair one measured digest (and puts the rootfs
on the socket path), so the name check and the digest check both pass and only the collision
refuses. Where the demotion is structural — a second accepted connection is refused by node
identity whatever the accepted-count loop does — the older mutation is labelled `backup:` with the
demoting guard named above, rather than claiming an independent proof.

Tests outside that table are positive, golden or structural (the two goldens, the clean capture, the
config-shape, forwarded-path, isolate-root and launch-config checks), or share a parser whose rule is
mutated above. `red-guards.py` refuses to run if a mutation names a test that does not exist, so a
renamed test cannot pass a red receipt by running zero cases. The golden files are **not** generated
by the code under test: `fixtures/config.json` and `fixtures/jailer.invocation.json` are hand-written
from the Firecracker v1.18 contract — every argument was checked against the v1.18 parsers in
`src/jailer/src/env.rs` and `src/jailer/src/cgroup.rs`, not against the docs. The
`fixtures/attest/*/peers` bytes are hand-encoded from the kernel's
`nlmsghdr`/`unix_diag_msg`/`attr` layouts; the README's "Fixtures are synthetic" section states the
layout, so a reviewer can decode them without this crate.

## Not covered

These refuse a hostile or truncated capture, but have **no fixture and no mutation**, so the tables
above do not claim a negative control for them. None of them can turn a bad capture `Fenced`:

- `unix` parsing (`unix_scan`): a table name that is neither `isolate` nor `host`, a table count
  other than one of each, and a row before any table line.
- `peers` parsing (`peer_scan`, `socket_pair`): a message after `NLMSG_DONE`, an `NLMSG_ERROR`
  reply, an unknown message type, and a `UNIX_DIAG_PEER` attribute whose length is not 8. The
  `NLM_F_MULTI` check also refuses an `NLMSG_ERROR` reply (it carries no `MULTI`) before the error
  arm can name it; both refuse.
- `MSG_TRUNC`: a datagram truncated at a kernel boundary loses whole messages before this crate sees
  them. It fails closed by the model, not by a test — a lost message can only remove the pair that
  `Missing("the peer of a vsock connection")` requires — and refusing a truncated dump is the
  capture side's job (L3).
- Non-UTF-8 socket names cannot be carried in `&str` evidence at all; the node must refuse that
  capture (L3).
- Carried but not mutated: the `cgroup-garbage`/`cgroup-v1`, `netns-garbage`, `no-header` and
  `slave-only` fixtures, and the redundant two-held-ends guard.

## Evidence format and the completeness trailer

Every probe is a header, a body, and a trailer:

```text
# evidence isolate=iso-1 pid=4242 start=123456 netns=4026532200 at=1765300100 probe=fd
5 20600 1:3 /dev/null
7 20600 10:232 /dev/kvm
# end probe=fd lines=2 bytes=45
```

A section that is cut at a line boundary no longer agrees with its own `lines=`/`bytes=`, so a
capture that lost its last descriptors is `Malformed`, not a shorter clean list. The node must
**refuse** an oversized capture, never truncate one, and writes the trailer from the bytes it
assembled. This catches truncation between capture and decision; it cannot catch a node that
truncates and then counts the truncated body, which is a capture-discipline item for L3. The
trailer's own `probe=` must name the section's probe, so a trailer cannot be borrowed.

An **empty body** is written `header\n\ntrailer` — the blank line is required, because
`header\ntrailer` is `Malformed` (the trailer would be read as the body's only line). No probe's
body is legitimately empty: a `peers` body always names its request, and a dump with no messages is
`Malformed` (unfinished) and `Missing` (the vsock peers).

Times (`at`, `now`, `configured_at`) are `CLOCK_BOOTTIME` seconds, the same clock as
`start_ticks`'s base, so a wall-clock step cannot move evidence into or out of the window.
`max_age` is capped at 300 s and `configured_at` may not be after `now`; an expectation that would
silently disable a binding is refused. A capture has no nonce, so it is reusable inside `max_age`:
that is sound only because the capturer is the node, and the verdict is point-in-time — the node
re-attests on every lease check. A status capture must carry one block per thread id, no repeats,
the pid itself, and a `Threads:` count equal to the number of blocks.

## The vsock model (M3), and what a host can really observe

The old model was unfeedable: `SO_PEERCRED` on an accepting socket returns the *connector's*
credentials, so the node could never appear as a peer; a second process connected to the listener
was invisible; and Firecracker never listens on `<uds>_<port>` (for guest-initiated connections it
*connects* there). The model is now built from what a host can enumerate:

| Observation | Where it comes from | What the decider does with it |
|---|---|---|
| the socket inodes the process holds | `/proc/<pid>/fd` (`stat -L` + `readlink`) | the authority for "held" |
| sockets in the isolate's namespace | `/proc/<pid>/net/unix` | every entry must be held by the process: an accepted guest-initiated connect, or a process that joined the namespace, is refused |
| sockets in the host's namespace | `/proc/net/unix` | holds the sockets Firecracker **accepted** (created in the connector's namespace), plus the node's client sockets |
| which sockets are connected to which | the raw `NETLINK_SOCK_DIAG` dump, hex-encoded, with the `unix_diag_req` that asked for it | each accepted socket must have exactly one peer; that peer must be the node's own socket inode (an `Expected` field, from `fstat` on the node's connected fd), must be in the host's table and must not be held by the process |
| the control channel | concept §9: one channel, no guest-initiated control | exactly one listener on **this isolate's** UDS name, exactly one accepted connection; a second accepted socket is `ExtraPeer` |
| the UDS name | `launch::vsock_uds(id)` = `/vsock-<id>.sock` | one name per isolate, so a node running two isolates can attribute each accepted socket to its own |

**Why the peer is not `SO_PEERCRED`, and why the path is not the identity.** An accepted socket
carries the listener's own name, so with a shared name (`/vsock.sock`) every isolate's accepted
socket looks the same and each capture would see the other's connection as an unheld socket — that
is why the name is derived from the id (N11). And a name is not an identity either: the check that
matters is that the *one* accepted socket's peer inode is the inode of the socket the **node** holds.
A stranger that is the only connector — because it connected first, or the node's connect failed, or
the node dropped its half — is refused by that comparison, not by anything it is called (N10).

**Peers come from the wire, not from `ss`.** `ss -xp` prints socket names, and `/proc/net/unix`
prints them raw, so a name containing a newline can inject a row into text; that is why the `peers`
probe is the node's `NETLINK_SOCK_DIAG` bytes, hex-encoded, decoded here (`nlmsghdr` →
`unix_diag_msg` → `UNIX_DIAG_PEER`). The probe also carries the `unix_diag_req` that asked for the
dump, because a reply is only evidence if it answers a **full** dump: the request must be
`SOCK_DIAG_BY_FAMILY` with `NLM_F_DUMP`, `udiag_states == ~0`, `UDIAG_SHOW_PEER`, no inode filter
and no cookie, every part must carry the request's `nlmsg_seq` and `NLM_F_MULTI`, and `NLMSG_DONE`
must carry errno 0. A narrowed dump can omit an extra pair, and a failed dump is short (N22).

The `unix` parser bounds the name at `sun_path`, refuses in-line control bytes, requires the exact
column shape and refuses a repeated inode. Rows are split with `split('\n')`, not `lines()`, so a
trailing `\r` is not silently stripped before the control-byte check: a name that is
`/vsock-<id>.sock\r` is `Malformed`, not the isolate's name (N21). A name carrying `\n` cannot stay
one row: it splits, and the fragment must have the seven-column shape, so it is `Malformed` too
unless it is blank or a `Num` header line, which the reader skips.
Injection into the tables can only *append* rows (the name is the last column), and an appended row
is malformed, a repeat, or an unheld socket — all refused. The capture discipline the decider
cannot check is L3's: one **host-netns** dump (the isolate's own netns is covered by its `unix`
table, which refuses an unheld socket there), the netns inode read from `/proc/self/ns/net` after
`setns`, and `start` re-read after the probes.

Modelling assumptions, and their status:

1. Firecracker opens the listener on the configured UDS and accepts the node's connection. — **L3 live.**
2. A process's accepted sockets appear in the connector's namespace table, not the listener's. — kernel behaviour (`unix_stream_connect`); **L3 live** confirms the capture.
3. `sock_diag` reports a peer inode for each connected AF_UNIX pair, for both ends. — kernel behaviour (`unix_diag.c`); the decoder reduces the two reports to one canonical pair. **L3 live.**
4. The node holds exactly one connected socket per isolate, and its inode is the one in `Expected`. — a design rule (concept §9), **L3 live** confirms it holds in the adapter.
5. Nothing else can create a socket inside the isolate's namespace. — false in general (a process with `CAP_SYS_ADMIN` can `setns`), and that is why the check refuses any socket there that the process does not hold.
6. The node's own client socket is unbound, so it has no path in the host's table. — kernel behaviour (`unix_create1` inserts unbound sockets; `connect` does not name the client). **L3 live** confirms it.

**None of these is verified offline.** No `/proc`, no `sock_diag`, no Firecracker has produced the
fixture bytes; L3 replaces `ok/` with a capture and keeps the command beside it.

## Launch order (the only one a config-file boot allows)

With `--no-api --config-file` the config, the kernel and the root filesystem must exist **inside**
`<base>/<exec-file name>/<id>/root` before the jailer execs Firecracker, so the chroot necessarily
exists when the jailer runs. The v1.18 jailer does not refuse an existing chroot ("Nothing is done if
the path already exists"), so "the chroot must not exist" cannot be the guard. The node:

1. `mkdir <base>/<exec>/<id>` — `EEXIST` is the refusal. This is race-free and is the real guard.
2. `mkdir root`, mode 0700, owned by the isolate uid (the jailer `chown`s it).
3. Populate `root/` with `vmlinux`, `root.raw` and (last) `config.json`, each `O_EXCL`/`O_NOFOLLOW`,
   owned by the isolate uid; measure the digests **in place** (these become `Observed`).
4. `fstat` each descriptor and hand the observations to `ChrootPlan::new`, which **runs every check**
   and is the only constructor: the parent is a directory, owned by the node or root, not group- or
   world-writable; every entry is a regular file on the parent's own `st_dev`, with one `st_nlink`, a
   `st_mode` with no setuid/setgid/sticky and no group- or world-write bit, owned by the isolate uid
   and gid; and the names are exactly `vmlinux`, `root.raw` and `config.json`, once each. A writable
   rootfs hard-linked to a shared image (`nlink > 1`) is refused. `ChrootPlan` has no public fields
   and one validating constructor, so every value it holds passed every check once. What it cannot
   prove is provenance: the values are the caller's statement of what `fstat` returned, and that
   they came from the node's own `O_NOFOLLOW|O_EXCL` descriptors is **L2's discipline** (N24).
5. Run the jailer with `--netns <path>` of the pre-created empty namespace (ADR 0009).

## Cgroups, and the `io.max` correction (N2)

The v1.18 jailer splits each `--cgroup` argument on `=` and refuses anything that is not exactly two
parts (`JailerError::CgroupFormat`), so `io.max=8:0 rbps=…` could never be exec'd. The allowlist is
now the four per-controller limits (`cpu.max`, `memory.max`, `memory.swap.max`, `pids.max`), a value
carrying `=` is refused before the argv is built, and `check_cgroup_args` re-parses the built argv the
way the jailer does. `--parent-cgroup castellan` makes the cgroup `/castellan/<id>`, which is what the
attestation is told to expect (`jailer::cgroup_path`, one source). Per-isolate IO bounding is
**not expressible** through `--cgroup`; if it is wanted it needs a mechanism of its own (for example
a node-preset parent cgroup), which is an A8/L7 item and not implemented here.

## Deliberate ceilings

- **The netns is only as empty as its creator made it.** The builder requires a netns path and the
  attestation requires the process to be in a namespace that is not the host's and holds exactly
  `lo` at `ifindex` 1. A fresh namespace can still hold fallback tunnel devices from loaded kernel
  modules unless `net.core.fb_tunnels_only_for_init_net` is set; that sysctl is a separate owner
  decision named in ADR 0009, and until it is made such a node fails closed. Creating the namespace
  is host-level (A1 live item L5).
- **Path containment is textual.** `..`, sibling isolates and non-UTF-8 components are refused, but
  this crate cannot follow a symlink; `ChrootPlan` records what the node saw with `fstat` and is only
  constructible by a call that ran every check over those observations, and a symlink or any other
  non-regular entry there is a refusal. What it cannot prove is that the observations came from the
  node's own descriptors: that is L2's `fstat`-on-`O_NOFOLLOW|O_EXCL` discipline, not this type's
  (N24). What that check does **not** cover is a bind mount from the *same* filesystem: it is a
  regular file with the parent's `st_dev`, so it passes. The defence for that is the node `fstat`ing
  the very descriptors it created with `O_NOFOLLOW|O_EXCL`, which no bind mount can redirect, and
  that discipline is L2's (BUILD-MAP). Canonical, non-symlink `exec_file` and `chroot_base` are the
  node's job (L2), not this crate's.
- **The cgroup set is an allowlist** of four required keys. Every other key (including `io.max`,
  `cgroup.procs`) is refused. Every value is bounded; `memory.swap.max` must be `0`. The 32 MiB of
  memory overhead over `mem_size_mib` is an **assumption**, not a measurement; L2 measures it.
- **The jailer's own binary and `exec_file` are not digest-checked here.** The builder requires both
  absolute and `..`-free; pinning their digests (and using the musl release build of Firecracker
  v1.18) is the node's job. Named as L2.
- **Isolate uids are checked, not allocated.** The builder refuses 0, system ids, the node's own ids
  and ids outside 1,000,000..=2,000,000. Allocating a **unique** one per live isolate, disjoint from
  every `/etc/subuid`/`/etc/subgid` range, belongs beside `Admission` and is an A8 item.
- **`configured_at` is an input, not derived.** `start_ticks` is field 22 of `/proc/<pid>/stat`, in
  ticks since boot; converting it to `CLOCK_BOOTTIME` seconds needs the host's `HZ`, which a
  host-free crate cannot know. So the node writes both `configured_at` and `start_ticks` from the
  same clock (L3), and the decider proves what it can: `configured_at <= now`, `configured_at != 0`,
  and no capture older than `configured_at`.
- **Admission is a counter, not a queue**, and it has no per-tenant share. A refused caller retries
  or fails on its own deadline; the per-tenant share and the hung-call bound are A4a/A8 items (m6).
  `Permit<'a>` borrows the `Admission` it came from, so the A4a glue must hold the `Admission` in an
  `Arc` and keep the permit inside the call rather than moving it into `spawn_blocking`.
- **One connection per isolate, and it is the node's.** A second connector is refused rather than
  pooled, and the one accepted socket's peer must be the node's own inode, so a stranger that
  connected first is refused too. Widening that is an A4a/A8 decision.
- **A hostile socket name is refused, but it costs availability.** Any unprivileged host user can
  bind a socket whose name injects a row into `/proc/net/unix` (or repeats an inode), and every such
  row is refused — but the refusal is the fence failing for that isolate, not a false pass. The
  decider bounds the name, refuses control bytes and requires the exact column shape; the DoS
  ceiling is the text table itself (N21). Building both tables from `sock_diag` (`UDIAG_SHOW_NAME`
  carries the name as a length-prefixed attribute) removes it, and is an L3 option.
- **The isolate id is bounded to 32 characters.** The id appears twice in the host's vsock path
  (`.../<id>/root/vsock-<id>.sock`), so the id is bounded at create/admission time (`MAX_ID_LEN`) and
  the real path is checked against `sun_path`'s 108 bytes before the config is written; a longer
  base gets `vsock socket path too long` rather than an isolate whose connect can never succeed
  (N23).

## Fixtures are synthetic

`fixtures/attest/*` is hand-written text, not a captured host. `ip -d -j link` output is the array
`iproute2` prints, `/proc/net/unix` has the real column layout in both tables, and the fd table
carries what a jailed Firecracker actually holds: `/dev/kvm`, the vsock descriptors and the anonymous
inodes (`anon_inode:kvm-vm`, `kvm-vcpu:<id>`, `[eventfd]`, `[eventpoll]`, `[timerfd]`). The cgroup
path is the one `--parent-cgroup castellan` produces, and every UDS name is the isolate's own
(`/vsock-iso-1.sock`).

The `peers` bodies are the raw bytes of the node's reply, hex, one netlink datagram per line, with
the socket and its peer inodes as decimal-valued `u32`s inside the wire struct. The first body line
is `request <hex>`: the `unix_diag_req` the node sent, so a capture names the question it answers.

| Offset | Field |
|---|---|
| 0 | `nlmsg_len` (`u32`, little-endian), 16 + payload |
| 4 | `nlmsg_type` (`u16`): 20 = `SOCK_DIAG_BY_FAMILY`, 3 = `NLMSG_DONE` |
| 6 | `nlmsg_flags` (`u16`): every dump part carries `NLM_F_MULTI` (2) |
| 8, 12 | `nlmsg_seq`, `nlmsg_pid` — the seq must equal the request's |
| 16 | `unix_diag_msg`: `udiag_family` = 1 (`AF_UNIX`), `udiag_type`, `udiag_state`, pad |
| 20 | `udiag_ino` (`u32`) |
| 24 | `udiag_cookie[2]` |
| 32 | attributes: `u16 len`, `u16 type`, payload; `UNIX_DIAG_PEER` (type 2) carries the peer inode |

The request is the same header with type 20 and `NLM_F_REQUEST|NLM_F_DUMP`, then the 24-byte
`unix_diag_req`: family 1, all states (`0xffffffff`), inode filter 0, `UDIAG_SHOW_PEER` (4), both
cookies 0. `NLMSG_DONE` is 20 bytes: the 16-byte header plus a zero errno.

So `280000001400020001000000000000000101010041e20100ffffffffffffffff0800020042e20100` is
`len 0x28, type 20, … family 1, ino 0x1e241 = 123457, peer 0x1e242 = 123458`. No live isolate has
produced these bytes; the first real capture replaces `ok/` and keeps its capture command beside it
(A1 live item L3). How a host reader sees `/proc/<pid>/fd` for a pivot-rooted jail is likewise
unestablished: the `fd` probe assumes the in-chroot path, as the config does.

One capture is deliberately *not* hypothetical in its shape: `fixtures/attest/two-isolates/` holds
isolate A's evidence with isolate B's **accepted socket, its node-side socket and their pair**
alongside it — B's listener is correctly absent, because it lives in B's own network namespace — and
it must still be `Fenced`. That is the regression N11 names, and it fails the moment the UDS name is
shared again or a foreign pair is treated as this isolate's.

## Hosted boot (L8h, ADR 0017)

Run [53168157276](https://github.com/NevrLabs/castellan/actions/runs/53168157276) fed the config
this crate generates to `firecracker --config-file` inside the chroot `launch::LaunchSpec` names,
on GitHub-hosted `ubuntu-24.04` with KVM. The derived image booted with `init=/init` (pinned kernel
`6.1.188+`), `castellan-init` was PID 1, execs ran as uid 1000 in their own cgroup, a real vsock
connection from CID 2 was accepted, and a `STOP` on the stop port (a second port on the same vsock
device; the launch config is unchanged for it) ended a live exec with signal 9 and a synced reboot.
The console and Firecracker log of the green boot and of the four `[boot]` mutations are in the
run's `boot-<sha>` artifact.

What it does not prove: the jailer (L2), durability across a host power loss (the drive's default
cache mode offers no guest flush), the production node and adapter stop deadline/escalation, and
attestation or stalled-peer behaviour on the stop port.

## What is *not* proven here

- **Nothing has run on Linux.** A1's "one full Linux test run" is still open (BUILD-MAP L1); the
  gate host is macOS, so every `cfg(target_os = "linux")` test — including the guest crate's
  `MSG_DONTWAIT` deadline test and its mutation — has never executed.
- **No real jailer.** The argv is built, checked against the v1.18 parser and refused-on, never
  executed (L2).
- **No real Firecracker in this crate's own gate.** The hosted boot gate feeds the generated config
  to `firecracker --config-file` (L8h, ADR 0017; see "Hosted boot" below); the jailer and the
  production node remain open.
- **No host evidence.** Nothing has read a real `/proc/<pid>/fd`, `ip -d -j link`, unix-socket
  table, `sock_diag` pair or cgroup (L3, L4, L6).
- **The `Adapter` trait is not implemented.** No lease, no fence verdict recorded on a resource.

## Running the gate

Everything heavier than editing runs on the builder under the shared verification lock:

```bash
rsync -a --delete --exclude target --exclude receipts \
    crates/castellan-guest/ macbook:castellan-work/castellan-guest/
rsync -a --delete --exclude target --exclude receipts \
    crates/castellan-microvm/ macbook:castellan-work/microvm/
ssh macbook 'bash -s -- gate' < crates/castellan-microvm/gate.sh \
    > crates/castellan-microvm/receipts/gate.log 2>&1
ssh macbook 'bash -s -- red'  < crates/castellan-microvm/gate.sh \
    > crates/castellan-microvm/receipts/red-guards.log 2>&1
```

`gate` = `fmt --check`, `clippy -D warnings`, the tests, and a musl cross build; `red` = the
mutation receipt. Both print the sha256 of every input at the top, so a receipt is bound to a tree —
including the `../castellan-guest` sources this crate compiles.
