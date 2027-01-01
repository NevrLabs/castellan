# castellan-guest — slice A0, offline half

The guest agent that will run inside every Castellan isolate, and the node-side client that talks
to it over one byte stream (AF_VSOCK on Linux; any `Read + Write` in tests). Contract:
[`docs/concept.md`](../../docs/concept.md) §3 (object model), §4.2 (backend), §6 (adapters), §7.1
(bounded exec), §8 row A0, §9 (hostile guest). Port inventory row S4 — bounded child I/O only.

The protocol tests run in one process, over a socketpair, on the hosted Linux gate. The derived
image is booted under Firecracker by the hosted boot gate (L8h, ADR 0017) — see "Hosted boot"
below.

## Layout

| File | What it is |
|---|---|
| `src/proto.rs` | Frame codec and message types. Every length checked before it is used. |
| `src/exec.rs` | Bounded child I/O: one process group, one deadline, capped streams, kill then reap. |
| `src/file_child.rs` | Put/get transfer child: execs `castellan-agent --transfer put\|get`, drop in `pre_exec` (Linux). |
| `src/server.rs` | Guest side: one request at a time, strict ids, refusals instead of guesses. |
| `src/client.rs` | Node side: its own bounds, never the guest's. |
| `src/vsock.rs` | `AF_VSOCK` listener. Linux only; executed by the hosted boot gate (a real connection from CID 2). |
| `src/init.rs` | The minimal PID 1: subreaper, reaper, signal forwarder, final sweep (ADR 0015). |
| `src/stop.rs` | The agent's orderly stop: `SIGTERM`/`SIGINT` handlers, self-pipe, watchdog (ADR 0016). |
| `src/bin/castellan-agent.rs` | The binary the image ships. |
| `src/bin/castellan-init.rs` | The init the image runs as PID 1, with `castellan-agent` as its child. |

## Wire format

```text
frame = len:u32 (= 9 + payload.len(), big-endian) | id:u64 | kind:u8 | payload
```

| kind | direction | meaning |
|---|---|---|
| `0x01` EXEC | node → guest | argv, env, cwd, deadline, stdout/stderr caps |
| `0x02` PUT_BEGIN / `0x03` PUT_DATA / `0x04` PUT_END | node → guest | one file, streamed |
| `0x05` GET | node → guest | one file back |
| `0x06` RESET_IDENTITY | node → guest | identity-reset hook |
| `0x07` QUIESCE | node → guest | `1` freeze, `2` thaw |
| `0x08` STOP | node → guest | stop request on the stop port (empty payload) |
| `0x81` EXEC_CHUNK / `0x82` EXEC_EXIT | guest → node | streamed output, then the outcome |
| `0x83` FILE_CHUNK / `0x84` OK / `0x85` ERROR | guest → node | file data, acknowledgement, refusal |

Rules that are enforced, not documented:

- `MAX_FRAME` is 1 MiB and is checked against the 4-byte header **before** the body is allocated.
  A peer claiming 4 GiB is refused with `OVERSIZE`; `tests/hostile_guest.rs` proves this with a
  counting global allocator in both directions.
- A frame shorter than its own header, a frame cut off by EOF, an unknown kind, a non-strict
  payload (trailing bytes, a boolean that is not 0/1, a length running past the body) is refused.
  Nothing in the decoder indexes, unwraps or divides by a peer-supplied value.
- Request ids must strictly increase. 0 is reserved for a fault that cannot be attributed. A
  repeat is `DUPLICATE`; nothing is executed twice.
- A refusal is an `ERROR` frame with a code and a bounded message. A frame that cannot be parsed
  cannot be resynchronised either, so the connection closes after the refusal.

## Bounds

| Bound | Value | Where |
|---|---|---|
| Frame body | 1 MiB | both directions |
| stdout / stderr cap | `min(request, node max_output)` | guest honours its request; **node enforces its own** before the streaming callback |
| exec deadline | request value, clamped to 1 h, plus a fixed grace | guest: process group killed at the deadline; node: reads stop at the deadline |
| per-operation budget | exec: `deadline + grace`; get/put/hooks: fixed | node: one absolute deadline; every read and write polls for at most the time left and then makes exactly one `MSG_DONTWAIT` call, so a peer that trickles a byte just inside each call cannot stretch the operation; the client also sets `O_NONBLOCK` while it works, so the bound does not rest on flags the caller happens to have left alone |
| output frames per operation | 65536 | node: an empty or tiny chunk cannot spin the loop for ever |
| put size | declared length ≤ 16 GiB, enforced byte for byte; node also clamps to `Limits.max_file` | guest and node |
| get size | `min(caller's max, node max_file)` | node: `Limits.max_file` is a real bound |
| error message | 200 characters | guest |

Overflow is **reported, not hidden**: `ExecExit.stdout_truncated` is set and `stdout_total` still
counts every byte the child produced, because the reader keeps draining after the cap (a capped
reader that stops reading kills a child with a full pipe). A node-side overflow is an error
instead — the node does not accept a guest's word about its own output. The node checks the
guest's totals and flags against the bytes that actually arrived (`total >= kept`,
`truncated == (total > kept)`, never both `code` and `signal`).

Every node operation is bounded in wall-clock time by one absolute deadline. A socket timeout bounds
one syscall at best — a peer that drains one byte at a time can keep a single write alive past its
timeout — so the client polls for at most the time left before every read and every write, then
makes one `recv`/`send` with `MSG_DONTWAIT`. A peer that trickles a byte just inside each call
therefore gains nothing. The client **sets** `O_NONBLOCK` on the transport's open file description
while it works, because it does not own that description and must not depend on the caller: a
caller (or a `try_clone` of the same socket) that clears the flag would otherwise restore blocking
I/O behind the client's back, so [`into_inner`] hands the socket back with the flags it arrived
with and every call also carries `MSG_DONTWAIT`. When the deadline expires the client
returns `Timeout` and refuses all later calls. The first fault that is not a peer refusal
**poisons** the client: framing cannot be resynchronised, so the connection is dropped rather than
reused — and its half is shut down, because the agent serves one connection at a time and would
otherwise stay blocked mid-put with its temp file open.

## Escapes and hangs

- Both child pipes are read with `poll` on the calling thread. There are no reader threads for a
  descendant to pin. A pipe that has reached EOF is removed from the poll set (its `pollfd.fd` is
  set to `-1`), because a closed pipe reports `POLLHUP` on every call and would otherwise spin the
  loop at 100 % CPU until the other pipe closes.
- After the deadline the group is `SIGKILL`ed, then the drain runs for at most 1 s. When it
  expires the result says `drain_uncertain` and both pipe descriptors are closed, so no pipe of
  the exec outlives `run`.
- **One cgroup v2 per exec (O6, [ADR 0015](../../docs/adr/0015-per-exec-cgroup-and-pid-1.md)).**
  With `--cgroup-root PATH` (or `CASTELLAN_CGROUP_ROOT`) the agent creates `exec-<pid>-<n>` under
  that directory for every exec, and the child joins it **before it execs**, by writing its own
  pid to its `cgroup.procs` in a `pre_exec` hook (`cgroup.procs` takes a numeric pid; `self` is
  `EINVAL`). No untrusted code runs before the move, so every descendant inherits the cgroup. The
  root must be absolute, writable and readable: a relative one would be opened by the child from
  the request's working directory, so it is refused before anything is created, and `open` probes
  the base by creating and removing a cgroup and by listing it, so an unwritable or unlistable one
  is refused when the agent starts. The probes do not prove that a child can join: moving a
  process needs write access to the `cgroup.procs` of the common ancestor of its cgroup and the
  destination, which here is the base, and only the image's delegation can give the agent that. A
  base without it passes the startup checks and every EXEC then fails with `IO`, running nothing;
  the hosted gate's delegation step (`.github/workflows/offline.yml`) is the reference setup.
  A base that cannot be listed later is reported, and under `--require-cgroup` it stops the
  agent; it is never reported as nothing stale.
  One agent per base: the startup sweep kills every `exec-*` cgroup under it, whoever started it.
- At the end of every exec, deadline or not, the agent writes `cgroup.kill` (the kernel kills the
  cgroup and every cgroup under it, so one write covers what the command made below its own),
  reaps the leader, and removes the cgroup **only once `cgroup.procs` is empty** (within 2 s; one
  removal walk of a deep tree is not bounded in time on its own), re-killing while it waits. The
  removal is the proof, not the empty list: the kernel removes a cgroup only when it has no
  children and no live processes, so a process forked during the kill, moved in afterwards, or
  left in a nested cgroup makes the removal fail and the wait continue. A zombie is not listed
  and does not hold the cgroup open. A cgroup that cannot be removed in time is reported
  `Uncertain`, logged with its path, and left for the next agent's startup sweep; one that is
  already gone when the agent gets to it is reported `Uncertain` and logged the same way, with
  nothing left to sweep. Neither is ever called clean. No controller is enabled on these cgroups.
- With `--require-cgroup` a root that fails the startup checks stops the agent (exit 1), and a
  server whose policy requires a cgroup but has none refuses EXEC with `NO_CGROUP` instead of
  running it.
- Without a cgroup root the containment is the `/proc` sweep below, and the agent says so on
  startup (`no cgroup per exec; the /proc sweep is the fallback`).
- A descendant that calls `setsid`/`setpgid` leaves the process group. On Linux the guest reads
  `/proc` after `drive` returns, takes the leader's whole tree from that one reading and kills it,
  then repeats up to three times for anything the leader started meanwhile. The leader is not yet
  reaped, so its process-group id is still anchored. This runs before the group kill.
- **Limit of that sweep (the fallback):** on Linux a child is reparented when its parent *exits*,
  not when it is reaped, so an escapee whose intermediate parent has already exited has `ppid = 1`
  and is never attributed, however slowly it daemonised. A `daemon(3)` double fork and
  `setsid cmd &` followed by a normal leader exit are both outside the sweep, and so is a process
  forked after the `/proc` reading that would have listed it. There is also a pid-reuse window
  between reading `/proc` and signalling. `an_escapee_whose_leader_exits_first_cannot_pin_the_exec`
  covers what holds on that path: the bounded drain and the dropped pipe descriptors still stop
  the escape from leaking an agent descriptor or thread.
  `a_command_runs_in_its_own_cgroup_and_an_orphan_dies_with_it` shows the same orphan dying
  under a cgroup.
- **What the cgroup does not close:** without `--exec-uid`, the exec runs as the same uid as the
  agent, so a root command can move itself out of the exec cgroup (write its pid to another
  cgroup's `cgroup.procs`) or remount cgroupfs. A sub-cgroup under its own buys it nothing: the
  kill and the removal cover it. Against a hostile root in the guest the boundary is the microVM,
  not the cgroup. With `--exec-uid/--exec-gid` (below) an exec can no longer write another
  cgroup's `cgroup.procs`; a root agent still can, and the microVM remains the boundary.
- **Exec uid and gid (O6b, [ADR 0016](../../docs/adr/0016-exec-uid-and-orderly-stop.md)).**
  `--exec-uid UID` and `--exec-gid GID` (both together) make every exec and every put/get file
  side run under that dedicated unprivileged uid and gid. In the child before `exec`, in this
  order: join the exec cgroup, `setgroups(0, NULL)` to clear supplementary groups, `setgid`,
  `setuid`, `chdir` into the requested working directory as the exec uid (not the standard
  library's `current_dir`, which runs before the hook as root), then
  `prctl(PR_SET_NO_NEW_PRIVS, 1)`. The order is forced: cgroup membership must be written while
  the child still has the agent's privileges, supplementary groups and `setgid` must both happen
  before `setuid`, and `NO_NEW_PRIVS` follows so a setuid binary in the guest cannot regain
  privilege; the working directory is entered as the exec uid. Any failure fails the exec (or
  put/get) and nothing runs. Put and get
  run their file side by exec'ing the agent's own binary in a hidden `--transfer put|get` mode
  with the same drop hook in `pre_exec` (no cgroup join), streaming bytes over pipes; the transfer
  child runs single-threaded Rust from the start (safe when the agent has other threads) and the
  agent never opens the workspace as root. What the drop guarantees is narrow: a transfer cannot
  reach anything the exec uid cannot reach; it does not keep a transfer inside the workspace. A
  transfer child that stops (for example `SIGSTOP`) or does not finish is killed after 30 s (the
  node's transfer budget; a stop's watchdog still ends the agent at 4 s); the node sees an IO
  error for that put or get instead of a hang, and a killed put child leaves its temporary file
  behind, including a transfer child stuck past the stop's 4 s. Transfers join no cgroup, so that
  bound is their only one.
  With an exec uid configured the agent reads the uid's home from its passwd entry, refuses to
  start if the uid has no passwd entry or an empty home, and sets `HOME` to that home for every
  exec and transfer (overriding any `HOME` in the request environment).
  The agent must run as uid 0 to drop: ambient capabilities survive a uid change between non-root
  users and `NO_NEW_PRIVS` does not remove them, so the flags are refused (exit 1) unless the
  agent runs as uid 0; without root the drop is refused, never skipped. Bad flags are refused at
  startup (exit 2): uid or gid 0, the agent's own uid or gid, or one flag without the other; a
  missing flag under `--require-exec-uid` also exits 2. A valid pair is tried once at startup
  with a child that drops and exits, and the exec uid is probed once by running the agent binary
  in its transfer mode (no arguments, exits 2, touches no file), so a bad uid or an unreachable
  agent binary fails then, not at the first exec. Without the
  flags execs run as the agent and startup says so (`no exec uid/gid; execs run as the agent`),
  like the cgroup fallback. The image must provide a passwd entry for the uid with a home
  directory (the agent sets `HOME` to it), a workspace owned by that uid, a writable `/tmp`, and
  an agent binary the exec uid can reach and execute (the startup transfer probe requires it).
  Because execs set `NO_NEW_PRIVS`, `sudo` inside the guest and installing system packages during
  a session stop working; this is the cost of the drop. What stays open: the agent itself may
  still be root and is the parent of every exec; de-privileging the agent to non-root with only
  `CAP_SETUID` and `CAP_SETGID` is an image-lane question.
- **PID 1 (decided, ADR 0015):** the image will run a minimal init as PID 1 that reaps orphans and
  forwards signals, and `castellan-agent` is never PID 1. A reaper inside the agent would race
  the exec's own `waitid` on its direct child, and without a reaping PID 1 the zombies
  `cgroup.kill` leaves behind accumulate for the life of the machine. The init is `castellan-init`
  in this crate; the derived image runs it as PID 1 (hosted boot gate, L8h).
- If a child cannot be reaped inside the grace (uninterruptible sleep), `Group::reap` hands it to
  `exec::reap_in_background`, a background thread that `wait()`s for it, so it never becomes a
  zombie; the exec reports the failure. The handoff branch itself needs uninterruptible sleep and
  stays proven by reading; `reap_in_background` is tested directly.
- The agent bounds every reply write. Exec replies use one absolute limit, the exec start plus the
  exec deadline plus the fixed 5 s write bound (`REPLY_WRITE_BOUND`, the node's `exec_grace`),
  recomputed before each write call, so a stalled node ends the exec within about deadline + 5 s
  (up to about an hour for a long exec, as the build-map row asks). Replies with no exec deadline
  (get, put, hooks, errors) use the fixed 5 s bound. If that timeout cannot be set the connection
  is dropped, not served unbounded.

## PID 1

`castellan-init ARGV...` is the minimal init the image runs as PID 1 (ADR 0015, decision 3). It
runs `ARGV...` as its only planned child, becomes a child subreaper so every
orphan among its descendants reparents to it, and reaps every child with `waitpid(-1, WNOHANG)` in
a self-pipe `poll` loop. `SIGTERM` and `SIGINT` are forwarded to the child; if it is still alive 5 s
later its process group is `SIGKILL`ed, and its pid as well when it has left that group. When the
child exits, everything else whose parent is the
init is `SIGKILL`ed in a bounded (5 s) repeating `/proc` sweep, and the init exits with the child's
status (`128 + signal` when the child died from a signal). It never calls `kill(-1, ...)`: in every
test but one the init is not PID 1, and that would signal the whole test job (the one exception
runs it as PID 1 of a child PID namespace, where the signal stays inside).

`/proc` must be mounted before the init runs: the final sweep uses it, and if it is missing or
unreadable the init logs that (naming the error, or `/proc` not mounted when the listing is empty
but children exist) and keeps `ECHILD` from `waitpid` as the only proof nothing is left.

Off PID 1 the exit status is:

- the child's exit code, or `128 + signal` when the child died from a signal;
- `1` when the init fails (child subreaper, signal pipe, signal handlers, `poll` or pipe read);
- `2` when `ARGV` is missing or `ARGV[0]` is empty (usage);
- `127` when the child cannot be spawned or its pid does not fit.

As PID 1, every exit path ends the machine itself after the final sweep: it prints the exit code
(a failing or blocked console write never stops it), `sync`, then `reboot(RB_AUTOBOOT)`, instead
of exiting. The image's boot arguments keep `panic=1 reboot=k` as the backstop.

The image's command must be the agent itself, or a script ending in `exec castellan-agent`, so that
a forwarded `SIGTERM` reaches the agent. The agent handles the stop signal itself: see **Stop**
below.

One test runs the init as PID 1 of a child PID namespace through `sudo unshare`. It needs
passwordless `sudo`, `unshare` and `timeout` on the gate, and fails without them; it never skips.

It does not mount filesystems, does not set up the network, and does not restart
`castellan-agent` if the agent exits.

## Stop (L9, ADR 0016 decision 1)

`castellan-agent` installs `SIGTERM` and `SIGINT` handlers with the init's self-pipe pattern: the
handler sets the state (`STOPPED`, and the reply write deadline) and writes one byte to the pipe,
and nothing else. The pipe is only ever polled, never drained, so no waiter can hide the signal
from another; the state is the atomic the handler set. The handlers are installed without
`SA_RESTART`, so a blocked write returns `EINTR` on the signal. Neither signal is blocked in the
agent, so no exec inherits a blocked one (and the agent unblocks both itself, as the init does).
A watchdog thread waits on the pipe and ends the process (`libc::_exit(0)`: the library `exit`
runs clean-up handlers and can race another thread mid-frame) as soon as no work is live (no
request, no exec, no put), or 4 s after the signal at the latest. The 4 s sits inside the init's
5 s grace (`TERM_GRACE`), which SIGKILLs whatever is left after it, so the agent's exit — and the
frames it sent — come first. A second signal changes nothing: the state is already set, the
deadlines are armed on the first signal only, and the pipe is never drained. If the watchdog
thread cannot be started the agent says so on stderr and keeps serving without it: the handlers
still end its execs, but nothing exits the process at the 4 s bound.

Every idle wait checks the stop, so the main thread ends its work instead of being killed at the
signal: the accept loop polls the pipe before each `accept` (an `accept` that blocks after that,
on a connection taken between the poll and the call or on a foreign CID it closes, is the
watchdog's to end); a request read polls the pipe beside the socket; a reply write reads the stop
atomic, sets the socket timeout from it, then writes — a signal that arrives while the write is
blocked interrupts it, and the next pass reads the stop and the shorter limit. On a stop the
remaining reply write limit becomes at most the signal plus 3 s (`STOP_WRITE_GRACE`), enough for a
slow but healthy node to drain the last frame; a write to a stalled node gives up then, and the
watchdog is the 4 s backstop for whatever the main thread cannot finish.

- **A live exec** is ended the way its own deadline ends it: `cgroup.kill` where there is a cgroup,
  the process-group kill plus the `/proc` sweep where there is not, then the reap and the bounded
  drain. The stop is checked between chunks and after every forwarded chunk, so a slow node (the
  test reads at 64 KiB/s) cannot hold the exec past the grace. Its frame still goes out: the node
  that is reading receives `EXEC_EXIT` with `signal: 9` (the child was `SIGKILL`ed), `code: null`,
  `timed_out: false`. A stalled node gets nothing.
- **A node must drain the last frame**: after the signal the reply write limit is the signal plus
  3 s, so the node gets the final `EXEC_EXIT` only if it drains what is already queued in the
  socket send buffer plus the chunk in hand inside that cap — the agent forwards 8 KiB per chunk
  (`READ_BUF`), the test's socket holds 16 KiB (32 KiB as the kernel reports it), so about 40 KiB,
  roughly 14 KiB/s. After the kill the agent keeps forwarding the output already in the pipe, and
  those writes are what use the 3 s: a slower node sees the connection close soon after 3 s with
  no frame, not at 4 s (the ADR's node that is not reading). If the clean-up itself takes between
  3 and 4 s (a child that cannot be reaped inside its grace, a cgroup that will not empty), even
  a node that reads promptly loses its frame: the write limit is already past when the frame is
  ready, and the watchdog ends the process at 4 s. A signal landing in the few instructions
  between the write path's read of the stop atomic and its `write` leaves that write on its old
  limit until the watchdog; only a stalled node is hit, since a node that reads finishes the
  write. The slow-reader test reads at 64 KiB/s (16 KiB every 250 ms): inside the promise, and
  still slow enough that a full pump pass of 512 KiB takes 8 s.
- **Every new request is refused**: a request read after a stop gets an `ERROR` frame with the
  existing code `IO` ("agent is stopping") and the connection closes; no new wire code. When the
  agent is idle the exit wins the race and the node just sees the connection close.
- **A put in progress** counts as live work: the watchdog waits for it inside the 4 s, and the put
  removes its temporary file when its byte stream ends before the final frame, so a stop leaves
  **no file at the final path and no `.castellan-tmp-*` file** behind. With `--exec-uid` the
  commit boundary is the commit byte the agent sends the transfer child (closing the child's
  byte stream without it is the abort): a stop seen before the
  commit aborts the put (the child removes its temp file); after the commit byte the file is
  complete and may land, with or without the OK reaching the node. A transfer child stuck in the
  kernel past the 4 s may leave its temp file. A `get` is aborted between
  chunks (the node sees the connection close, not the rest of the file); a running hook finishes.
- **The agent exits with status 0** after a stop.

`castellan-agent --fd N` is the test seam: it serves one connection on an inherited Unix stream
instead of listening on AF_VSOCK, so the hosted gate (no vsock device) runs the real binary over a
socketpair. It sets close-on-exec on that descriptor before it serves (no command inherits the
node's connection), serves that one connection, never accepts another, and exits when the
connection ends (after a stop the watchdog ends it); no image uses it.

**What stays unproven:** the production node and the jailer. Still unproven after the hosted boot
gate: the accept loop's timing against a stalled peer on the real AF_VSOCK listener (the fd seam
has no accept loop at all), and the watchdog's 4 s bound against a child in uninterruptible sleep
(the exec's own cleanup is bounded at about 5 s in the worst case, and the watchdog ends it at 4 s;
the 4 s itself is proven with the main thread blocked in a write to a stalled node and the signal
delivered to the watchdog thread).

## Hosted boot (L8h, ADR 0017)

Run [53168157276](https://github.com/NevrLabs/castellan/actions/runs/53168157276) booted the derived
image under Firecracker v1.18.0 on GitHub-hosted `ubuntu-24.04` (`boot_proves_l8h`, 18.39 s):
`castellan-init` is PID 1, the agent runs with `--require-cgroup` and `--require-exec-uid`, execs
run as uid 1000 with no supplementary groups under `NO_NEW_PRIVS` in their own cgroup, a real vsock
connection from CID 2 is accepted, put/get round-trips, the stop port ends a live exec with
`EXEC_EXIT` signal 9 and `timed_out` false in under 10 s, the agent exits 0, the console shows
`PID 1 exiting with code 0` and no `Kernel panic`, Firecracker exits 0, and the un-fsynced marker
survives on the image after `e2fsck -fy` and `debugfs`. The four `[boot]` mutations (agent as PID 1,
no uid flags, no `sync`, STOP without the signal) are each red at their named assertion; the console
and Firecracker log of every boot are in the run's `boot-<sha>` artifact.

What it does not prove: the jailer (L2), durability across a host power loss (the drive's default
cache mode offers no guest flush), the production node and adapter stop deadline/escalation, and
attestation or stalled-peer behaviour on the stop port.

## Stop port (L8h, ADR 0017)

The stop is a second **port** on the microVM's single vsock device, not a second vsock (Firecracker
takes one vsock device per microVM, and the launch crate refuses a second). `castellan-agent`
binds the stop port beside the channel (`--stop-port N`, default `1025`) with the same host-CID
check and exits at startup if it cannot bind it or start its thread. The thread keeps accepting
until one connection carries a valid bounded `STOP` frame (a broken connection never uses up the
only orderly stop); it writes `OK` and then calls `kill(getpid(), SIGTERM)`. The signal, not a
flag, so ADR 0016's 3 s write cap and watchdog behave as tested. `serve`, `drive`, `run_put` and
`run_get` are unchanged. The node side is the free function `client::stop(uds, port, limits)`:
it opens its own connection (Firecracker's hybrid-vsock `CONNECT <port>\n` handshake on the same
Unix socket), sends one bounded `STOP` frame and reads its `OK`. It is not a method on `Client`,
whose `exec` holds the client until the exec ends. A connection ending on the channel is not a
stop.

The fence attestation allows exactly one accepted connection per isolate, so **no attestation is
captured while the stop connection is open**; the stop connection is opened only when stopping.
The stop is confirmed when the Firecracker process has exited. The adapter's stop deadline is
sized above the agent's 4 s, the init's 5 s sweep and an allowance for the `sync` (which has no
bound); if the process has not exited by then, the node kills it (concept §9: kill the jailed
process, quarantine the node from new leases, alert), and unsynced writes may be lost.

## Filesystem residuals

- `put` writes to a random temp name in the target directory, then renames. The temp suffix is
  about 60 bytes, so a target name with no room left for it is refused with `BAD_ARG` before the
  stream starts, rather than failing with `ENAMETOOLONG`.
- After the rename the parent directory is synced, and a failure to open or sync it is an
  error (ADR 0011, O7): a `put` followed by an isolate stop and `stopped` snapshot must not
  report `OK` if the directory entry rename was not synced to the guest filesystem. Note that if
  the parent directory cannot be opened or synced after rename, `put` returns `IO` error even
  though the renamed file is already present at the final path.
- Guest-side reads have no idle deadline: the node is the trusted side, and an idle bound belongs
  to the mux/transport layer (A1). Exec reply writes use one absolute limit, the exec start plus
  the exec deadline plus the fixed 5 s write bound, recomputed before each write call, so a stalled
  node ends the exec within about deadline + 5 s (up to about an hour for a long exec, as the
  build-map row asks). The bound is per write: a node that reads very slowly can therefore still
  stretch a single get or put reply, which has no overall limit. vsock throughput is unmeasured
  and the 30 s client put/get budget is not sized against it, which remains open item O1 for A1.


## Hooks

`GuestHooks` is the seam for A3. `reset_identity` and `quiesce(Freeze | Thaw)` are defined here,
served over the wire, and unit-tested. A refusal carries a wire code, so "not wired"
(`UNIMPLEMENTED`) is distinguishable from "failed" (`IO`).

- **O5 (`FileIdentityHooks`):** A3 adds `FileIdentityHooks` implementing `reset_identity` against
  configured absolute paths (`machine_id_path`, mode `0444`; `agent_identity_path`, mode `0600`),
  refusing identical paths, relative/`..` paths, and symlinks. `castellan-agent` wires
  `FileIdentityHooks` when both `--machine-id-path` and `--agent-identity-path` (or
  `CASTELLAN_MACHINE_ID_PATH` + `CASTELLAN_AGENT_IDENTITY_PATH`) are configured, and defaults to
  `Unwired` when omitted. `quiesce` remains `UNIMPLEMENTED` until `fs-quiesced` exists.
- **Open item for the live half:** running `castellan-agent` with `FileIdentityHooks` inside a
  booted Firecracker microVM and coupling its rotated in-guest identity to the host's branch record
  remains open until the live A0/A3/A5 boot path runs (ADR 0011 Scope limits).

## Gate

Builds and tests never run on the editing host. [The PR workflow](../../.github/workflows/offline.yml)
runs `gate`, then `red`, on GitHub-hosted Ubuntu from the exact PR head. To use the MacBook instead,
under the shared verification lock:

```bash
rsync -a --delete --exclude target --exclude receipts \
    crates/castellan-guest/ macbook:castellan-work/guest/
ssh macbook 'bash -s -- gate' < crates/castellan-guest/gate.sh \
    > crates/castellan-guest/receipts/gate.log 2>&1
```

`gate` = `fmt --check`, `clippy --all-targets -D warnings`, the tests (a GNU build on Linux), then
an `x86_64-unknown-linux-musl` release build. On macOS that goes through `cargo zigbuild`,
and an aarch64 build is accepted if x86_64 fails, so only the hosted gate proves x86_64. The musl
binary that ships is built but never run here. A skipped cross build **fails** the gate. `dev`
skips clippy and formats; `red` runs `red-guards.py`, which
removes one guard at a time and shows the test that names it fail. Receipts: `receipts/gate.log`,
`receipts/red.log` (the original stub-first run) and `receipts/red-guards.log` (one mutation per
guard) are from macOS; the workflow uploads the Linux logs as `guest-<sha>`.

Thirty mutations are marked `[linux]`, six `[cgroup]`, and four `[boot]`; the first two print as
**skipped** on macOS, never as green, and the `[boot]` ones are skipped by the guest gate and run by
the hosted boot job (one boot each). On Linux the red step refuses to run without `CASTELLAN_CGROUP_ROOT`, which the
hosted gate sets to a cgroup v2 directory delegated to the runner (see the workflow). One
`[linux]` mutation removes
`MSG_DONTWAIT` alone from the send, which only
`a_send_after_the_flag_is_cleared_still_holds_the_deadline` can prove. The others need `/proc`:
three break the descendant sweep (one of them also on the stop path), one leaks a thread, and eight
break the init (the subreaper
call, reaping, signal forwarding, the final kill, the 5 s SIGKILL escalation, the PID 1 reboot,
the unblock of the handled signals, and the pid-targeted SIGKILL). Three more remove the reply
write timeout, cut the exec reply limit to the deadline alone, and remove the background reaper's
wait. Seven break the agent's stop: the `SIGTERM`/`SIGINT` handler install, the 3 s stop write
limit (the blocked-write test exits inside signal + 3.6 s, so the watchdog's 4 s does not cover
for it), the stop check between chunks in `drive`, the stop check after each forwarded chunk in
the pump (the slow-reader test: a node reading 64 KiB/s), the request-read poll waking on the
stop (the parked-agent test), the refusal of a queued request after a stop (the queued-request
test), and the watchdog that ends the process (named to the idle test and to the 4 s test, where
the main thread cannot end it: it has nothing to finish, or it is blocked in a write). A stop
during a put is proven by `m4` above, with `--exec-uid` by the transfer child's temp-file
cleanup mutation, and a stop before the commit by the check before the end is sent to the child.
Five more break the exec uid drop: remove the `setuid`, remove the `setgroups`
clear, remove `PR_SET_NO_NEW_PRIVS`, remove the `--require-exec-uid` startup refusal, and remove
the transfer child's drop. The `[cgroup]` mutations remove the
`cgroup.kill` write (also on the stop path), the child's move into the exec cgroup, the repeat kill
of a waiting cgroup, the removal of a nested cgroup, and the startup probes of an unwritable and
of an unlistable base. A mutation counts as caught only when the named test panics, and the log
keeps the panic; a hang or a crash fails the run.

## Not in this slice

Live microVM boot is L8h (the hosted boot gate, ADR 0017); the production node and jailer remain
live work. No PTY; the image mounts a cgroup root for the agent and runs `castellan-init` as PID 1
(ADR 0015). The PID 1 `reboot(RB_AUTOBOOT)` path is exercised as a namespace PID 1 on the hosted
gate; the `sync` before it is proven by the hosted boot gate's marker read-back (L8h).
The wake-pipe signal latch (a shutdown signal that finds the pipe full) has no test and no
mutation because exercising it needs a full pipe, which is not worth building; it cannot produce a
false pass because nothing claims it is proven. No
filesystem freeze. The accepted connection has no idle read bound —
the node is the trusted side, and an idle bound belongs to the mux/transport layer (A1).

