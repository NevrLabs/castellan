# ADR 0016: exec runs under a dedicated unprivileged uid, and the agent stops in order

**Status: Proposed (2027-01-01; revised the same day after its design review).** Records two decisions the owner gave on 2027-01-01, in response to the open items PR #22 and PR #21 left in `docs/plan/BUILD-MAP.md` (rows L9 and O6b). Amends concept §7.1 (r0.6.7). Builds: `castellan/l9-agent-stop` and `castellan/o6b-exec-uid`, each with an independent review and the hosted guest gate as proof.

## The decisions, as given

The owner answered two native input requests verbatim:

- L9, the agent's orderly shutdown: **"Yes: handle SIGTERM, end execs with cgroup.kill, exit inside the 5 s grace"**.
- O6b, the exec uid: **"Yes: execs under a dedicated unprivileged uid; amend concept §7.1"**.

## Decision

1. **The agent handles the stop signal itself, and the stop does not depend on what the main thread is doing.** The agent is one thread that blocks in `accept`, in request reads and in chunk writes (up to about an hour), so a self-pipe alone would leave an idle agent deaf and a blocked write slow. Therefore:
   - `castellan-agent` handles `SIGTERM` and `SIGINT` with the init's self-pipe pattern (`src/init.rs`): the handler writes one byte and does nothing else. Every idle wait (`accept` and each request read) polls the pipe as well, and a running exec's loop polls it between chunks.
   - On a stop the agent first shortens the reply write limit to about 1 s, so a write blocked on a node that is not reading returns instead of waiting out the limit (PR #25); then it ends every live exec the way its own deadline does, by writing `1` to the exec cgroup's `cgroup.kill` (or the process-group kill plus the `/proc` sweep where there is no cgroup); a put in progress is aborted, and because `put` writes a temporary file and renames only at the end, an aborted put leaves nothing at the final path. It reads no further request and closes the connection.
   - A watchdog thread, independent of the main thread, exits the process 4 s after the signal whatever the main thread is doing; that is inside the init's 5 s grace. The agent exits as soon as no exec is live, and always with status 0 after a stop. A second signal does not restart the 4 s.
   - **What the node sees:** an exec ended by the stop reports the child killed by signal 9 with `timed_out` false, when the node is reading; a node that is not reading gets nothing, as for any stalled connection. Then the connection closes.
2. **Every exec runs under a dedicated uid and gid that cannot write cgroupfs, and so does every file transfer.** The image names them (`--exec-uid`, `--exec-gid`); the agent, which **must run as root** to drop (ambient capabilities survive a uid change between non-root users, and `NO_NEW_PRIVS` does not remove them), drops in the child's existing `pre_exec` hook (all steps there, because the standard library's own uid option runs before it and would break the cgroup join), in this order: join the exec cgroup, clear supplementary groups, `setgid`, `setuid`, then `PR_SET_NO_NEW_PRIVS`, so a setuid binary in the guest cannot hand the privilege back. **`put` and `get` do their file work in a short-lived child that drops the same way** and streams the bytes through a pipe; the agent never touches the workspace as root. Otherwise `put` would create files the exec uid cannot write (the concept's own `put ./src` then `cargo test` fails), and a command could swap a workspace directory for a link and make the root agent read or write anywhere in the guest. Any failure of a drop fails the operation and nothing runs.
   - The flags are checked at startup: uid 0, the agent's own uid, or one flag without the other is refused, and the drop is tried once by a child that drops and exits, so a bad uid fails then and not at the first exec. Without the flags execs and transfers run as the agent and startup says so, as it does for the cgroup fallback; `--require-exec-uid` without them stops the agent with exit 2, as `--require-cgroup` does. A published image passes `--require-exec-uid`.
3. **The checks that prove it.** The agent speaks only vsock and drops any peer that is not the host, so the tests drive `serve` through a harness over a socket pair (as `tests/channel.rs` does), re-executing their own test binary under `sudo -n` for the root-only cases; without passwordless `sudo` they fail, never skip. For the uid: an exec cannot write any `cgroup.procs` outside its own cgroup and cannot signal the agent; a setuid-root binary run from an exec does not regain root; a put creates the file owned by the exec uid, and a workspace path swapped for a link does not let the transfer escape the workspace; without the flags the agent says so, and `--require-exec-uid` exits 2. A mutation for each: the `setuid`, the supplementary groups, `NO_NEW_PRIVS`, the require refusal, the transfer's drop. For the stop: a live exec is ended with its frame sent and the agent gone inside the grace, with a cgroup and with the sweep; an idle agent exits inside the grace; an agent blocked in a write to a node that is not reading still exits inside the grace. A mutation for each thing removed: the handler, the cgroup kill, the sweep on the stop path, the shortened write limit, the watchdog.

## Why

- **The uid.** ADR 0015 closed O6 with the exec in its own cgroup, but as the same uid as the agent a root command in the guest could leave it by writing its pid elsewhere or remounting cgroupfs (O6b). The microVM stays the boundary; the drop is defence in depth, and it also takes the agent itself out of the exec's reach (an exec cannot signal its parent). The transfers must drop too, or two uids would break file ownership and open the link attack on the root agent.
- **The stop.** ADR 0015's init forwards the stop signal to the agent and kills what is left after 5 s. Until now the agent handled no signal, so the forward killed it at once and the sweep ended its execs with no frame and no status. Handling the signal lets each exec end the way its deadline ends it, inside the grace.

## Consequences

- **The image must provide for the exec uid:** a passwd entry, a home directory and `HOME`, a workspace owned by that uid, and a writable `/tmp`. The image lane (A2) chooses the numbers; a uid per guest is allowed but not required, since the guest is the boundary.
- **`NO_NEW_PRIVS` has a cost the owner should know:** `sudo` inside the guest and installing system packages during a session stop working.
- **The agent stays root.** This narrows what a command can do; it does not de-privilege the agent. Whether the agent should run non-root with a cleared capability set is open (image lane).
- A stop is no longer instant: up to 4 s pass before the agent exits, and the init's reboot follows.

## Not closed by this

- A root *agent* is still the parent of every exec and of every transfer's pipe.
- The real boot (L8): both behaviours are proven on the gate over socket pairs, not inside a microVM.
