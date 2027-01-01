# ADR 0016: exec runs under a dedicated unprivileged uid, and the agent stops in order

**Status: Proposed (2027-01-01).** Records two decisions the owner gave on 2027-01-01, in response to the open items PR #22 and PR #21 left in `docs/plan/BUILD-MAP.md` (rows L9 and O6b). Amends concept §7.1 (r0.6.7). Builds: `castellan/l9-agent-stop` and `castellan/o6b-exec-uid`, each with an independent review and the hosted guest gate as proof.

## The decisions, as given

The owner answered two native input requests verbatim:

- L9, the agent's orderly shutdown: **"Yes: handle SIGTERM, end execs with cgroup.kill, exit inside the 5 s grace"**.
- O6b, the exec uid: **"Yes: execs under a dedicated unprivileged uid; amend concept §7.1"**.

## Decision

1. **The agent handles the stop signal itself.** `castellan-agent` installs handlers for `SIGTERM` and `SIGINT` with the init's self-pipe pattern (`ADR 0015`, decision 3): the handler writes one byte and never does anything else; the agent's loop reads it. On a stop it ends every live exec the way its own deadline does, by writing `1` to the exec cgroup's `cgroup.kill` (or the process-group kill plus the `/proc` sweep where there is no cgroup), so each exec's frame still goes out with the child's status; it refuses new execs; and it exits as soon as no exec is live, or at the latest 4 s after the signal, inside the init's 5 s grace. A second `SIGTERM` changes nothing.
2. **Every exec runs under a dedicated uid and gid that cannot write cgroupfs.** The image names them (`--exec-uid`, `--exec-gid`); the agent drops to them in the child before `exec`, in this order: join the exec cgroup, clear supplementary groups, `setgid`, `setuid`, then `PR_SET_NO_NEW_PRIVS`, so a setuid binary in the guest cannot hand the privilege back. The agent keeps the privileges it needs to drop (root, or `CAP_SETUID` and `CAP_SETGID`); if the drop fails the exec fails and nothing runs. Without the flags the agent runs execs as itself and says so on startup, as it does for the cgroup fallback; `--require-exec-uid` stops the agent (exit 1) without them.
3. **The checks that prove it.** A test that an exec cannot write any `cgroup.procs` outside its own cgroup and cannot signal the agent, red without the drop; a test that a setuid-root binary run from an exec does not regain root; a test that a stop ends a live exec, sends its frame and exits inside the grace; each with a mutation.

## Why

- **The uid.** ADR 0015 closed O6 with the exec in its own cgroup, but as the same uid as the agent a root command in the guest could leave it by writing its pid elsewhere or remounting cgroupfs (O6b). The microVM stays the boundary; the drop is defence in depth, and it also takes the agent itself out of the exec's reach (an exec cannot signal its parent).
- **The stop.** ADR 0015's init forwards the stop signal to the agent and kills what is left after 5 s. Until now the agent handled no signal, so the forward killed it at once and the sweep ended its execs with no frame and no status. Handling the signal lets each exec end the way its deadline ends it, with the frame sent, inside the grace.

## Consequences

- The image must carry the exec uid and gid (the image lane, A2, chooses the numbers; a uid per guest is allowed but not required, since the guest is the boundary).
- A stop is no longer instant: up to 4 s pass before the agent exits, and the init's reboot follows.
- The guest gate proves the drop by running the agent under `sudo`, as the PID 1 test does; a machine without passwordless `sudo` fails those tests, never skips them.

## Not closed by this

- A root *agent* is still the parent of every exec: this narrows what a command can do, it does not de-privilege the agent.
- Whether the agent should run as non-root with only the two capabilities is open (image lane).
