# ADR 0015: one cgroup v2 per exec, and PID 1 is a minimal init

**Status: Proposed (2026-12-31).** Closes the guest agent's open item O6 in `docs/plan/BUILD-MAP.md` on the offline half. The live half still has to show it inside a booted microVM (L1-L7). Does not amend the exec contract in concept §7.1.

## Decision

1. **Per-exec containment is a cgroup v2 killed with `cgroup.kill`.** With `--cgroup-root`, the agent creates `exec-<pid>-<n>` under the base for every exec. The child joins it before it execs by writing its own pid to its `cgroup.procs` in a `pre_exec` hook (`cgroup.procs` takes a numeric pid; `self` is `EINVAL`); no untrusted code runs before the move. At the end of every exec, deadline or not, the agent writes `cgroup.kill`, reaps the leader, and removes the cgroup only once `cgroup.procs` is empty, re-killing while it waits. A cgroup that cannot be emptied and removed is reported `Uncertain`, never clean, and the next agent's startup sweep kills and removes it. No controller is enabled on these cgroups.
2. **The `/proc` sweep stays as the fallback and is reported as such.** Without a root, or with an unusable one, the agent says on startup that the sweep is the fallback. With `--require-cgroup` an unusable root stops the agent (exit 1), and a server whose policy requires a cgroup it does not have refuses EXEC with `NO_CGROUP` instead of running it.
3. **PID 1 is a minimal init, never the agent.** The image runs an init that reaps orphans and forwards signals; `castellan-agent` is its child. The init binary is the A2 image lane's to ship.

## Why

| Reason | Evidence |
|---|---|
| A process-group kill misses anything that called `setsid` or `setpgid`, and the `/proc` sweep cannot attribute a descendant whose parent already exited, so a double fork escapes it on Linux | README "Limit of that sweep"; `an_escapee_whose_leader_exits_first_cannot_pin_the_exec`: the orphan survives and only the pipe is released |
| `cgroup.kill` does not depend on any parent being alive, so the same orphan dies under a cgroup | `a_command_runs_in_its_own_cgroup_and_an_orphan_dies_with_it` on the hosted Linux gate |
| The child must be in the cgroup before it can fork, so the move happens in the child before `exec` | The same test reads `/proc/self/cgroup` from the command; the mutation that drops the move turns it red |
| Emptiness, not the kill write, is the proof, because a zombie stays in the cgroup until reaped | `stale_exec_cgroups_are_killed_and_removed_at_startup`; the mutation that drops the kill leaves the cgroup populated and the test red |
| A reaper inside the agent would race the exec's own `waitid` on its direct child | Reasoning only, not measured. The init itself is not built here |

## Consequences

- Against ordinary daemons and escapees the exec now leaves nothing behind. Against a hostile root in the guest it does not: the exec runs as the same uid as the agent, so it can `mkdir` a sub-cgroup, move itself out, or remount cgroupfs. The microVM is that boundary. Closing it needs exec under a uid that cannot write cgroupfs, which changes concept §7.1 and is an owner decision: open item O6b in `docs/plan/BUILD-MAP.md`.
- Without a reaping PID 1 the zombies `cgroup.kill` leaves behind stay in the cgroup and every exec would end `Uncertain`. The init (decision 3) is a precondition for `--require-cgroup` inside an image.
- Adding controllers (cpu, memory, pids) to the per-exec cgroups later requires the agent to live in a leaf cgroup of its own, because of the v2 "no internal process" rule.
- The hosted gate proves the offline half on a stock Ubuntu kernel with a cgroup subtree delegated to the runner. It does not prove the musl binary, a real jailer, or a booted microVM: those stay with L1-L7.
