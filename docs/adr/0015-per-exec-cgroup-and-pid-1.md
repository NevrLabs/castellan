# ADR 0015: one cgroup v2 per exec, and PID 1 is a minimal init

**Status: Proposed (2026-12-31).** Closes the guest agent's open item O6 in `docs/plan/BUILD-MAP.md` on the offline half. The live half still has to show it inside a booted microVM (L1-L7). Does not amend the exec contract in concept §7.1.

## Decision

1. **Per-exec containment is a cgroup v2 killed with `cgroup.kill`.** With `--cgroup-root`, the agent creates `exec-<pid>-<n>` under the base for every exec. The child joins it before it execs by writing its own pid to its `cgroup.procs` in a `pre_exec` hook (`cgroup.procs` takes a numeric pid; `self` is `EINVAL`); no untrusted code runs before the move. At the end of every exec, deadline or not, the agent writes `cgroup.kill` (the kernel kills the cgroup and every cgroup under it), reaps the leader, and removes the cgroup only once `cgroup.procs` is empty, re-killing while it waits. The removal is the proof: the kernel removes a cgroup only when it has no children and no live processes, so a process forked during the kill, moved in afterwards, or left in a nested cgroup makes the removal fail and the wait continue. A cgroup that cannot be removed in time is reported `Uncertain`, logged, and left for the next agent's startup sweep; one that is already gone is reported and logged the same way, with nothing left to sweep. Neither is called clean. The root must be absolute, writable and readable: a relative root is refused before anything is created, and `open` probes the base by creating and removing a cgroup and by listing it. A base that cannot be listed when the agent starts is reported, and stops the agent under `--require-cgroup`; it is never taken as nothing stale. One agent per base: the startup sweep kills every `exec-*` cgroup under it. No controller is enabled on these cgroups.
2. **The `/proc` sweep stays as the fallback and is reported as such.** Without a root the agent says on startup that the sweep is the fallback. With `--require-cgroup` a root that fails the startup checks (absolute, a cgroup v2 directory, creatable and listable) stops the agent (exit 1), and a server whose policy requires a cgroup it does not have refuses EXEC with `NO_CGROUP` instead of running it. The checks do not prove a child can join its cgroup: that needs delegated write access to the base's `cgroup.procs`, without which every EXEC fails with `IO` and nothing runs.
3. **PID 1 is a minimal init, never the agent.** The image runs an init that reaps orphans and forwards signals; `castellan-agent` is its child. The init is built in this crate (`castellan-init`); the image lane runs it as PID 1 and has not yet.

## Why

| Reason | Evidence |
|---|---|
| A process-group kill misses anything that called `setsid` or `setpgid`, and the `/proc` sweep cannot attribute a descendant whose parent already exited, so a double fork escaped it on Linux | README "Limit of that sweep"; `an_escapee_whose_leader_exits_first_cannot_pin_the_exec`: the orphan survives and only the pipe is released |
| `cgroup.kill` does not depend on any parent being alive, so the same orphan dies under a cgroup | `a_command_runs_in_its_own_cgroup_and_an_orphan_dies_with_it` on the hosted Linux gate |
| The child must be in the cgroup before it can fork, so the move happens in the child before `exec` | The same test reads `/proc/self/cgroup` from the command; the mutation that drops the move turns it red |
| The removal, not the kill write or an empty `cgroup.procs`, is the proof: the kernel removes a cgroup only when it has no children and no live processes | `stale_exec_cgroups_are_killed_and_removed_at_startup`; the mutation that drops the repeat kill leaves the cgroup populated and the test red. The kernel documentation for `cgroup.procs` (the cgroup's own live processes; a zombie is not listed), for `cgroup.kill` (the cgroup and all descendant cgroups) and for removal (no children, no live processes); the independent reviewer's model on kernel 7.0 (a model, not the Rust code) showed a zombie unlisted |
| A cgroup made under the exec's own must go too, or every such exec waits 2 s and leaks a directory | `a_nested_cgroup_left_by_the_command_is_removed_with_the_exec` |
| A relative root would be opened by the child from the request's working directory, moving nothing while being reported clean | `a_relative_cgroup_root_is_refused_before_anything_is_created` |
| A reaper inside the agent would race the exec's own `waitid` on its direct child, and without a reaping PID 1 zombies accumulate for the life of the machine | Reasoning only, not measured. The init is built and tested in this crate |

## Consequences

- Against ordinary daemons and escapees the exec now leaves nothing behind. Against a hostile root in the guest it does not: the exec runs as the same uid as the agent, so it can move itself out of the exec cgroup, or remount cgroupfs. A sub-cgroup under its own buys it nothing: the kill and the removal cover it. The microVM is that boundary. Closing it needs exec under a uid that cannot write cgroupfs, which changes concept §7.1 and is an owner decision: open item O6b in `docs/plan/BUILD-MAP.md`.
- The init (decision 3) is not a precondition for `--require-cgroup`, which stands on the removal alone. Without the init, zombies accumulate.
- Adding controllers (cpu, memory, pids) to the per-exec cgroups later requires the agent to live in a leaf cgroup of its own, because of the v2 "no internal process" rule.
- One wire addition: the refusal code `NO_CGROUP` (9) carried in an `ERROR` frame. No frame layout changes.
- The hosted gate proves the offline half on a stock Ubuntu kernel with a cgroup subtree delegated to the runner. It does not prove the musl binary, a real jailer, or a booted microVM: those stay with L1-L7.
