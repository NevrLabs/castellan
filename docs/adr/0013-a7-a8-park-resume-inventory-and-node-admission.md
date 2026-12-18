# ADR 0013: A7 offline persistent park/resume, P7a adapter saturation & per-op deadlines, destroyed-row inventory sweep, and A8 offline memory admission & escape-checklist decider

| Field | Value |
|---|---|
| Status | Proposed (offline halves of slices A7 and A8, plus BUILD-MAP P7a and `Inventory for a destroyed row`; live Firecracker boot/park/resume and live kernel escape probes remain parked on the D4 host stop) |
| Date | 2026-12-18 |
| Slice | A7 (`park`/`resume` + concurrent-count approval re-check), A8 (node memory/PSI telemetry admission + fixed 6-point escape-checklist decider), and A4a/A4b carried items P7a (adapter concurrency cap & per-op deadlines) and destroyed-row inventory sweep (concept §3, §5.6, §7.1, §8 rows A7 & A8, §10) |
| Supersedes | nothing (extends ADR 0008 and ADR 0011; keeps schema v4 unchanged) |

## Context

With A0, A1 (offline), A2 (offline), A3 (offline), A4a, A4b, and A5 (offline) built, four offline control-plane and node-admission gaps remain open in `docs/concept.md` §8 and `docs/plan/BUILD-MAP.md`:
1. **BUILD-MAP `P7a (N7b)`:** `castellan-api` had no API-side cap on concurrent blocking adapter calls, and `AdapterError::DeadlineExceeded` mapped every operation to the hardcoded `"exec_deadline"` code.
2. **BUILD-MAP `Inventory for a destroyed row`:** a guest left running behind a `destroyed` (or `parked`) row after a lost adapter reply could not be discovered because `Adapter` exposed no `inventory()` call.
3. **Slice A7 offline (`castellan-api`):** persistent isolate creation was refused (`persistent_requires_a7`) until `park` and `resume` existed with concept §7.1's exact rules: park stopped + drop local copy, resume restores files byte-identical (clearing background process state), re-checks the approval's `max_concurrent` count **without consuming `max_lifetime`**, and refuses resume if the approval expired or was revoked until a new human approval is supplied.
4. **Slice A8 offline (`crates/castellan-microvm`):** `admit.rs` bounded call concurrency only; it lacked memory/PSI telemetry admission (`mem_guard` / `pressure_ok`, refusing on stale or missing `/proc/meminfo` and `/proc/pressure/memory` telemetry and charging in-flight reservations, concept §8 row A8 & §10) and a structured decider for A8's 6-point escape checklist (unprivileged distinct uid/gid, seccomp loaded, no `/dev/kvm`, no host paths, no peer vsock CIDs, NIC state matches phase).

## Decisions

1. **API-side adapter concurrency cap and per-operation deadline codes (`P7a`, `crates/castellan-api`).**
   - `AdapterError::DeadlineExceeded(&'static str)` carries the operation-specific deadline code (`create_deadline`, `exec_deadline`, `put_deadline`, `get_deadline`, `stop_deadline`, `start_deadline`, `snapshot_deadline`, `branch_deadline`, `destroy_deadline`, `inventory_deadline`) and maps to `504 Gateway Timeout` (`Error::Deadline(code)`).
   - `AppState` holds a nonblocking `tokio::sync::Semaphore` (`max_adapter_inflight`, default `16`, configurable via `RouterConfig`). Every blocking adapter call acquires a slot via `try_acquire_owned()` before calling `spawn_blocking`; saturation fails closed immediately with `503 Service Unavailable` (`"adapter_saturated"`) rather than queuing behind a full blocking pool.
   - `Adapter::default_deadline()` exposes the trait-known per-call bound (`REQUEST_TIMEOUT`).

2. **Backend inventory and orphan-guest sweep (`Inventory for a destroyed row`, `crates/castellan-api`).**
   - `Adapter::inventory(&self) -> AResult<Vec<String>>` lists every guest ID currently present in the backend.
   - `sweep_orphan_guests(&db, &adapter)` runs at `serve` startup (before accepting traffic) and on every sweep tick: any backend guest whose catalog row is `destroyed`, `parked`, or absent is destroyed by exact ID (`NotFound` accepted; failures logged and retried on the next tick).

3. **Persistent isolate `park` and `resume` (`A7 offline`, `crates/castellan-api`, schema v4 unchanged).**
   - `RouterConfig::allow_persistent` defaults to `true` (and can be set `false` to preserve the pre-A7 `"persistent_requires_a7"` refusal gate).
   - `POST /v1/sandboxes/{id}/park` (requires `Idempotency-Key`): accepts `persistent` sandboxes in `ready`/`running`/`stopped` (refuses `ephemeral` with `409 not_persistent`). Transitions to `snapshotting` with a pending snapshot row, stops the guest, captures a `stopped` snapshot, commits the snapshot row, destroys the local guest copy (`NotFound` accepted), releases active leases, and transitions the row to `parked`. If snapshot capture fails, local state is kept and the row returns to `stopped` (never dropping local state without a committed snapshot).
   - `POST /v1/sandboxes/{id}/resume` (requires `Idempotency-Key`, optional `{ "approval": "...", "ttl_seconds": ... }`): inside a `READ COMMITTED` transaction locking the approval `FOR UPDATE`, verifies `kind == 'persistent'`, `status == 'parked'`, a committed snapshot exists, the approval (original or newly supplied human approval matching tenant & image) is active (`revoked_at is null`, `expires_at > now`), and active non-`parked`/non-`destroyed`/non-`failed` sandboxes under that approval are `< max_concurrent` — **without counting against or consuming `max_lifetime`**. Moves `parked -> creating` with a bounded lease, restores from the latest committed snapshot via `adapter.branch`, checks `fence_ok`, and transitions to `ready` (rolling back to `parked` and releasing the lease on failure or unfenced boot).
   - Ephemeral lease-expiry sweeps continue to skip `persistent` sandboxes (concept §3).

4. **Node memory/PSI telemetry admission and A8 escape-checklist decider (`A8 offline`, `crates/castellan-microvm`).**
   - `mem_admit.rs`: parses `/proc/meminfo` (`MemAvailable`) and `/proc/pressure/memory` (`some`/`full` avg10/avg60/avg300) as pure text, refuses missing, unparseable, future-dated, or stale telemetry (`now_ms - captured_at_ms > max_age_ms`), refuses when `mem_available_kib - in_flight_kib - requested_kib < headroom_floor_kib`, refuses when memory PSI exceeds configured ceiling, refuses when active isolates `>= max_concurrent_isolates`, and tracks in-flight memory & isolate slots via RAII `MemoryPermit` (released even on panic).
   - `escape.rs`: pure host/guest evidence decider for all 6 mandatory A8 isolation checks (unprivileged non-zero uid/gid with uniqueness across concurrent isolates, `Seccomp: 2` across every thread, `/dev/kvm` absent/inaccessible, host paths inaccessible, peer vsock CIDs unreachable, NIC presence matches phase), failing closed on any violation or missing check.

## Scope limits (not proven by A7/A8 offline)

- **Fake adapter only in `castellan-api`:** persistent `park`/`resume` and `inventory()` orphan sweeps are proven against `FakeAdapter` and throwaway PostgreSQL 16; live Firecracker disk snapshot/restore across nodes and real process termination remain parked on the D4 host stop.
- **Offline text parsing in `castellan-microvm`:** `mem_admit.rs` and `escape.rs` parse `/proc/meminfo`, `/proc/pressure/memory`, and escape-probe observations offline; reading live Linux `/proc` and booting 3 concurrent jailed Firecracker isolates remain for the live A8 host run.
- Cross-builds prove `x86_64-unknown-linux-gnu` compilation on macOS, not Linux runtime execution.
