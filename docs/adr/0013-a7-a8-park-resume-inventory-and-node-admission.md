# ADR 0013: A7 offline persistent park/resume, P7a adapter saturation & per-op deadlines, destroyed-row inventory sweep, and A8 offline memory admission & escape-checklist decider

| Field | Value |
|---|---|
| Status | Proposed (offline halves of slices A7 and A8, plus BUILD-MAP P7a and `Inventory for a destroyed row`; live Firecracker boot/park/resume, auto-park on persistent lease expiry, and live kernel escape probes remain parked on the D4 host stop) |
| Date | 2026-12-18 |
| Slice | A7 (`park`/`resume` + concurrent-count approval re-check), A8 (node memory/PSI telemetry admission + fixed 6-point escape-checklist decider), and A4a/A4b carried items P7a (per-isolate & global adapter concurrency cap + per-op deadlines) and destroyed-row inventory sweep (concept §3, §5.6, §7.1, §8 rows A7 & A8, §10) |
| Supersedes | nothing (extends ADR 0008 and ADR 0011; requires a fresh schema v5 catalog) |

## Context

With A0, A1 (offline), A2 (offline), A3 (offline), A4a, A4b, and A5 (offline) built, four offline control-plane and node-admission gaps remain open in `docs/concept.md` §8 and `docs/plan/BUILD-MAP.md`:
1. **BUILD-MAP `P7a (N7b)`:** `castellan-api` had no API-side per-isolate or global cap on concurrent blocking adapter calls, and `AdapterError::DeadlineExceeded` mapped every operation to the hardcoded `"exec_deadline"` code.
2. **BUILD-MAP `Inventory for a destroyed row`:** a guest left running behind a `destroyed` (or `parked`) row after a lost adapter reply could not be discovered because `Adapter` exposed no tenant-attributed `inventory()` call.
3. **Slice A7 offline (`castellan-api`):** persistent isolate creation was refused (`persistent_requires_a7`) until `park` and `resume` existed with concept §7.1's exact rules: park stopped + drop local copy, resume restores files byte-identical (clearing background process state), re-checks the approval's `max_concurrent` count **without consuming `max_lifetime`**, and refuses resume if the approval expired or was revoked until a new human approval is supplied.
4. **Slice A8 offline (`crates/castellan-microvm`):** `admit.rs` bounded call concurrency only; it lacked memory/PSI telemetry admission (`mem_guard` / `pressure_ok`, refusing on stale or missing `/proc/meminfo` and `/proc/pressure/memory` telemetry and charging in-flight reservations, concept §8 row A8 & §10) and a structured decider for A8's 6-point escape checklist.

## Decisions

1. **API-side per-isolate & global adapter concurrency gate and per-operation deadline codes (`P7a`, `crates/castellan-api`).**
   - `AdapterError::DeadlineExceeded(&'static str)` carries the operation-specific deadline code (`create_deadline`, `exec_deadline`, `put_deadline`, `get_deadline`, `stop_deadline`, `start_deadline`, `snapshot_deadline`, `branch_deadline`, `destroy_deadline`, `inventory_deadline`) and maps to `504 Gateway Timeout` (`Error::Deadline(code)`).
   - `AdapterGate` (shared between `AppState` and the sweep supervisor in `serve_with`) enforces BOTH a per-isolate nonblocking lock (`409 isolate_busy` on concurrent calls to the same sandbox) and a global `tokio::sync::Semaphore` (`max_adapter_inflight`, default `16`, `503 adapter_saturated` immediately on exhaustion). Permits live inside the blocking closure until it exits. User `DELETE /v1/sandboxes/{id}`, internal `destroy_guest`, and sweeps bypass the global user saturation semaphore so teardown can always reclaim capacity during saturation.
   - `Adapter::default_deadline()` exposes the trait-known per-call bound (`REQUEST_TIMEOUT`).

2. **Tenant-attributed backend inventory and synchronized orphan-guest sweep (`Inventory for a destroyed row`, `crates/castellan-api`).**
   - `Adapter::inventory(&self) -> AResult<Vec<InventoryEntry>>` lists every live guest with both `tenant` and `sandbox_id` (and `FakeAdapter::destroy` enforces tenant match).
   - Startup and periodic inventory sweeps take the same isolate lock as park/resume before reading catalog status. Destroy only an inventory entry whose catalog row is absent, or whose tenant matches and status is `destroyed` or `parked`. An owner mismatch is a failure with no destroy attempt. `NotFound` after positive inventory is an anomaly, not a confirmed removal. Only `Ok(())` counts as destroyed.

3. **Persistent isolate `park` and `resume` (A7 offline, schema v5).**
   - Default routers and `serve` refuse persistent creation, branches inheriting persistence, park and resume. Explicit offline fixtures opt in with `RouterConfig::allow_persistent`. FakeAdapter keeps bytes only in this process. Startup proves metadata recovery, not restoration after losing the adapter. Do not enable the service until durable capture and automatic expiry parking are qualified.
   - Fresh catalogs only: reject v4 untouched, never infer a historical grant or a park generation from timestamps. `sandbox.approval_id` remains the creation charge. A replacement `resume_approval_id` governs concurrency and lease limits, including after a failed boot or restart, but never moves or consumes a lifetime charge (§7.1). A replacement requires an expired or revoked prior grant and matching image and class. A widened old grant retains its original lifetime count.
   - An owned task holds the isolate from before reservation through commit or rollback and any final removal. Check tenant ownership before disclosing contention. Guest access checks status and lease under that lock. Acquire capacity before charging a create or branch or recording a first exec; completed retries need no capacity.
   - Park publishes only stopped captures and binds the exact snapshot in the same transaction as lease release. Before successful stop, rollback restores the prior status; afterwards keep the local copy stopped. Resume requires that committed generation and validates the exact lease before publication. Replays reject unfinished or superseded generations. A missing commit acknowledgment is not proof of failure: never destroy on an uncertain ready write. Leave reconciliation to startup if the catalog cannot confirm the outcome.

4. **Node memory/PSI telemetry admission and A8 escape-checklist decider (`A8 offline`, `crates/castellan-microvm`).**
   - `mem_admit.rs`: parses `/proc/meminfo` (`MemTotal`, `MemAvailable`, rejecting duplicates/malformed lines) and `/proc/pressure/memory` (`some`/`full` PSI, strict unsigned decimal digits, policy ceilings `<= 10000` bp), refuses missing, unparseable, future-dated, or stale telemetry, refuses when `mem_available_kib - in_flight_kib - requested_kib < headroom_floor_kib` or PSI exceeds ceiling or active isolates `>= max_isolates`, and tracks in-flight reservations via RAII `MemoryPermit`.
   - `escape.rs`: pure 6-point escape-checklist decider requiring `min_concurrent >= 1`, unprivileged non-zero uid/gid disjoint from `HostIdentitySet` and distinct across concurrent isolates, `Seccomp: 2` across all `expected_thread_count` threads, `/dev/kvm` absent, mandatory host paths (`/etc/shadow`, `/proc/1/root`) inaccessible, every sibling isolate's actual `vsock_cid` probed unreachable, and phase-matched NIC count (`0` pre-A5, exactly `1` with `fence_window_id` post-A5).

## Scope limits (not proven by A7/A8 offline)

- **Automatic park on persistent lease expiry (concept §3):** the ephemeral lease-expiry sweep deliberately skips `persistent` rows so they are never destroyed on expiry; automatic parking of expired persistent leases (replacing manual `POST /v1/sandboxes/{id}/park`) is **not yet built** and remains for the live A7 sweep.
- **Fake adapter only in `castellan-api`:** persistent `park`/`resume`, P7a saturation/per-op deadlines, and `inventory()` orphan sweeps are proven against `FakeAdapter` and throwaway PostgreSQL 16; live Firecracker disk snapshot/restore across nodes and real process termination remain parked on the D4 host stop. A sweep timeout bounds the caller only. The blocking destroy retains the isolate lock until it exits; a permanently stuck adapter blocks that ID rather than risking a replacement. This is process-local exclusion, not a cross-node fence.
- **Offline text parsing in `castellan-microvm`:** `mem_admit.rs` and `escape.rs` are standalone offline decision modules not yet wired into a live Linux node agent; reading live `/proc` and booting 3 concurrent jailed Firecracker isolates remain for the live A8 host run.
- The owner selected GitHub-hosted Ubuntu for the API and microVM gates. These run the Rust tests on Linux, with disposable PostgreSQL for the API, then build GNU and musl release targets respectively. Earlier MacBook cross-builds prove compilation only. Neither runner qualifies a live guest or a deployment.
