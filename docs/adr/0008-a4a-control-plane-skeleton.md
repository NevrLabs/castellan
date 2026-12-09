# ADR 0008: control-plane skeleton (slice A4a)

| Field | Value |
|---|---|
| Status | proposed (implementation for slice A4a; review is the `fable` round in BUILD-MAP) |
| Date | 2026-12-09 |
| Slice | A4a — catalog, HTTP API, token auth, tenant scoping, fake adapter (concept §8) |
| Supersedes | nothing |

## Context

A4a has to give the platform its first real API: a Postgres catalog, HTTP handlers that
authorise every action against the resource's tenant, tokens that carry a principal type,
and an adapter boundary narrow enough that A1 can implement it without reshaping the API.
It runs offline against a fake adapter; nothing in this slice touches a host.

The predecessor's lessons that must survive are named in `docs/plan/port-inventory.md`
§12 rows S1–S3: one `Authorization` header or 401, a 32 KiB body cap, a per-request
deadline, an unknown route that errors instead of pretending, idempotency by key plus
payload fingerprint, and "refuse a foreign schema, never reset".

## Decisions

1. **axum + tokio + tokio-postgres, not hyper/sqlx.** axum is hyper with routing,
   extractors and middleware already wired, so it removes code rather than adding it.
   tokio-postgres is the smallest client that keeps SQL in plain strings: sqlx's
   compile-time query checking needs a live `DATABASE_URL` at build time, which contradicts
   the offline gate. No ORM, no migration framework — one `.sql` file and one version
   constant.
2. **The schema is versioned by a `castellan_schema` row.** Startup applies the DDL only
   to a completely empty catalog. A stamped catalog with any other version is refused and
   left untouched; a catalog with tables but no stamp is foreign and refused. There is no
   upgrade-by-guessing path and no reset path (S3).
3. **Tokens are `cst.<public id>.<32-byte secret>`, stored as sha256.** The secret has
   full entropy, so a slow KDF buys nothing and costs a request budget; only the hash is
   stored. Comparison is constant-time. The plaintext exists in the mint response only.
4. **Timestamps are epoch milliseconds in `BIGINT`.** No timezone crate for values the API
   only orders and compares.
5. **One Postgres connection behind an async mutex.** Correct, small, and enough for the
   slice's proofs. Ceiling: DB work is serialised. Replaced by a pool when a measured load
   needs it; the catalog functions do not change shape.
6. **The adapter trait is synchronous, dyn-safe, and called through `spawn_blocking`.**
   Methods: create, exec, put, get, stop, start, snapshot, branch, destroy. Every call
   names its tenant; every return is size-capped by the caller and carried as bytes, not
   text, so a cap can never land inside a character. `create` and `branch` return a
   **booted** guest, not a cold row, and its fence attestation: `fence_ok: true` means the
   guest is running but has not executed anything. The catalog calls that row `ready`; the
   first exec moves it to `running` without booting anything. **`ready` and `running` differ
   only in the catalog** — both name a running guest (§3: `Creating -> Ready` is "restored,
   fence verified"; `Ready -> Running` is "exec or service start"). `fence_ok: false` means
   the isolate **booted** and failed the fence, so the handler destroys that guest before
   the row is marked `failed` (§9: a missing or failed fence stops the isolate), and an
   `Err` from either leaves nothing running. If that destroy also fails, the row is still
   `failed` (DELETE retries it, backend first) and the response says
   `fence_failed_guest_running` — the guest may still be running, and `adapter_failure`
   would hide it. `snapshot` is a **stopped-only** capture addressed by snapshot id: the
   handler issues `stop` for every row with a booted guest (`ready` and `running`), then
   `snapshot`, then `start` only when the row was `running`; a `ready` row ends `stopped`.
   The start route moves `ready -> running` in the catalog **without a backend call** (the
   guest is already booted), and claims `stopped -> running` before it calls `start`, so a
   snapshot that claimed the row first wins and the start answers 409 `sandbox_busy`. The
   handler stores the state the backend actually reached: a failed restart leaves the row
   `stopped`, never `running`. v1 produces the `stopped` consistency level only (§5.4), so
   the level is not a field of the trait; a node that later records `fs-quiesced` or `crash`
   reports it with the generation (A3 owns that generation level). `branch` names the
   snapshot, not the parent sandbox, and carries no image name: a snapshot is the bootable
   artefact. The adapter has its own error type, and `DeadlineExceeded` maps to 504, never to
   501. **The API never calls it inline**: each call runs in `spawn_blocking` under the
   request deadline. Create, branch and snapshot run in a spawned task that frees its own
   idempotency key, and the snapshot task also carries the status guard and the
   compare-and-set into `snapshotting`, so a dropped request future (deadline, disconnect)
   cannot leave the backend and the catalog disagreeing or a pending row behind; destroy runs
   inside the request, backend first, because a retry converges on `NotFound`. Two caller
   obligations are stated in the trait and cannot be checked by it: every method returns
   within the request deadline (a blocked thread cannot be reaped), and the adapter
   serialises calls on one isolate. The cap on concurrent adapter calls belongs in the API
   and is A1's to implement.
7. **Idempotency is required on the calls that allocate a durable resource** — create
   sandbox, snapshot, branch — and ignored elsewhere. The key is scoped to
   `(tenant, principal, key)`, so one caller's key never replays another caller's resource.
   Each claim records the operation (method, route template and path id) next to the
   canonical payload fingerprint, so the same key on a second target — a second sandbox, a
   second snapshot — is 409, not a replay of the first. Same key, different payload is 409.
   **A replay answers 200** with the same resource (201 means something was created by
   this request); the plaintext of a minted token is never replayed. A failed attempt
   releases its key, inside the task that failed, so a corrected retry is not a replay; the
   startup reconcile releases the key of a `creating` row it marks `failed` for the same
   reason.
8. **Approvals are refused outside A4b, and refused to agents forever.** The table exists
   with the concept's columns. An agent principal gets 403 on mint and widen; a human gets
   501 until A4b. Nothing is written in either case. Token minting is human-only for the
   same reason: an agent that could mint credentials could mint a human one.
9. **Persistent creation is refused (`persistent_requires_a7`).** Concept §5.6 says create
   is refused until park/resume exists; that refusal is implemented here even though A4b's
   proof owns it, because the alternative is accepting a lease we cannot honour.

## Consequences

- A4b adds approval consumption, leases and TTL on top of these tables without altering
  the schema's shape. The `lease` table already carries the fencing token and the partial
  unique index that makes "one active lease per sandbox" a database fact.
- A1 implements `Adapter` against the contract in decision 6 and does not touch auth,
  routing or the catalog: the tenant, the kill-then-reap requirement, the fence attestation,
  the stopped-only capture, the snapshot-addressed branch and the 504 deadline mapping are
  all in the trait. What the trait states but cannot enforce — a duration bound on every
  call, and serialisation per isolate — is A1's to implement; the same is true of the
  API-side cap on concurrent adapter calls. A4a proves the ordering the handler drives
  (stop for a booted `ready` or `running` guest, capture, start only when it was `running`)
  against the fake.
- The single connection and the blocking adapter are deliberate ceilings, both marked in
  the source. Neither is a correctness claim for load.
- Tenant binding is a database fact, not a convention: parents carry `unique (tenant_id, id)`
  and children use composite foreign keys, so a token, snapshot, lease, branch, approval or
  job row cannot name another tenant's parent. The first tenant, human and token come from
  `castellan-api bootstrap`, not hand-written SQL.
- **Open, not done here:** `axum::serve` 0.8.9 builds its connection with
  `Builder::new(TokioExecutor::new())`, sets no timer, and exposes only
  `with_graceful_shutdown` and `local_addr`, so the header-read timeout needs the hyper-util
  builder. A connection cap does not: `Listener` is a public trait, so a wrapper can hold a
  permit per accepted connection. Both, and TLS to the catalog (its connection is `NoTls`
  today), are deferred to **A6**, which is the first non-loopback exposure
  (`BUILD-MAP` open items). Until then the listener refuses a non-loopback bind
  (`http::loopback_only`, checked) and the DSN comes from the environment only, so cleartext
  bearer tokens stay on loopback.
- Not covered here: approval semantics, lease expiry and replay, snapshot storage, any
  microVM code, and the interim-file-catalog migration proof (A2/A3 own the interim
  catalog; the migration is proved when that artifact exists).
