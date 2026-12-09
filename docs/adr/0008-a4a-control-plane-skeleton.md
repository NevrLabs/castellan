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
   text, so a cap can never land inside a character. `create` and `branch` return the
   node's fence attestation and a row reaches `ready` only when it is true; `snapshot`
   addresses the snapshot id and returns what it captured, and `branch` names the snapshot
   rather than the parent sandbox, so a snapshot outlives the isolate it came from. The
   adapter has its own error type. **The API never calls it inline**: each call runs in
   `spawn_blocking` under the request deadline, so a hung node answers 504 instead of
   pinning an async worker, and A1's exec must kill then reap inside the deadline it is
   given. A1 therefore implements the trait without touching routing, but the trait is
   fixed by that contract, not by the fact that it compiles today.
7. **Idempotency is required on the calls that allocate a durable resource** — create
   sandbox, snapshot, branch — and ignored elsewhere. The key is scoped to
   `(tenant, principal, key)`, so one caller's key never replays another caller's resource.
   Each claim records the operation (method, route template and path id) next to the
   canonical payload fingerprint, so the same key on a second target — a second sandbox, a
   second snapshot — is 409, not a replay of the first. Same key, different payload is 409.
   A replay returns the same resource; the plaintext of a minted token is never replayed. A
   failed attempt releases its key, so a corrected retry is not a replay.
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
  routing or the catalog: the tenant, the deadline, the kill-then-reap requirement, the
  fence attestation and the snapshot-addressed capture are all in the trait, not in the
  caller.
- The single connection and the blocking adapter are deliberate ceilings, both marked in
  the source. Neither is a correctness claim for load.
- Tenant binding is a database fact, not a convention: parents carry `unique (tenant_id, id)`
  and children use composite foreign keys, so a token, snapshot, lease, branch, approval or
  job row cannot name another tenant's parent. The first tenant, human and token come from
  `castellan-api bootstrap`, not hand-written SQL.
- **Open, not done here:** `axum::serve` exposes no header-read timeout or connection cap,
  so slow-header handling and a connection ceiling arrive with the TLS door (they need the
  hyper builder, which this slice deliberately does not take). The listener refuses a
  non-loopback bind and the DSN comes from the environment only, so cleartext bearer tokens
  stay on loopback until then.
- Not covered here: approval semantics, lease expiry and replay, snapshot storage, any
  microVM code, and the interim-file-catalog migration proof (A2/A3 own the interim
  catalog; the migration is proved when that artifact exists).
