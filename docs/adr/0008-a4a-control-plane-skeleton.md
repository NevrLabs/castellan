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
6. **The adapter trait is synchronous and dyn-safe.** Methods: create, exec, put, get,
   snapshot, branch, destroy. Every return is size-capped by the caller. A1 wraps its node
   transport in `spawn_blocking`; that is cheaper than threading a runtime through the
   boundary before there is a second implementation.
7. **Idempotency is required on the calls that allocate a durable resource** — create
   sandbox, snapshot, branch — and ignored elsewhere. Fingerprint is the canonical
   serialisation of the parsed request (defaults applied), so `{"image":"x"}` and
   `{"image":"x","kind":"ephemeral"}` are the same request. Same key, different payload is
   409. Replay returns the same resource; the plaintext of a minted token is never replayed.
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
- A1 implements `Adapter` without touching auth, routing or the catalog.
- The single connection and the synchronous adapter are deliberate ceilings, both marked
  in the source. Neither is a correctness claim for load.
- Not covered here: approval semantics, lease expiry and replay, snapshot storage, any
  microVM code, and the interim-file-catalog migration proof (A2/A3 own the interim
  catalog; the migration is proved when that artifact exists).
