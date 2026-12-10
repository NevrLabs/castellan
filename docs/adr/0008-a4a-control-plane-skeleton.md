# ADR 0008: control-plane skeleton (slice A4a)

| Field | Value |
|---|---|
| Status | proposed (implementation for slices A4a and A4b offline half, and A6's m7 and offline half; review is the `fable` rounds for A4a/A4b and the `sonnet` round for A6 in BUILD-MAP) |
| Date | 2026-12-09 |
| Slice | A4a — catalog, HTTP API, token auth, tenant scoping, fake adapter; A4b — approvals, leases, TTL, replay; A6 — the agent tool surface over that API (offline half) and m7, the listener's own header-read deadline and connection cap (concept §8) |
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
   claim, the `start` call and the undo run in a **spawned task**, as create does, so a
   request future dropped at the deadline cannot leave the undo unrun; `running` after a
   start means **"start issued"**, and an exec or snapshot in that window may be refused by
   the backend. The handler stores the state the backend actually reached: a failed restart
   leaves the row `stopped`, never `running`. **A snapshot that published nothing** — a
   failed capture or a failed commit — leaves the sandbox `stopped`, never restarted: that
   is §3's failure edge, and both exits follow it. Only the committed-generation restart can
   fail with the snapshot existing (`snapshot_committed_restart_failed`). Each failed-snapshot
   exit carries its own code so the caller can tell retry from start-first from
   snapshot-exists. v1 produces the `stopped` consistency level only (§5.4), so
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
   and is A1's to implement. No caller is the exception: the sweeps and the startup
   reconcile have no request, so they pass the same bound by hand (`adapter_within`,
   `REQUEST_TIMEOUT`) and report a call that outlives it instead of waiting on it.
7. **Idempotency is required on the calls that allocate a durable resource** — create
   sandbox, snapshot, branch — and ignored elsewhere. The key is scoped to
   `(tenant, principal, key)`, so one caller's key never replays another caller's resource.
   Each claim records the operation (method, route template and path id) next to the
   canonical payload fingerprint, so the same key on a second target — a second sandbox, a
   second snapshot — is 409, not a replay of the first. Same key, different payload is 409.
   **A replay answers 200** with the same resource (201 means something was created by
   this request); the plaintext of a minted token is never replayed. The exception is a row
   that has closed: destroy and expiry free every key that named the row (decision 13), so a
   retry after either is a **new create**, bounded by the approval's lifetime count. A failed
   attempt releases its key, inside the task that failed, so a corrected retry is not a
   replay; the startup reconcile releases the key of a `creating` row it marks `failed` for
   the same reason.
8. **Approvals are refused outside A4b, and refused to agents forever.** The table exists
   with the concept's columns. An agent principal gets 403 on mint and widen; a human gets
   501 until A4b. Nothing is written in either case. Token minting is human-only for the
   same reason: an agent that could mint credentials could mint a human one.
9. **Persistent creation is refused (`persistent_requires_a7`).** Concept §5.6 says create
   is refused until park/resume exists; that refusal is implemented here even though A4b's
   proof owns it, because the alternative is accepting a lease we cannot honour.

## Consequences

- A4b adds approval consumption, leases and TTL on top of these tables; it does alter the
  shape (schema version 2, decision 15). The `lease` table already carries the fencing token and the partial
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
- **m7's header timeout and connection cap are closed by A6 (decision 18); catalog TLS stays
  open.** `axum::serve` 0.8.9 builds its connection with `Builder::new(TokioExecutor::new())`
  and sets no timer, so it cannot express a header-read deadline; A6 builds the connection
  itself. m7's third part — a TLS connection to the catalog (it is `NoTls` today) — is **not**
  built, and it gates any non-loopback bind. Until then the
  listener refuses a non-loopback bind (`http::loopback_only`, checked) and the DSN comes from
  the environment only, so cleartext bearer tokens stay on loopback.
- Not covered by A4a: snapshot storage, any microVM code, and the interim-file-catalog
  migration proof (A2/A3 own the interim catalog; the migration is proved when that artifact
  exists). Approvals, leases, TTL and replay are A4b, below.

## A4b decisions (approvals, leases, TTL, replay; offline half)

10. **The gate is a transaction over one approval row, for create *and* branch.** A create
    names an `approval` id, a `resource_class` and a TTL; the reserve locks the approval row
    (`for update`), then checks, in order: the approval is not **revoked**; the issuer is a
    **human** principal; it has not expired; its image and resource class match; the TTL is at
    most the approval's `max_ttl_seconds` (a missing TTL takes the ceiling); the lifetime count
    (all sandbox rows carrying this approval) is under `max_lifetime`; the concurrent count
    (those rows in any state but `failed`/`destroyed`) is under `max_concurrent`. Only then does
    the same transaction insert the sandbox `creating` **and its lease**. Two concurrent
    reserves serialise on the approval lock, so a 1/1 approval consumes exactly one; the lock is
    what makes that true with more than one connection, not the single-connection ceiling. The
    counts are derived from the sandbox rows — one source of truth, no counter to drift. The
    replay check runs first, so a retry of a successful reserve is answered even if its approval
    has since expired or been revoked. `sandbox.approval_id` is `not null`, so an ungated
    sandbox cannot be stored at all. Refusal codes: `approval_required`, `approval_invalid`,
    `approval_revoked`, `approval_not_human`, `approval_expired`, `approval_wrong_image`,
    `approval_wrong_resource_class`, `approval_ttl_exceeded`, `approval_exhausted`,
    `invalid_ttl`.
    - **A branch is a create.** Concept §7.1 gates both. A branch consumes an approval, counts
      against both counts, records the approval it consumed and takes a lease of its own; its
      gate runs against the snapshot's parent image, so the grant names the image the branch
      boots. A branch without a usable approval is refused with the create gate's codes. (An
      earlier decision deferred this to A7; A7's row is park/resume, which does not own it, and
      the deferral let one 1/1 approval fund unlimited branches.)
    - **The clock is read through the catalog, and a failure refuses.** `Db::now` is the one
      place time enters the gate, the lease guard and the sweeps; a clock that cannot be read
      returns `Error::Clock` and the reserve refuses, instead of reading as time 0 and issuing
      a lease that never expires. The error is `clock_unavailable` (503), distinct from a dead
      catalog's `internal`, and `/health` answers `clock_unavailable` while it lasts, so an
      operator can tell the two apart. The clock is injectable (`Db::open_with_clock`) so a
      check can prove both behaviours without waiting for wall time.
    - **A failed attempt spends a lifetime unit.** The lifetime count is the number of rows an
      approval ever funded, `failed` included, so a create that dies still counts against
      `max_lifetime`; only the concurrent count is freed when a row leaves the live set. That
      is deliberate: a failure the caller can retry for ever is a grant that is never
      exhausted.
    - **Revoking an approval leaves its live leases running.** The grant is checked when it is
      spent; a lease it already issued runs to its own TTL (or to a manual destroy). Revocation
      stops the next create or branch, not the isolates already running.
    - **A lease may outlive its approval's expiry.** The grant is checked when it is spent; a
      lease issued before the approval expired runs to its own TTL. Renew (a later slice) is
      capped by *both* the approval's `max_ttl_seconds` and its `expires_at` (concept §7.1).
11. **Approvals are minted, widened and revoked by humans only.** `POST /v1/approvals` writes a
    grant; `PATCH /v1/approvals/{id}` widens it with `greatest` on every ceiling, never narrows
    it, and records `widened_by`/`widened_at`; `DELETE /v1/approvals/{id}` sets `revoked_at`,
    and the gate refuses a revoked approval at use, so a grant issued in error — or whose id an
    agent holds — stops working on the next request. An agent is refused on all three
    (`agent_cannot_approve`) before the body is buffered: the body is read whole under the
    32 KiB cap and refused before it is parsed. `widened_by` is a composite key to
    `principal (tenant_id, id)`, so a ceiling never grows without a real principal of this
    tenant against it. Every ceiling is positive — the routes refuse a non-positive one and the
    catalog carries a `check (> 0)` — and a TTL is
    bounded by `APPROVAL_MAX_TTL_SECONDS` at mint and widen, and the gate's `now + ttl` is
    checked arithmetic. A budget is never spent on an agent's word.
12. **The lease is the TTL grant, and it is read by every guest-facing route.** `lease.expires_at`
    is the create's (or branch's) requested TTL; a failed reserving create releases its lease,
    and `reconcile_startup` releases the leases of `creating` rows it marks `failed`. A manual
    destroy ends the active lease. **Exec, put, get, start and snapshot refuse (`409
    lease_expired`) when the sandbox has no active lease, or when its active lease is revoked or
    past `expires_at`** — so expiry and revocation withdraw access at once, without waiting for
    any sweep. The lifecycle state answers first (`sandbox_not_ready` /
    `sandbox_not_startable`) and the snapshot guard runs after the replay, so a destroyed row is
    not called "expired" and a key that already produced a snapshot is still answered. For a
    capture the guard lives inside the reserve transaction, so a refused capture leaves neither
    a pending row nor a spent key. `LEASE.revoked_at` is a field of the lease list item, so a
    lease stuck revoked-but-unreleased is visible through the API.
    **Expiry is a pass, and `serve` runs it on a period** (`SWEEP_INTERVAL`, 30 s; `serve_with`
    takes the period so a check can drive it): for each expired lease it sets `revoked_at`
    (access withdrawn), then destroys the guest by exact id, then sets `released_at` and the
    sandbox `destroyed`. A failed destroy leaves the lease revoked but unreleased — visible,
    reported, retried next pass — so a TTL is never advisory. Only `ephemeral` rows: lease end
    never destroys a persistent isolate (§3), and A7 owns that row's park path.
13. **The P2 sweep is a function, run at startup and then on the same period.** Every `failed`
    row's guest is destroyed by exact id (`NotFound` accepted, then the row is closed); a real
    failure is logged and reported, never swallowed, and the row stays `failed` so the next pass
    retries it. Closing a row also deletes the idempotency keys that name it — `destroyed` is
    terminal, so nothing else would ever free them. `serve` runs the pass once after
    `reconcile_startup`, **aborts if either sweep returns an error**, and then re-runs both on
    `SWEEP_INTERVAL`; a failure is an `eprintln!` alert with the ids (the sink A6 replaces).
    Both passes always run in one `sweep_once`: a lease sweep that cannot read the clock (or
    whose guest will not die) must not skip the `failed` rows behind it, and the first error is
    what the startup `serve` refuses on. The periodic pass is **supervised** — it runs as its
    own task and a pass that panics is restarted with an alert, so a panic cannot end expiry for
    the life of the process — and every adapter call in it is bounded by `REQUEST_TIMEOUT` and
    reported as a failed id instead of waited on.
    The new startup reconcile destroys nothing itself: it writes only `failed`/`stopped` and
    releases the dead create's lease and key. Rows it moves to `stopped` may name a guest that
    is still booted, so `serve` issues the idempotent `stop` for each — through the same bounded
    call, never inline. **One control plane per
    catalog** is a session advisory lock: a second `serve` refuses to start instead of failing
    the first one's in-flight creates and destroying their guests.
14. **A4b does not prove the publication refusal; A2 does.** The store-level
    `image_publication_approved` helper is removed. It had no caller, and it accepted any
    unexpired human approval that named the image — exactly the create approvals agents are
    handed — so it was not a publication gate and could not stand in for the route. §9's
    "publishing an image needs the owner's explicit approval" needs A2's publish path with a
    grant that names the *publication* (a purpose on the approval, or a publication grant naming
    the snapshot), the refusal of an agent principal, and the refused cases exercised through
    that route. Owner: **A2**. A4b is **not done** on that proof item.
15. **Schema version 2 adds the branch gate's structure.** `sandbox.approval_id` (`not null`,
    composite key to `approval (tenant_id, id)`), `approval.revoked_at`, `approval.widened_by`,
    `approval.widened_at` and `lease.resource_class`. It follows the version-1 rules: applied
    only to a completely empty catalog, stamped, refused on any other version or column set, and
    never upgraded by guessing. A version-1 catalog is **refused** with a clear error and its
    stamp left alone — the fail-closed option migration 0001's rules leave, and the one a check
    proves from a real version-1 database (0001 applied, no 0002). The shape check also asserts
    the gate's structural half: `approval_id` not null and a constraint named
    `sandbox_approval_fk` that is a foreign key from `(tenant_id, approval_id)` to
    `approval (tenant_id, id)` — by the columns it maps, not by its name alone — plus the
    `approval_widened_by_fk` key, because column names cannot tell this build's version 2 from
    an earlier one. The reserve transactions set `read committed` explicitly: the lifetime and
    concurrent counts are read under the approval row's `for update`, and only at that level
    does the reserve queued behind the lock see the winner's committed row and answer 409
    instead of aborting. The upgrade runner stays a precondition of the first stored catalog
    (P7b).
16. **The gated resource class travels with the grant.** The gate matches it, the lease stores
    it, and `CreateSpec`/`BranchSpec` carry it to the adapter: a backend that cannot honour a
    class returns `Failed("resource_class_unsupported")` and boots nothing, because a size
    chosen after the gate is a size the approval never saw.
17. **The fake is the contract's executable statement.** `exec`, `put` and `get` refuse a
    non-running guest (`guest_stopped`) and never boot it; `stop` on a stopped guest and
    `start` on a running one are no-ops, matching the trait; `create` and `branch` record the
    resource class they were handed. A1 reads the fake as the contract, so the two must not
    disagree.

## Consequences of A4b

- The fake adapter observes the TTL destroy, the failed-row destroy, the restart sweep and the
  periodic pass; the **live** leak-proof (a real microVM process gone after a restart) is the
  parked live half and needs an enrolled KVM host (BUILD-MAP hosts table).
- A drain of expired leases and failed rows is O(rows) on the single connection, once at startup
  and once per `SWEEP_INTERVAL`: a deliberate ceiling until a pool exists. Both passes call the
  adapter through `spawn_blocking`, so a periodic pass cannot pin an async worker.
- An expired lease whose destroy fails stays revoked and unreleased for ever until a pass
  succeeds: that is the intended alert. A guest left running behind a `destroyed` row (a create
  whose row a DELETE closed under it, or a create whose lease expired under a slow backend call
  now that the pass is periodic) is **not** revisited by either sweep — the live half needs
  an adapter inventory call (list guests, destroy those with no live row).

## A6 decisions (agent tool surface, offline half; m7)

18. **The listener owns its connections (m7).** `serve` no longer calls `axum::serve`: each
    accepted socket becomes a hyper-util connection with a **header-read deadline**
    (`HEADER_READ_TIMEOUT`, 10 s) and the listener holds **at most `MAX_CONNECTIONS` (64)**
    connections at once. A client that connects and withholds its headers is dropped at the
    deadline, and an accept beyond the cap is closed at once rather than queued — the accept
    loop never waits for a slot, so a socket flood cannot stop the listener from accepting (and
    refusing) the rest. **A failed accept is not a failed server**: connection-level errors
    (`ECONNRESET`, `ECONNABORTED`, `ECONNREFUSED`, `ENOTCONN`) are the client's and the loop
    keeps accepting at once; everything transient (`EMFILE`, `ENFILE`, `ENOMEM`) is logged and
    retried after a second — the rule `axum::serve` follows, including the fd-table case its own
    comment names — and only a listener whose descriptor is gone (`EBADF`) returns. The first
    version of the loop wrote `accept().await?`, so one aborted handshake or one `EMFILE` ended
    the control plane; a fault-injected check now fails the first accept and proves the listener
    still answers, a second one proves the loop is still alive when `EBADF` keeps coming (with
    its own red), and a third counts the accept attempts in a 500 ms window so the 1 s back-off
    is measured rather than assumed.
    The sweep period and both limits are parameters of `serve_with`, and `serve` — the entry
    `main` calls — passes the shipped constants. The check that witnesses the shipped wiring
    drives `serve` itself with no arguments: `MAX_CONNECTIONS` silent sockets hold every permit,
    the next connection is refused, and a silent socket is closed after the shipped 10 s. The
    unit checks still drive `serve_http` with small values, so the mechanism is witnessed at
    both levels. `hyper` and `hyper-util` are direct exact pins because they are now used
    directly; they were already in the graph as axum's own dependencies, so this adds no crate.
    - **TLS is a hard precondition for any future non-loopback bind.** This server carries
        cleartext bearer tokens. `http::loopback_only` refuses a non-loopback address today, and
        the rule is: a bind that is not loopback may only be enabled by a change that also brings
        TLS (server certificate plus a TLS connection to the catalog, which is `NoTls` today) and
        a check that a plaintext connection to that address fails. Until then no flag, env var or
        config makes the listener reachable from off-host; the check that refuses `0.0.0.0`
        stays.

19. **The tool surface is an MCP stdio server that speaks HTTP, never in-process
    (`crates/castellan-tools`).** Each tool call is exactly **one** HTTP request to the stable
    API with the caller's token, taken from `CASTELLAN_TOKEN` only — never argv, never logged,
    never echoed in a tool result; a value that is not printable ASCII with no whitespace is
    refused at startup (a token read with `$(cat file)` keeps its trailing newline and would
    otherwise fail every call as `api_unreachable`). The crate has **no dependency on
    `castellan-api`, not even for tests**: the checks spawn the shipped binary, so the surface
    cannot reach past the API and there is no in-process path from a tool call to the catalog.
    Whatever the API refuses is what the agent sees.
    - **The token goes to the API and nowhere else.** The client is built with `.no_proxy()`
      (an agent harness routinely exports `HTTP(S)_PROXY`, and the bearer token would reach it
      in cleartext), `redirect::Policy::none()` (a 3xx would carry the header wherever it
      points), and `pool_max_idle_per_host(0)` (a pooled keep-alive connection can be closed by
      the server's own header deadline, and hyper-util's legacy client then silently re-sends a
      request that was never written). Each of the three has a check and a red: the keep-alive
      stub answers two calls on one socket only if the pool is on. `CASTELLAN_API_URL` must be
      `http://` on a loopback **literal** — `127.0.0.1` or `[::1]`, parsed with the `url` crate
      (already in the lock as reqwest's parser, now a direct pin), with an empty username, no
      password and an `@` refused outright. Reading the authority by hand is what let
      `http://127.0.0.1:80@evil.example/` through: the first `:`-field is loopback, the host is
      not. A name (`localhost`, `127.0.0.1.nip.io`) is refused because the resolver, not this
      check, would decide where the token goes. This build has no TLS, so `https://` cannot work
      and a plaintext token must not leave the host — the same rule the listener applies in the
      other direction. A proxy is a deliberate future addition behind config, not something an
      environment variable turns on.
    - **The deadline and the status.** Every call has a deadline (`CALL_TIMEOUT`, 40 s — longer
      than the API's own 30 s request deadline, so the API's 504 arrives as a 504 instead of
      being cancelled here). The HTTP status rides beside the API's body in `_meta.status`, and
      a transport failure names its kind (`connect`, `timeout`, `body`): a status alone cannot
      say whether a 409 is retryable, and "the request never left" reads differently from "the
      deadline passed with it in flight". Every mutating tool's description says so: a `timeout`
      **or a `body` failure** (the request was sent and no complete answer came back) means the
      outcome is unknown and the call may still have happened; a `connect` failure does not. The
      copy names the two kinds, because `body` is the catch-all for every send error that is
      neither a connect nor a timeout.
    - **No retries.** `create`, `snapshot` and `branch` allocate a durable resource, and a retry
      that could double-create is worse than a failed call. The idempotency key is what makes a
      same-id resend replay: `mcp-<32 hex per-process nonce>-<32 hex>`, where the hash covers
      the method, the canonical JSON params (serde_json's `BTreeMap` makes equal values equal
      bytes) and the JSON-RPC id in its serialized form. That form already carries the id's type
      — `7` serialises to `7`, the string `"7"` to `"7"` — so the pairs that collided under
      `mcp-<id>` cannot collide here, and no separate type tag is needed to say so. The nonce is
      128 bits from
      `/dev/urandom` at startup, so ids that restart at 0 in a new session never collide with
      an old one — without it, a second session's `create` with id 0 replays the first
      session's sandbox, or 409s a new payload against an old key. The hash is fixed-width, so
      a 400-byte id cannot collide by truncation. **What it does not do:** a re-asked call (a
      new id after a timeout) is a new allocation, and for create-type verbs that is correct —
      but this surface has **no list route**, so an agent that lost a `create` or `branch`
      reply cannot find the resource it may have made (`sandbox_status` needs the id it never
      received, and `token_list` is about tokens). That second resource, if it exists, is
      bounded by its own lease TTL and by the approval's lifetime count; the descriptions say
      this instead of promising a lookup that does not exist. MCP forbids reusing an id inside a
      session, so the key fires for a resend, not for a retry with a fresh id; the PR and the
      tool descriptions say this rather than implying more.
    - **Ids are ids, not path text.** `sandbox` and `snapshot` arguments are validated at the
      tool boundary against the API's own shape: ASCII letters, digits, `_` and `-`, at most 64
      bytes. Anything else — `..`, `/`, `%`, a control byte — is a `-32602` and **no request is
      built**. Percent-encoding alone would not be enough (`url` normalises `..` and `%2e%2e`
      alike, so `DELETE /v1/sandboxes/../tokens/<id>` becomes `DELETE /v1/tokens/<id>`), so
      every path segment is also percent-encoded down to unreserved characters as a second
      layer. The API's own lookups are parameterised SQL, so no id can address another route
      server-side either; this is about the route the client builds.
    - **API error codes are mapped verbatim.** A refused call returns the API's own body as the
        tool result text (`{"error":"approval_required"}`, `sandbox_busy`, `approval_exhausted`,
        `lease_expired`, `fence_failed_guest_running`, `clock_unavailable`, …) with `isError:
        true`. The layer never renames a code, never turns a refusal into an empty success, and
        never swallows one. A transport failure is `api_unreachable` — its own code, because
        "the API is not there" is not an answer the API gave.
    - **Output is bounded at the tool layer too.** `TOOL_OUTPUT_CAP` (16 KiB) is a per-field,
        per-body bound on **raw** bytes: an exec result is clipped per stream and keeps
        `truncated: true`, a file read clips before it base64s. It is not a bound on the whole
        result — two 16 KiB streams plus JSON escaping can be several times that — so
        `TOOL_RESULT_CAP` (32 KiB) caps the result text itself, and past it the result becomes
        the flagged `{"truncated": true, "body": "<clipped>"}` shape rather than a document that
        silently says nothing about how much was lost. The API's own caps (`EXEC_CAP`, 32 KiB;
        `BODY_CAP`, 32 KiB) remain the outer bound: `response.bytes()` buffers the whole body
        before any clip runs, and that buffer is bounded by the server, not by this layer.
    - **No approval tool exists.** `sandbox_create` and `sandbox_branch` carry an approval id
        the human issued; the surface exposes no mint, widen or revoke, so an agent token cannot
        reach one through it (`tools/call` for `approval_mint` is refused as an unknown tool and
        makes no request). Token **status** is exposed (`token_list`), which is the only token
        route that is already reachable by an agent.
    - The MCP framing is newline-delimited JSON-RPC over stdio — **bytes**, not text, and
        bounded. A line that is not UTF-8 is `-32700` with `id: null` and the session keeps
        serving (the first version used `Lines`, whose `InvalidData` error ended the whole run
        with exit 0, indistinguishable from a clean shutdown). `MAX_LINE` (64 KiB) counts the
        newline, so the longest accepted line is 65 535 payload bytes and the check sits on both
        sides of that boundary; the largest legitimate call is a 32 KiB body — about 44 KiB
        base64-wrapped in JSON, but several times that when plain text is escaped — so an
        overlong line is discarded to its newline and answered `-32600` with `id: null`, which a
        client matching on its id will not correlate. A client that never sends a newline cannot
        grow the process without bound. Only end of input ends the session, with exit 0; a broken
        stdin exits 1, because that session did not end cleanly. SIGTERM exits 0, and it is
        observed while waiting for a line, while a call is in flight **and while a reply is being
        written**: the call and the write are both raced against the signal, so a client that
        stops reading its pipe cannot park the process for the 40 s deadline (or for ever, when
        the handler is installed and the default death is gone). The write is abandoned where it
        stands — the peer may receive a truncated last line — because the session is ending
        either way and the alternative is a process an operator cannot stop without SIGKILL.
    - A message that is a JSON-RPC message but not a request — an array (batch), a bare scalar,
        `null`, an id with no string `method`, an explicit `id: null` — is `-32600`, not
        silence: a client waiting on that id would otherwise wait for ever. A notification (no
        `id`) is still never answered. `initialize` answers the one revision this server
        implements (`2025-06-18`) and not whatever the client claimed. The server is stateless
        and does **not** gate `tools/list` or `tools/call` on `initialize` (a decision, not an
        oversight: there is no per-connection state for an init to establish). An unknown method
        is `-32601`; an unknown tool is `-32602` and makes no request; a malformed argument is
        `-32602` rather than an `isError` result, because it is not an answer the API gave.
        `encoding` accepts exactly `utf8` and `base64`; anything else is refused instead of
        being read as UTF-8.
    - **Not in this half:** the live proof (a real agent editing and testing a real repository
        in a real sandbox on an enrolled host). It is parked with the other live slices
        (BUILD-MAP hosts table) and is not claimed here.

## A6 deviations from the brief

Both were options the slice was allowed to take; neither was written down, so a reader could not
tell whether they were decisions or omissions.

- **No retry layer.** A6 ships no application-level retry and the HTTP client is built so the
  transport cannot retry either (`pool_max_idle_per_host(0)` removes the stale pooled
  connection hyper-util would re-send on). A retry on `create`, `snapshot` or `branch` can
  allocate a second durable resource, and the idempotency key only protects a same-id resend
  inside one process; "ask again" has to be the agent's decision after it reads state.
- **No separate MCP crate.** The surface is one crate (`crates/castellan-tools`) with its own
  lock and no dependency on `castellan-api`; a second crate holding only the stdio framing would
  add a workspace edge and no proof.
