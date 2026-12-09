# Receipts — castellan-tools (A6, offline half)

All runs on the MacBook under `~/.cache/hermes-verification.lock`. Two synced copies are used:

| Copy | Holds | Why |
|---|---|---|
| `~/castellan-work/a6/castellan-tools` (+ sibling `../castellan-api`) | this crate and the server it drives | the checks spawn the real `castellan-api` binary |
| `~/castellan-work/api` | the API crate | its own `gate.sh` runs in that fixed directory, and the two m7 checks are unit checks there |

The Postgres fixture is a throwaway cluster in each run's own directory: `initdb` into a fresh
data dir, one database, trust auth on `127.0.0.1`, removed on exit. No shared instance, no
credentials, and every token in the fixtures is synthetic (`cst.<16 hex>.<64 hex>`).

## Green gate

```bash
rsync -a --delete --exclude target --exclude receipts crates/ macbook:castellan-work/a6/
ssh macbook 'touch castellan-work/a6/castellan-tools/src/*.rs castellan-work/a6/castellan-tools/tests/*.rs \
                   castellan-work/a6/castellan-api/src/*.rs'
( cd crates/castellan-tools && ssh macbook 'bash -s -- gate' < gate.sh > receipts/gate-2.log 2>&1 )
```

The `touch` matters: `rsync -a` preserves the *source* mtime, so a restored file can be older
than the artifact built from the mutated one and cargo reuses the mutation. Every green run in
this directory was taken after that `touch`.

| File | What it is |
|---|---|
| `gate-2.log` | green at the committed head: `cargo fmt --check`, clippy `-D warnings`, **7 unit + 10 integration** checks, `cargo zigbuild` to `x86_64-unknown-linux-gnu`, `exit=0`. Its `shasum -a 256` block equals the bytes committed here (and the sibling `castellan-api` sources it built). |
| `red-*.log` | one per guard: the guard reverted in the synced tree, the one check that proves it run against that tree, failing. |

`crates/castellan-api/receipts/gate-14.log` is the API crate's own gate at this head: the m7
change (header-read deadline, connection cap) keeps every earlier A4a/A4b check green — 25 unit
+ 102 integration, cross-build, `exit=0`.

## Red receipts

`red.py` holds one exact revert per guard; `red_all.sh` restores the pristine copy, reverts one
guard, runs the one check through `gate.sh tests <filter>`, and keeps the log only if that check
failed. Both were run from this tree:

```bash
rsync -a --delete --exclude target --exclude receipts crates/ macbook:castellan-work/a6-pristine/
ssh macbook 'bash -s' < crates/castellan-tools/red_all.sh    # ~/castellan-work/red-out-a6/
rsync -a macbook:castellan-work/red-out-a6/red-*.log crates/castellan-tools/receipts/
```

The two `m7` cases run through `~/castellan-work/api` because that crate's `gate.sh` runs in a
fixed directory; the driver saves that tree first and puts it back on exit.

| Case | Crate | Guard reverted | Check that fails | Fails at |
|---|---|---|---|---|
| `header-timeout` | api | the connection's header-read deadline (m7) | `http::tests::a_slow_header_client_is_dropped` | `src/http.rs:1739`, the client is still connected after 2 s |
| `connection-cap` | api | the accept's try-acquire, so an accept waits for a slot (m7) | `http::tests::a_connection_beyond_the_cap_is_refused` | `src/http.rs:1760`, the second connection is served |
| `refusal-is-an-error` | tools | `isError: true` on a refused call | `a_create_without_an_approval_is_refused` | `mcp.rs:392`, "an ungated create was accepted" |
| `lease-expired-ignored` | tools | the same `isError` line | `an_expired_lease_refuses_the_next_tool_call` | `mcp.rs:501` |
| `errors-verbatim` | tools | the API's own error body as the result text | `a_create_without_an_approval_is_refused` | `mcp.rs:393`, the refusal is not `approval_required` |
| `idem-constant` | tools | the per-call key, so every call shares one | `each_tool_call_has_its_own_idempotency_key` | `mcp.rs:455`, the second snapshot reuses the first key |
| `output-cap` | tools | the tool layer's clip | `exec_output_is_bounded_by_the_tool_cap` | `mcp.rs:426`, a 32 KiB capture comes back whole |
| `unknown-tool-served` | tools | the unknown-tool refusal (an unknown name is mapped onto `token_list`) | `no_approval_minting_tool_is_exposed` | `mcp.rs:520`, `approval_mint` answered a result |
| `unreachable-swallowed` | tools | `api_unreachable` reported as a refusal | `a_dead_api_server_fails_the_tool_call` | `mcp.rs:555`, a dead API answered a result |
| `parse-error-exits` | tools | the `-32700` reply (the process exits instead) | `a_malformed_line_is_an_error_and_the_server_keeps_serving` | `mcp.rs:210`, no reply |
| `argv-accepted` | tools | the argv refusal | `the_token_never_comes_from_argv` | `mcp.rs:589`, exit 0 instead of 2 |

`lease-expired-ignored` shares `refusal-is-an-error`'s replacement on purpose: one guard, two
checks, because a refusal reported as a success hides `lease_expired` as well as
`approval_required`.

`sigterm_ends_the_server_with_zero` has **no** red case: the guard is the handler itself, and
the default disposition (death by signal 15, exit code `None`) fails the check as it stands.
