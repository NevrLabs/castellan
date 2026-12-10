# Receipts — castellan-tools (A6, offline half)

All runs on the MacBook under `~/.cache/hermes-verification.lock`. Two synced copies are used:

| Copy | Holds | Why |
|---|---|---|
| `~/castellan-work/a6/castellan-tools` (+ sibling `../castellan-api`) | this crate and the server it drives | the checks spawn the real `castellan-api` binary |
| a per-run directory the driver creates (`~/castellan-work/red-out-a6/api-run`) | the API crate, for its own `gate.sh` | that gate hashes and builds a whole tree, so a red round gives it one of its own instead of `~/castellan-work/api`, which every lane shares (review 1, Q9) |

The Postgres fixture is a throwaway cluster in each run's own directory: `initdb` into a fresh
data dir, one database, trust auth on `127.0.0.1`, removed on exit. No shared instance, no
credentials, and every token in the fixtures is synthetic (`cst.<16 hex>.<64 hex>`).

## Green gate

```bash
rsync -a --delete --exclude target --exclude receipts crates/ macbook:castellan-work/a6/
ssh macbook 'touch castellan-work/a6/castellan-tools/src/*.rs castellan-work/a6/castellan-tools/tests/*.rs \
                   castellan-work/a6/castellan-api/src/*.rs'
( cd crates/castellan-tools && ssh macbook 'bash -s -- gate' < gate.sh > receipts/gate-3.log 2>&1 )
```

The `touch` matters: `rsync -a` preserves the *source* mtime, so a restored file can be older
than the artifact built from the mutated one and cargo reuses the mutation.

| File | What it is |
|---|---|
| `gate-2.log` | green at the review-1 head (`ecc93fc`): `cargo fmt --check`, clippy `-D warnings`, 7 unit + 10 integration checks, cross-build, `exit=0` |
| `gate-3.log` | green at the fix-round head: `cargo fmt --check`, clippy `-D warnings`, **14 unit + 24 integration** checks, `cargo zigbuild` to `x86_64-unknown-linux-gnu`, `exit=0`. Its `shasum -a 256` block equals the bytes committed here (and the sibling `castellan-api` sources it built). |
| `red-*.log` | one per guard: the guard reverted in the synced tree, the one check that proves it run against that tree, failing. |

`crates/castellan-api/receipts/gate-15.log` is the API crate's own gate at this head: the m7
accept rule, the limits handed over by `serve`, and the through-`serve` check keep every earlier
A4a/A4b check green — 26 unit + 103 integration, cross-build, `exit=0`.

## Red receipts

`red.py` holds one exact revert per guard; `red_all.sh` restores the pristine copy, reverts one
guard, runs the one check through `gate.sh tests <filter>`, and keeps the log only if that check
failed. `table.py` prints the table below from the logs (`Fails at` is the panic line in each
log) and from `red.py`'s `GUARDS`, so the table cannot drift from the evidence the way the
hand-written one did (review 1, Q8).

```bash
rsync -a --delete --exclude target --exclude receipts crates/ macbook:castellan-work/a6-pristine/
ssh macbook 'bash -s' < crates/castellan-tools/red_all.sh     # ~/castellan-work/red-out-a6/
rsync -a macbook:castellan-work/red-out-a6/red-*.log crates/castellan-tools/receipts/
python3 crates/castellan-tools/table.py
```

The API-crate cases run through that crate's own gate; the driver exports
`CASTELLAN_GATE_DIR` for a per-run directory, so nothing outside that gate's own lock is
touched.

| Case | Guard reverted | Check that fails | Fails at |
|---|---|---|---|
| `accept-error-fatal` | the accept loop's error rule (`accept().await?` ends the server) | `http::tests::an_accept_error_does_not_stop_the_listener` | `src/http.rs:1873` |
| `argv-accepted` | the argv refusal | `the_token_never_comes_from_argv` | `tests/mcp.rs:1074` |
| `connection-cap` | the accept's try-acquire, so an accept waits for a slot (m7) | `http::tests::a_connection_beyond_the_cap_is_refused` | `src/http.rs:1831` |
| `errors-verbatim` | the API's own error body as the result text | `a_create_without_an_approval_is_refused` | `tests/mcp.rs:586` |
| `header-timeout` | the connection's header-read deadline (m7) | `http::tests::a_slow_header_client_is_dropped` | `src/http.rs:1810` |
| `id-validated` | the id check at the tool boundary | `an_id_cannot_walk_out_of_its_route` | `tests/mcp.rs:758` |
| `idem-constant` | the whole key (one constant for every call) | `each_tool_call_has_its_own_idempotency_key` | `tests/mcp.rs:657` |
| `idem-id-dropped` | the id itself from the idempotency key's hash | `distinct_calls_never_share_a_key` | `src/tools.rs:799` |
| `idem-session` | the per-process prefix of the idempotency key | `a_restarted_server_never_reuses_a_key` | `tests/mcp.rs:697` |
| `lease-expired-ignored` | `isError: true` on a refused call | `an_expired_lease_refuses_the_next_tool_call` | `tests/mcp.rs:720` |
| `line-cap` | the request-line cap (`MAX_LINE`) | `an_oversize_line_is_an_error_and_the_server_keeps_serving` | `tests/mcp.rs:885` |
| `non-loopback-url` | the loopback check on `CASTELLAN_API_URL` | `a_non_loopback_api_url_is_refused` | `tests/mcp.rs:1129` |
| `non-request-unanswered` | the `-32600` answer for a message that is not a request | `a_message_that_is_not_a_request_gets_an_error` | `tests/mcp.rs:373` |
| `output-cap` | the tool layer's per-stream clip | `exec_output_is_bounded_by_the_tool_cap` | `tests/mcp.rs:621` |
| `parse-error-exits` | the `-32700` reply (the process exits instead) | `a_malformed_line_is_an_error_and_the_server_keeps_serving` | `tests/mcp.rs:375` |
| `protocol-echo` | the one-revision answer in `initialize` | `initialize_answers_only_the_supported_revision` | `src/main.rs:399` |
| `proxy-honoured` | `.no_proxy()` | `the_token_never_goes_to_a_proxy` | `tests/mcp.rs:1030` |
| `redirect-followed` | `redirect::Policy::none()` | `a_redirect_is_not_followed` | `tests/mcp.rs:1050` |
| `refusal-is-an-error` | `isError: true` on a refused call | `a_create_without_an_approval_is_refused` | `tests/mcp.rs:585` |
| `result-cap` | the whole-result cap | `the_result_text_is_capped_as_a_whole` | `src/tools.rs:949` |
| `serve-cap-unbounded` | `serve`'s `MAX_CONNECTIONS` wiring (it passes `usize::MAX`) | `the_shipped_listener_uses_the_m7_limits` | `tests/api.rs:6312` |
| `serve-timeout-unbounded` | `serve`'s `HEADER_READ_TIMEOUT` wiring (it passes an hour) | `the_shipped_listener_uses_the_m7_limits` | `tests/api.rs:6328` |
| `sigterm-in-flight` | the in-flight arm of the SIGTERM `select!` | `sigterm_during_a_call_exits_zero` | `tests/mcp.rs:1168` |
| `sigterm-unhandled` | the SIGTERM handler | `sigterm_ends_the_server_with_zero` | `tests/mcp.rs:1146` |
| `status-dropped` | the status beside the API's body | `each_tool_call_is_one_http_request` | `tests/mcp.rs:969` |
| `unknown-encoding` | the `encoding` check (`hex` is read as UTF-8) | `an_unknown_encoding_is_refused` | `src/tools.rs:888` |
| `unknown-tool-served` | the unknown-tool refusal (an unknown name is mapped onto `token_list`) | `no_approval_minting_tool_is_exposed` | `tests/mcp.rs:803` |
| `unreachable-swallowed` | `isError` on a transport failure | `a_dead_api_server_fails_the_tool_call` | `tests/mcp.rs:838` |
| `utf8-line-exits` | the `-32700` answer for a line that is not UTF-8 (the process exits) | `an_invalid_utf8_line_is_an_error_and_the_server_keeps_serving` | `tests/mcp.rs:375` |
| `whitespace-token` | the token's header-value check at startup | `a_token_that_is_not_a_header_value_is_refused` | `tests/mcp.rs:1101` |

`lease-expired-ignored` shares `refusal-is-an-error`'s replacement on purpose: one guard, two
checks, because a refusal reported as a success hides `lease_expired` as well as
`approval_required`. `status-dropped` shares its check with the one-request witness for the same
reason: the status and the request count come from the same stub reply.

`sigterm_ends_the_server_with_zero` now has a red (`sigterm-unhandled`: register
`SignalKind::user_defined1()` instead of `terminate()`), so the claim is measured rather than
labelled. The in-flight case (`sigterm-in-flight`) removes the call from the `select!`, so the
shutdown waits out the 40 s deadline and the check's 5 s bound fails.
