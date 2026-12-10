#!/bin/bash
# Record one red receipt per case in red.py, from a pristine copy, at the pinned tree.
#
# On the MacBook:
#   rsync -a --delete --exclude target --exclude receipts crates/ macbook:castellan-work/a6-pristine/
#   ssh macbook 'bash -s' < crates/castellan-tools/red_all.sh
# then pull ~/castellan-work/red-out-a6/red-*.log back into crates/castellan-tools/receipts/.
#
# Per case: restore the pristine sources, touch every input (a restored file keeps the OLDER
# mtime, so the build would reuse the mutated artifact), revert exactly one guard, run the one
# check through gate.sh, and keep the log only if that check failed. A log whose check passed, or
# whose tree did not compile, is reported and is not evidence.
set -u
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
A=$HOME/castellan-work/a6
P=$HOME/castellan-work/a6-pristine
OUT=$HOME/castellan-work/red-out-a6
# The API crate's gate.sh normally runs in ~/castellan-work/api, the directory every lane shares.
# This driver gives it a **per-run directory** instead (`CASTELLAN_GATE_DIR`), so a red round
# never syncs a mutated tree over another lane's copy and needs no save/restore — and nothing
# outside the gate's own lock is touched.
APIB=$OUT/api-run
export CASTELLAN_GATE_DIR=$APIB
mkdir -p "$OUT" "$APIB"

# case|crate|check filter. The m7 and accept cases are checks in the API crate, so they run
# through that crate's own gate; everything else runs here.
CASES=$(cat <<'EOF'
accept-error-fatal|castellan-api|http::tests::an_accept_error_does_not_stop_the_listener
accept-ebadf-retried|castellan-api|http::tests::an_accept_error_does_not_stop_the_listener
accept-backoff-dropped|castellan-api|http::tests::an_accept_error_does_not_stop_the_listener
serve-cap-unbounded|castellan-api|the_shipped_listener_uses_the_m7_limits
serve-timeout-unbounded|castellan-api|the_shipped_listener_uses_the_m7_limits
header-timeout|castellan-api|http::tests::a_slow_header_client_is_dropped
connection-cap|castellan-api|http::tests::a_connection_beyond_the_cap_is_refused
utf8-line-exits|castellan-tools|an_invalid_utf8_line_is_an_error_and_the_server_keeps_serving
line-cap|castellan-tools|an_oversize_line_is_an_error_and_the_server_keeps_serving
id-validated|castellan-tools|an_id_cannot_walk_out_of_its_route
idem-session|castellan-tools|a_restarted_server_never_reuses_a_key
idem-id-dropped|castellan-tools|distinct_calls_never_share_a_key
idem-constant|castellan-tools|each_tool_call_has_its_own_idempotency_key
proxy-honoured|castellan-tools|the_token_never_goes_to_a_proxy
redirect-followed|castellan-tools|a_redirect_is_not_followed
pool-kept|castellan-tools|a_connection_is_not_reused_between_calls
refusal-is-an-error|castellan-tools|a_create_without_an_approval_is_refused
lease-expired-ignored|castellan-tools|an_expired_lease_refuses_the_next_tool_call
errors-verbatim|castellan-tools|a_create_without_an_approval_is_refused
output-cap|castellan-tools|exec_output_is_bounded_by_the_tool_cap
result-cap|castellan-tools|the_result_text_is_capped_as_a_whole
status-dropped|castellan-tools|each_tool_call_is_one_http_request
unknown-tool-served|castellan-tools|no_approval_minting_tool_is_exposed
unreachable-swallowed|castellan-tools|a_dead_api_server_fails_the_tool_call
parse-error-exits|castellan-tools|a_malformed_line_is_an_error_and_the_server_keeps_serving
non-request-unanswered|castellan-tools|a_message_that_is_not_a_request_gets_an_error
protocol-echo|castellan-tools|initialize_answers_only_the_supported_revision
sigterm-unhandled|castellan-tools|sigterm_ends_the_server_with_zero
sigterm-in-flight|castellan-tools|sigterm_during_a_call_exits_zero
sigterm-write-unwatched|castellan-tools|sigterm_during_a_blocked_write_exits_zero
unknown-encoding|castellan-tools|an_unknown_encoding_is_refused
body-kind-undocumented|castellan-tools|only_mutating_tools_say_the_outcome_is_unknown
whitespace-token|castellan-tools|a_token_that_is_not_a_header_value_is_refused
non-loopback-url|castellan-tools|a_non_loopback_api_url_is_refused
userinfo-url|castellan-tools|a_non_loopback_api_url_is_refused
argv-accepted|castellan-tools|the_token_never_comes_from_argv
EOF
)

status=0
while IFS='|' read -r case crate check; do
    [ -z "$case" ] && continue
    rsync -a --delete --exclude target --exclude receipts "$P/" "$A/"
    touch "$A"/castellan-tools/src/*.rs "$A"/castellan-tools/tests/*.rs "$A"/castellan-api/src/*.rs
    if ! python3 "$A/castellan-tools/red.py" "$case"; then
        echo "FAIL: $case did not apply"
        status=1
        continue
    fi
    log=$OUT/red-$case.log
    {
        echo "case=$case"
        echo "crate=$crate"
        echo "check=$check"
        echo "red.py: $A/castellan-tools/red.py"
        if [ "$crate" = "castellan-api" ]; then
            mkdir -p "$APIB"
            rsync -a --delete --exclude target --exclude receipts "$A/castellan-api/" "$APIB/"
            ( cd "$APIB" && bash gate.sh tests "$check" )
        else
            ( cd "$A/$crate" && bash gate.sh tests "$check" )
        fi
    } > "$log" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "FAIL: $case: the check passed without its guard"
        rm -f "$log"
        status=1
    elif grep -q 'error\[E' "$log" || grep -q 'could not compile' "$log"; then
        echo "FAIL: $case: the mutated tree did not compile"
        rm -f "$log"
        status=1
    else
        echo "ok: $case -> $check (rc=$rc)"
    fi
done <<< "$CASES"
exit $status
