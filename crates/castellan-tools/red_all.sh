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
# The API crate's own gate.sh runs in this fixed directory, so an API-crate case is synced
# there for its run and the previous tree is put back afterwards.
APIB=$HOME/castellan-work/api
APIB_SAVE=$HOME/castellan-work/api-red-save
mkdir -p "$OUT"
if [ ! -d "$APIB_SAVE" ]; then
    rsync -a --exclude target --exclude receipts "$APIB/" "$APIB_SAVE/"
fi
restore_api() {
    rsync -a --delete --exclude target --exclude receipts "$APIB_SAVE/" "$APIB/"
}
trap restore_api EXIT

# case|crate|check filter. The m7 cases are unit checks in the API crate, so they run through
# that crate's own gate; everything else runs here.
CASES=$(cat <<'EOF'
header-timeout|castellan-api|http::tests::a_slow_header_client_is_dropped
connection-cap|castellan-api|http::tests::a_connection_beyond_the_cap_is_refused
refusal-is-an-error|castellan-tools|a_create_without_an_approval_is_refused
lease-expired-ignored|castellan-tools|an_expired_lease_refuses_the_next_tool_call
errors-verbatim|castellan-tools|a_create_without_an_approval_is_refused
idem-constant|castellan-tools|each_tool_call_has_its_own_idempotency_key
output-cap|castellan-tools|exec_output_is_bounded_by_the_tool_cap
unknown-tool-served|castellan-tools|no_approval_minting_tool_is_exposed
unreachable-swallowed|castellan-tools|a_dead_api_server_fails_the_tool_call
parse-error-exits|castellan-tools|a_malformed_line_is_an_error_and_the_server_keeps_serving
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
