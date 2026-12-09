#!/usr/bin/env python3
"""Revert one guard in the synced copy on the MacBook, so one check can be shown failing.

    python3 - <case>        # run remotely: ssh macbook 'python3 - <case>' < red.py

Each case is a set of exact string replacements that remove one guard and nothing else. The
tree is re-synced from Terminus afterwards, so the local sources are never touched.

The m7 cases mutate `../castellan-api/src/http.rs`, because the header-read deadline and the
connection cap live in the server; the rest mutate this crate.
"""
import sys
from pathlib import Path

W = Path.home() / "castellan-work" / "a6"

CASES = {
    # m7: the connection is built without a header-read deadline, so a client that never
    # finishes its headers holds its socket for as long as it likes.
    "header-timeout": [
        (
            "castellan-api/src/http.rs",
            "            builder\n"
            "                .timer(hyper_util::rt::TokioTimer::new())\n"
            "                .header_read_timeout(header_timeout);\n",
            "            builder\n"
            "                .timer(hyper_util::rt::TokioTimer::new());\n"
            "            let _ = header_timeout;\n",
        )
    ],
    # m7: the listener waits for a slot instead of refusing the connection beyond the cap.
    "connection-cap": [
        (
            "castellan-api/src/http.rs",
            "        let permit = match permits.clone().try_acquire_owned() {\n"
            "            Ok(permit) => permit,\n"
            "            Err(_) => continue,\n"
            "        };\n",
            "        let permit = permits.clone().acquire_owned().await.unwrap();\n",
        )
    ],
    # The layer reports the API's refusal as a successful result.
    "refusal-is-an-error": [
        (
            "castellan-tools/src/main.rs",
            "        tools::Reply::Refused(text) => Ok(json!({\n"
            '            "content": [{ "type": "text", "text": text }], "isError": true,\n'
            "        })),\n",
            "        tools::Reply::Refused(text) => Ok(json!({\n"
            '            "content": [{ "type": "text", "text": text }], "isError": false,\n'
            "        })),\n",
        )
    ],
    # The layer renames the API's code, so the agent cannot tell a spent approval from an
    # expired lease.
    "errors-verbatim": [
        (
            "castellan-tools/src/tools.rs",
            "                Reply::Refused(text)\n",
            '                Reply::Refused(json!({ "error": "api_error" }).to_string())\n',
        )
    ],
    # Every call shares one key, so a second call on a different payload is a 409.
    "idem-constant": [
        (
            "castellan-tools/src/tools.rs",
            '    let mut key = String::from("mcp-");\n',
            '    let mut key = String::from("mcp-");\n'
            "    let raw = String::new();\n",
        )
    ],
    # The layer stops clipping, so a 32 KiB capture is handed back whole.
    "output-cap": [
        (
            "castellan-tools/src/tools.rs",
            "    if text.len() <= TOOL_OUTPUT_CAP {\n        return (text.to_string(), false);\n    }\n",
            "    if true {\n        return (text.to_string(), false);\n    }\n",
        )
    ],
    # An unknown tool name is mapped onto a real one, so `approval_mint` answers a token list.
    "unknown-tool-served": [
        (
            "castellan-tools/src/tools.rs",
            '        _ => return Reply::Protocol(format!("unknown tool: {name}")),\n',
            '        _ => api.call(reqwest::Method::GET, "/v1/tokens", key, None, None).await,\n',
        )
    ],
    # A transport failure is dressed up as a result, so a dead API looks like an empty answer.
    "unreachable-swallowed": [
        (
            "castellan-tools/src/tools.rs",
            '    Reply::Refused(json!({ "error": "api_unreachable", "detail": detail }).to_string())\n',
            '    Reply::Ok(json!({ "error": "api_unreachable", "detail": detail }).to_string())\n',
        )
    ],
    # A malformed line ends the process instead of failing one request.
    "parse-error-exits": [
        (
            "castellan-tools/src/main.rs",
            '        Err(_) => return Some(error(Value::Null, -32700, "parse error")),\n',
            "        Err(_) => std::process::exit(1),\n",
        )
    ],
    # argv is accepted, so a token could be handed over where every process on the host sees it.
    "argv-accepted": [
        (
            "castellan-tools/src/main.rs",
            "    if std::env::args_os().len() > 1 {\n",
            "    if false {\n",
        )
    ],
}


# The same guard, exercised by the check that names the lease code: a refusal reported as a
# success hides `lease_expired` as well as `approval_required`.
CASES["lease-expired-ignored"] = CASES["refusal-is-an-error"]


def main():
    case = sys.argv[1] if len(sys.argv) > 1 else ""
    if case in ("", "-l"):
        for name in CASES:
            print(name)
        return 0
    if case not in CASES:
        print("unknown case: %s" % case)
        return 2
    for rel, old, new in CASES[case]:
        path = W / rel
        text = path.read_text()
        if text.count(old) != 1:
            print("FAIL: %s: %d matches for the %s replacement" % (rel, text.count(old), case))
            return 3
        path.write_text(text.replace(old, new))
        print("reverted %s in %s" % (case, rel))
    return 0


if __name__ == "__main__":
    sys.exit(main())
