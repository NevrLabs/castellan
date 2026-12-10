#!/usr/bin/env python3
"""Revert one guard in the synced copy on the MacBook, so one check can be shown failing.

    python3 - <case>        # run remotely: ssh macbook 'python3 - <case>' < red.py
    python3 red.py -l       # list the cases

Each case is a set of exact string replacements that remove one guard and nothing else.
The tree is re-synced from Terminus afterwards, so the local sources are never touched.

The m7 cases mutate `castellan-api/src/http.rs`, because the header-read deadline, the
connection cap and the accept rule live in the server; the rest mutate this crate. `GUARDS` is
the prose column of the receipts table: `table.py` reads it, so the README cannot drift from
the cases.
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
    # m7: an accept error ends the control plane again (`accept().await?`).
    "accept-error-fatal": [
        (
            "castellan-api/src/http.rs",
            "        let (stream, _peer) = match listener.accept().await {\n"
            "            Ok(pair) => pair,\n"
            "            Err(e) => {\n"
            "                // One client's aborted handshake is not the listener's problem: keep accepting.\n"
            "                if is_connection_error(&e) {\n"
            "                    continue;\n"
            "                }\n"
            "                // The listener's own descriptor is gone: nothing can be accepted again.\n"
            "                if accept_is_fatal(&e) {\n"
            "                    return Err(e);\n"
            "                }\n"
            "                // Out of descriptors, for now: the loop cannot accept until something closes, so\n"
            "                // wait instead of spinning. One free slot per pass is enough to make progress.\n"
            '                eprintln!("castellan-api: accept: {e}; retrying in 1 s");\n'
            "                tokio::time::sleep(Duration::from_secs(1)).await;\n"
            "                continue;\n"
            "            }\n"
            "        };\n",
            "        let (stream, _peer) = listener.accept().await?;\n",
        )
    ],
    # m7: `serve` hands the listener 100× the cap, so a connection past `MAX_CONNECTIONS` is
    # served instead of refused. A finite value on purpose: `usize::MAX` panics inside
    # `Semaphore::new` and the check would fail on a dead listener, not on the missing cap.
    "serve-cap-unbounded": [
        (
            "castellan-api/src/http.rs",
            "        MAX_CONNECTIONS,\n    )\n    .await\n}",
            "        MAX_CONNECTIONS * 100,\n    )\n    .await\n}",
        )
    ],
    # m7: the fatal-accept branch is gone, so a listener whose descriptor is gone is retried for
    # ever instead of ending the loop with its error.
    "accept-ebadf-retried": [
        (
            "castellan-api/src/http.rs",
            "                // The listener's own descriptor is gone: nothing can be accepted again.\n"
            "                if accept_is_fatal(&e) {\n"
            "                    return Err(e);\n"
            "                }\n",
            "",
        )
    ],
    # m7: the transient-error back-off is gone, so the loop spins on `EMFILE`.
    "accept-backoff-dropped": [
        (
            "castellan-api/src/http.rs",
            "                tokio::time::sleep(Duration::from_secs(1)).await;\n",
            "",
        )
    ],
    # m7: `serve` hands the listener an hour instead of the shipped header deadline.
    "serve-timeout-unbounded": [
        (
            "castellan-api/src/http.rs",
            "        HEADER_READ_TIMEOUT,\n        MAX_CONNECTIONS,\n    )\n    .await\n}",
            "        Duration::from_secs(3600),\n        MAX_CONNECTIONS,\n    )\n    .await\n}",
        )
    ],
    # A non-UTF-8 line ends the session, silently and with the exit code of a clean shutdown.
    "utf8-line-exits": [
        (
            "castellan-tools/src/main.rs",
            '                Err(_) => invalid(-32700, "parse error: not UTF-8"),\n',
            "                Err(_) => std::process::exit(0),\n",
        )
    ],
    # No line cap: one line without a newline grows the process without bound.
    "line-cap": [
        (
            "castellan-tools/src/main.rs",
            "pub const MAX_LINE: usize = 64 * 1024;",
            "pub const MAX_LINE: usize = usize::MAX;",
        )
    ],
    # An id is not validated, so `../tokens/<id>` reaches the API as a route of its own.
    "id-validated": [
        ("castellan-tools/src/tools.rs", "    if shaped {\n", "    if true {\n"),
    ],
    # The key ignores the per-process prefix, so two sessions reuse one key.
    "idem-session": [
        (
            "castellan-tools/src/tools.rs",
            "    key.push_str(session);\n",
            "    let _ = session;\n",
        )
    ],
    # The key ignores the id, so two different requests on one payload share a key.
    "idem-id-dropped": [
        (
            "castellan-tools/src/tools.rs",
            "    hasher.update(id.to_string().as_bytes());\n",
            "    let _ = id;\n",
        )
    ],
    # Every call shares one key, so a second call on a different payload is a 409.
    "idem-constant": [
        (
            "castellan-tools/src/tools.rs",
            "    let digest = hasher.finalize();\n",
            '    let digest = {\n        let _ = hasher;\n        Sha256::digest(b"same")\n    };\n',
        )
    ],
    # The client honours the proxy environment, so the bearer token goes to the proxy.
    "proxy-honoured": [
        ("castellan-tools/src/tools.rs", "            .no_proxy()\n", ""),
    ],
    # The client follows a redirect, carrying `Authorization` wherever it points.
    "redirect-followed": [
        (
            "castellan-tools/src/tools.rs",
            "            .redirect(reqwest::redirect::Policy::none())\n",
            "",
        )
    ],
    # The client pools idle connections, so a second call reuses the first connection.
    "pool-kept": [
        (
            "castellan-tools/src/tools.rs",
            "            .pool_max_idle_per_host(0)\n",
            "",
        )
    ],
    # The layer reports the API's refusal as a successful result.
    "refusal-is-an-error": [
        (
            "castellan-tools/src/main.rs",
            "        tools::Reply::Refused { text, status } => Ok(json!({\n"
            '            "content": [{ "type": "text", "text": tools::cap_result(text) }],\n'
            '            "isError": true,\n',
            "        tools::Reply::Refused { text, status } => Ok(json!({\n"
            '            "content": [{ "type": "text", "text": tools::cap_result(text) }],\n'
            '            "isError": false,\n',
        )
    ],
    # The layer renames the API's code, so the agent cannot tell a spent approval from an
    # expired lease.
    "errors-verbatim": [
        (
            "castellan-tools/src/tools.rs",
            "                Reply::Refused { text, status }\n",
            '                Reply::Refused { text: json!({ "error": "api_error" }).to_string(), status }\n',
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
    # The whole-result cap is removed, so escaping can multiply the result past its bound.
    "result-cap": [
        (
            "castellan-tools/src/tools.rs",
            "    if text.len() <= TOOL_RESULT_CAP {\n        return text;\n    }\n",
            "    if true {\n        return text;\n    }\n",
        )
    ],
    # The HTTP status is dropped, so a 503 and a 409 read the same.
    "status-dropped": [
        (
            "castellan-tools/src/tools.rs",
            "                Reply::Refused { text, status }\n",
            "                Reply::Refused { text, status: 0 }\n",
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
    # A transport failure is dressed up as a success, so a dead API looks like an empty answer.
    "unreachable-swallowed": [
        (
            "castellan-tools/src/main.rs",
            '                "isError": true,\n                "_meta": { "kind": kind.name() },\n',
            '                "isError": false,\n                "_meta": { "kind": kind.name() },\n',
        )
    ],
    # A malformed line ends the process instead of failing one request.
    "parse-error-exits": [
        (
            "castellan-tools/src/main.rs",
            '        Err(_) => return Some(invalid(-32700, "parse error")),\n',
            "        Err(_) => std::process::exit(1),\n",
        )
    ],
    # A message that is not a request is answered with silence, so the client waits for ever.
    "non-request-unanswered": [
        (
            "castellan-tools/src/main.rs",
            "    if !message.is_object() {\n"
            '        return Some(invalid(-32600, "invalid request: not an object"));\n'
            "    }\n",
            "    if !message.is_object() {\n        return None;\n    }\n",
        ),
        (
            "castellan-tools/src/main.rs",
            '        Some(Value::Null) => return Some(invalid(-32600, "invalid request: null id")),\n',
            "        Some(Value::Null) => return None,\n",
        ),
    ],
    # `initialize` answers a revision the server does not implement.
    "protocol-echo": [
        (
            "castellan-tools/src/main.rs",
            '        "protocolVersion": PROTOCOL,',
            '        "protocolVersion": "1999-01-01",',
        )
    ],
    # SIGTERM is not handled at all: the default disposition kills the process.
    "sigterm-unhandled": [
        (
            "castellan-tools/src/main.rs",
            "signal(SignalKind::terminate())",
            "signal(SignalKind::user_defined1())",
        )
    ],
    # SIGTERM is only observed while waiting for a line, so an in-flight call (and a reply being
    # written) holds the shutdown.
    "sigterm-in-flight": [
        (
            "castellan-tools/src/main.rs",
            "                    let answer = tokio::select! {\n"
            "                        _ = terminate.recv() => return 0,\n"
            "                        answer = handle(&api, line) => answer,\n"
            "                    };\n",
            "                    let answer = handle(&api, line).await;\n",
        ),
        (
            "castellan-tools/src/main.rs",
            "        let written = tokio::select! {\n"
            "            _ = terminate.recv() => return 0,\n"
            "            written = async {\n"
            "                out.write_all(reply.as_bytes()).await?;\n"
            "                out.write_all(b\"\\n\").await?;\n"
            "                out.flush().await\n"
            "            } => written,\n"
            "        };\n",
            "        let written = async {\n"
            "            out.write_all(reply.as_bytes()).await?;\n"
            "            out.write_all(b\"\\n\").await?;\n"
            "            out.flush().await\n"
            "        }\n"
            "        .await;\n",
        ),
    ],
    # SIGTERM is not observed during a reply write, so a client that never reads its pipe parks
    # the process for as long as it likes.
    "sigterm-write-unwatched": [
        (
            "castellan-tools/src/main.rs",
            "        let written = tokio::select! {\n"
            "            _ = terminate.recv() => return 0,\n"
            "            written = async {\n"
            "                out.write_all(reply.as_bytes()).await?;\n"
            "                out.write_all(b\"\\n\").await?;\n"
            "                out.flush().await\n"
            "            } => written,\n"
            "        };\n",
            "        let written = async {\n"
            "            out.write_all(reply.as_bytes()).await?;\n"
            "            out.write_all(b\"\\n\").await?;\n"
            "            out.flush().await\n"
            "        }\n"
            "        .await;\n",
        )
    ],
    # The mutating tools' descriptions go back to naming only `timeout`, so `body` — a reset
    # after the request was sent — reads as an outcome the agent can trust.
    "body-kind-undocumented": [
        (
            "castellan-tools/src/tools.rs",
            "            \"{description} If it times out or fails after the request was sent (`timeout` or \\\n"
            "             `body`), the outcome is unknown: the call may still have happened, so do not retry \\\n"
            "             blindly and read state first where the id is known. A create or branch whose reply \\\n"
            "             was lost cannot be found through this surface (there is no list tool) and ends with \\\n"
            "             its lease TTL.\"\n",
            "            \"{description} If it times out, the outcome is unknown: read state before retrying.\"\n",
        )
    ],
    # `encoding` is not enforced, so `hex` is read as UTF-8.
    "unknown-encoding": [
        (
            "castellan-tools/src/tools.rs",
            '                    Some(Value::String(e)) if e == "utf8" => content.into_bytes(),\n',
            '                    Some(Value::String(e)) if e == "utf8" || true => content.into_bytes(),\n',
        )
    ],
    # A token that is not a header value (a trailing newline) is accepted at startup.
    "whitespace-token": [
        (
            "castellan-tools/src/main.rs",
            "    !token.is_empty() && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte))\n",
            "    !token.is_empty()\n",
        )
    ],
    # A non-loopback base URL is accepted, so the bearer token leaves the host in cleartext.
    "non-loopback-url": [
        (
            "castellan-tools/src/main.rs",
            "fn loopback_base(base: &str) -> bool {\n"
            "    if base.contains('@') {\n"
            "        return false;\n"
            "    }\n"
            "    let Ok(url) = Url::parse(base) else {\n"
            "        return false;\n"
            "    };\n"
            "    let loopback = match url.host() {\n"
            "        Some(Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,\n"
            "        Some(Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,\n"
            "        Some(Host::Domain(_)) | None => false,\n"
            "    };\n"
            "    url.scheme() == \"http\" && url.username().is_empty() && url.password().is_none() && loopback\n"
            "}\n",
            "fn loopback_base(base: &str) -> bool {\n    let _ = base;\n    true\n}\n",
        )
    ],
    # The guard reads the authority by hand again: a URL parser reads `127.0.0.1:80@evil.example`
    # as userinfo plus the host `evil.example`, the hand-rolled split reads `127.0.0.1` (R2-1).
    "userinfo-url": [
        (
            "castellan-tools/src/main.rs",
            "    if base.contains('@') {\n"
            "        return false;\n"
            "    }\n"
            "    let Ok(url) = Url::parse(base) else {\n"
            "        return false;\n"
            "    };\n"
            "    let loopback = match url.host() {\n"
            "        Some(Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,\n"
            "        Some(Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,\n"
            "        Some(Host::Domain(_)) | None => false,\n"
            "    };\n"
            "    url.scheme() == \"http\" && url.username().is_empty() && url.password().is_none() && loopback\n",
            "    let Some(rest) = base.strip_prefix(\"http://\") else {\n"
            "        return false;\n"
            "    };\n"
            "    let authority = rest.split('/').next().unwrap_or(\"\");\n"
            "    let host = match authority.strip_prefix('[') {\n"
            "        Some(v6) => v6.split(']').next().unwrap_or(\"\"),\n"
            "        None => authority.split(':').next().unwrap_or(\"\"),\n"
            "    };\n"
            "    matches!(host, \"127.0.0.1\" | \"::1\" | \"localhost\")\n",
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

# What each case removes, for `table.py` (one line each).
GUARDS = {
    "accept-error-fatal": "the accept loop's error rule (`accept().await?` ends the server)",
    "accept-ebadf-retried": "the fatal-accept branch (an `EBADF` listener is retried for ever)",
    "accept-backoff-dropped": "the 1 s back-off after a transient accept error",
    "serve-cap-unbounded": "`serve`'s `MAX_CONNECTIONS` wiring (it passes 100× the cap)",
    "serve-timeout-unbounded": "`serve`'s `HEADER_READ_TIMEOUT` wiring (it passes an hour)",
    "header-timeout": "the connection's header-read deadline (m7)",
    "connection-cap": "the accept's try-acquire, so an accept waits for a slot (m7)",
    "utf8-line-exits": "the `-32700` answer for a line that is not UTF-8 (the process exits)",
    "line-cap": "the request-line cap (`MAX_LINE`)",
    "id-validated": "the id check at the tool boundary",
    "idem-session": "the per-process prefix of the idempotency key",
    "idem-id-dropped": "the id itself from the idempotency key's hash",
    "idem-constant": "the whole key (one constant for every call)",
    "proxy-honoured": "`.no_proxy()`",
    "redirect-followed": "`redirect::Policy::none()`",
    "pool-kept": "`.pool_max_idle_per_host(0)`",
    "refusal-is-an-error": "`isError: true` on a refused call",
    "errors-verbatim": "the API's own error body as the result text",
    "output-cap": "the tool layer's per-stream clip",
    "result-cap": "the whole-result cap",
    "status-dropped": "the status beside the API's body",
    "unknown-tool-served": "the unknown-tool refusal (an unknown name is mapped onto `token_list`)",
    "unreachable-swallowed": "`isError` on a transport failure",
    "parse-error-exits": "the `-32700` reply (the process exits instead)",
    "non-request-unanswered": "the `-32600` answer for a message that is not a request",
    "protocol-echo": "the one-revision answer in `initialize`",
    "sigterm-unhandled": "the SIGTERM handler",
    "sigterm-in-flight": "both SIGTERM arms (the in-flight call and the reply write)",
    "sigterm-write-unwatched": "the SIGTERM arm around the reply write",
    "unknown-encoding": "the `encoding` check (`hex` is read as UTF-8)",
    "body-kind-undocumented": "the `timeout`/`body` sentence in the mutating tools' descriptions",
    "whitespace-token": "the token's header-value check at startup",
    "non-loopback-url": "the loopback check on `CASTELLAN_API_URL` (the whole function answers `true`)",
    "userinfo-url": "the parsed-host and `@` checks (the hand-rolled authority split returns)",
    "argv-accepted": "the argv refusal",
}
GUARDS["lease-expired-ignored"] = GUARDS["refusal-is-an-error"]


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
