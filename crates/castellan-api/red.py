#!/usr/bin/env python3
"""Revert one guard in the synced copy on the MacBook, so one check can be shown failing.

    python3 - <case>        # run remotely: ssh macbook 'python3 - <case>' < red.py

Each case is a set of exact string replacements that remove one guard and nothing else.
The tree is re-synced from Terminus afterwards, so the local sources are never touched.
"""
import sys
from pathlib import Path

W = Path.home() / "castellan-work" / "api"

CASES = {
    # M10: no hash comparison, so a known token id with any secret authenticates.
    "wrong-secret": [
        (
            "src/auth.rs",
            "    if !same(&row.hash, &hash(secret)) {",
            "    if false && !same(&row.hash, &hash(secret)) {",
        )
    ],
    # B1: revoke is authorised on the tenant alone.
    "agent-revoke": [
        (
            "src/http.rs",
            "    if principal.kind != Kind::Human && principal.token_id != id {",
            "    if false {",
        )
    ],
    # B1: an agent lists the whole tenant.
    "agent-list": [
        (
            "src/http.rs",
            "        Kind::Agent => Some(principal.token_id.clone()),",
            "        Kind::Agent => None::<String>,",
        )
    ],
    # B1: revoke without the tenant predicate.
    "cross-tenant-revoke": [
        (
            "src/catalog.rs",
            '                 where tenant_id = $1 and id = $2 and revoked_at is null",',
            '                 where ($1::text is not null) and id = $2 and revoked_at is null",',
        )
    ],
    # M1: the operation (route + path id) is not part of the idempotency identity.
    "idem-second-target": [
        (
            "src/http.rs",
            '    let operation = operation("POST", &format!("/v1/sandboxes/{id}/snapshots"));',
            '    let operation = operation("POST", "/v1/sandboxes/snapshots");',
        )
    ],
    # M1: the key is per tenant, not per tenant and principal.
    "idem-principal": [
        (
            "migrations/0001_catalog.sql",
            "  primary key (tenant_id, principal_id, key),",
            "  primary key (tenant_id, key),",
        ),
        (
            "src/catalog.rs",
            '             on conflict (tenant_id, principal_id, key) do nothing",',
            '             on conflict (tenant_id, key) do nothing",',
        ),
        (
            "src/catalog.rs",
            '            "select operation, fingerprint, resource_id from idempotency\n'
            '             where tenant_id = $1 and principal_id = $2 and key = $3",',
            '            "select operation, fingerprint, resource_id from idempotency\n'
            '             where tenant_id = $1 and ($2::text is null or true) and key = $3",',
        ),
    ],
    # M2: a failed capture keeps its row and its key, and never leaves `snapshotting`.
    "snapshot-cleanup": [
        (
            "src/http.rs",
            "            let _ = state\n"
            "                .db\n"
            "                .set_status(&tenant, &sandbox_id, Status::Stopped)\n"
            "                .await;\n"
            "            let _ = state.db.discard_snapshot(&tenant, &snapshot_id).await;\n"
            "            let _ = state.db.release_key(&tenant, &principal.id, &key).await;\n",
            "            let _ = (&tenant, &sandbox_id, &snapshot_id, &key);\n",
        )
    ],
    # M3: the catalog is written before the backend destroys anything.
    "destroy-order": [
        (
            "src/http.rs",
            "    let (tenant, owned) = (principal.tenant_id.clone(), id.clone());\n"
            "    match run_adapter(state.adapter.clone(), move |a| a.destroy(&tenant, &owned)).await {\n"
            "        Ok(()) | Err(Error::NotFound) => {}\n"
            "        Err(e) => return Err(e),\n"
            "    }\n"
            "    state\n"
            "        .db\n"
            "        .set_status(&principal.tenant_id, &id, Status::Destroyed)\n"
            "        .await?;\n",
            "    state\n"
            "        .db\n"
            "        .set_status(&principal.tenant_id, &id, Status::Destroyed)\n"
            "        .await?;\n"
            "    let (tenant, owned) = (principal.tenant_id.clone(), id.clone());\n"
            "    match run_adapter(state.adapter.clone(), move |a| a.destroy(&tenant, &owned)).await {\n"
            "        Ok(()) | Err(Error::NotFound) => {}\n"
            "        Err(e) => return Err(e),\n"
            "    }\n",
        )
    ],
    # M4: the cap is applied to a String, which panics inside a character.
    "multi-byte": [
        (
            "src/adapter.rs",
            '        let mut stdout = format!("fake: {}\\n", spec.argv.join(" ")).into_bytes();\n'
            "        let truncated = stdout.len() > spec.limit;\n"
            "        stdout.truncate(spec.limit);\n",
            '        let mut stdout = format!("fake: {}\\n", spec.argv.join(" "));\n'
            "        let truncated = stdout.len() > spec.limit;\n"
            "        stdout.truncate(spec.limit);\n"
            "        let stdout = stdout.into_bytes();\n",
        )
    ],
    # M6: `get` discards the status and writes whatever came back.
    "cli-get": [
        (
            "src/cli.rs",
            "            if !(200..300).contains(&status) {\n"
            "                return Ok((status, text));\n"
            "            }\n",
            "            if false {\n                return Ok((status, text));\n            }\n",
        )
    ],
    # M10: the tenant predicate on snapshot, branch, file and lease lookups.
    "tenant-paths": [
        (
            "src/catalog.rs",
            '                 where s.tenant_id = $1 and s.id = $2",',
            '                 where ($1::text is not null) and s.id = $2",',
        ),
        (
            "src/catalog.rs",
            '                 where tenant_id = $1 and id = $2 and state = \'committed\'",',
            '                 where ($1::text is not null) and id = $2 and state = \'committed\'",',
        ),
        (
            "src/catalog.rs",
            '                "select id, sandbox_id, fencing_token, expires_at, released_at from lease\n'
            "                 where tenant_id = $1\n",
            '                "select id, sandbox_id, fencing_token, expires_at, released_at from lease\n'
            "                 where ($1::text is not null)\n",
        ),
    ],
}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in CASES:
        print("cases: " + ", ".join(sorted(CASES)))
        return 2
    case = sys.argv[1]
    for rel, old, new in CASES[case]:
        path = W / rel
        text = path.read_text()
        if text.count(old) != 1:
            print("FAIL: %s: %d matches for the guard" % (rel, text.count(old)))
            return 3
        path.write_text(text.replace(old, new))
        print("reverted %s in %s" % (case, rel))
    return 0


if __name__ == "__main__":
    sys.exit(main())
