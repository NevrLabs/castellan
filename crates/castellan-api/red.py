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
            "        // Snapshotting -> Stopped: the local copy is kept, nothing is published.\n"
            "        let _ = state\n"
            "            .db\n"
            "            .set_status(&tenant, &sandbox_id, Status::Stopped)\n"
            "            .await;\n"
            "        fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;\n",
            "        // red: the row stays `snapshotting` and nothing is freed\n"
            "        let _ = (&tenant, &sandbox_id, &snapshot_id, &key);\n",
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
    # M10: the tenant predicate on snapshot, branch, file and lease lookups, one per case so
    # a single revert cannot hide behind another.
    "tenant-paths-sandbox": [
        (
            "src/catalog.rs",
            '                 where s.tenant_id = $1 and s.id = $2",',
            '                 where ($1::text is not null) and s.id = $2",',
        ),
    ],
    "tenant-paths-snapshot": [
        (
            "src/catalog.rs",
            '                 where tenant_id = $1 and id = $2 and state = \'committed\'",',
            '                 where ($1::text is not null) and id = $2 and state = \'committed\'",',
        ),
    ],
    "tenant-paths-lease": [
        (
            "src/catalog.rs",
            '                "select id, sandbox_id, fencing_token, expires_at, released_at, created_at\n'
            "                 from lease\n"
            "                 where tenant_id = $1\n",
            '                "select id, sandbox_id, fencing_token, expires_at, released_at, created_at\n'
            "                 from lease\n"
            "                 where ($1::text is not null)\n",
        ),
    ],
    # N1: a failed fence marks the row `failed` and leaves the guest running.
    "fence-destroy": [
        (
            "src/http.rs",
            "        // and leave the row `failed` (a DELETE retries it) even if the destroy fails.\n"
            "        let destroyed = destroy_guest(&state, &principal.tenant_id, &id).await;\n",
            "        // and leave the row `failed` (a DELETE retries it) even if the destroy fails.\n"
            "        let destroyed = true; // red: the guest is left running\n",
        )
    ],
    # N2: the capture is taken without stopping the guest, so the backend must refuse it.
    "snapshot-order": [
        (
            "src/http.rs",
            "    if matches!(status, Status::Ready | Status::Running) {\n"
            "        // v1 captures a stopped isolate only; the stop is the caller's job, not the\n",
            "    if false && matches!(status, Status::Ready | Status::Running) {\n"
            "        // red: capture without stopping first\n"
            "        // v1 captures a stopped isolate only; the stop is the caller's job, not the\n",
        )
    ],
    # N2: a failed restart writes `running` back whatever the backend did (the old bug).
    "snapshot-restart": [
        (
            "src/http.rs",
            "            Err(e) => {\n"
            "                let _ = state\n"
            "                    .db\n"
            "                    .set_status(&tenant, &sandbox_id, Status::Stopped)\n"
            "                    .await;\n"
            "                return Err(snapshot_failure(e, \"snapshot_committed_restart_failed\"));\n"
            "            }\n",
            "            Err(_) => Status::Running, // red: the row claims a running guest\n",
        )
    ],
    # N5: the key is released by the handler, so a dropped future keeps it spent.
    "key-release": [
        (
            "src/http.rs",
            "    let _ = state\n"
            "        .db\n"
            "        .release_key(&principal.tenant_id, &principal.id, key)\n"
            "        .await;\n"
            "}\n",
            "    let _ = (key, &principal.id); // red: the failed attempt keeps its key\n"
            "}\n",
        )
    ],
    # N11: startup does not reconcile a row left `snapshotting`.
    "reconcile-startup": [
        (
            "src/catalog.rs",
            "        tx.execute(\n"
            "            \"update sandbox set status = 'stopped', updated_at = $1 where status = 'snapshotting'\",\n"
            "            &[&now],\n"
            "        )\n"
            "        .await\n"
            "        .map_err(db)?;\n",
            "        // red: a restart leaves `snapshotting` rows behind\n",
        )
    ],
    # P1: only a `running` row is stopped before a capture, so a booted `ready` guest is
    # captured live (the fake refuses it).
    "snapshot-ready-stop": [
        (
            "src/http.rs",
            "    if matches!(status, Status::Ready | Status::Running) {\n",
            "    if status == Status::Running {\n",
        )
    ],
    # P1: the start route starts a guest that a `ready` row already names as booted.
    "start-ready": [
        (
            "src/http.rs",
            "        Status::Ready => {\n"
            "            if !state\n",
            "        Status::Ready => {\n"
            "            // red: start a guest that is already booted\n"
            "            let (t, i) = (principal.tenant_id.clone(), id.clone());\n"
            "            run_adapter(state.adapter.clone(), move |a| a.start(&t, &i)).await?;\n"
            "            if !state\n",
        )
    ],
    # P3(b): a failed stop leaves the row `snapshotting` with the guest booted.
    "failed-stop-restore": [
        (
            "src/http.rs",
            "            // The stop failed, so the guest is still booted. A booted guest is `running`\n"
            "            // (the trait says so) and `snapshotting -> ready` is not a lifecycle edge, so\n"
            "            // that is the honest row. Nothing is published or spent.\n"
            "            let _ = state\n"
            "                .db\n"
            "                .set_status(&tenant, &sandbox_id, Status::Running)\n"
            "                .await;\n"
            "            fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;\n",
            "            // red: the row stays `snapshotting` and nothing is freed\n"
            "            let _ = (&tenant, &sandbox_id, &snapshot_id, &key);\n",
        )
    ],
    # P5: the snapshot's compare-and-set is never taken, so a row that moved is captured.
    "snapshot-claim": [
        (
            "src/http.rs",
            "    if !state\n"
            "        .db\n"
            "        .set_status_from(&tenant, &sandbox_id, status, Status::Snapshotting)\n"
            "        .await?\n"
            "    {\n",
            "    if false && !state\n"
            "        .db\n"
            "        .set_status_from(&tenant, &sandbox_id, status, Status::Snapshotting)\n"
            "        .await?\n"
            "    {\n",
        )
    ],
    # P5: the first exec's compare-and-set runs but its result is ignored, so a claimed row
    # is still exec'd. The statement runs, so the check queues and the red lands on the 409.
    "exec-claim": [
        (
            "src/http.rs",
            "    if sandbox.status == Status::Ready\n"
            "        && !state\n"
            "            .db\n"
            "            .set_status_from(&principal.tenant_id, &id, Status::Ready, Status::Running)\n"
            "            .await?\n"
            "    {\n"
            "        let now = state\n"
            "            .db\n"
            "            .sandbox(&principal.tenant_id, &id)\n"
            "            .await?\n"
            "            .ok_or(Error::NotFound)?;\n"
            "        if now.status != Status::Running {\n"
            "            return Err(Error::Conflict(\"sandbox_not_ready\"));\n"
            "        }\n"
            "    }\n",
            "    if sandbox.status == Status::Ready {\n"
            "        let _ = state\n"
            "            .db\n"
            "            .set_status_from(&principal.tenant_id, &id, Status::Ready, Status::Running)\n"
            "            .await?;\n"
            "    }\n",
        )
    ],
    # P4: the start route's claim runs but its result is ignored, so a moved row is started
    # anyway. The statement runs, so the check queues and the red lands on the 409.
    "start-claim": [
        (
            "src/http.rs",
            "            if !state\n"
            "                .db\n"
            "                .set_status_from(&principal.tenant_id, &id, Status::Stopped, Status::Running)\n"
            "                .await?\n"
            "            {\n"
            "                return Err(Error::Conflict(\"sandbox_busy\"));\n"
            "            }\n",
            "            let _ = state\n"
            "                .db\n"
            "                .set_status_from(&principal.tenant_id, &id, Status::Stopped, Status::Running)\n"
            "                .await?;\n",
        )
    ],
    # P5: `serve` no longer reconciles before it answers.
    "serve-reconcile": [
        (
            "src/http.rs",
            "    if let Err(e) = db.reconcile_startup().await {\n"
            "        eprintln!(\"castellan-api: reconcile: {e}\");\n"
            "        return Err(std::io::Error::other(\"catalog reconcile failed\"));\n"
            "    }\n",
            "    // red: serve no longer reconciles\n",
        )
    ],
    # P6: the startup reconcile keeps the key of a `creating` row it marks `failed`.
    "reconcile-create-key": [
        (
            "src/catalog.rs",
            "        // Before the update: these are the keys that named the `creating` rows.\n"
            "        tx.execute(\n"
            "            \"delete from idempotency\n"
            "             where resource_id in (select id from sandbox where status = 'creating')\",\n"
            "            &[],\n"
            "        )\n"
            "        .await\n"
            "        .map_err(db)?;\n",
            "        // red: the create key stays spent\n",
        )
    ],
    # P2: the distinct code is what tells the caller the guest may still be running.
    "adapter-status-code": [
        (
            "src/lib.rs",
            "            | Error::Deadline(c)\n"
            "            | Error::AdapterStatus(c) => c,\n",
            "            | Error::Deadline(c) => c,\n"
            "            Error::AdapterStatus(_) => \"adapter_failure\",\n",
        )
    ],
    # Q1: the start undo is dropped, so a failed start leaves `running` over a stopped guest.
    "start-undo": [
        (
            "src/http.rs",
            "        let _ = state\n"
            "            .db\n"
            "            .set_status_from(&tenant, &id, Status::Running, Status::Stopped)\n"
            "            .await;\n",
            "        let _ = (&tenant, &id); // red: the claim is not undone\n",
        )
    ],
    # Q2/Q4(b): a commit failure keeps `snapshotting`, the pending row and the key.
    "commit-failure-cleanup": [
        (
            "src/http.rs",
            "        eprintln!(\"castellan-api: snapshot commit failed: {e}\");\n"
            "        let _ = state\n"
            "            .db\n"
            "            .set_status(&tenant, &sandbox_id, Status::Stopped)\n"
            "            .await;\n"
            "        fail_snapshot(&state, &principal, &key, &tenant, &snapshot_id).await;\n"
            "        return Err(Error::AdapterStatus(\"snapshot_not_published\"));\n",
            "        // red: nothing is settled or freed\n"
            "        return Err(Error::AdapterStatus(\"snapshot_not_published\"));\n",
        )
    ],
    # Q4(c): the status guard is skipped, so a moved row reaches the edge table and leaks a
    # pending snapshot and its key.
    "snapshot-status-guard": [
        (
            "src/http.rs",
            "    if !matches!(status, Status::Ready | Status::Running | Status::Stopped) {\n",
            "    if false && !matches!(status, Status::Ready | Status::Running | Status::Stopped) {\n",
        )
    ],
    # Q4(e): a stopped row is stopped again (the capture block runs for every state).
    "snapshot-stopped-restop": [
        (
            "src/http.rs",
            "    if matches!(status, Status::Ready | Status::Running) {\n",
            "    if true {\n",
        )
    ],
    # Q4(h): the compensating destroy of a created guest is skipped.
    "compensating-destroy-create": [
        (
            "src/http.rs",
            "        if !destroy_guest(&state, &principal.tenant_id, &id).await {\n"
            "            eprintln!(\n"
            "                \"castellan-api: compensating destroy failed for create {} ({e})\",\n"
            "                id\n"
            "            );\n"
            "        }\n",
            "        if false && !destroy_guest(&state, &principal.tenant_id, &id).await {\n"
            "            eprintln!(\"red\");\n"
            "        }\n",
        )
    ],
    # Q4(h): the compensating destroy of a branch guest is skipped.
    "compensating-destroy-branch": [
        (
            "src/http.rs",
            "        if !destroy_guest(&state, &principal.tenant_id, &id).await {\n"
            "            eprintln!(\n"
            "                \"castellan-api: compensating destroy failed for branch {} ({e})\",\n"
            "                id\n"
            "            );\n"
            "        }\n",
            "        if false && !destroy_guest(&state, &principal.tenant_id, &id).await {\n"
            "            eprintln!(\"red\");\n"
            "        }\n",
        )
    ],
    # Q4(d): the branch's unfenced-guest code falls back to a plain adapter failure.
    "branch-fence-code": [
        (
            "src/http.rs",
            "            // Same as create: the branch booted, the fence failed and the destroy failed, so\n"
            "            // the guest may still be running.\n"
            "            \"fence_failed_guest_running\"\n",
            "            \"adapter_failure\"\n",
        )
    ],
    # Q4(f): the snapshot task is awaited inline, so a dropped request drops the work.
    "snapshot-spawn": [
        (
            "src/http.rs",
            "            let task = tokio::spawn(snapshot_now(\n"
            "                state.clone(),\n"
            "                principal.clone(),\n"
            "                key,\n"
            "                spec,\n"
            "                sandbox.status,\n"
            "            ));\n"
            "            task.await.map_err(join)??;\n",
            "            snapshot_now(state.clone(), principal.clone(), key, spec, sandbox.status)\n"
            "                .await?;\n",
        )
    ],
    # Q4(f): the branch task is awaited inline, so a dropped request drops the work.
    "branch-spawn": [
        (
            "src/http.rs",
            "            let task = tokio::spawn(branch_now(state.clone(), principal.clone(), key, spec));\n"
            "            // The key is freed inside the task: a dropped request future must not spend it.\n"
            "            task.await.map_err(join)??;\n",
            "            // red: awaited inline, so a dropped request drops the work\n"
            "            branch_now(state.clone(), principal.clone(), key, spec).await?;\n",
        )
    ],
    # Q4: the caller's byte cap is not clamped to EXEC_CAP.
    "exec-cap-clamp": [
        (
            "src/http.rs",
            "        limit: body.max_bytes.unwrap_or(EXEC_CAP).min(EXEC_CAP),\n",
            "        limit: body.max_bytes.unwrap_or(EXEC_CAP),\n",
        )
    ],
    # Q4: a single argument longer than 4096 bytes is accepted.
    "argv-length": [
        (
            "src/http.rs",
            "    if body.argv.is_empty() || body.argv.len() > 64 || body.argv.iter().any(|a| a.len() > 4096) {\n",
            "    if body.argv.is_empty() || body.argv.len() > 64 {\n",
        )
    ],
    # Q4: the token list ignores its cursor.
    "token-cursor": [
        (
            "src/catalog.rs",
            "                   and ($3::bigint is null or (created_at, id) < ($3::bigint, $4::text))\n",
            "                   and ($3::bigint is null or true)\n",
        )
    ],
    # A4b: an agent-issued approval passes the human check.
    "approval-not-human": [
        ("src/catalog.rs", "    if kind != \"human\" {\n", "    if false {\n")
    ],
    # A4b: an expired approval passes.
    "approval-expired": [
        ("src/catalog.rs", "    if expires_at <= now {\n", "    if false {\n")
    ],
    # A4b: an approval for another image passes.
    "approval-image": [
        ("src/catalog.rs", "    if approval_image != image_id {\n", "    if false {\n")
    ],
    # A4b: an approval for another resource class passes.
    "approval-class": [
        ("src/catalog.rs", "    if approval_class != resource_class {\n", "    if false {\n")
    ],
    # A4b: a TTL above the approval's ceiling passes.
    "approval-ttl": [
        ("src/catalog.rs", "    if ttl > max_ttl {\n", "    if false {\n")
    ],
    # A4b: both create count guards are ignored, so a 1/1 grant is never exhausted and a race
    # creates two sandboxes.
    "approval-counts": [
        (
            "src/catalog.rs",
            "    if lifetime >= max_lifetime as i64 {\n",
            "    if false {\n",
        ),
        (
            "src/catalog.rs",
            "    if concurrent >= max_concurrent as i64 {\n",
            "    if false {\n",
        ),
    ],
    # A4b: expiry destroys before revoking (the revoke is skipped).
    "sweep-revoke": [
        (
            "src/http.rs",
            "        db.revoke_lease(&lease.tenant_id, &lease.id, now).await?;\n",
            "        // red: access is not revoked before the destroy\n",
        )
    ],
    # A4b: the failed-row sweep does not call the adapter.
    "failed-sweep-destroy": [
        (
            "src/http.rs",
            "        match adapter.destroy(&tenant, &id) {\n",
            "        match Ok::<(), AdapterError>(()) {\n",
        )
    ],
    # A4b: publication accepts an approval not issued by a human.
    "publication-human": [
        (
            "src/catalog.rs",
            "                   and p.kind = 'human' and a.expires_at > $4\",\n",
            "                   and p.kind is not null and a.expires_at > $4\",\n",
        )
    ],
    # A4b: the dead create keeps its lease.
    "reconcile-lease-release": [
        (
            "src/catalog.rs",
            "        tx.execute(\n"
            "            \"update lease set released_at = $1\n"
            "             where released_at is null\n"
            "               and sandbox_id in (select id from sandbox where status = 'creating')\",\n"
            "            &[&now],\n"
            "        )\n"
            "        .await\n"
            "        .map_err(db)?;\n",
            "        // red: the dead create keeps an active lease\n",
        )
    ],
    # A4b: serve does not replay expiries.
    "serve-expiry-sweep": [
        (
            "src/http.rs",
            "    if let Err(e) = sweep_leases(&db, adapter.as_ref(), now).await {\n"
            "        eprintln!(\"castellan-api: lease sweep: {e}\");\n"
            "    }\n",
            "    // red: serve does not replay expiries\n",
        )
    ],
    # Q2: the capture-failure code collapses back to a plain adapter failure.
    "snapshot-code": [
        (
            "src/http.rs",
            "        return Err(snapshot_failure(e, \"snapshot_failed_sandbox_stopped\"));\n",
            "        return Err(Error::Adapter(\"red\".into()));\n",
        )
    ],
    # Q3: the fake execs a stopped guest instead of refusing it.
    "fake-guest-stopped": [
        (
            "src/adapter.rs",
            "        // Exec does not boot: the catalog's first exec moves `ready` to `running`, and the\n"
            "        // guest was already running from `create`. A stopped guest has no process to exec.\n"
            "        if !guest.running {\n"
            "            return Err(AdapterError::Failed(\"guest_stopped\"));\n"
            "        }\n",
            "        // red: a stopped guest is exec'd anyway\n",
        )
    ],
    # Q4: `bind` no longer applies the loopback rule.
    "bind-loopback": [
        (
            "src/http.rs",
            "pub async fn bind(addr: SocketAddr) -> Result<tokio::net::TcpListener> {\n"
            "    loopback_only(addr)?;\n",
            "pub async fn bind(addr: SocketAddr) -> Result<tokio::net::TcpListener> {\n",
        )
    ],
    # A4b: serve does not sweep failed rows.
    "serve-failed-sweep": [
        (
            "src/http.rs",
            "    if let Err(e) = sweep_failed(&db, adapter.as_ref()).await {\n"
            "        eprintln!(\"castellan-api: failed-row sweep: {e}\");\n"
            "    }\n",
            "    // red: serve does not sweep failed rows\n",
        )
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
