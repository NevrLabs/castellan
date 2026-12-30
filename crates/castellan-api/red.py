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
    "cross-tenant-revoke":     [
        (
            'src/catalog.rs',
            '                "update token set revoked_at = $3\n                 where tenant_id = $1 and id = $2 and revoked_at is null",\n',
            '                "update token set revoked_at = $3\n                 where ($1::text is not null) and id = $2 and revoked_at is null",\n',
        ),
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
    "destroy-order":     [
        (
            'src/http.rs',
            '        let (tenant, owned) = (principal.tenant_id.clone(), id.clone());\n        match run_adapter(state.adapter.clone(), move |a| a.destroy(&tenant, &owned)).await {\n            Ok(()) | Err(Error::NotFound) => {}\n            Err(e) => return Err(e),\n        }\n        state.db.close_destroyed(&principal.tenant_id, &id).await?;\n',
            '        state.db.close_destroyed(&principal.tenant_id, &id).await?;\n        let (tenant, owned) = (principal.tenant_id.clone(), id.clone());\n        match run_adapter(state.adapter.clone(), move |a| a.destroy(&tenant, &owned)).await {\n            Ok(()) | Err(Error::NotFound) => {}\n            Err(e) => return Err(e),\n        }\n',
        ),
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
            '                 where tenant_id = $1 and id = $2 and state = \'committed\'",\n                &[&tenant, &id],',
            '                 where ($1::text is not null) and id = $2 and state = \'committed\'",\n                &[&tenant, &id],',
        ),
    ],
    "tenant-paths-lease":     [
        (
            'src/catalog.rs',
            '                 from lease\n                 where tenant_id = $1\n',
            '                 from lease\n                 where ($1::text is not null)\n',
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
    # N5: a failed attempt keeps its key spent.
    "key-release": [
        (
            "src/catalog.rs",
            '        tx.execute(\n'
            '            "delete from idempotency where tenant_id = $1 and resource_id = $2",\n'
            '            &[&tenant, &id],\n'
            '        )\n'
            '        .await\n'
            '        .map_err(db)?;\n'
            '        tx.commit().await.map_err(db)?;\n'
            '        Ok(true)\n',
            '        // red: the failed attempt keeps its key\n'
            '        tx.commit().await.map_err(db)?;\n'
            '        Ok(true)\n',
        )
    ],
    # N11: startup does not reconcile a row left `snapshotting`.
    "reconcile-startup":     [
        (
            'src/catalog.rs',
            '                "update sandbox set status = \'stopped\', updated_at = $1\n                 where status = \'snapshotting\' returning tenant_id, id",\n',
            '                "select tenant_id, id from sandbox where $1::bigint is null",\n',
        ),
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
            "    if status == Status::Ready\n"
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
            "    if status == Status::Ready {\n"
            "        let _ = state\n"
            "            .db\n"
            "            .set_status_from(&principal.tenant_id, &id, Status::Ready, Status::Running)\n"
            "            .await?;\n"
            "    }\n",
        )
    ],
    # P4: the start route's claim runs but its result is ignored, so a moved row is started
    # anyway. The statement runs, so the check queues and the red lands on the 409.
    "start-claim":     [
        (
            'src/http.rs',
            '    if !state\n        .db\n        .set_status_from(&tenant, &id, Status::Stopped, Status::Running)\n        .await?\n    {\n        return Err(Error::Conflict("sandbox_busy"));\n    }\n',
            '    let _ = state\n        .db\n        .set_status_from(&tenant, &id, Status::Stopped, Status::Running)\n        .await?;\n',
        ),
    ],
    # P5: `serve` no longer reconciles before it answers.
    # P6: the startup reconcile keeps the key of a `creating` row it marks `failed`.
    "reconcile-create-key": [
        (
            "src/catalog.rs",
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
            "            | Error::Saturated(c)\n"
            "            | Error::AdapterStatus(c) => c,\n",
            "            | Error::Saturated(c) => c,\n"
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
    "snapshot-status-guard":     [
        (
            'src/catalog.rs',
            '        if !matches!(status, Status::Ready | Status::Running | Status::Stopped) {\n            return Err(Error::Conflict("sandbox_not_ready"));\n        }\n',
            '        if false && !matches!(status, Status::Ready | Status::Running | Status::Stopped) {\n            return Err(Error::Conflict("sandbox_not_ready"));\n        }\n',
        ),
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
            '        if fail_attempt(&state, &principal.tenant_id, &id).await\n'
            '            && !destroy_guest(&state, &principal.tenant_id, &id).await\n'
            '        {\n'
            '            eprintln!(\n'
            '                "castellan-api: compensating destroy failed for create {} ({e})",\n'
            '                id\n'
            '            );\n'
            '        }\n',
            '        fail_attempt(&state, &principal.tenant_id, &id).await; // red\n',
        )
    ],
    # Q4(h): the compensating destroy of a branch guest is skipped.
    "compensating-destroy-branch": [
        (
            "src/http.rs",
            '        if fail_attempt(&state, &principal.tenant_id, &id).await\n'
            '            && !destroy_guest(&state, &principal.tenant_id, &id).await\n'
            '        {\n'
            '            eprintln!(\n'
            '                "castellan-api: compensating destroy failed for branch {} ({e})",\n'
            '                id\n'
            '            );\n'
            '        }\n',
            '        fail_attempt(&state, &principal.tenant_id, &id).await; // red\n',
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
            "    let work = snapshot_owned(state, principal, key, id, body);\n    tokio::spawn(work).await.map_err(join)?",
            "    let work = snapshot_owned(state, principal, key, id, body);\n    work.await",
        )
    ],
    # Q4(f): the branch task is awaited inline, so a dropped request drops the work.
    "branch-spawn": [
        (
            "src/http.rs",
            "    let work = branch_owned(state, principal, key, id, body);\n    tokio::spawn(work).await.map_err(join)?",
            "    let work = branch_owned(state, principal, key, id, body);\n    work.await",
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
    # Q4: the token list ignores its cursor. `$4` must stay referenced or the statement stops
    # executing and the red is a 500 instead of the cursor assertion (N2).
    "token-cursor": [
        (
            "src/catalog.rs",
            "                   and ($3::bigint is null or (created_at, id) < ($3::bigint, $4::text))\n",
            "                   and ($3::bigint is null or ($4::text is not null) or true)\n",
        )
    ],
    # A4b: an agent-issued approval passes the human check.
    "approval-not-human": [
        ("src/catalog.rs", "    if kind != \"human\" {\n", "    if false {\n")
    ],
    # A4b: an expired approval passes.
    "approval-expired": [
        ("src/catalog.rs", "\n    if expires_at <= now {\n", "\n    if false {\n")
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
        ("src/catalog.rs", "\n    if ttl > max_ttl {\n", "\n    if false {\n")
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
            "\n    if concurrent >= max_concurrent as i64 {\n",
            "\n    if false {\n",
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
    "failed-sweep-destroy":     [
        (
            'src/http.rs',
            '        match adapter_within(adapter.clone(), deadline, move |a| a.destroy(&t, &i)).await {\n            Ok(()) | Err(Error::NotFound) => {\n                db.close_destroyed(&tenant, &id).await?;\n',
            '        match Ok::<(), Error>(()) {\n            Ok(()) | Err(Error::NotFound) => {\n                let _ = (&t, &i); // red: no backend call\n                db.close_destroyed(&tenant, &id).await?;\n',
        ),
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
    "serve-expiry-sweep":     [
        (
            'src/http.rs',
            '    let leases = sweep_leases_with(db, adapter.clone(), deadline).await;\n',
            '    let leases: Result<SweepReport> = Ok(SweepReport::default()); // red: no expiry replay\n',
        ),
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
    "serve-failed-sweep":     [
        (
            'src/http.rs',
            '    let failed = sweep_failed_with(db, adapter.clone(), deadline).await;\n',
            '    let failed: Result<SweepReport> = Ok(SweepReport::default()); // red: no failed-row sweep\n',
        ),
    ],
    # --- fix round 1 -------------------------------------------------------------------
    # R1: a branch is a create. `approval_required` stays, so the red lands on the gate's own
    # refusals (image, class, expiry, issuer, counts) instead of on the `not null` column.
    "branch-gate": [
        (
            "src/catalog.rs",
            "        let expires_at = gate(\n"
            "            &tx,\n"
            "            tenant,\n"
            "            approval_id,\n"
            "            &image_id,\n"
            "            resource_class,\n"
            "            ttl_seconds,\n"
            "            now,\n"
            "        )\n"
            "        .await?;\n",
            "        approval_id.ok_or(Error::BadRequest(\"approval_required\"))?;\n"
            "        let _ = (&image_id, resource_class, ttl_seconds);\n"
            "        let expires_at = now + 60_000; // red: the branch is not gated\n",
        )
    ],
    # R1: a branch takes a lease exactly like a create. Without the lease it has no TTL and
    # the expiry sweep never sees it.
    "branch-lease": [
        (
            "src/catalog.rs",
            "        tx.execute(\n"
            "            \"insert into branch (id, tenant_id, snapshot_id, sandbox_id, created_at)\n"
            "             values ($1, $2, $3, $4, $5)\",\n"
            "            &[&format!(\"br-{id}\"), &tenant, &snapshot_id, &id, &now],\n"
            "        )\n"
            "        .await\n"
            "        .map_err(db)?;\n"
            "        tx.execute(\n"
            "            \"insert into lease\n"
            "               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)\n"
            "             values ($1, $2, $3, 1, $4, $5, $6)\",\n"
            "            &[\n"
            "                &format!(\"ls-{}\", crate::random_hex(8)),\n"
            "                &tenant,\n"
            "                &id,\n"
            "                &expires_at,\n"
            "                &now,\n"
            "                &resource_class,\n"
            "            ],\n"
            "        )\n"
            "        .await\n"
            "        .map_err(db)?;\n",
            "        tx.execute(\n"
            "            \"insert into branch (id, tenant_id, snapshot_id, sandbox_id, created_at)\n"
            "             values ($1, $2, $3, $4, $5)\",\n"
            "            &[&format!(\"br-{id}\"), &tenant, &snapshot_id, &id, &now],\n"
            "        )\n"
            "        .await\n"
            "        .map_err(db)?;\n"
            "        let _ = (expires_at, resource_class); // red: the branch has no lease\n",
        )
    ],
    # R2: the lease guard on each guest-facing route, one case each so a single revert cannot
    # hide behind another.
    "lease-guard-exec": [
        (
            "src/http.rs",
            "    state.db.lease_usable(&principal.tenant_id, &id).await?;\n"
            "    let permit = state.adapter_gate.capacity()?;\n",
            "    // red: exec does not read the lease\n"
            "    let permit = state.adapter_gate.capacity()?;\n",
        )
    ],
    "lease-guard-start": [
        (
            "src/http.rs",
            "    state.db.lease_usable(&principal.tenant_id, &id).await?;\n    match status {\n",
            "    // red: start does not read the lease\n    match status {\n",
        )
    ],
    "lease-guard-put": [
        (
            "src/http.rs",
            "    state.db.lease_usable(&principal.tenant_id, &id).await?;\n"
            "    if !valid_path(&query.path) {\n"
            "        return Err(Error::BadRequest(\"invalid_path\"));\n"
            "    }\n"
            "    let (tenant, path) = (principal.tenant_id.clone(), query.path.clone());\n"
            "    let bytes = data.len();\n",
            "    // red: put does not read the lease\n"
            "    if !valid_path(&query.path) {\n"
            "        return Err(Error::BadRequest(\"invalid_path\"));\n"
            "    }\n"
            "    let (tenant, path) = (principal.tenant_id.clone(), query.path.clone());\n"
            "    let bytes = data.len();\n",
        )
    ],
    "lease-guard-get": [
        (
            "src/http.rs",
            "    state.db.lease_usable(&principal.tenant_id, &id).await?;\n"
            "    if !valid_path(&query.path) {\n"
            "        return Err(Error::BadRequest(\"invalid_path\"));\n"
            "    }\n"
            "    let tenant = principal.tenant_id;\n"
            "    let data = run_adapter_locked(&state, move |a| {\n",
            "    // red: get does not read the lease\n"
            "    if !valid_path(&query.path) {\n"
            "        return Err(Error::BadRequest(\"invalid_path\"));\n"
            "    }\n"
            "    let tenant = principal.tenant_id;\n"
            "    let data = run_adapter_locked(&state, move |a| {\n",
        )
    ],
    "lease-guard-snapshot": [
        (
            "src/catalog.rs",
            "        lease_live(&tx, tenant, sandbox_id, now).await?;\n",
            "        // red: a capture does not read the lease\n",
        )
    ],
    # R3: the claim lives in the spawned task. Awaiting the task inline drops the undo with a
    # request future that hits the deadline.
    "start-spawn": [
        (
            "src/http.rs",
            "            let task = tokio::spawn(start);\n            task.await.map_err(join)??;",
            "            start.await?;",
        )
    ],
    # R4(a): the two counts are two guards. Removing one leaves the other green on the old
    # fixture; these checks name each one on its own.
    "approval-lifetime": [
        ("src/catalog.rs", "    if lifetime >= max_lifetime as i64 {\n", "    if false {\n")
    ],
    "approval-concurrent": [
        (
            "src/catalog.rs",
            "\n    if concurrent >= max_concurrent as i64 {\n",
            "\n    if false {\n",
        )
    ],
    # R4(b): the gate's tenant predicate.
    "gate-tenant": [
        (
            "src/catalog.rs",
            "             where a.tenant_id = $1 and a.id = $2\n             for update of a\",\n",
            "             where ($1::text is not null) and a.id = $2\n             for update of a\",\n",
        )
    ],
    # R4(c): a widen's tenant predicate, and the `greatest` that stops it narrowing.
    "widen-tenant":     [
        (
            'src/catalog.rs',
            '                   widened_at     = $8\n                 where tenant_id = $1 and id = $2",\n',
            '                   widened_at     = $8\n                 where ($1::text is not null) and id = $2",\n',
        ),
    ],
    "widen-narrow": [
        (
            "src/catalog.rs",
            "               max_ttl_seconds = greatest(max_ttl_seconds, $3),\n",
            "               max_ttl_seconds = $3,\n",
        )
    ],
    # R4(d): the row lock the counts are read under.
    "gate-lock": [
        (
            "src/catalog.rs",
            "\n             for update of a\",\n",
            "\n             -- red: the counts are read without the row lock\n\",\n",
        )
    ],
    # R4(e): the two codes nothing named.
    "invalid-ttl": [
        ("src/catalog.rs", "\n    if ttl < 1 {\n", "\n    if false {\n")
    ],
    "mint-limits": [
        (
            "src/http.rs",
            "    if max_ttl_seconds < 1 || max_concurrent < 1 || max_lifetime < 1 {\n",
            "    if false {\n",
        )
    ],
    "mint-ttl-bound": [
        (
            "src/http.rs",
            "    if max_ttl_seconds > crate::APPROVAL_MAX_TTL_SECONDS {\n",
            "    if false {\n",
        )
    ],
    # R4(g): a failed destroy that closes the row anyway.
    "failed-sweep-failure": [
        (
            "src/http.rs",
            "            Err(e) => {\n"
            "                eprintln!(\"castellan-api: failed-row sweep could not destroy {id}: {e:?}\");\n"
            "                report.failed.push(id);\n",
            "            Err(e) => {\n"
            "                eprintln!(\"castellan-api: failed-row sweep could not destroy {id}: {e:?}\");\n"
            "                let _ = db.close_destroyed(&tenant, &id).await; // red\n"
            "                report.failed.push(id);\n",
        )
    ],
    # R4(g): `NotFound` is success, not a failure to report.
    "failed-sweep-notfound": [
        (
            "src/http.rs",
            "        match adapter_within(adapter.clone(), deadline, move |a| a.destroy(&t, &i)).await {\n"
            "            Ok(()) | Err(Error::NotFound) => {\n",
            "        match adapter_within(adapter.clone(), deadline, move |a| a.destroy(&t, &i)).await {\n"
            "            Ok(()) => {\n",
        )
    ],
    # R4(h): both lease-release paths.
    "lease-release-create": [
        (
            "src/catalog.rs",
            '        tx.execute(\n'
            '            "update lease set released_at = $3\n'
            '             where tenant_id = $1 and sandbox_id = $2 and released_at is null",\n'
            '            &[&tenant, &id, &now],\n'
            '        )\n'
            '        .await\n'
            '        .map_err(db)?;\n',
            '        // red: a failed attempt keeps its lease\n',
        )
    ],
    "lease-release-destroy": [
        (
            "src/catalog.rs",
            '    tx.execute(\n'
            '        "update lease set released_at = $3\n'
            '         where tenant_id = $1 and sandbox_id = $2 and released_at is null",\n'
            '        &[&tenant, &id, &now],\n'
            '    )\n'
            '    .await\n'
            '    .map_err(db)?;\n',
            "    // red: a destroyed sandbox keeps its lease\n",
        )
    ],
    # Note: this probe mutates the write, not the predicate — `and false` keeps the statement
    # valid and references `$3`, so the red is the 403 the check expects, not a 500.
    # R7: a revoked approval is refused at use, and the revoke really writes the column.
    "approval-revoked": [
        ("src/catalog.rs", "\n    if revoked_at.is_some() {\n", "\n    if false {\n")
    ],
    "approval-revoke-write": [
        (
            "src/catalog.rs",
            "                \"update approval set revoked_at = $3\n                 where tenant_id = $1 and id = $2 and revoked_at is null\",\n",
            "                \"update approval set revoked_at = $3\n                 where tenant_id = $1 and id = $2 and false\",\n",
        )
    ],
    # R8: a clock that cannot be read must refuse, not read as time 0.
    "clock-fail-gate": [
        (
            "src/catalog.rs",
            "        // Fail closed: a clock that cannot be read refuses the create instead of granting a\n"
            "        // lease that never expires.\n"
            "        let now = self.now()?;\n",
            "        let now = now_ms(); // red: a dead clock is time 0\n",
        )
    ],
    "clock-fail-sweep": [
        (
            "src/http.rs",
            "    let now = db.now()?;\n    let leases = db.expired_leases(now, \"ephemeral\").await?;\n",
            "    let now = crate::now_ms(); // red: a dead clock is time 0\n"
            "    let leases = db.expired_leases(now, \"ephemeral\").await?;\n",
        )
    ],
    # R9: the expiry sweep must not destroy a persistent isolate.
    "expiry-kind": [
        (
            "src/catalog.rs",
            "                 where l.released_at is null and l.expires_at <= $1 and s.kind = $2\n",
            "                 where l.released_at is null and l.expires_at <= $1 and $2::text is not null\n",
        )
    ],
    # R9: one control plane per catalog.
    "instance-lock": [
        (
            "src/http.rs",
            "    match db.try_instance_lock().await {\n",
            "    match Ok::<bool, Error>(true) {\n",
        )
    ],
    # R9: a reconciled `stopped` row has its guest stopped.
    "reconcile-stop": [
        (
            "src/http.rs",
            "    for (tenant, id) in stopped {\n"
            "        let (t, i) = (tenant.clone(), id.clone());\n"
            "        if let Err(e) =\n"
            "            adapter_within(adapter.clone(), REQUEST_TIMEOUT, move |a| a.stop(&t, &i)).await\n"
            "        {\n"
            "            eprintln!(\"castellan-api: stop of reconciled row {id}: {e:?}\");\n"
            "        }\n"
            "    }\n",
            "    let _ = stopped; // red: the guest is left booted under a `stopped` row\n",
        )
    ],
    # R10: the gated class reaches the adapter and is stored on the lease.
    "class-to-adapter": [
        (
            "src/http.rs",
            "                image: body.image.clone(),\n"
            "                kind: body.kind.clone(),\n"
            "                resource_class: body.resource_class.clone(),\n",
            "                image: body.image.clone(),\n"
            "                kind: body.kind.clone(),\n"
            "                resource_class: default_class(), // red: the class never leaves the gate\n",
        )
    ],
    "lease-class": [
        (
            "src/catalog.rs",
            "        // The lease is the TTL grant, written with the row so a create that dies is\n"
            "        // reconciled (the startup reconcile releases the leases of `creating` rows).\n"
            "        tx.execute(\n"
            "            \"insert into lease\n"
            "               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)\n"
            "             values ($1, $2, $3, 1, $4, $5, $6)\",\n"
            "            &[\n"
            "                &format!(\"ls-{}\", crate::random_hex(8)),\n"
            "                &tenant,\n"
            "                &id,\n"
            "                &expires_at,\n"
            "                &now,\n"
            "                &resource_class,\n"
            "            ],\n"
            "        )\n",
            "        // The lease is the TTL grant, written with the row so a create that dies is\n"
            "        // reconciled (the startup reconcile releases the leases of `creating` rows).\n"
            "        tx.execute(\n"
            "            \"insert into lease\n"
            "               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)\n"
            "             values ($1, $2, $3, 1, $4, $5, $6)\",\n"
            "            &[\n"
            "                &format!(\"ls-{}\", crate::random_hex(8)),\n"
            "                &tenant,\n"
            "                &id,\n"
            "                &expires_at,\n"
            "                &now,\n"
            "                &\"default\", // red: the lease does not carry the gated class\n"
            "            ],\n"
            "        )\n",
        )
    ],
    # R11: a version-1 catalog is refused, and a v2 catalog without the gate's structural
    # half is refused too.
    "schema-v1": [
        (
            "src/catalog.rs",
            "        if version != SCHEMA_VERSION {\n",
            "        if false {\n",
        )
    ],
    "schema-gated": [
        ("src/catalog.rs", "        if !gated {\n", "        if false {\n")
    ],
    # R12: the CLI sends the contract the server enforces.
    "cli-mint":     [
        (
            'src/cli.rs',
            '                "image": image,\n                "max_ttl_seconds": ttl,\n',
            '                "image": image,\n                "max_ttls_seconds": ttl, // red: unknown field\n',
        ),
    ],
    # R5: serve must reconcile before the listener accepts. Spawning it instead is the
    # "beside accept" shape the check has to tell apart.
    "serve-reconcile-beside": [
        (
            "src/http.rs",
            "    let stopped = match db.reconcile_startup().await {\n"
            "        Ok(stopped) => stopped,\n"
            "        Err(e) => {\n"
            "            eprintln!(\"castellan-api: reconcile: {e}\");\n"
            "            return Err(std::io::Error::other(\"catalog reconcile failed\"));\n"
            "        }\n"
            "    };\n",
            "    let stopped: Vec<(String, String)> = Vec::new();\n"
            "    let reconciler = db.clone();\n"
            "    tokio::spawn(async move {\n"
            "        let _ = reconciler.reconcile_startup().await; // red: reconcile beside accept\n"
            "    });\n",
        ),
    ],
    # N1(c): the startup sweep is its own guard. Moving only the sweep beside accept has to
    # fail the sweep's check, and moving only the reconcile has to fail the reconcile's.
    "serve-sweep-beside": [
        (
            "src/http.rs",
            '    if let Err(e) = sweep_once_with_gate(&state, REQUEST_TIMEOUT).await {\n        eprintln!("castellan-api: startup sweep: {e}");\n        return Err(std::io::Error::other("startup sweep failed"));\n    }\n',
            '    let swept = state.clone();\n    tokio::spawn(async move {\n        let _ = sweep_once_with_gate(&swept, REQUEST_TIMEOUT).await; // red: sweep beside accept\n    });\n',
        ),
    ],
    # N1(d): serve carries on after a startup sweep failure instead of refusing to start.
    "serve-startup-sweep": [
        (
            "src/http.rs",
            '    if let Err(e) = sweep_once_with_gate(&state, REQUEST_TIMEOUT).await {\n        eprintln!("castellan-api: startup sweep: {e}");\n        return Err(std::io::Error::other("startup sweep failed"));\n    }\n',
            '    if let Err(e) = sweep_once_with_gate(&state, REQUEST_TIMEOUT).await {\n        eprintln!("castellan-api: startup sweep: {e}"); // red: serve carries on\n    }\n',
        ),
    ],
    # N1(b): no periodic pass at all. The check that drives a lease through expiry can only
    # fail in its own wait for the destroy, which is how an absent action shows.
    "sweep-loop": [
        (
            "src/http.rs",
            "    spawn_sweep_supervisor(state.clone(), period);\n",
            "    let _ = period; // red: no periodic pass\n",
        )
    ],
    # N1(a): revocation without expiry. The fixture revokes a lease that has not expired.
    "revoked-lease-guard": [
        (
            "src/catalog.rs",
            "            if revoked_at.is_some() || expires_at <= now {\n",
            "            if expires_at <= now {\n",
        )
    ],
    # N1(h): the branch's own gated class never reaches the adapter.
    "branch-class": [
        (
            "src/http.rs",
            "                snapshot_id: snap.id.clone(),\n"
            "                resource_class: body.resource_class.clone(),\n",
            "                snapshot_id: snap.id.clone(),\n"
            "                resource_class: default_class(), // red: the branch's class is dropped\n",
        )
    ],
    # N1(j): the capture path reads the wall clock instead of the catalog's clock.
    "clock-fail-snapshot": [
        (
            "src/catalog.rs",
            "        let now = self.now()?;\n"
            "        // Both refusals belong inside this transaction",
            "        let now = now_ms(); // red: a dead clock is time 0 on the capture path\n"
            "        // Both refusals belong inside this transaction",
        )
    ],
    # N1(j): the branch path reads the wall clock instead of the catalog's clock.
    "clock-fail-branch": [
        (
            "src/catalog.rs",
            "        let now = self.now()?;\n"
            "        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {\n            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {\n                Some(prior) => Ok(Reserve::Replay(prior)),\n                None => Err(Error::Conflict(\"idempotency_race\")),\n            };\n        }\n        // A branch inherits",
            "        let now = now_ms();\n"
            "        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {\n            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {\n                Some(prior) => Ok(Reserve::Replay(prior)),\n                None => Err(Error::Conflict(\"idempotency_race\")),\n            };\n        }\n        // A branch inherits",
        )
    ],
    # N1(e): the approval revoke's tenant predicate.
    "cross-tenant-approval-revoke": [
        (
            "src/catalog.rs",
            '                "update approval set revoked_at = $3\n                 where tenant_id = $1 and id = $2 and revoked_at is null",\n',
            '                "update approval set revoked_at = $3\n                 where ($1::text is not null) and id = $2 and revoked_at is null",\n',
        )
    ],
    # A7 B1: drop the persistent-resume recovery pass in reconcile_startup so an interrupted
    # resume falls through into the generic creating -> failed pass.
    "a7-b1-reconcile-resume": [
        (
            "src/catalog.rs",
            "            \"update sandbox set status = 'parked', updated_at = $1\n"
            "             where kind = 'persistent'\n"
            "               and status = 'creating'\n"
            "               and exists (\n"
            "                 select 1 from snapshot sn\n"
            "                 where sn.tenant_id = sandbox.tenant_id and sn.sandbox_id = sandbox.id and sn.state = 'committed'\n"
            "               )\",",
            "            \"update sandbox set status = 'parked', updated_at = $1 where false\",",
        )
    ],
    # A7 M2: hardcode Status::Stopped on stop-failure rollback in park_now, misreporting a
    # still-running sandbox as stopped.
    "a7-m2-rollback-status": [
        (
            "src/http.rs",
            ".rollback_park(&tenant, &id, &snapshot_id, prior_status)",
            ".rollback_park(&tenant, &id, &snapshot_id, Status::Stopped)",
        )
    ],
    # A7 M3: drop the per-isolate lock check in sweep_orphan_guests_with_gate so an orphan sweep
    # can race an in-flight resume and destroy its guest.
    "a7-m3-sweep-lock": [
        (
            "src/http.rs",
            "        let Some(lock) = gate.try_lock_isolate(&entry.sandbox_id) else {\n"
            "            continue;\n"
            "        };",
            "        let lock = gate.try_lock_isolate(&entry.sandbox_id);",
        )
    ],
    "a7-late-rollback": [
        (
            "src/http.rs",
            "state.db.rollback_resume(&tenant, &id, &lease_id).await?;",
            "state.db.rollback_resume(&tenant, &id, &lease_id).await.ok();",
        )
    ],
    "a7-lost-park": [
        (
            "src/catalog.rs",
            "if removed != 1 {",
            "if false && removed != 1 {",
        )
    ],
    "a7-stale-park": [
        (
            "src/catalog.rs",
            "and sn.id = $3 and sn.state = 'committed'",
            "and $3::text is not null and sn.state = 'committed'",
        )
    ],
    "a7-stale-resume": [
        (
            "src/http.rs",
            "let snapshot = self.db.resumed_snapshot(tenant, id, lease).await?;",
            "let snapshot = self.db.resumed_snapshot(tenant, id, lease).await.unwrap_or_default();",
        )
    ],
    "a7-generation": [
        (
            "src/catalog.rs",
            "and consistency = 'stopped' and id = $3",
            "and consistency = 'stopped' and $3::text is not null order by created_at desc limit 1",
        )
    ],
    "a7-persistent-branch": [
        (
            "src/catalog.rs",
            "if kind == \"persistent\" && !allow_persistent {",
            "if false && kind == \"persistent\" && !allow_persistent {",
        )
    ],
    "a7-saturated-grant": [
        (
            "src/http.rs",
            "let (_iso_lock, _, _permit) = match state.admit_lifecycle(tenant, &id).await {",
            "let (_iso_lock, _) = match state.locked_sandbox(tenant, &id).await {",
        )
    ],
    "a7-saturated-snapshot": [
        (
            "src/http.rs",
            "let (_lock, status, _permit) = match state.admit_lifecycle(tenant, &id).await {",
            "let (_lock, status) = match state.locked_sandbox(tenant, &id).await {",
        )
    ],
    "a7-delete-lock": [
        (
            "src/http.rs",
            '    let lock = match state.locked_sandbox(tenant, &id).await {\n'
            '        Ok((_, Status::Destroyed))',
            '    let lock = match Ok::<_, Error>(((), Status::Ready)) {\n'
            '        Ok((_, Status::Destroyed))',
        )
    ],
    "a7-replay-snapshot": [
        (
            "src/http.rs",
            "return state.snapshot_replay(tenant, &prior).await;",
            "return Err(Error::Conflict(\"isolate_busy\"));",
        )
    ],
    "a7-replay-resume": [
        (
            "src/http.rs",
            "return state.resume_replay(tenant, &id, &prior).await;",
            "return Err(Error::Conflict(\"isolate_busy\"));",
        )
    ],
    "a7-replay-park": [
        (
            "src/http.rs",
            "return state.park_replay(tenant, &id, &prior).await;",
            "return Err(Error::Conflict(\"isolate_busy\"));",
        )
    ],
    "a7-grant": [
        (
            "src/catalog.rs",
            "set status = 'creating', resume_approval_id = $3",
            "set status = 'creating', resume_approval_id = $3, approval_id = $3",
        )
    ],
    "a7-expired": [
        (
            "src/catalog.rs",
            "if row.get::<_, i64>(0) <= now {",
            "if false && row.get::<_, i64>(0) <= now {",
        )
    ],
    "a7-consistency": [
        (
            "src/catalog.rs",
            "if consistency != Consistency::Stopped {",
            "if false && consistency != Consistency::Stopped {",
        )
    ],
    "a7-foreign": [
        (
            "src/http.rs",
            '        self.db.sandbox(tenant, id).await?.ok_or(Error::NotFound)?;\n'
            '        let lock = self.adapter_gate.lock_isolate(id)?;\n',
            "        let lock = self.adapter_gate.lock_isolate(id)?;\n",
        )
    ],
    "a7-n1-park-cleanup": [
        (
            "src/http.rs",
            "    if !destroy_guest(&state, &tenant, &id).await {",
            "    drop(_park_lock);\n    if !destroy_guest(&state, &tenant, &id).await {",
        )
    ],
    "a7-n2-tenant-mismatch": [
        (
            "src/http.rs",
            "Some((owner, _)) if owner != entry.tenant =>",
            "Some((owner, _)) if false && owner != entry.tenant =>",
        )
    ],
    "a7-n2-late-destroy": [
        ("src/http.rs", "            let _sweep_lock = lock;", "            // lock stays with the caller"),
    ],
    "a7-n2-not-found": [
        (
            "src/http.rs",
            "        match result {\n            Ok(()) => report.destroyed += 1,",
            "        match result {\n            Ok(()) | Err(Error::NotFound) => report.destroyed += 1,",
        )
    ],
    # A7 M8: allow switching away from a still-active grant.
    "a7-m8-approval-still-active": [
        (
            "src/catalog.rs",
            "                if orig_rev.is_none() && orig_exp > now {\n"
            "                    return Err(Error::Conflict(\"approval_still_active\"));\n"
            "                }",
            "                if false && orig_rev.is_none() && orig_exp > now {\n"
            "                    return Err(Error::Conflict(\"approval_still_active\"));\n"
            "                }",
        )
    ],
    # Lifecycle follow-ups to PR #12.
    "a7-foreign-hold": [
        (
            "src/http.rs",
            '        self.db.sandbox(tenant, id).await?.ok_or(Error::NotFound)?;\n'
            '        let lock = self.adapter_gate.lock_isolate(id)?;\n',
            '        let lock = self.adapter_gate.lock_isolate(id);\n'
            '        self.db.sandbox(tenant, id).await?.ok_or(Error::NotFound)?;\n'
            '        let lock = lock?;\n',
        )
    ],
    "a7-start-claim": [
        (
            "src/http.rs",
            '    let _permit = state.adapter_gate.capacity()?;\n'
            '    // Claim inside the task: a snapshot that claimed the row is a 409, not a guest\n'
            '    // started inside its capture window.\n'
            '    if !state\n'
            '        .db\n'
            '        .set_status_from(&tenant, &id, Status::Stopped, Status::Running)\n'
            '        .await?\n'
            '    {\n'
            '        return Err(Error::Conflict("sandbox_busy"));\n'
            '    }\n',
            '    // Claim inside the task: a snapshot that claimed the row is a 409, not a guest\n'
            '    // started inside its capture window.\n'
            '    if !state\n'
            '        .db\n'
            '        .set_status_from(&tenant, &id, Status::Stopped, Status::Running)\n'
            '        .await?\n'
            '    {\n'
            '        return Err(Error::Conflict("sandbox_busy"));\n'
            '    }\n'
            '    let _permit = state.adapter_gate.capacity()?;\n',
        )
    ],
    "a7-saturated-park": [
        (
            "src/http.rs",
            'let (park_lock, _, _permit) = match state.admit_lifecycle(tenant, &id).await {',
            'let (park_lock, _) = match state.locked_sandbox(tenant, &id).await {',
        )
    ],
    "a7-disabled-park": [
        (
            "src/http.rs",
            '    let snapshot_id = format!("sn-park-{}", crate::random_hex(8));\n'
            '    if !state.allow_persistent {',
            '    let snapshot_id = format!("sn-park-{}", crate::random_hex(8));\n'
            '    if false {',
        )
    ],
    "a7-disabled-resume": [
        (
            "src/http.rs",
            '    // The worker owns exclusion before reservation and through publication or rollback.\n'
            '    if !state.allow_persistent {',
            '    // The worker owns exclusion before reservation and through publication or rollback.\n'
            '    if false {',
        )
    ],
    "a7-pending-park": [
        (
            "src/http.rs",
            'self.db.check_park(tenant, id, prior).await?;',
            'let _ = self.db.check_park(tenant, id, prior).await;',
        )
    ],
    "a7-pending-resume": [
        (
            "src/catalog.rs",
            "s.status in ('ready','running','stopped')\n"
            '                   and l.id = $3',
            "s.status in ('creating','ready','running','stopped')\n"
            '                   and l.id = $3',
        )
    ],
    "a7-lost-snapshot": [
        (
            "src/catalog.rs",
            '\n'
            '                   and resource_id in (select id from gone)",',
            '",',
        )
    ],
    "a7-live-create": [
        (
            "src/http.rs",
            '        if fail_attempt(&state, &principal.tenant_id, &id).await\n'
            '            && !destroy_guest(&state, &principal.tenant_id, &id).await\n'
            '        {\n'
            '            eprintln!(\n'
            '                "castellan-api: compensating destroy failed for create {} ({e})",\n'
            '                id\n'
            '            );\n'
            '        }\n',
            '        fail_attempt(&state, &principal.tenant_id, &id).await;\n'
            '        if !destroy_guest(&state, &principal.tenant_id, &id).await\n'
            '        {\n'
            '            eprintln!(\n'
            '                "castellan-api: compensating destroy failed for create {} ({e})",\n'
            '                id\n'
            '            );\n'
            '        }\n',
        )
    ],
    "a7-live-branch": [
        (
            "src/http.rs",
            '        if fail_attempt(&state, &principal.tenant_id, &id).await\n'
            '            && !destroy_guest(&state, &principal.tenant_id, &id).await\n'
            '        {\n'
            '            eprintln!(\n'
            '                "castellan-api: compensating destroy failed for branch {} ({e})",\n'
            '                id\n'
            '            );\n'
            '        }\n',
            '        fail_attempt(&state, &principal.tenant_id, &id).await;\n'
            '        if !destroy_guest(&state, &principal.tenant_id, &id).await\n'
            '        {\n'
            '            eprintln!(\n'
            '                "castellan-api: compensating destroy failed for branch {} ({e})",\n'
            '                id\n'
            '            );\n'
            '        }\n',
        )
    ],
    "a7-closed-attempt": [
        (
            "src/catalog.rs",
            'return Ok(ended.is_some());',
            'return Ok(false && ended.is_some());',
        )
    ],
    "a7-unsettled-attempt": [
        (
            "src/http.rs",
            '            eprintln!("castellan-api: could not settle the failed attempt {id}: {e}");\n'
            '            false\n',
            '            eprintln!("castellan-api: could not settle the failed attempt {id}: {e}");\n'
            '            true\n',
        )
    ],
    "a7-delete-replay": [
        (
            "src/http.rs",
            '                Some(row) if row.status == Status::Destroyed => Ok(destroyed(&id)),\n',
            '                Some(row) if false && row.status == Status::Destroyed => Ok(destroyed(&id)),\n',
        )
    ],
    # AE1: lease expiry parks a persistent isolate and settles a row left `creating`.
    "a7-expiry-parks": [
        (
            "src/http.rs",
            '    let parks = sweep_parks(state, deadline).await;\n',
            '    let parks: Result<SweepReport> = Ok(SweepReport::default());\n',
        )
    ],
    "a7-expiry-successor": [
        (
            "src/http.rs",
            '    if !state.db.revoke_lease(&tenant, &lease.id, now).await? {\n',
            '    if !state.db.revoke_lease(&tenant, &lease.id, now).await? && false {\n',
        )
    ],
    "a7-expiry-lock": [
        (
            "src/http.rs",
            '        match state.adapter_gate.lock_isolate(&id) {\n',
            '        match AdapterGate::new(1).lock_isolate(&id) {\n',
        )
    ],
    "a7-expiry-retry": [
        (
            "src/http.rs",
            '            Err(_) if tries > 0 => tries -= 1,\n',
            '            Err(_) if false && tries > 0 => tries -= 1,\n',
        )
    ],
    "a7-expiry-disabled": [
        (
            "src/http.rs",
            'so the local copy stays.\n    if !state.allow_persistent {\n',
            'so the local copy stays.\n    if false {\n',
        )
    ],
    "a7-expiry-late": [
        (
            "src/http.rs",
            '        let park = tokio::spawn(park_expired(state.clone(), lease, now));\n',
            '        let park = async {\n            Ok::<_, tokio::task::JoinError>(park_expired(state.clone(), lease, now).await)\n        };\n',
        )
    ],
    "a7-expiry-creating": [
        (
            "src/http.rs",
            '    if status == Status::Creating {\n',
            '    if false && status == Status::Creating {\n',
        )
    ],
    "a7-expiry-resumed": [
        (
            "src/http.rs",
            '        if lease.resumed {\n',
            '        if false && lease.resumed {\n',
        )
    ],
    # AE3: the connection really drops at COMMIT, so the worker cannot know the outcome.
    "a7-cut-create": [
        (
            "src/http.rs",
            '            eprintln!("castellan-api: could not settle the failed attempt {id}: {e}");\n            false\n',
            '            eprintln!("castellan-api: could not settle the failed attempt {id}: {e}");\n            true\n',
        )
    ],
    "a7-cut-park": [
        (
            "src/http.rs",
            '        return Err(e);\n    }\n    // Drop local copy ONLY AFTER catalog commit',
            '        let _ = destroy_guest(&state, &tenant, &id).await;\n        return Err(e);\n    }\n    // Drop local copy ONLY AFTER catalog commit',
        )
    ],
    "a7-cut-resume": [
        (
            "src/http.rs",
            'state.db.rollback_resume(&tenant, &id, &lease_id).await?;',
            'state.db.rollback_resume(&tenant, &id, &lease_id).await.ok();',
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
