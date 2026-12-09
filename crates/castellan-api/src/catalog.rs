//! Postgres catalog: the source of truth (docs/concept.md §5.5).
//!
//! Startup applies the DDL only to a completely empty catalog. A stamped catalog is checked
//! against [`SCHEMA_VERSION`] *and* against the exact table/column set, and refused on any
//! difference — never reset, never upgraded by guessing (port-inventory §12 row S3: refuse a
//! foreign schema; the predecessor's lesson was that trusting the stamp alone accepts a
//! half-migrated catalog).
//!
//! ponytail: one connection behind a mutex. Correct and small; the ceiling is serialised DB
//! work. Swap in a pool when a measured load needs it.

use std::sync::Arc;

use tokio::sync::Mutex;
use tokio_postgres::{Client, NoTls, Transaction};

use crate::{Error, Result, Status, now_ms};

pub const SCHEMA_VERSION: i32 = 2;
const DDL: &str = concat!(
    include_str!("../migrations/0001_catalog.sql"),
    "\n",
    include_str!("../migrations/0002_approvals_leases.sql"),
);

/// The exact shape this build writes. Startup compares it with the live catalog, so a
/// catalog created by a different build of the same version is refused instead of used.
const EXPECTED_COLUMNS: &[(&str, &[&str])] = &[
    (
        "approval",
        &[
            "id",
            "tenant_id",
            "issued_by",
            "image_id",
            "resource_class",
            "max_ttl_seconds",
            "max_concurrent",
            "max_lifetime",
            "expires_at",
            "created_at",
        ],
    ),
    (
        "branch",
        &["id", "tenant_id", "snapshot_id", "sandbox_id", "created_at"],
    ),
    ("castellan_schema", &["version", "applied_at"]),
    (
        "idempotency",
        &[
            "tenant_id",
            "principal_id",
            "key",
            "operation",
            "fingerprint",
            "resource_id",
            "created_at",
        ],
    ),
    ("image", &["id", "tenant_id", "name", "created_at"]),
    (
        "job",
        &[
            "id",
            "tenant_id",
            "sandbox_id",
            "kind",
            "state",
            "created_at",
        ],
    ),
    (
        "lease",
        &[
            "id",
            "tenant_id",
            "sandbox_id",
            "fencing_token",
            "expires_at",
            "released_at",
            "created_at",
            "revoked_at",
        ],
    ),
    (
        "principal",
        &["id", "tenant_id", "kind", "name", "created_at"],
    ),
    (
        "sandbox",
        &[
            "id",
            "tenant_id",
            "image_id",
            "kind",
            "status",
            "created_by",
            "created_at",
            "updated_at",
            "approval_id",
        ],
    ),
    (
        "snapshot",
        &[
            "id",
            "tenant_id",
            "sandbox_id",
            "name",
            "state",
            "created_by",
            "created_at",
        ],
    ),
    ("tenant", &["id", "name", "created_at"]),
    (
        "token",
        &[
            "id",
            "tenant_id",
            "principal_id",
            "hash",
            "issued_by",
            "created_at",
            "expires_at",
            "revoked_at",
        ],
    ),
];

fn expected_columns() -> String {
    let mut all: Vec<String> = EXPECTED_COLUMNS
        .iter()
        .flat_map(|(table, columns)| columns.iter().map(move |c| format!("{table}.{c}")))
        .collect();
    all.sort();
    all.join(",")
}

fn db(e: tokio_postgres::Error) -> Error {
    Error::Db(e.to_string())
}

#[derive(Clone)]
pub struct Db {
    client: Arc<Mutex<Client>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Sandbox {
    pub id: String,
    pub image: String,
    pub kind: String,
    pub status: Status,
    pub created_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Snapshot {
    pub id: String,
    pub sandbox_id: String,
    pub name: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Lease {
    pub id: String,
    pub sandbox_id: String,
    pub fencing_token: i64,
    pub expires_at: i64,
    pub released_at: Option<i64>,
    /// Every list item carries the position a client pages from; without it `/v1/leases`
    /// rows past the first page were unreachable.
    pub created_at: i64,
}

/// One approval row, as the gate and the two approval routes read it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Approval {
    pub id: String,
    pub issued_by: String,
    pub image: String,
    pub resource_class: String,
    pub max_ttl_seconds: i64,
    pub max_concurrent: i32,
    pub max_lifetime: i32,
    pub expires_at: i64,
    pub created_at: i64,
}

/// An active lease whose TTL has run out: the sweep revokes it, then destroys the guest.
#[derive(Debug, Clone)]
pub struct ExpiredLease {
    pub id: String,
    pub tenant_id: String,
    pub sandbox_id: String,
}

/// What one sweep did, so the caller can log a failure instead of hiding it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub seen: usize,
    pub destroyed: usize,
    /// Sandbox ids whose guest could not be destroyed. Empty is success.
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TokenRow {
    pub id: String,
    pub principal_id: String,
    pub issued_by: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reserve {
    New,
    /// The key was used before for this principal, operation and payload: same resource.
    Replay(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Revoked {
    Now,
    Already,
    Unknown,
}

/// The token row joined with its principal, as authentication needs it.
pub struct TokenAuth {
    pub principal_id: String,
    pub tenant_id: String,
    pub kind: String,
    pub hash: String,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// A keyset position: the last row's `(created_at, id)`.
pub type After<'a> = Option<(i64, &'a str)>;

fn split_after(after: After<'_>) -> (Option<i64>, Option<&str>) {
    match after {
        Some((created_at, id)) => (Some(created_at), Some(id)),
        None => (None, None),
    }
}

impl Db {
    pub async fn open(url: &str) -> Result<Db> {
        let (client, connection) = tokio_postgres::connect(url, NoTls).await.map_err(db)?;
        tokio::spawn(async move {
            // The connection task owns the socket; a closed DB shows up as query errors.
            let _ = connection.await;
        });
        let db = Db {
            client: Arc::new(Mutex::new(client)),
        };
        db.ensure_schema().await?;
        Ok(db)
    }

    async fn ensure_schema(&self) -> Result<()> {
        let client = self.client.lock().await;
        let stamped: Option<String> = client
            .query_one("select to_regclass('public.castellan_schema')::text", &[])
            .await
            .map_err(db)?
            .get(0);
        if stamped.is_none() {
            let occupied: bool = client
                .query_one(
                    "select exists (select 1 from pg_tables where schemaname = 'public')",
                    &[],
                )
                .await
                .map_err(db)?
                .get(0);
            if occupied {
                return Err(Error::Schema(
                    "catalog has tables but no castellan_schema stamp; refusing to initialize a foreign schema"
                        .into(),
                ));
            }
            client.batch_execute(DDL).await.map_err(db)?;
            return Ok(());
        }
        let version: i32 = client
            .query_one("select version from castellan_schema", &[])
            .await
            .map_err(db)?
            .get(0);
        if version != SCHEMA_VERSION {
            return Err(Error::Schema(format!(
                "catalog schema version {version}, this build expects {SCHEMA_VERSION}; refusing, no reset"
            )));
        }
        let have: String = client
            .query_one(
                // `collate "C"` on both sides: Rust sorts `String` by bytes, and the gate's
                // cluster is `--no-locale`, so a locale-aware database order could differ
                // from this build's expectation without either side being wrong.
                "select coalesce(string_agg(table_name || '.' || column_name, ',' order by
                    (table_name || '.' || column_name) collate \"C\"), '')
                 from information_schema.columns where table_schema = 'public'",
                &[],
            )
            .await
            .map_err(db)?
            .get(0);
        let want = expected_columns();
        if have != want {
            return Err(Error::Schema(format!(
                "catalog version {version} does not have this build's columns; refusing. have: {have}"
            )));
        }
        Ok(())
    }

    /// Reconcile what a dead process left behind. Called once by `serve`, not by
    /// [`Db::open`]: `bootstrap` opens the same catalog while `serve` may be running, and it
    /// must not fail every in-flight create of a live control plane.
    ///
    /// - `creating`: nothing can be in flight at start, so the process died mid-create.
    ///   The idempotency key that named it is freed in the same transaction: a key that
    ///   replays a `failed` row would never let the caller retry.
    /// - `snapshotting`: the capture died with it. The local copy is kept (§3 failure edge)
    ///   and the row becomes `stopped`, which the start route can lift.
    /// - `pending` snapshots and the idempotency keys that named them: nothing was
    ///   published, so a retry must be a new attempt, not a 409 for ever.
    ///
    /// ponytail: single instance. Two control planes on one catalog need a heartbeat.
    pub async fn reconcile_startup(&self) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let now = now_ms();
        // Before the update: these are the keys that named the `creating` rows.
        tx.execute(
            "delete from idempotency
             where resource_id in (select id from sandbox where status = 'creating')",
            &[],
        )
        .await
        .map_err(db)?;
        // A create that died before its guest booted leaves the lease `reserve_sandbox`
        // wrote. It never granted access to anything, so release it with the row.
        tx.execute(
            "update lease set released_at = $1
             where released_at is null
               and sandbox_id in (select id from sandbox where status = 'creating')",
            &[&now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "update sandbox set status = 'failed', updated_at = $1 where status = 'creating'",
            &[&now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "update sandbox set status = 'stopped', updated_at = $1 where status = 'snapshotting'",
            &[&now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "delete from idempotency
             where resource_id in (select id from snapshot where state = 'pending')",
            &[],
        )
        .await
        .map_err(db)?;
        tx.execute("delete from snapshot where state = 'pending'", &[])
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    pub async fn ping(&self) -> Result<()> {
        let client = self.client.lock().await;
        client.query_one("select 1", &[]).await.map_err(db)?;
        Ok(())
    }

    /// The token and the principal must agree on the tenant: a row whose token names one
    /// tenant and whose principal names another authenticates as nobody.
    pub async fn token(&self, id: &str) -> Result<Option<TokenAuth>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select t.principal_id, t.tenant_id, p.kind, t.hash, t.expires_at, t.revoked_at
                 from token t join principal p on p.id = t.principal_id and p.tenant_id = t.tenant_id
                 where t.id = $1",
                &[&id],
            )
            .await
            .map_err(db)?;
        Ok(row.map(|r| TokenAuth {
            principal_id: r.get(0),
            tenant_id: r.get(1),
            kind: r.get(2),
            hash: r.get(3),
            expires_at: r.get(4),
            revoked_at: r.get(5),
        }))
    }

    pub async fn principal_kind(&self, tenant: &str, id: &str) -> Result<Option<String>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select kind from principal where tenant_id = $1 and id = $2",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        Ok(row.map(|r| r.get(0)))
    }

    pub async fn image_id(&self, tenant: &str, name: &str) -> Result<Option<String>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select id from image where tenant_id = $1 and name = $2",
                &[&tenant, &name],
            )
            .await
            .map_err(db)?;
        Ok(row.map(|r| r.get(0)))
    }

    pub async fn sandbox(&self, tenant: &str, id: &str) -> Result<Option<Sandbox>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select s.id, i.name, s.kind, s.status, s.created_at
                 from sandbox s join image i on i.id = s.image_id and i.tenant_id = s.tenant_id
                 where s.tenant_id = $1 and s.id = $2",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        row.map(row_to_sandbox).transpose()
    }

    pub async fn sandboxes(
        &self,
        tenant: &str,
        limit: i64,
        after: After<'_>,
    ) -> Result<Vec<Sandbox>> {
        let (after_at, after_id) = split_after(after);
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select s.id, i.name, s.kind, s.status, s.created_at
                 from sandbox s join image i on i.id = s.image_id and i.tenant_id = s.tenant_id
                 where s.tenant_id = $1
                   and ($2::bigint is null or (s.created_at, s.id) < ($2::bigint, $3::text))
                 order by s.created_at desc, s.id desc
                 limit $4",
                &[&tenant, &after_at, &after_id, &limit],
            )
            .await
            .map_err(db)?;
        rows.into_iter().map(row_to_sandbox).collect()
    }

    /// Reserves the key, the sandbox row and its lease. The approval gate runs here, in the
    /// same transaction and after the replay check: a replay of a successful create is
    /// answered even if its approval has since expired, while every new create locks its
    /// approval row (`for update`) before counting, so a concurrent race consumes exactly
    /// one.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_sandbox(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        operation: &str,
        fingerprint: &str,
        id: &str,
        image_id: &str,
        kind: &str,
        approval_id: Option<&str>,
        resource_class: &str,
        ttl_seconds: Option<i64>,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = now_ms();
        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        let expires_at = gate(
            &tx,
            tenant,
            approval_id,
            image_id,
            resource_class,
            ttl_seconds,
            now,
        )
        .await?;
        tx.execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ($1, $2, $3, $4, 'creating', $5, $6, $6, $7)",
            &[&id, &tenant, &image_id, &kind, &principal, &now, &approval_id],
        )
        .await
        .map_err(db)?;
        // The lease is the TTL grant, written with the row so a create that dies is
        // reconciled (the startup reconcile releases the leases of `creating` rows).
        tx.execute(
            "insert into lease (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at)
             values ($1, $2, $3, 1, $4, $5)",
            &[
                &format!("ls-{}", crate::random_hex(8)),
                &tenant,
                &id,
                &expires_at,
                &now,
            ],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    /// Reserves the key and the snapshot's id, and writes the row as `pending`: invisible
    /// until the backend actually captured the generation.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_snapshot(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        operation: &str,
        fingerprint: &str,
        id: &str,
        sandbox_id: &str,
        name: &str,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = now_ms();
        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        tx.execute(
            "insert into snapshot (id, tenant_id, sandbox_id, name, state, created_by, created_at)
             values ($1, $2, $3, $4, 'pending', $5, $6)",
            &[&id, &tenant, &sandbox_id, &name, &principal, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    /// The capture succeeded: the generation becomes visible.
    pub async fn commit_snapshot(&self, tenant: &str, id: &str) -> Result<()> {
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update snapshot set state = 'committed'
                 where tenant_id = $1 and id = $2 and state = 'pending'",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        if changed != 1 {
            return Err(Error::Conflict("snapshot_not_pending"));
        }
        Ok(())
    }

    /// The capture failed: nothing is published and the key is free again.
    pub async fn discard_snapshot(&self, tenant: &str, id: &str) -> Result<()> {
        let client = self.client.lock().await;
        client
            .execute(
                "delete from snapshot where tenant_id = $1 and id = $2 and state = 'pending'",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        Ok(())
    }

    /// A failed attempt releases its key, so a corrected retry is not a replay.
    pub async fn release_key(&self, tenant: &str, principal: &str, key: &str) -> Result<()> {
        let client = self.client.lock().await;
        client
            .execute(
                "delete from idempotency where tenant_id = $1 and principal_id = $2 and key = $3",
                &[&tenant, &principal, &key],
            )
            .await
            .map_err(db)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_branch(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        operation: &str,
        fingerprint: &str,
        id: &str,
        snapshot_id: &str,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = now_ms();
        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        // A branch inherits its snapshot's parent image and kind, and gets a fresh identity
        // (the adapter does that; the catalog only records provenance in `branch`).
        let inserted = tx
            .execute(
                "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
                 select $1, $2, s.image_id, s.kind, 'creating', $4, $5, $5
                 from sandbox s
                 join snapshot sn on sn.sandbox_id = s.id and sn.tenant_id = s.tenant_id
                 where sn.tenant_id = $2 and sn.id = $3 and sn.state = 'committed'",
                &[&id, &tenant, &snapshot_id, &principal, &now],
            )
            .await
            .map_err(db)?;
        if inserted != 1 {
            return Err(Error::NotFound);
        }
        tx.execute(
            "insert into branch (id, tenant_id, snapshot_id, sandbox_id, created_at)
             values ($1, $2, $3, $4, $5)",
            &[&format!("br-{id}"), &tenant, &snapshot_id, &id, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    /// Read-modify-write under `for update`: the lifecycle table is the only authority.
    pub async fn set_status(&self, tenant: &str, id: &str, to: Status) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let row = tx
            .query_opt(
                "select status from sandbox where tenant_id = $1 and id = $2 for update",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Err(Error::NotFound);
        };
        let from: String = row.get(0);
        let from = Status::parse(&from).ok_or_else(|| Error::Db("unknown status".into()))?;
        if from == to {
            // No transition happens, so no edge is needed: a duplicate destroy or a
            // concurrent first exec must not turn into a spurious conflict.
            return Ok(());
        }
        if !crate::can_transition(from, to) {
            return Err(Error::Conflict("invalid_transition"));
        }
        tx.execute(
            "update sandbox set status = $3, updated_at = $4 where tenant_id = $1 and id = $2",
            &[&tenant, &id, &to.as_str(), &now_ms()],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Compare-and-set. The only way a route enters a state a concurrent request could also
    /// claim: `false` means the row was no longer in `from`, and nothing was written.
    pub async fn set_status_from(
        &self,
        tenant: &str,
        id: &str,
        from: Status,
        to: Status,
    ) -> Result<bool> {
        if from == to || !crate::can_transition(from, to) {
            return Err(Error::Conflict("invalid_transition"));
        }
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update sandbox set status = $4, updated_at = $5
                 where tenant_id = $1 and id = $2 and status = $3",
                &[&tenant, &id, &from.as_str(), &to.as_str(), &now_ms()],
            )
            .await
            .map_err(db)?;
        Ok(changed == 1)
    }

    /// Only a committed generation is a snapshot: a pending row is a capture in progress.
    pub async fn snapshot(&self, tenant: &str, id: &str) -> Result<Option<Snapshot>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select id, sandbox_id, name, created_at from snapshot
                 where tenant_id = $1 and id = $2 and state = 'committed'",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        Ok(row.map(|r| Snapshot {
            id: r.get(0),
            sandbox_id: r.get(1),
            name: r.get(2),
            created_at: r.get(3),
        }))
    }

    pub async fn leases(&self, tenant: &str, limit: i64, after: After<'_>) -> Result<Vec<Lease>> {
        let (after_at, after_id) = split_after(after);
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select id, sandbox_id, fencing_token, expires_at, released_at, created_at
                 from lease
                 where tenant_id = $1
                   and ($2::bigint is null or (created_at, id) < ($2::bigint, $3::text))
                 order by created_at desc, id desc
                 limit $4",
                &[&tenant, &after_at, &after_id, &limit],
            )
            .await
            .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|r| Lease {
                id: r.get(0),
                sandbox_id: r.get(1),
                fencing_token: r.get(2),
                expires_at: r.get(3),
                released_at: r.get(4),
                created_at: r.get(5),
            })
            .collect())
    }

    pub async fn insert_token(
        &self,
        tenant: &str,
        id: &str,
        principal_id: &str,
        hash: &str,
        issued_by: &str,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let client = self.client.lock().await;
        client
            .execute(
                "insert into token (id, tenant_id, principal_id, hash, issued_by, created_at, expires_at)
                 values ($1, $2, $3, $4, $5, $6, $7)",
                &[&id, &tenant, &principal_id, &hash, &issued_by, &now_ms(), &expires_at],
            )
            .await
            .map_err(db)?;
        Ok(())
    }

    /// `only` narrows the list to one token id: that is all an agent may see.
    pub async fn tokens(
        &self,
        tenant: &str,
        only: Option<&str>,
        limit: i64,
        after: After<'_>,
    ) -> Result<Vec<TokenRow>> {
        let (after_at, after_id) = split_after(after);
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select id, principal_id, issued_by, created_at, expires_at, revoked_at from token
                 where tenant_id = $1
                   and ($2::text is null or id = $2::text)
                   and ($3::bigint is null or (created_at, id) < ($3::bigint, $4::text))
                 order by created_at desc, id desc
                 limit $5",
                &[&tenant, &only, &after_at, &after_id, &limit],
            )
            .await
            .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|r| TokenRow {
                id: r.get(0),
                principal_id: r.get(1),
                issued_by: r.get(2),
                created_at: r.get(3),
                expires_at: r.get(4),
                revoked_at: r.get(5),
            })
            .collect())
    }

    pub async fn revoke_token(&self, tenant: &str, id: &str) -> Result<Revoked> {
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update token set revoked_at = $3
                 where tenant_id = $1 and id = $2 and revoked_at is null",
                &[&tenant, &id, &now_ms()],
            )
            .await
            .map_err(db)?;
        if changed == 1 {
            return Ok(Revoked::Now);
        }
        let exists = client
            .query_opt(
                "select 1 from token where tenant_id = $1 and id = $2",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?
            .is_some();
        Ok(if exists {
            Revoked::Already
        } else {
            Revoked::Unknown
        })
    }

    /// The one way a catalog can be started without hand-written SQL: a tenant, its human
    /// and that human's token, in one transaction. The token is printed once. Running it
    /// again for the same tenant name adds another human and token instead of a second
    /// tenant, which is the only recovery from a lost last credential inside A4a.
    pub async fn bootstrap(
        &self,
        tenant_name: &str,
        human_name: &str,
    ) -> Result<(String, String, String, String)> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let now = now_ms();
        // `returning` gives the existing tenant's id on conflict: one statement, so two
        // bootstraps racing on one name cannot both create a tenant.
        let tenant_id: String = tx
            .query_one(
                "insert into tenant (id, name, created_at) values ($1, $2, $3)
                 on conflict (name) do update set name = excluded.name
                 returning id",
                &[&format!("tn-{}", crate::random_hex(8)), &tenant_name, &now],
            )
            .await
            .map_err(db)?
            .get(0);
        let principal_id = format!("pr-{}", crate::random_hex(8));
        tx.execute(
            "insert into principal (id, tenant_id, kind, name, created_at)
             values ($1, $2, 'human', $3, $4)",
            &[&principal_id, &tenant_id, &human_name, &now],
        )
        .await
        .map_err(db)?;
        let (token_id, secret, token) = crate::auth::mint();
        tx.execute(
            "insert into token (id, tenant_id, principal_id, hash, issued_by, created_at)
             values ($1, $2, $3, $4, $3, $5)",
            &[
                &token_id,
                &tenant_id,
                &principal_id,
                &crate::auth::hash(&secret),
                &now,
            ],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok((tenant_id, principal_id, token_id, token))
    }

    /// One approval, with its image name, as both approval routes answer it.
    pub async fn approval(&self, tenant: &str, id: &str) -> Result<Option<Approval>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select a.id, a.issued_by, i.name, a.resource_class, a.max_ttl_seconds,
                        a.max_concurrent, a.max_lifetime, a.expires_at, a.created_at
                 from approval a
                 join image i on i.id = a.image_id and i.tenant_id = a.tenant_id
                 where a.tenant_id = $1 and a.id = $2",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        row.map(row_to_approval).transpose()
    }

    /// A human's grant. Counts, TTL and expiry are validated by the handler; the database
    /// only enforces that the issuer and image are in the same tenant.
    #[allow(clippy::too_many_arguments)]
    pub async fn mint_approval(
        &self,
        tenant: &str,
        issued_by: &str,
        image_id: &str,
        resource_class: &str,
        max_ttl_seconds: i64,
        max_concurrent: i32,
        max_lifetime: i32,
        expires_at: i64,
    ) -> Result<Approval> {
        let id = format!("apr-{}", crate::random_hex(8));
        let now = now_ms();
        let client = self.client.lock().await;
        client
            .execute(
                "insert into approval
                   (id, tenant_id, issued_by, image_id, resource_class, max_ttl_seconds,
                    max_concurrent, max_lifetime, expires_at, created_at)
                 values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &id,
                    &tenant,
                    &issued_by,
                    &image_id,
                    &resource_class,
                    &max_ttl_seconds,
                    &max_concurrent,
                    &max_lifetime,
                    &expires_at,
                    &now,
                ],
            )
            .await
            .map_err(db)?;
        drop(client);
        self.approval(tenant, &id)
            .await?
            .ok_or_else(|| Error::Db("approval vanished after insert".into()))
    }

    /// Widen only: every ceiling is raised with `greatest`, never lowered, so a PATCH can
    /// grant more and never quietly narrows an approval a create is relying on.
    pub async fn widen_approval(
        &self,
        tenant: &str,
        id: &str,
        max_ttl_seconds: i64,
        max_concurrent: i32,
        max_lifetime: i32,
        expires_at: i64,
    ) -> Result<Approval> {
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update approval set
                   max_ttl_seconds = greatest(max_ttl_seconds, $3),
                   max_concurrent = greatest(max_concurrent, $4),
                   max_lifetime   = greatest(max_lifetime, $5),
                   expires_at     = greatest(expires_at, $6)
                 where tenant_id = $1 and id = $2",
                &[
                    &tenant,
                    &id,
                    &max_ttl_seconds,
                    &max_concurrent,
                    &max_lifetime,
                    &expires_at,
                ],
            )
            .await
            .map_err(db)?;
        drop(client);
        if changed != 1 {
            return Err(Error::NotFound);
        }
        self.approval(tenant, id).await?.ok_or(Error::NotFound)
    }

    /// Publication needs a recorded human approval naming the image (§9: publishing a
    /// snapshot's disk is an explicit operator act, never an agent's). The A2 publish route
    /// is later; this is the store-level refusal it will call.
    pub async fn image_publication_approved(
        &self,
        tenant: &str,
        image_id: &str,
        approval_id: &str,
        now: i64,
    ) -> Result<bool> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select 1 from approval a
                 join principal p on p.id = a.issued_by and p.tenant_id = a.tenant_id
                 where a.tenant_id = $1 and a.id = $3 and a.image_id = $2
                   and p.kind = 'human' and a.expires_at > $4",
                &[&tenant, &image_id, &approval_id, &now],
            )
            .await
            .map_err(db)?;
        Ok(row.is_some())
    }

    /// Active leases whose TTL has run out, oldest first. The sweep revokes then destroys.
    pub async fn expired_leases(&self, now: i64) -> Result<Vec<ExpiredLease>> {
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select id, tenant_id, sandbox_id from lease
                 where released_at is null and expires_at <= $1
                 order by expires_at, id",
                &[&now],
            )
            .await
            .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|r| ExpiredLease {
                id: r.get(0),
                tenant_id: r.get(1),
                sandbox_id: r.get(2),
            })
            .collect())
    }

    /// Step one of expiry: withdraw access. `released_at` stays null until the guest is
    /// gone, so a failed destroy is retried and never looks released.
    pub async fn revoke_lease(&self, tenant: &str, id: &str, now: i64) -> Result<()> {
        let client = self.client.lock().await;
        client
            .execute(
                "update lease set revoked_at = coalesce(revoked_at, $3)
                 where tenant_id = $1 and id = $2 and released_at is null",
                &[&tenant, &id, &now],
            )
            .await
            .map_err(db)?;
        Ok(())
    }

    /// Step two of expiry: the guest is gone, so the lease ends and the sandbox is destroyed.
    pub async fn finish_expiry(
        &self,
        tenant: &str,
        lease_id: &str,
        sandbox_id: &str,
        now: i64,
    ) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        tx.execute(
            "update lease set released_at = $3, revoked_at = coalesce(revoked_at, $3)
             where tenant_id = $1 and id = $2 and released_at is null",
            &[&tenant, &lease_id, &now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "update sandbox set status = 'destroyed', updated_at = $3
             where tenant_id = $1 and id = $2 and status <> 'destroyed'",
            &[&tenant, &sandbox_id, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Every `failed` row, for the P2 sweep: a guest whose fence failed and whose destroy
    /// failed is still running and no request will ever name it again.
    pub async fn failed_sandboxes(&self) -> Result<Vec<(String, String)>> {
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select tenant_id, id from sandbox where status = 'failed' order by id",
                &[],
            )
            .await
            .map_err(db)?;
        Ok(rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    /// A destroy (manual or expiry) ends the sandbox's active lease, if any.
    pub async fn release_active_lease(
        &self,
        tenant: &str,
        sandbox_id: &str,
        now: i64,
    ) -> Result<()> {
        let client = self.client.lock().await;
        client
            .execute(
                "update lease set released_at = $3
                 where tenant_id = $1 and sandbox_id = $2 and released_at is null",
                &[&tenant, &sandbox_id, &now],
            )
            .await
            .map_err(db)?;
        Ok(())
    }
}

/// The create gate. Runs inside the reserve transaction, after the replay check and after
/// the approval row is locked `for update`, so two concurrent creates are serialised and
/// the lifetime/concurrent counts each see the other's committed row.
async fn gate(
    tx: &Transaction<'_>,
    tenant: &str,
    approval_id: Option<&str>,
    image_id: &str,
    resource_class: &str,
    ttl_seconds: Option<i64>,
    now: i64,
) -> Result<i64> {
    let approval_id = approval_id.ok_or(Error::BadRequest("approval_required"))?;
    let row = tx
        .query_opt(
            "select p.kind, a.image_id, a.resource_class, a.max_ttl_seconds,
                    a.max_concurrent, a.max_lifetime, a.expires_at
             from approval a
             join principal p on p.id = a.issued_by and p.tenant_id = a.tenant_id
             where a.tenant_id = $1 and a.id = $2
             for update of a",
            &[&tenant, &approval_id],
        )
        .await
        .map_err(db)?;
    let Some(row) = row else {
        return Err(Error::Forbidden("approval_invalid"));
    };
    let kind: String = row.get(0);
    let approval_image: String = row.get(1);
    let approval_class: String = row.get(2);
    let max_ttl: i64 = row.get(3);
    let max_concurrent: i32 = row.get(4);
    let max_lifetime: i32 = row.get(5);
    let expires_at: i64 = row.get(6);
    if kind != "human" {
        return Err(Error::Forbidden("approval_not_human"));
    }
    if expires_at <= now {
        return Err(Error::Forbidden("approval_expired"));
    }
    if approval_image != image_id {
        return Err(Error::Forbidden("approval_wrong_image"));
    }
    if approval_class != resource_class {
        return Err(Error::Forbidden("approval_wrong_resource_class"));
    }
    let ttl = ttl_seconds.unwrap_or(max_ttl);
    if ttl < 1 {
        return Err(Error::BadRequest("invalid_ttl"));
    }
    if ttl > max_ttl {
        return Err(Error::Forbidden("approval_ttl_exceeded"));
    }
    let lifetime: i64 = tx
        .query_one(
            "select count(*) from sandbox where tenant_id = $1 and approval_id = $2",
            &[&tenant, &approval_id],
        )
        .await
        .map_err(db)?
        .get(0);
    if lifetime >= max_lifetime as i64 {
        return Err(Error::Conflict("approval_exhausted"));
    }
    let concurrent: i64 = tx
        .query_one(
            "select count(*) from sandbox
             where tenant_id = $1 and approval_id = $2
               and status not in ('failed', 'destroyed')",
            &[&tenant, &approval_id],
        )
        .await
        .map_err(db)?
        .get(0);
    if concurrent >= max_concurrent as i64 {
        return Err(Error::Conflict("approval_exhausted"));
    }
    Ok(now + ttl * 1000)
}

fn row_to_approval(row: tokio_postgres::Row) -> Result<Approval> {
    Ok(Approval {
        id: row.get(0),
        issued_by: row.get(1),
        image: row.get(2),
        resource_class: row.get(3),
        max_ttl_seconds: row.get(4),
        max_concurrent: row.get(5),
        max_lifetime: row.get(6),
        expires_at: row.get(7),
        created_at: row.get(8),
    })
}

fn row_to_sandbox(row: tokio_postgres::Row) -> Result<Sandbox> {
    let status: String = row.get(3);
    Ok(Sandbox {
        id: row.get(0),
        image: row.get(1),
        kind: row.get(2),
        status: Status::parse(&status).ok_or_else(|| Error::Db("unknown status".into()))?,
        created_at: row.get(4),
    })
}

/// The stored answer for this key, if it is the same principal, operation and payload.
async fn replay(
    tx: &Transaction<'_>,
    tenant: &str,
    principal: &str,
    key: &str,
    operation: &str,
    fingerprint: &str,
) -> Result<Option<String>> {
    let row = tx
        .query_opt(
            "select operation, fingerprint, resource_id from idempotency
             where tenant_id = $1 and principal_id = $2 and key = $3",
            &[&tenant, &principal, &key],
        )
        .await
        .map_err(db)?;
    let Some(row) = row else { return Ok(None) };
    let (stored_operation, stored_fingerprint, resource): (String, String, String) =
        (row.get(0), row.get(1), row.get(2));
    // The operation carries the method, the route template and the path id, so a key reused
    // against a second target is a conflict and never a replay of the first target.
    if stored_operation != operation || stored_fingerprint != fingerprint {
        return Err(Error::Conflict("idempotency_conflict"));
    }
    Ok(Some(resource))
}

/// Claim the key. `false` means a concurrent request won it.
#[allow(clippy::too_many_arguments)]
async fn claim(
    tx: &Transaction<'_>,
    tenant: &str,
    principal: &str,
    key: &str,
    operation: &str,
    fingerprint: &str,
    resource_id: &str,
    now: i64,
) -> Result<bool> {
    let inserted = tx
        .execute(
            "insert into idempotency
               (tenant_id, principal_id, key, operation, fingerprint, resource_id, created_at)
             values ($1, $2, $3, $4, $5, $6, $7)
             on conflict (tenant_id, principal_id, key) do nothing",
            &[
                &tenant,
                &principal,
                &key,
                &operation,
                &fingerprint,
                &resource_id,
                &now,
            ],
        )
        .await
        .map_err(db)?;
    Ok(inserted == 1)
}
