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

pub const SCHEMA_VERSION: i32 = 1;
const DDL: &str = include_str!("../migrations/0001_catalog.sql");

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
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at)
             values ($1, $2, $3, $4, 'creating', $5, $6, $6)",
            &[&id, &tenant, &image_id, &kind, &principal, &now],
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
