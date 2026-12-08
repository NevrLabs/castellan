//! Postgres catalog: the source of truth (docs/concept.md §5.5).
//!
//! Startup applies the DDL only to a completely empty catalog. A stamped catalog is checked
//! against [`SCHEMA_VERSION`] and refused on anything else — never reset, never upgraded by
//! guessing (port-inventory §12 row S3: refuse a foreign schema).
//!
//! ponytail: one connection behind a mutex. Correct and small; the ceiling is serialised DB
//! work. Swap in a pool when a measured load needs it.

use std::sync::Arc;

use tokio::sync::Mutex;
use tokio_postgres::{Client, NoTls, Transaction};

use crate::{Error, Result, Status, now_ms};

pub const SCHEMA_VERSION: i32 = 1;
const DDL: &str = include_str!("../migrations/0001_catalog.sql");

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
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TokenRow {
    pub id: String,
    pub principal_id: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reserve {
    New,
    /// The key was used before with the same payload: return the same resource.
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
        Ok(())
    }

    pub async fn token(&self, id: &str) -> Result<Option<TokenAuth>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select t.principal_id, t.tenant_id, p.kind, t.hash, t.expires_at, t.revoked_at
                 from token t join principal p on p.id = t.principal_id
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
                 from sandbox s join image i on i.id = s.image_id
                 where s.tenant_id = $1 and s.id = $2",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        row.map(row_to_sandbox).transpose()
    }

    pub async fn sandboxes(&self, tenant: &str) -> Result<Vec<Sandbox>> {
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select s.id, i.name, s.kind, s.status, s.created_at
                 from sandbox s join image i on i.id = s.image_id
                 where s.tenant_id = $1 order by s.created_at, s.id",
                &[&tenant],
            )
            .await
            .map_err(db)?;
        rows.into_iter().map(row_to_sandbox).collect()
    }

    pub async fn reserve_sandbox(
        &self,
        tenant: &str,
        key: &str,
        fingerprint: &str,
        id: &str,
        image_id: &str,
        kind: &str,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, key, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = now_ms();
        if !claim(&tx, tenant, key, fingerprint, "sandbox", id, now).await? {
            return match replay(&tx, tenant, key, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        tx.execute(
            "insert into sandbox (id, tenant_id, image_id, kind, status, created_at, updated_at)
             values ($1, $2, $3, $4, 'creating', $5, $5)",
            &[&id, &tenant, &image_id, &kind, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    pub async fn reserve_snapshot(
        &self,
        tenant: &str,
        key: &str,
        fingerprint: &str,
        id: &str,
        sandbox_id: &str,
        name: &str,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, key, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = now_ms();
        if !claim(&tx, tenant, key, fingerprint, "snapshot", id, now).await? {
            return match replay(&tx, tenant, key, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        tx.execute(
            "insert into snapshot (id, tenant_id, sandbox_id, name, created_at)
             values ($1, $2, $3, $4, $5)",
            &[&id, &tenant, &sandbox_id, &name, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    pub async fn reserve_branch(
        &self,
        tenant: &str,
        key: &str,
        fingerprint: &str,
        id: &str,
        snapshot_id: &str,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, key, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = now_ms();
        if !claim(&tx, tenant, key, fingerprint, "sandbox", id, now).await? {
            return match replay(&tx, tenant, key, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        // A branch inherits its parent's image and kind, and gets a fresh identity (the
        // adapter does that; the catalog only records provenance in `branch`).
        let inserted = tx
            .execute(
                "insert into sandbox (id, tenant_id, image_id, kind, status, created_at, updated_at)
                 select $1, $2, s.image_id, s.kind, 'creating', $4, $4
                 from sandbox s join snapshot sn on sn.sandbox_id = s.id
                 where sn.tenant_id = $2 and sn.id = $3",
                &[&id, &tenant, &snapshot_id, &now],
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

    pub async fn snapshot(&self, tenant: &str, id: &str) -> Result<Option<Snapshot>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select id, sandbox_id, name, created_at from snapshot
                 where tenant_id = $1 and id = $2",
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

    pub async fn leases(&self, tenant: &str) -> Result<Vec<Lease>> {
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select id, sandbox_id, fencing_token, expires_at, released_at from lease
                 where tenant_id = $1 order by created_at",
                &[&tenant],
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
            })
            .collect())
    }

    pub async fn insert_token(
        &self,
        tenant: &str,
        id: &str,
        principal_id: &str,
        hash: &str,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let client = self.client.lock().await;
        client
            .execute(
                "insert into token (id, tenant_id, principal_id, hash, created_at, expires_at)
                 values ($1, $2, $3, $4, $5, $6)",
                &[&id, &tenant, &principal_id, &hash, &now_ms(), &expires_at],
            )
            .await
            .map_err(db)?;
        Ok(())
    }

    pub async fn tokens(&self, tenant: &str) -> Result<Vec<TokenRow>> {
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select id, principal_id, created_at, expires_at, revoked_at from token
                 where tenant_id = $1 order by created_at, id",
                &[&tenant],
            )
            .await
            .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|r| TokenRow {
                id: r.get(0),
                principal_id: r.get(1),
                created_at: r.get(2),
                expires_at: r.get(3),
                revoked_at: r.get(4),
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

async fn replay(
    tx: &Transaction<'_>,
    tenant: &str,
    key: &str,
    fingerprint: &str,
) -> Result<Option<String>> {
    let row = tx
        .query_opt(
            "select fingerprint, resource_id from idempotency where tenant_id = $1 and key = $2",
            &[&tenant, &key],
        )
        .await
        .map_err(db)?;
    let Some(row) = row else { return Ok(None) };
    let (stored, resource): (String, String) = (row.get(0), row.get(1));
    if stored != fingerprint {
        return Err(Error::Conflict("idempotency_conflict"));
    }
    Ok(Some(resource))
}

/// Claim the key. `false` means a concurrent request won it.
async fn claim(
    tx: &Transaction<'_>,
    tenant: &str,
    key: &str,
    fingerprint: &str,
    kind: &str,
    resource_id: &str,
    now: i64,
) -> Result<bool> {
    let inserted = tx
        .execute(
            "insert into idempotency (tenant_id, key, fingerprint, resource_kind, resource_id, created_at)
             values ($1, $2, $3, $4, $5, $6)
             on conflict (tenant_id, key) do nothing",
            &[&tenant, &key, &fingerprint, &kind, &resource_id, &now],
        )
        .await
        .map_err(db)?;
    Ok(inserted == 1)
}
