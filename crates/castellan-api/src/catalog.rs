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

use crate::{Consistency, Error, Result, Status, now_ms};

pub const SCHEMA_VERSION: i32 = 5;

/// Session advisory-lock key: one `serve` per catalog. Arbitrary but stable ("CASTELLA").
const INSTANCE_LOCK_KEY: i64 = 0x4341_5354_454c_4c41;

const DDL: &str = concat!(
    include_str!("../migrations/0001_catalog.sql"),
    "\n",
    include_str!("../migrations/0002_approvals_leases.sql"),
    "\n",
    include_str!("../migrations/0003_image_publication.sql"),
    "\n",
    include_str!("../migrations/0004_snapshot_consistency.sql"),
    "\n",
    include_str!("../migrations/0005_park.sql"),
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
            "revoked_at",
            "widened_by",
            "widened_at",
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
    (
        "image",
        &[
            "id",
            "tenant_id",
            "name",
            "created_at",
            "source_snapshot_id",
            "publication_approval_id",
            "published_by",
        ],
    ),
    (
        "image_provenance",
        &[
            "tenant_id",
            "image_id",
            "generation_id",
            "root_repo_snapshot_id",
            "root_sha256",
            "root_size_bytes",
            "platform_repo_snapshot_id",
            "platform_sha256",
            "platform_size_bytes",
            "base_squashfs_sha256",
            "kernel_sha256",
            "operator_confirmation",
            "published_by_name",
            "secrets_warning_acknowledged",
        ],
    ),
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
            "resource_class",
        ],
    ),
    (
        "principal",
        &["id", "tenant_id", "kind", "name", "created_at"],
    ),
    (
        "publication_approval",
        &[
            "id",
            "tenant_id",
            "issued_by",
            "snapshot_id",
            "image_name",
            "secrets_warning_acknowledged",
            "expires_at",
            "revoked_at",
            "consumed_at",
            "created_at",
        ],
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
            "resume_approval_id",
            "park_snapshot_id",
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
            "consistency",
            "created_by",
            "created_at",
        ],
    ),
    (
        "snapshot_member",
        &[
            "tenant_id",
            "snapshot_id",
            "member_kind",
            "repo_snapshot_id",
            "sha256",
            "size_bytes",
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
    /// The clock the gate and the sweeps read. Injectable so a check can prove that a
    /// failed or frozen clock refuses instead of reading as "never expires", and so a
    /// periodic pass can be driven without waiting for wall time.
    clock: Clock,
}

/// `Ok(now_ms)`, or `Err` when the clock cannot be read. Fail closed: a clock failure must
/// refuse, never read as time 0.
pub type Clock = Arc<dyn Fn() -> Result<i64> + Send + Sync>;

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
    pub consistency: Consistency,
    pub created_at: i64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Lease {
    pub id: String,
    pub sandbox_id: String,
    pub fencing_token: i64,
    pub expires_at: i64,
    pub released_at: Option<i64>,
    /// Set when expiry withdraws access, before the guest is destroyed. Visible: a lease
    /// stuck revoked-but-unreleased is a guest that survived its TTL.
    pub revoked_at: Option<i64>,
    /// The class the gate matched, carried to the adapter so a size is never decided
    /// anywhere the approval was not checked.
    pub resource_class: String,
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
    /// A withdrawn grant: the gate refuses it at use, so revoking a leaked approval id
    /// takes effect on the next request instead of on the next expiry.
    pub revoked_at: Option<i64>,
    /// Who last raised a ceiling, and when. `issued_by` stays the minter.
    pub widened_by: Option<String>,
    pub widened_at: Option<i64>,
    pub created_at: i64,
}

/// One human-issued grant authorising publication of a specific committed snapshot as a named
/// image, with retained-secrets warning acknowledgment (concept §9, A2).
#[derive(Debug, Clone, serde::Serialize)]
pub struct PublicationApproval {
    pub id: String,
    pub issued_by: String,
    pub snapshot_id: String,
    pub image_name: String,
    pub secrets_warning_acknowledged: bool,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub consumed_at: Option<i64>,
    pub created_at: i64,
}

/// One image in the tenant catalog. Published images carry their source snapshot (implicit pin),
/// publication approval, and publisher.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ImageRow {
    pub id: String,
    pub name: String,
    pub source_snapshot_id: Option<String>,
    pub publication_approval_id: Option<String>,
    pub published_by: Option<String>,
    pub created_at: i64,
}

/// An active lease whose TTL has run out: the sweep revokes it, then destroys an ephemeral guest
/// or parks a persistent one.
#[derive(Debug, Clone)]
pub struct ExpiredLease {
    pub id: String,
    pub tenant_id: String,
    pub sandbox_id: String,
    pub created_by: String,
    /// The isolate has a park to return to, so a `creating` row is a resume, not a create.
    pub resumed: bool,
}

/// What one sweep did, so the caller can log a failure instead of hiding it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    pub seen: usize,
    pub destroyed: usize,
    /// Sandbox ids whose guest could not be destroyed, or parked. Empty is success.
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
        Db::open_with_clock(url, Arc::new(crate::clock_ms)).await
    }

    /// The same catalog behind an injected clock: the gate, the lease guard and the sweeps
    /// read it, so their expiry decisions are the one place time enters the control plane.
    pub async fn open_with_clock(url: &str, clock: Clock) -> Result<Db> {
        let (client, connection) = tokio_postgres::connect(url, NoTls).await.map_err(db)?;
        tokio::spawn(async move {
            // The connection task owns the socket; a closed DB shows up as query errors.
            let _ = connection.await;
        });
        let db = Db {
            client: Arc::new(Mutex::new(client)),
            clock,
        };
        db.ensure_schema().await?;
        Ok(db)
    }

    /// The one clock read for anything security-relevant. A failure is an error, never 0.
    pub fn now(&self) -> Result<i64> {
        (self.clock)()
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
        // Names alone cannot tell this build's v2 from an earlier v2: the gate's structural
        // half (`approval_id not null` and the composite key it relies on) is checked too,
        // because a v2 catalog without them would store an ungated sandbox. The key is checked
        // by its *shape*, not by its name: any constraint called `sandbox_approval_fk` used to
        // pass (N7), so the columns it maps are read from the catalog.
        let gated: bool = client
            .query_one(
                "select exists (select 1 from information_schema.columns
                                where table_schema = 'public' and table_name = 'sandbox'
                                  and column_name = 'approval_id' and is_nullable = 'NO')
                    and not exists (
                      select 1 from (values
                        ('sandbox_approval_fk', 'approval'::regclass,
                         array['tenant_id','approval_id'], array['tenant_id','id']),
                        ('sandbox_resume_fk', 'approval'::regclass,
                         array['tenant_id','resume_approval_id'], array['tenant_id','id']),
                        ('sandbox_park_fk', 'snapshot'::regclass,
                         array['tenant_id','id','park_snapshot_id'], array['tenant_id','sandbox_id','id'])
                      ) as expected(fk, target, src, dst)
                      where not exists (
                        select 1 from pg_constraint c
                        where c.conname = expected.fk and c.contype = 'f' and c.convalidated
                          and c.conrelid = 'sandbox'::regclass and c.confrelid = expected.target
                          and array(select a.attname::text from unnest(c.conkey) with ordinality k(n,i)
                                    join pg_attribute a on a.attrelid = c.conrelid and a.attnum = k.n
                                    order by k.i) = expected.src
                          and array(select a.attname::text from unnest(c.confkey) with ordinality k(n,i)
                                    join pg_attribute a on a.attrelid = c.confrelid and a.attnum = k.n
                                    order by k.i) = expected.dst))
                    and exists (select 1 from pg_constraint c
                                where c.conrelid = 'snapshot'::regclass and c.contype = 'u'
                                  and array(select a.attname::text from unnest(c.conkey) with ordinality k(n,i)
                                            join pg_attribute a on a.attrelid = c.conrelid and a.attnum = k.n
                                            order by k.i) = array['tenant_id','sandbox_id','id'])
                    and exists (select 1 from pg_constraint
                                where conname = 'approval_widened_by_fk' and contype = 'f'
                                  and conrelid = 'approval'::regclass
                                  and confrelid = 'principal'::regclass)
                    and exists (
                      select 1 from pg_constraint c
                      where c.conname = 'image_publication_approval_fk' and c.contype = 'f'
                        and c.conrelid = 'image'::regclass
                        and c.confrelid = 'publication_approval'::regclass
                        and (select array_agg(a.attname::text order by k.ord)
                               from unnest(c.conkey) with ordinality as k(attnum, ord)
                               join pg_attribute a
                                 on a.attrelid = c.conrelid and a.attnum = k.attnum)
                            = array['tenant_id', 'publication_approval_id']
                        and (select array_agg(a.attname::text order by k.ord)
                               from unnest(c.confkey) with ordinality as k(attnum, ord)
                               join pg_attribute a
                                 on a.attrelid = c.confrelid and a.attnum = k.attnum)
                            = array['tenant_id', 'id'])
                    and exists (select 1 from pg_constraint
                                where conname = 'image_publication_approval_unique'
                                  and contype = 'u'
                                  and conrelid = 'image'::regclass)
                    and exists (select 1 from pg_constraint
                                where conname = 'image_publication_fields_consistent'
                                  and contype = 'c'
                                  and conrelid = 'image'::regclass
                                  and pg_get_constraintdef(oid) like '%publication_approval_id%'
                                  and pg_get_constraintdef(oid) like '%source_snapshot_id%')
                    and exists (select 1 from pg_constraint
                                where conname = 'publication_approval_issued_by_fk'
                                  and contype = 'f'
                                  and conrelid = 'publication_approval'::regclass
                                  and confrelid = 'principal'::regclass)
                    and exists (select 1 from pg_constraint
                                where conname = 'publication_approval_snapshot_fk'
                                  and contype = 'f'
                                  and conrelid = 'publication_approval'::regclass
                                  and confrelid = 'snapshot'::regclass)
                    and exists (select 1 from information_schema.columns
                                where table_schema = 'public' and table_name = 'snapshot'
                                  and column_name = 'consistency'
                                  and is_nullable = 'NO'
                                  and column_default is null)
                    and exists (select 1 from pg_constraint
                                where conname = 'snapshot_consistency_check'
                                  and contype = 'c'
                                  and conrelid = 'snapshot'::regclass
                                  and pg_get_constraintdef(oid) like '%stopped%'
                                  and pg_get_constraintdef(oid) like '%fs-quiesced%'
                                  and pg_get_constraintdef(oid) like '%crash%')
                    and exists (select 1 from pg_constraint
                                where conname = 'snapshot_member_snapshot_fk'
                                  and contype = 'f'
                                  and conrelid = 'snapshot_member'::regclass
                                  and confrelid = 'snapshot'::regclass)
                    and exists (select 1 from pg_constraint
                                where conname = 'image_provenance_image_fk'
                                  and contype = 'f'
                                  and conrelid = 'image_provenance'::regclass
                                  and confrelid = 'image'::regclass)",
                &[],
            )
            .await
            .map_err(db)?
            .get(0);
        if !gated {
            return Err(Error::Schema(
                "catalog version 5 does not enforce sandbox.approval_id not null, \
                 sandbox_approval_fk, sandbox_resume_fk, sandbox_park_fk, snapshot uniqueness, \
                 approval_widened_by_fk, image_publication_approval_fk, \
                 or snapshot_consistency_check; refusing"
                    .into(),
            ));
        }
        Ok(())
    }

    /// One control plane per catalog. The ceiling is a session advisory lock, so a second
    /// `serve` on the same catalog refuses to start instead of failing the first one's
    /// in-flight creates and destroying their guests (R9(4)).
    pub async fn try_instance_lock(&self) -> Result<bool> {
        let client = self.client.lock().await;
        let got: bool = client
            .query_one("select pg_try_advisory_lock($1)", &[&INSTANCE_LOCK_KEY])
            .await
            .map_err(db)?
            .get(0);
        Ok(got)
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
    /// ponytail: single instance, enforced: `serve` takes a session advisory lock
    /// ([`Db::try_instance_lock`]) and refuses to start without it. Two control planes on one
    /// catalog would need a heartbeat.
    ///
    /// Returns the rows it moved `snapshotting -> stopped`, whose guest may be booted: the
    /// caller issues the idempotent `stop` that makes the guest match the row.
    pub async fn reconcile_startup(&self) -> Result<Vec<(String, String)>> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let now = now_ms();
        // B1 (A7): distinguish interrupted *resumes* (persistent sandboxes in `creating` that
        // already own a committed snapshot) from interrupted initial creates. An interrupted
        // resume returns to `parked`, releases its unreleased lease, and frees its resume
        // idempotency key (keyed by lease id) so retry succeeds instead of destroying the
        // isolate's identity; any half-booted guest is then cleaned up by `sweep_orphan_guests`.
        tx.execute(
            "delete from idempotency
             where resource_id in (
               select l.id from lease l
               join sandbox s on s.tenant_id = l.tenant_id and s.id = l.sandbox_id
               where l.released_at is null
                 and s.kind = 'persistent'
                 and s.status = 'creating'
                 and exists (
                   select 1 from snapshot sn
                   where sn.tenant_id = s.tenant_id and sn.sandbox_id = s.id and sn.state = 'committed'
                 )
             )",
            &[],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "update lease set released_at = $1
             where released_at is null
               and sandbox_id in (
                 select s.id from sandbox s
                 where s.kind = 'persistent'
                   and s.status = 'creating'
                   and exists (
                     select 1 from snapshot sn
                     where sn.tenant_id = s.tenant_id and sn.sandbox_id = s.id and sn.state = 'committed'
                   )
               )",
            &[&now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "update sandbox set status = 'parked', updated_at = $1
             where kind = 'persistent'
               and status = 'creating'
               and exists (
                 select 1 from snapshot sn
                 where sn.tenant_id = sandbox.tenant_id and sn.sandbox_id = sandbox.id and sn.state = 'committed'
               )",
            &[&now],
        )
        .await
        .map_err(db)?;
        // Before the update: these are the keys that named the remaining initial `creating` rows.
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
        let stopped: Vec<(String, String)> = tx
            .query(
                "update sandbox set status = 'stopped', updated_at = $1
                 where status = 'snapshotting' returning tenant_id, id",
                &[&now],
            )
            .await
            .map_err(db)?
            .into_iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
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
        Ok(stopped)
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

    /// Read the scoped key without reserving work. The caller validates completion.
    pub(crate) async fn replay_only(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        operation: &str,
        fingerprint: &str,
    ) -> Result<Option<String>> {
        let client = self.client.lock().await;
        replay(&*client, tenant, principal, key, operation, fingerprint).await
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
        // `read committed`, explicitly: the lifetime and concurrent counts are read under the
        // approval row's `for update`, and that is only sound at this level — a second reserve
        // blocked on the lock must see the winner's committed row and answer 409. Under a
        // snapshot isolation the same statement aborts with SQLSTATE 40001 instead.
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        // Fail closed: a clock that cannot be read refuses the create instead of granting a
        // lease that never expires.
        let now = self.now()?;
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
            "insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ($1, $2, $3, 1, $4, $5, $6)",
            &[
                &format!("ls-{}", crate::random_hex(8)),
                &tenant,
                &id,
                &expires_at,
                &now,
                &resource_class,
            ],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    /// Reserves the key and the snapshot's id, and writes the row as `pending`: invisible
    /// until the backend actually captured the generation. The status and lease guards run
    /// here, after the replay and inside the transaction, so a refused capture spends
    /// nothing.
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
        status: Status,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = self.now()?;
        // Both refusals belong inside this transaction, after the replay (a key that already
        // produced a snapshot is still answered) and before the key is claimed, so a refused
        // capture leaves neither a pending row nor a spent key. The lifecycle state answers
        // first: a destroyed row is not "expired".
        if !matches!(status, Status::Ready | Status::Running | Status::Stopped) {
            return Err(Error::Conflict("sandbox_not_ready"));
        }
        lease_live(&tx, tenant, sandbox_id, now).await?;
        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        tx.execute(
            "insert into snapshot
               (id, tenant_id, sandbox_id, name, state, consistency, created_by, created_at)
             values ($1, $2, $3, $4, 'pending', 'crash', $5, $6)",
            &[&id, &tenant, &sandbox_id, &name, &principal, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    /// The capture succeeded: the generation becomes visible with the backend-observed
    /// consistency level (BUILD-MAP P7b; the guest can never raise this level).
    pub async fn commit_snapshot(
        &self,
        tenant: &str,
        id: &str,
        consistency: Consistency,
    ) -> Result<()> {
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update snapshot set state = 'committed', consistency = $3
                 where tenant_id = $1 and id = $2 and state = 'pending'",
                &[&tenant, &id, &consistency.as_str()],
            )
            .await
            .map_err(db)?;
        if changed != 1 {
            return Err(Error::Conflict("snapshot_not_pending"));
        }
        Ok(())
    }

    /// The capture failed: nothing is published and its key is free again. One statement, bound
    /// to the pending row: a commit whose reply was lost keeps both the snapshot and its key.
    pub async fn discard_snapshot(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        id: &str,
    ) -> Result<()> {
        let client = self.client.lock().await;
        client
            .execute(
                "with gone as (
                   delete from snapshot
                   where tenant_id = $1 and id = $4 and state = 'pending' returning id)
                 delete from idempotency where tenant_id = $1 and principal_id = $2 and key = $3
                   and resource_id in (select id from gone)",
                &[&tenant, &principal, &key, &id],
            )
            .await
            .map_err(db)?;
        Ok(())
    }

    /// A create or branch attempt ends: `failed`, its lease released and its key freed, all or
    /// nothing. `false` means the row is live, so a ready write whose reply was lost did land:
    /// nothing is written, and the caller must leave the guest alone.
    pub async fn fail_creating(&self, tenant: &str, id: &str) -> Result<bool> {
        let now = now_ms();
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let changed = tx
            .execute(
                "update sandbox set status = 'failed', updated_at = $3
                 where tenant_id = $1 and id = $2 and status = 'creating'",
                &[&tenant, &id, &now],
            )
            .await
            .map_err(db)?;
        if changed != 1 {
            let ended = tx
                .query_opt(
                    "select 1 from sandbox where tenant_id = $1 and id = $2
                       and status in ('failed', 'destroyed')",
                    &[&tenant, &id],
                )
                .await
                .map_err(db)?;
            return Ok(ended.is_some());
        }
        tx.execute(
            "update lease set released_at = $3
             where tenant_id = $1 and sandbox_id = $2 and released_at is null",
            &[&tenant, &id, &now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "delete from idempotency where tenant_id = $1 and resource_id = $2",
            &[&tenant, &id],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(true)
    }

    /// A branch is a create: concept §7.1 gates it, so it consumes an approval and takes a
    /// lease in the same transaction as its row. The gate runs against the snapshot's parent
    /// image, so an approval names the image the branch will boot. No usable approval, no
    /// branch — the same codes a create answers.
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
        allow_persistent: bool,
        approval_id: Option<&str>,
        resource_class: &str,
        ttl_seconds: Option<i64>,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        // Same isolation, same reason as `reserve_sandbox`: the shared gate's counts are read
        // under the approval row lock.
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = self.now()?;
        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        // A branch inherits its snapshot's parent image and kind. Only a committed generation
        // is bootable, so a pending or foreign snapshot is a 404 before anything is spent.
        let source = tx
            .query_opt(
                "select s.image_id, s.kind
                 from sandbox s
                 join snapshot sn on sn.sandbox_id = s.id and sn.tenant_id = s.tenant_id
                 where sn.tenant_id = $1 and sn.id = $2 and sn.state = 'committed'",
                &[&tenant, &snapshot_id],
            )
            .await
            .map_err(db)?;
        let Some(source) = source else {
            return Err(Error::NotFound);
        };
        let image_id: String = source.get(0);
        let kind: String = source.get(1);
        if kind == "persistent" && !allow_persistent {
            return Err(Error::Conflict("persistent_requires_a7"));
        }
        let expires_at = gate(
            &tx,
            tenant,
            approval_id,
            &image_id,
            resource_class,
            ttl_seconds,
            now,
        )
        .await?;
        tx.execute(
            "insert into sandbox
               (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
             values ($1, $2, $3, $4, 'creating', $5, $6, $6, $7)",
            &[
                &id,
                &tenant,
                &image_id,
                &kind,
                &principal,
                &now,
                &approval_id,
            ],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "insert into branch (id, tenant_id, snapshot_id, sandbox_id, created_at)
             values ($1, $2, $3, $4, $5)",
            &[&format!("br-{id}"), &tenant, &snapshot_id, &id, &now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ($1, $2, $3, 1, $4, $5, $6)",
            &[
                &format!("ls-{}", crate::random_hex(8)),
                &tenant,
                &id,
                &expires_at,
                &now,
                &resource_class,
            ],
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
                "select id, sandbox_id, name, consistency, created_at from snapshot
                 where tenant_id = $1 and id = $2 and state = 'committed'",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        row.map(|r| -> Result<Snapshot> {
            let level: String = r.get(3);
            let consistency = Consistency::parse(&level)
                .ok_or_else(|| Error::Db(format!("unknown consistency level {level:?}")))?;
            Ok(Snapshot {
                id: r.get(0),
                sandbox_id: r.get(1),
                name: r.get(2),
                consistency,
                created_at: r.get(4),
            })
        })
        .transpose()
    }

    pub async fn leases(&self, tenant: &str, limit: i64, after: After<'_>) -> Result<Vec<Lease>> {
        let (after_at, after_id) = split_after(after);
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select id, sandbox_id, fencing_token, expires_at, released_at, revoked_at,
                        resource_class, created_at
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
                revoked_at: r.get(5),
                resource_class: r.get(6),
                created_at: r.get(7),
            })
            .collect())
    }

    /// The one access decision every guest-facing route makes before it touches the
    /// backend. A sandbox is usable only while it has an active lease that is neither
    /// revoked nor past `expires_at`: expiry and revocation withdraw access immediately,
    /// without waiting for the sweep that destroys the guest (concept §7.1, ADR decision 12).
    pub async fn lease_usable(&self, tenant: &str, sandbox_id: &str) -> Result<()> {
        // Fail closed: a clock that cannot be read refuses, instead of reading as time 0
        // and calling every lease live for ever.
        let client = self.client.lock().await;
        lease_live(&*client, tenant, sandbox_id, self.now()?).await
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
                        a.max_concurrent, a.max_lifetime, a.expires_at, a.created_at,
                        a.revoked_at, a.widened_by, a.widened_at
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
    /// grant more and never quietly narrows an approval a create is relying on. `widened_by`
    /// records the human who did it: `issued_by` stays the minter.
    #[allow(clippy::too_many_arguments)]
    pub async fn widen_approval(
        &self,
        tenant: &str,
        id: &str,
        widened_by: &str,
        max_ttl_seconds: i64,
        max_concurrent: i32,
        max_lifetime: i32,
        expires_at: i64,
    ) -> Result<Approval> {
        let now = self.now()?;
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update approval set
                   max_ttl_seconds = greatest(max_ttl_seconds, $3),
                   max_concurrent = greatest(max_concurrent, $4),
                   max_lifetime   = greatest(max_lifetime, $5),
                   expires_at     = greatest(expires_at, $6),
                   widened_by     = $7,
                   widened_at     = $8
                 where tenant_id = $1 and id = $2",
                &[
                    &tenant,
                    &id,
                    &max_ttl_seconds,
                    &max_concurrent,
                    &max_lifetime,
                    &expires_at,
                    &widened_by,
                    &now,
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

    /// Withdraw a grant. A create naming a revoked approval is refused at the gate, so a grant
    /// minted in error — or whose id an agent holds — stops working on the next request instead
    /// of needing every credential revoked.
    pub async fn revoke_approval(&self, tenant: &str, id: &str) -> Result<Revoked> {
        let now = self.now()?;
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update approval set revoked_at = $3
                 where tenant_id = $1 and id = $2 and revoked_at is null",
                &[&tenant, &id, &now],
            )
            .await
            .map_err(db)?;
        if changed == 1 {
            return Ok(Revoked::Now);
        }
        let exists = client
            .query_opt(
                "select 1 from approval where tenant_id = $1 and id = $2",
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

    /// Active leases of one kind whose TTL has run out, oldest first. The caller names the kind
    /// because lease end destroys an `ephemeral` isolate and parks a `persistent` one (§3).
    pub async fn expired_leases(&self, now: i64, kind: &str) -> Result<Vec<ExpiredLease>> {
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select l.id, l.tenant_id, l.sandbox_id, s.created_by,
                        s.park_snapshot_id is not null
                 from lease l
                 join sandbox s on s.id = l.sandbox_id and s.tenant_id = l.tenant_id
                 where l.released_at is null and l.expires_at <= $1 and s.kind = $2
                 order by l.expires_at, l.id",
                &[&now, &kind],
            )
            .await
            .map_err(db)?;
        Ok(rows
            .into_iter()
            .map(|r| ExpiredLease {
                id: r.get(0),
                tenant_id: r.get(1),
                sandbox_id: r.get(2),
                created_by: r.get(3),
                resumed: r.get(4),
            })
            .collect())
    }

    /// Step one of expiry: withdraw access. `released_at` stays null until the guest is
    /// gone, so a failed destroy is retried and never looks released. `false` means this exact
    /// lease has already ended.
    pub async fn revoke_lease(&self, tenant: &str, id: &str, now: i64) -> Result<bool> {
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update lease set revoked_at = coalesce(revoked_at, $3)
                 where tenant_id = $1 and id = $2 and released_at is null",
                &[&tenant, &id, &now],
            )
            .await
            .map_err(db)?;
        Ok(changed == 1)
    }

    /// Step two of expiry: the guest is gone, so the lease ends and the sandbox is destroyed.
    /// On expiry, step one already revoked the lease.
    pub async fn finish_expiry(&self, tenant: &str, sandbox_id: &str, now: i64) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        close_row(&tx, tenant, sandbox_id, now).await?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Close a row whose guest is already gone (the failed-row sweep, a destroy), as expiry does.
    pub async fn close_destroyed(&self, tenant: &str, id: &str) -> Result<()> {
        self.finish_expiry(tenant, id, now_ms()).await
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

    /// One publication approval row in this tenant.
    pub async fn publication_approval(
        &self,
        tenant: &str,
        id: &str,
    ) -> Result<Option<PublicationApproval>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select id, issued_by, snapshot_id, image_name, secrets_warning_acknowledged,
                        expires_at, revoked_at, consumed_at, created_at
                 from publication_approval
                 where tenant_id = $1 and id = $2",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        Ok(row.map(|r| PublicationApproval {
            id: r.get(0),
            issued_by: r.get(1),
            snapshot_id: r.get(2),
            image_name: r.get(3),
            secrets_warning_acknowledged: r.get(4),
            expires_at: r.get(5),
            revoked_at: r.get(6),
            consumed_at: r.get(7),
            created_at: r.get(8),
        }))
    }

    /// Mint a human-only image publication grant for a committed snapshot in this tenant.
    pub async fn mint_publication_approval(
        &self,
        tenant: &str,
        issued_by: &str,
        snapshot_id: &str,
        image_name: &str,
        expires_at: i64,
    ) -> Result<PublicationApproval> {
        let id = format!("pub-{}", crate::random_hex(8));
        let now = self.now()?;
        let client = self.client.lock().await;
        let committed = client
            .query_opt(
                "select 1 from snapshot
                 where tenant_id = $1 and id = $2 and state = 'committed'",
                &[&tenant, &snapshot_id],
            )
            .await
            .map_err(db)?
            .is_some();
        if !committed {
            return Err(Error::NotFound);
        }
        client
            .execute(
                "insert into publication_approval
                   (id, tenant_id, issued_by, snapshot_id, image_name,
                    secrets_warning_acknowledged, expires_at, created_at)
                 values ($1, $2, $3, $4, $5, true, $6, $7)",
                &[
                    &id,
                    &tenant,
                    &issued_by,
                    &snapshot_id,
                    &image_name,
                    &expires_at,
                    &now,
                ],
            )
            .await
            .map_err(db)?;
        drop(client);
        self.publication_approval(tenant, &id)
            .await?
            .ok_or_else(|| Error::Db("publication approval vanished after insert".into()))
    }

    /// Withdraw a publication grant. Refuses future publish attempts naming it.
    pub async fn revoke_publication_approval(&self, tenant: &str, id: &str) -> Result<Revoked> {
        let now = self.now()?;
        let client = self.client.lock().await;
        let changed = client
            .execute(
                "update publication_approval set revoked_at = $3
                 where tenant_id = $1 and id = $2 and revoked_at is null",
                &[&tenant, &id, &now],
            )
            .await
            .map_err(db)?;
        if changed == 1 {
            return Ok(Revoked::Now);
        }
        let exists = client
            .query_opt(
                "select 1 from publication_approval where tenant_id = $1 and id = $2",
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

    /// Publish a committed snapshot as a named image by atomically consuming a human-issued
    /// publication approval under `for update` (concept §9, BUILD-MAP `Publication grant`).
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_image(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        operation: &str,
        fingerprint: &str,
        id: &str,
        snapshot_id: &str,
        image_name: &str,
        approval_id: Option<&str>,
    ) -> Result<Reserve> {
        let mut client = self.client.lock().await;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok(Reserve::Replay(prior));
        }
        let now = self.now()?;
        if !claim(&tx, tenant, principal, key, operation, fingerprint, id, now).await? {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok(Reserve::Replay(prior)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        let approval_id = approval_id.ok_or(Error::BadRequest("publication_approval_required"))?;
        let row = tx
            .query_opt(
                "select p.kind, pa.snapshot_id, pa.image_name, pa.secrets_warning_acknowledged,
                        pa.expires_at, pa.revoked_at, pa.consumed_at
                 from publication_approval pa
                 join principal p on p.id = pa.issued_by and p.tenant_id = pa.tenant_id
                 where pa.tenant_id = $1 and pa.id = $2
                 for update of pa",
                &[&tenant, &approval_id],
            )
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Err(Error::Forbidden("publication_approval_invalid"));
        };
        let issuer_kind: String = row.get(0);
        let grant_snapshot: String = row.get(1);
        let grant_name: String = row.get(2);
        let warning_ack: bool = row.get(3);
        let expires_at: i64 = row.get(4);
        let revoked_at: Option<i64> = row.get(5);
        let consumed_at: Option<i64> = row.get(6);

        if revoked_at.is_some() {
            return Err(Error::Forbidden("publication_approval_revoked"));
        }
        if consumed_at.is_some() {
            return Err(Error::Conflict("publication_approval_consumed"));
        }
        if issuer_kind != "human" {
            return Err(Error::Forbidden("publication_approval_not_human"));
        }
        if expires_at <= now {
            return Err(Error::Forbidden("publication_approval_expired"));
        }
        if !warning_ack {
            return Err(Error::Forbidden("secrets_warning_not_acknowledged"));
        }
        if grant_snapshot != snapshot_id {
            return Err(Error::Forbidden("publication_approval_wrong_snapshot"));
        }
        if grant_name != image_name {
            return Err(Error::Forbidden("publication_approval_wrong_image_name"));
        }
        let committed = tx
            .query_opt(
                "select 1 from snapshot
                 where tenant_id = $1 and id = $2 and state = 'committed'",
                &[&tenant, &snapshot_id],
            )
            .await
            .map_err(db)?
            .is_some();
        if !committed {
            return Err(Error::NotFound);
        }
        let name_taken = tx
            .query_opt(
                "select 1 from image where tenant_id = $1 and name = $2",
                &[&tenant, &image_name],
            )
            .await
            .map_err(db)?
            .is_some();
        if name_taken {
            return Err(Error::Conflict("image_already_exists"));
        }
        let updated = tx
            .execute(
                "update publication_approval set consumed_at = $3
                 where tenant_id = $1 and id = $2 and consumed_at is null",
                &[&tenant, &approval_id, &now],
            )
            .await
            .map_err(db)?;
        if updated != 1 {
            return Err(Error::Conflict("publication_approval_consumed"));
        }
        tx.execute(
            "insert into image
               (id, tenant_id, name, created_at, source_snapshot_id,
                publication_approval_id, published_by)
             values ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &id,
                &tenant,
                &image_name,
                &now,
                &snapshot_id,
                &approval_id,
                &principal,
            ],
        )
        .await
        .map_err(|e| {
            if e.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
                Error::Conflict("image_already_exists")
            } else {
                db(e)
            }
        })?;
        tx.commit().await.map_err(db)?;
        Ok(Reserve::New)
    }

    /// One image in this tenant, by id.
    pub async fn image(&self, tenant: &str, id: &str) -> Result<Option<ImageRow>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select id, name, source_snapshot_id, publication_approval_id,
                        published_by, created_at
                 from image where tenant_id = $1 and id = $2",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?;
        Ok(row.map(row_to_image))
    }

    /// Tenant images, newest first, with keyset paging.
    pub async fn images(
        &self,
        tenant: &str,
        limit: i64,
        after: After<'_>,
    ) -> Result<Vec<ImageRow>> {
        let (after_at, after_id) = split_after(after);
        let client = self.client.lock().await;
        let rows = client
            .query(
                "select id, name, source_snapshot_id, publication_approval_id,
                        published_by, created_at
                 from image
                 where tenant_id = $1
                   and ($2::bigint is null or (created_at, id) < ($2::bigint, $3::text))
                 order by created_at desc, id desc
                 limit $4",
                &[&tenant, &after_at, &after_id, &limit],
            )
            .await
            .map_err(db)?;
        Ok(rows.into_iter().map(row_to_image).collect())
    }

    /// Delete an image (unpinning its source snapshot, concept §5.5). Refuses `image_in_use`
    /// while any sandbox or approval still references it.
    pub async fn delete_image(&self, tenant: &str, id: &str) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let exists = tx
            .query_opt(
                "select 1 from image where tenant_id = $1 and id = $2 for update",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?
            .is_some();
        if !exists {
            return Err(Error::NotFound);
        }
        let in_use: bool = tx
            .query_one(
                "select exists (select 1 from sandbox where tenant_id = $1 and image_id = $2)
                     or exists (select 1 from approval where tenant_id = $1 and image_id = $2)",
                &[&tenant, &id],
            )
            .await
            .map_err(db)?
            .get(0);
        if in_use {
            return Err(Error::Conflict("image_in_use"));
        }
        tx.execute(
            "delete from idempotency where tenant_id = $1 and resource_id = $2",
            &[&tenant, &id],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "delete from image where tenant_id = $1 and id = $2",
            &[&tenant, &id],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }
    /// Look up any sandbox's `(tenant_id, status)` across tenants for backend inventory orphan
    /// sweeping (`BUILD-MAP` `Inventory for a destroyed row`).
    pub async fn sandbox_status_any_tenant(&self, id: &str) -> Result<Option<(String, Status)>> {
        let client = self.client.lock().await;
        let row = client
            .query_opt(
                "select tenant_id, status from sandbox where id = $1",
                &[&id],
            )
            .await
            .map_err(db)?;
        match row {
            Some(r) => {
                let tenant: String = r.get(0);
                let s: String = r.get(1);
                let st = Status::parse(&s)
                    .ok_or_else(|| Error::Db(format!("unknown sandbox status {s:?}")))?;
                Ok(Some((tenant, st)))
            }
            None => Ok(None),
        }
    }

    /// Reserve a persistent isolate park (`ready`/`running`/`stopped` -> `snapshotting`) with
    /// an idempotent pending snapshot row (slice A7 offline, ADR 0013 decision 3).
    /// Rollback restores the prior status before a successful stop, then `Stopped`.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_park(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        operation: &str,
        fingerprint: &str,
        sandbox_id: &str,
        snapshot_id: &str,
    ) -> Result<(Reserve, Status)> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok((Reserve::Replay(prior), Status::Parked));
        }
        let row = tx
            .query_opt(
                "select kind, status from sandbox where tenant_id = $1 and id = $2 for update",
                &[&tenant, &sandbox_id],
            )
            .await
            .map_err(db)?;
        let Some(row) = row else {
            return Err(Error::NotFound);
        };
        let kind: String = row.get(0);
        let status_s: String = row.get(1);
        let status = Status::parse(&status_s)
            .ok_or_else(|| Error::Db(format!("unknown sandbox status {status_s:?}")))?;
        if kind != "persistent" {
            return Err(Error::Conflict("not_persistent"));
        }
        if !matches!(status, Status::Ready | Status::Running | Status::Stopped) {
            return Err(Error::Conflict("sandbox_not_parkable"));
        }
        let now = self.now()?;
        if !claim(
            &tx,
            tenant,
            principal,
            key,
            operation,
            fingerprint,
            snapshot_id,
            now,
        )
        .await?
        {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok((Reserve::Replay(prior), Status::Parked)),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }
        tx.execute(
            "update sandbox set status = 'snapshotting', updated_at = $3
             where tenant_id = $1 and id = $2",
            &[&tenant, &sandbox_id, &now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "insert into snapshot
               (id, tenant_id, sandbox_id, name, state, consistency, created_by, created_at)
             values ($1, $2, $3, 'park', 'pending', 'crash', $4, $5)",
            &[&snapshot_id, &tenant, &sandbox_id, &principal, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok((Reserve::New, status))
    }

    /// Commit a park once the backend stopped snapshot succeeded: marks the snapshot committed,
    /// releases active leases, and transitions the sandbox to `parked` (verifying the row was
    /// still `snapshotting` so a concurrent DELETE is never masked).
    pub async fn commit_park(
        &self,
        tenant: &str,
        sandbox_id: &str,
        snapshot_id: &str,
        consistency: crate::Consistency,
    ) -> Result<()> {
        if consistency != Consistency::Stopped {
            return Err(Error::AdapterStatus("park_not_stopped"));
        }
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let now = self.now()?;
        let changed = tx
            .execute(
                "update snapshot set state = 'committed', consistency = $3
                 where tenant_id = $1 and id = $2 and state = 'pending'",
                &[&tenant, &snapshot_id, &consistency.as_str()],
            )
            .await
            .map_err(db)?;
        if changed != 1 {
            return Err(Error::Conflict("park_snapshot_not_pending"));
        }
        let sb_changed = tx
            .execute(
                "update sandbox set status = 'parked', updated_at = $3, park_snapshot_id = $4
                 where tenant_id = $1 and id = $2 and status = 'snapshotting'",
                &[&tenant, &sandbox_id, &now, &snapshot_id],
            )
            .await
            .map_err(db)?;
        if sb_changed != 1 {
            return Err(Error::Conflict("sandbox_not_snapshotting"));
        }
        tx.execute(
            "update lease set released_at = $3
             where tenant_id = $1 and sandbox_id = $2 and released_at is null",
            &[&tenant, &sandbox_id, &now],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// The exact pending capture owns rollback. Never undo a committed park or a successor.
    pub async fn rollback_park(
        &self,
        tenant: &str,
        sandbox_id: &str,
        snapshot_id: &str,
        restore_to: Status,
    ) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let now = self.now()?;
        let removed = tx
            .execute(
                "delete from snapshot where tenant_id = $1 and sandbox_id = $2
                   and id = $3 and state = 'pending'",
                &[&tenant, &sandbox_id, &snapshot_id],
            )
            .await
            .map_err(db)?;
        if removed != 1 {
            return Err(Error::Conflict("park_snapshot_not_pending"));
        }
        tx.execute(
            "update sandbox set status = $4, updated_at = $3
             where tenant_id = $1 and id = $2 and status = 'snapshotting'",
            &[&tenant, &sandbox_id, &now, &restore_to.as_str()],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "delete from idempotency where tenant_id = $1 and resource_id = $2",
            &[&tenant, &snapshot_id],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Reserve a persistent isolate resume (`parked -> creating`) inside a `READ COMMITTED`
    /// transaction locking the approval `FOR UPDATE`. Re-checks approval expiry/revocation and
    /// `max_concurrent` WITHOUT consuming `max_lifetime` (concept §7.1, §8 row A7).
    ///
    /// Returns `(Reserve, snapshot_id, resource_class, lease_id)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_resume(
        &self,
        tenant: &str,
        principal: &str,
        key: &str,
        operation: &str,
        fingerprint: &str,
        sandbox_id: &str,
        override_approval: Option<&str>,
        ttl_seconds: Option<i64>,
        lease_id: &str,
    ) -> Result<(Reserve, String, String, String)> {
        let mut client = self.client.lock().await;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(db)?;
        if let Some(prior) = replay(&tx, tenant, principal, key, operation, fingerprint).await? {
            return Ok((
                Reserve::Replay(prior),
                String::new(),
                String::new(),
                String::new(),
            ));
        }
        let sb = tx
            .query_opt(
                "select kind, status, image_id, coalesce(resume_approval_id, approval_id),
                        park_snapshot_id from sandbox
                 where tenant_id = $1 and id = $2 for update",
                &[&tenant, &sandbox_id],
            )
            .await
            .map_err(db)?;
        let Some(sb) = sb else {
            return Err(Error::NotFound);
        };
        let kind: String = sb.get(0);
        let status_s: String = sb.get(1);
        let image_id: String = sb.get(2);
        let current_approval: String = sb.get(3);
        if kind != "persistent" {
            return Err(Error::Conflict("not_persistent"));
        }
        if status_s != "parked" {
            return Err(Error::Conflict("sandbox_not_parked"));
        }
        let snap_row = tx
            .query_opt(
                "select id from snapshot where tenant_id = $1 and sandbox_id = $2
                   and state = 'committed' and consistency = 'stopped' and id = $3",
                &[&tenant, &sandbox_id, &sb.get::<_, Option<String>>(4)],
            )
            .await
            .map_err(db)?;
        let Some(snap_row) = snap_row else {
            return Err(Error::Conflict("no_parked_snapshot"));
        };
        let snapshot_id: String = snap_row.get(0);

        let approval_id = override_approval.unwrap_or(&current_approval);
        let switching_approval = approval_id != current_approval;
        let now = self.now()?;

        // M8: replace only an inactive grant. The creation charge never moves.
        let mut prior_resource_class: Option<String> = None;
        if switching_approval {
            let orig = tx
                .query_opt(
                    "select expires_at, revoked_at, resource_class from approval
                     where tenant_id = $1 and id = $2",
                    &[&tenant, &current_approval],
                )
                .await
                .map_err(db)?;
            if let Some(orig) = orig {
                let orig_exp: i64 = orig.get(0);
                let orig_rev: Option<i64> = orig.get(1);
                let orig_class: String = orig.get(2);
                if orig_rev.is_none() && orig_exp > now {
                    return Err(Error::Conflict("approval_still_active"));
                }
                prior_resource_class = Some(orig_class);
            }
        }

        let apr = tx
            .query_opt(
                "select p.kind, a.image_id, a.resource_class, a.max_ttl_seconds,
                        a.max_concurrent, a.expires_at, a.revoked_at
                 from approval a
                 join principal p on p.id = a.issued_by and p.tenant_id = a.tenant_id
                 where a.tenant_id = $1 and a.id = $2
                 for update of a",
                &[&tenant, &approval_id],
            )
            .await
            .map_err(db)?;
        let Some(apr) = apr else {
            return Err(Error::Forbidden("approval_invalid"));
        };
        let apr_kind: String = apr.get(0);
        let apr_image: String = apr.get(1);
        let resource_class: String = apr.get(2);
        let max_ttl: i64 = apr.get(3);
        let max_concurrent: i32 = apr.get(4);
        let apr_expires_at: i64 = apr.get(5);
        let apr_revoked_at: Option<i64> = apr.get(6);

        if apr_revoked_at.is_some() {
            return Err(Error::Forbidden("approval_revoked"));
        }
        if apr_kind != "human" {
            return Err(Error::Forbidden("approval_not_human"));
        }
        if apr_expires_at <= now {
            return Err(Error::Forbidden("approval_expired"));
        }
        if apr_image != image_id {
            return Err(Error::Forbidden("approval_wrong_image"));
        }
        if let Some(ref orig_class) = prior_resource_class
            && orig_class != &resource_class
        {
            return Err(Error::Forbidden("approval_wrong_resource_class"));
        }
        let ttl = ttl_seconds.unwrap_or(max_ttl);
        if ttl < 1 {
            return Err(Error::BadRequest("invalid_ttl"));
        }
        if ttl > max_ttl {
            return Err(Error::Forbidden("approval_ttl_exceeded"));
        }
        let ttl_ms = ttl
            .checked_mul(1000)
            .ok_or(Error::BadRequest("invalid_ttl"))?;
        let lease_expires_at = now
            .checked_add(ttl_ms)
            .ok_or(Error::BadRequest("invalid_ttl"))?
            .min(apr_expires_at);

        // Concept §7.1: resume re-checks concurrent count (excluding parked/destroyed/failed)
        // WITHOUT consuming max_lifetime!
        let concurrent: i64 = tx
            .query_one(
                "select count(*) from sandbox
                 where tenant_id = $1 and coalesce(resume_approval_id, approval_id) = $2
                   and status not in ('failed', 'destroyed', 'parked')",
                &[&tenant, &approval_id],
            )
            .await
            .map_err(db)?
            .get(0);
        if concurrent >= max_concurrent as i64 {
            return Err(Error::Conflict("approval_exhausted"));
        }

        if !claim(
            &tx,
            tenant,
            principal,
            key,
            operation,
            fingerprint,
            lease_id,
            now,
        )
        .await?
        {
            return match replay(&tx, tenant, principal, key, operation, fingerprint).await? {
                Some(prior) => Ok((
                    Reserve::Replay(prior),
                    String::new(),
                    String::new(),
                    String::new(),
                )),
                None => Err(Error::Conflict("idempotency_race")),
            };
        }

        let next_fence: i64 = tx
            .query_one(
                "select coalesce(max(fencing_token), 0) + 1 from lease
                 where tenant_id = $1 and sandbox_id = $2",
                &[&tenant, &sandbox_id],
            )
            .await
            .map_err(db)?
            .get(0);

        tx.execute(
            "update sandbox set status = 'creating', resume_approval_id = $3, updated_at = $4
             where tenant_id = $1 and id = $2",
            &[&tenant, &sandbox_id, &approval_id, &now],
        )
        .await
        .map_err(db)?;

        tx.execute(
            "insert into lease
               (id, tenant_id, sandbox_id, fencing_token, expires_at, created_at, resource_class)
             values ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &lease_id,
                &tenant,
                &sandbox_id,
                &next_fence,
                &lease_expires_at,
                &now,
                &resource_class,
            ],
        )
        .await
        .map_err(db)?;

        tx.commit().await.map_err(db)?;
        Ok((
            Reserve::New,
            snapshot_id,
            resource_class,
            lease_id.to_string(),
        ))
    }

    /// Publish only the lease this worker reserved, after any row-lock waits.
    pub async fn commit_resume(&self, tenant: &str, id: &str, lease: &str) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let row = tx
            .query_opt(
                "select l.expires_at from sandbox s join lease l
                   on l.tenant_id = s.tenant_id and l.sandbox_id = s.id
                 where s.tenant_id = $1 and s.id = $2 and s.status = 'creating'
                   and l.id = $3 and l.released_at is null and l.revoked_at is null
                 for update of s, l",
                &[&tenant, &id, &lease],
            )
            .await
            .map_err(db)?
            .ok_or(Error::Conflict("lease_expired"))?;
        let now = self.now()?;
        if row.get::<_, i64>(0) <= now {
            return Err(Error::Conflict("lease_expired"));
        }
        let changed = tx
            .execute(
                "update sandbox set status = 'ready', updated_at = $3
                 where tenant_id = $1 and id = $2 and status = 'creating'",
                &[&tenant, &id, &now],
            )
            .await
            .map_err(db)?;
        if changed != 1 {
            return Err(Error::Conflict("resume_not_creating"));
        }
        tx.commit().await.map_err(db)
    }

    pub(crate) async fn check_park(&self, tenant: &str, id: &str, prior: &str) -> Result<()> {
        let client = self.client.lock().await;
        client
            .query_opt(
                "select 1 from sandbox s join snapshot sn
                   on sn.tenant_id = s.tenant_id and sn.sandbox_id = s.id and sn.id = s.park_snapshot_id
                 where s.tenant_id = $1 and s.id = $2 and s.status = 'parked'
                   and sn.id = $3 and sn.state = 'committed' and sn.consistency = 'stopped'",
                &[&tenant, &id, &prior],
            )
            .await
            .map_err(db)?
            .ok_or(Error::Conflict("park_not_current"))?;
        Ok(())
    }

    /// Replays must describe the same live lease, not its successor.
    pub(crate) async fn resumed_snapshot(
        &self,
        tenant: &str,
        id: &str,
        lease: &str,
    ) -> Result<String> {
        let client = self.client.lock().await;
        let now = self.now()?;
        let row = client
            .query_opt(
                "select s.park_snapshot_id from sandbox s join lease l
                   on l.tenant_id = s.tenant_id and l.sandbox_id = s.id
                 where s.tenant_id = $1 and s.id = $2 and s.status in ('ready','running','stopped')
                   and l.id = $3 and l.revoked_at is null and l.released_at is null
                   and l.expires_at > $4 and s.park_snapshot_id is not null",
                &[&tenant, &id, &lease, &now],
            )
            .await
            .map_err(db)?
            .ok_or(Error::Conflict("resume_not_current"))?;
        Ok(row.get(0))
    }

    /// Roll back a failed or unfenced resume (`creating -> parked`, release lease, free key).
    pub async fn rollback_resume(
        &self,
        tenant: &str,
        sandbox_id: &str,
        lease_id: &str,
    ) -> Result<()> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;
        let now = self.now()?;
        let changed = tx
            .execute(
                "update sandbox set status = 'parked', updated_at = $3
                 where tenant_id = $1 and id = $2 and status = 'creating'
                   and exists (select 1 from lease where tenant_id = $1 and sandbox_id = $2
                               and id = $4 and released_at is null)",
                &[&tenant, &sandbox_id, &now, &lease_id],
            )
            .await
            .map_err(db)?;
        if changed != 1 {
            return Err(Error::Conflict("resume_not_creating"));
        }
        tx.execute(
            "update lease set released_at = $3
             where tenant_id = $1 and id = $2 and released_at is null",
            &[&tenant, &lease_id, &now],
        )
        .await
        .map_err(db)?;
        tx.execute(
            "delete from idempotency where tenant_id = $1 and resource_id = $2",
            &[&tenant, &lease_id],
        )
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(())
    }

    /// Atomically apply a validated interim file catalog into Postgres inside one transaction
    /// (BUILD-MAP M11). Carries images + `image_provenance`, distinct original creator principals,
    /// historical `destroyed` isolate rows, committed snapshots + `snapshot_member` rows (root +
    /// platform), and `branch` provenance edges. Refuses if the tenant ID or name already exists;
    /// rolls back cleanly on any mid-transaction failure without touching the interim file on disk.
    pub(crate) async fn apply_interim_migration(
        &self,
        payload: &crate::migrate::MigrationPayload,
        now: i64,
    ) -> Result<(usize, usize, usize, usize)> {
        let mut client = self.client.lock().await;
        let tx = client.transaction().await.map_err(db)?;

        let exists: bool = tx
            .query_one(
                "select exists (select 1 from tenant where id = $1 or name = $2)",
                &[&payload.tenant_id, &payload.tenant_name],
            )
            .await
            .map_err(db)?
            .get(0);
        if exists {
            return Err(Error::Conflict("tenant_already_exists"));
        }

        tx.execute(
            "insert into tenant (id, name, created_at) values ($1, $2, $3)",
            &[&payload.tenant_id, &payload.tenant_name, &now],
        )
        .await
        .map_err(db)?;

        tx.execute(
            "insert into principal (id, tenant_id, kind, name, created_at)
             values ($1, $2, 'human', $3, $4)",
            &[
                &payload.operator_id,
                &payload.tenant_id,
                &payload.operator_name,
                &now,
            ],
        )
        .await
        .map_err(db)?;

        tx.execute(
            "insert into token (id, tenant_id, principal_id, hash, issued_by, created_at)
             values ($1, $2, $3, $4, $3, $5)",
            &[
                &payload.token_id,
                &payload.tenant_id,
                &payload.operator_id,
                &payload.token_hash,
                &now,
            ],
        )
        .await
        .map_err(db)?;

        // Preserve original snapshot creator identities as distinct historical human principals.
        let mut creator_id_by_name: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for creator_name in &payload.creator_names {
            let pid = format!("pr-mig-src-{}", crate::random_hex(6));
            tx.execute(
                "insert into principal (id, tenant_id, kind, name, created_at)
                 values ($1, $2, 'human', $3, $4)",
                &[&pid, &payload.tenant_id, creator_name, &now],
            )
            .await
            .map_err(db)?;
            creator_id_by_name.insert(creator_name.clone(), pid);
        }

        for img in &payload.images {
            tx.execute(
                "insert into image (id, tenant_id, name, created_at) values ($1, $2, $3, $4)",
                &[&img.id, &payload.tenant_id, &img.name, &img.published_at_ms],
            )
            .await
            .map_err(db)?;
            tx.execute(
                "insert into image_provenance
                   (tenant_id, image_id, generation_id,
                    root_repo_snapshot_id, root_sha256, root_size_bytes,
                    platform_repo_snapshot_id, platform_sha256, platform_size_bytes,
                    base_squashfs_sha256, kernel_sha256,
                    operator_confirmation, published_by_name, secrets_warning_acknowledged)
                 values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                &[
                    &payload.tenant_id,
                    &img.id,
                    &img.generation_id,
                    &img.root_repo_snapshot_id,
                    &img.root_sha256,
                    &img.root_size_bytes,
                    &img.platform_repo_snapshot_id,
                    &img.platform_sha256,
                    &img.platform_size_bytes,
                    &img.base_squashfs_sha256,
                    &img.kernel_sha256,
                    &img.operator_confirmation,
                    &img.published_by_name,
                    &img.secrets_warning_acknowledged,
                ],
            )
            .await
            .map_err(db)?;
        }

        // Historical revoked migration approvals (one per image referenced by migrated isolates)
        // satisfy `sandbox.approval_id NOT NULL` structurally while granting zero live creates.
        let mut approval_by_image: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for img_name in &payload.needed_approval_images {
            let img_id = payload
                .image_id_by_name
                .get(img_name)
                .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
            let apr_id = format!("apr-mig-{}", crate::random_hex(6));
            tx.execute(
                "insert into approval
                   (id, tenant_id, issued_by, image_id, resource_class, max_ttl_seconds,
                    max_concurrent, max_lifetime, expires_at, revoked_at, created_at)
                 values ($1, $2, $3, $4, 'default', 1, 1, 1, $5, $5, $5)",
                &[
                    &apr_id,
                    &payload.tenant_id,
                    &payload.operator_id,
                    img_id,
                    &now,
                ],
            )
            .await
            .map_err(db)?;
            approval_by_image.insert(img_name.clone(), apr_id);
        }

        for (iso_id, img_name) in &payload.isolate_image {
            let img_id = payload
                .image_id_by_name
                .get(img_name)
                .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
            let apr_id = approval_by_image
                .get(img_name)
                .ok_or(Error::BadRequest("interim_catalog_invalid"))?;
            tx.execute(
                "insert into sandbox
                   (id, tenant_id, image_id, kind, status, created_by, created_at, updated_at, approval_id)
                 values ($1, $2, $3, 'ephemeral', 'destroyed', $4, $5, $5, $6)",
                &[
                    iso_id,
                    &payload.tenant_id,
                    img_id,
                    &payload.operator_id,
                    &now,
                    apr_id,
                ],
            )
            .await
            .map_err(db)?;
        }

        let mut members_inserted = 0usize;
        for snap in &payload.snapshots {
            let creator_pid = creator_id_by_name
                .get(&snap.created_by_name)
                .unwrap_or(&payload.operator_id);
            tx.execute(
                "insert into snapshot
                   (id, tenant_id, sandbox_id, name, state, consistency, created_by, created_at)
                 values ($1, $2, $3, $4, 'committed', $5, $6, $7)",
                &[
                    &snap.id,
                    &payload.tenant_id,
                    &snap.isolate_id,
                    &snap.name,
                    &snap.consistency,
                    creator_pid,
                    &snap.created_at_ms,
                ],
            )
            .await
            .map_err(db)?;

            for (kind, repo_id, sha256, size_bytes) in [
                (
                    "root",
                    &snap.root_repo_snapshot_id,
                    &snap.root_sha256,
                    &snap.root_size_bytes,
                ),
                (
                    "platform",
                    &snap.platform_repo_snapshot_id,
                    &snap.platform_sha256,
                    &snap.platform_size_bytes,
                ),
            ] {
                tx.execute(
                    "insert into snapshot_member
                       (tenant_id, snapshot_id, member_kind, repo_snapshot_id, sha256, size_bytes)
                     values ($1, $2, $3, $4, $5, $6)",
                    &[
                        &payload.tenant_id,
                        &snap.id,
                        &kind,
                        repo_id,
                        sha256,
                        size_bytes,
                    ],
                )
                .await
                .map_err(db)?;
                members_inserted += 1;
            }
        }

        for br in &payload.branches {
            tx.execute(
                "insert into branch (id, tenant_id, snapshot_id, sandbox_id, created_at)
                 values ($1, $2, $3, $4, $5)",
                &[
                    &br.id,
                    &payload.tenant_id,
                    &br.source_snapshot_id,
                    &br.isolate_id,
                    &br.created_at_ms,
                ],
            )
            .await
            .map_err(db)?;
        }

        tx.commit().await.map_err(db)?;
        Ok((
            payload.images.len(),
            payload.snapshots.len(),
            members_inserted,
            payload.branches.len(),
        ))
    }
}

fn row_to_image(r: tokio_postgres::Row) -> ImageRow {
    ImageRow {
        id: r.get(0),
        name: r.get(1),
        source_snapshot_id: r.get(2),
        publication_approval_id: r.get(3),
        published_by: r.get(4),
        created_at: r.get(5),
    }
}

/// The create and branch gate. Runs inside the reserve transaction, after the replay check
/// and after the approval row is locked `for update`, so two concurrent reserves are
/// serialised and the lifetime/concurrent counts each see the other's committed row. Every
/// sandbox row carries the approval it consumed, which is what the counts are derived from.
#[allow(clippy::too_many_arguments)]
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
                    a.max_concurrent, a.max_lifetime, a.expires_at, a.revoked_at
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
    let revoked_at: Option<i64> = row.get(7);
    if revoked_at.is_some() {
        return Err(Error::Forbidden("approval_revoked"));
    }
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
    // Checked, not wrapped: a huge ceiling must not overflow into an already-expired lease
    // (a panic in a debug build, a zero-length grant in release).
    let ttl_ms = ttl
        .checked_mul(1000)
        .ok_or(Error::BadRequest("invalid_ttl"))?;
    let expires_at = now
        .checked_add(ttl_ms)
        .ok_or(Error::BadRequest("invalid_ttl"))?;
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
             where tenant_id = $1 and coalesce(resume_approval_id, approval_id) = $2
               and status not in ('failed', 'destroyed', 'parked')",
            &[&tenant, &approval_id],
        )
        .await
        .map_err(db)?
        .get(0);
    if concurrent >= max_concurrent as i64 {
        return Err(Error::Conflict("approval_exhausted"));
    }
    Ok(expires_at)
}

/// The lease guard, over a connection or a transaction: a sandbox is usable only while its
/// active lease exists, is not revoked and is not past `expires_at`. The same helper serves
/// the read-only route guard and the snapshot reserve, which must refuse inside its own
/// transaction so a refused capture leaves neither a key nor a pending row.
async fn lease_live<C: tokio_postgres::GenericClient>(
    client: &C,
    tenant: &str,
    sandbox_id: &str,
    now: i64,
) -> Result<()> {
    let row = client
        .query_opt(
            "select expires_at, revoked_at from lease
             where tenant_id = $1 and sandbox_id = $2 and released_at is null",
            &[&tenant, &sandbox_id],
        )
        .await
        .map_err(db)?;
    match row {
        Some(row) => {
            let expires_at: i64 = row.get(0);
            let revoked_at: Option<i64> = row.get(1);
            if revoked_at.is_some() || expires_at <= now {
                Err(Error::Conflict("lease_expired"))
            } else {
                Ok(())
            }
        }
        // No active lease at all: a destroyed sandbox, or one whose lease ended.
        None => Err(Error::Conflict("lease_expired")),
    }
}

/// Close a sandbox row whose guest is already gone: `destroyed`, its lease released, plus every
/// idempotency key that names it. A terminal row is never revisited, so all three happen in one
/// transaction or a retry would answer `destroyed` over a live lease. Sandbox before lease, the
/// order park and resume lock them in.
async fn close_row(tx: &Transaction<'_>, tenant: &str, id: &str, now: i64) -> Result<()> {
    tx.execute(
        "update sandbox set status = 'destroyed', updated_at = $3
         where tenant_id = $1 and id = $2 and status <> 'destroyed'",
        &[&tenant, &id, &now],
    )
    .await
    .map_err(db)?;
    tx.execute(
        "update lease set released_at = $3
         where tenant_id = $1 and sandbox_id = $2 and released_at is null",
        &[&tenant, &id, &now],
    )
    .await
    .map_err(db)?;
    tx.execute(
        "delete from idempotency where tenant_id = $1 and resource_id = $2",
        &[&tenant, &id],
    )
    .await
    .map_err(db)?;
    Ok(())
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
        revoked_at: row.get(9),
        widened_by: row.get(10),
        widened_at: row.get(11),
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
async fn replay<C: tokio_postgres::GenericClient>(
    tx: &C,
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
