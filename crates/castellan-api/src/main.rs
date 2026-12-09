//! `castellan-api serve` runs the control plane; `bootstrap` writes the first tenant.
//!
//! The database URL comes from `CASTELLAN_DATABASE_URL` only: a DSN in argv is visible to
//! every process on the host.

use std::net::SocketAddr;
use std::sync::Arc;

use castellan_api::adapter::FakeAdapter;
use castellan_api::catalog::Db;
use castellan_api::http;
use castellan_api::{Error, Result};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args).await {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("castellan-api: {e}");
            std::process::exit(1);
        }
    }
}

async fn run(args: Vec<String>) -> Result<i32> {
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]).await.map(|()| 0),
        Some("bootstrap") => bootstrap(&args[1..]).await.map(|()| 0),
        Some("help") | None => {
            usage();
            Ok(0)
        }
        _ => {
            let base = std::env::var("CASTELLAN_API_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:8787".to_string());
            let token = std::env::var("CASTELLAN_TOKEN")
                .map_err(|_| Error::BadRequest("CASTELLAN_TOKEN required"))?;
            let (status, body) = castellan_api::cli::run(&base, &token, &args).await?;
            println!("{body}");
            Ok(if status >= 400 { 1 } else { 0 })
        }
    }
}

fn database_url() -> Result<String> {
    std::env::var("CASTELLAN_DATABASE_URL")
        .map_err(|_| Error::BadRequest("CASTELLAN_DATABASE_URL required"))
}

/// `bootstrap <tenant name> [human name]`: the first tenant, its first human and that
/// human's token, in one transaction. The token is printed once, to stdout, and stored
/// nowhere else.
async fn bootstrap(args: &[String]) -> Result<()> {
    let tenant = args
        .first()
        .ok_or(Error::BadRequest("bootstrap needs a tenant name"))?;
    let human = args.get(1).map(String::as_str).unwrap_or("operator");
    let db = Db::open(&database_url()?).await?;
    let (tenant_id, principal_id, token_id, token) = db.bootstrap(tenant, human).await?;
    println!(
        "{{\"tenant_id\":\"{tenant_id}\",\"principal_id\":\"{principal_id}\",\
         \"token_id\":\"{token_id}\",\"token\":\"{token}\"}}"
    );
    Ok(())
}

async fn serve(args: &[String]) -> Result<()> {
    let mut bind = "127.0.0.1:8787".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            // No cleartext bearer tokens on a reachable address: loopback only until there
            // is a TLS door.
            "--bind" => {
                bind = args
                    .get(i + 1)
                    .ok_or(Error::BadRequest("--bind needs a value"))?
                    .clone();
                i += 2;
            }
            _ => return Err(Error::BadRequest("unknown_serve_flag")),
        }
    }
    let addr: SocketAddr = bind
        .parse()
        .map_err(|_| Error::BadRequest("invalid_bind"))?;
    // No cleartext bearer tokens on a reachable address: loopback only until there is a TLS
    // door. The rule lives in `http::loopback_only` so a check can exercise it.
    http::loopback_only(addr)?;
    // Fails closed: a foreign or unknown schema version aborts here, before any listener.
    let db = Db::open(&database_url()?).await?;
    // `http::bind` repeats the loopback rule and owns the call site a check exercises.
    let listener = http::bind(addr).await?;
    let addr = listener
        .local_addr()
        .map_err(|e| Error::Db(e.to_string()))?;
    eprintln!("castellan-api listening on {addr} (fake adapter, no VM)");
    http::serve(listener, db, Arc::new(FakeAdapter::new()))
        .await
        .map_err(|e| Error::Db(e.to_string()))
}

fn usage() {
    eprintln!(
        "castellan-api serve [--bind <loopback addr>]\n\
         castellan-api bootstrap <tenant name> [human name]\n\
         env: CASTELLAN_DATABASE_URL, CASTELLAN_API_URL, CASTELLAN_TOKEN\n\n\
         sandbox create <image> --approval <id> [--ttl seconds] [--kind ephemeral]\n\
         \x20             [--resource-class c] [--key k]\n\
         sandbox list | show <id> | destroy <id> | start <id>\n\
         sandbox exec <id> -- <cmd>...\n\
         sandbox put <id> <local> <remote>\n\
         sandbox get <id> <remote> [--out file]\n\
         sandbox snapshot <id> <name> [--key k]\n\
         sandbox branch <snapshot-id> --approval <id> [--ttl seconds]\n\
         \x20             [--resource-class c] [--key k]\n\
         token mint <principal-id> [--expires-at ms] | list | revoke <id>\n\
         approval mint <image> --max-ttl s --max-concurrent n --max-lifetime n \n\
         \x20             --expires-at ms [--resource-class c]\n\
         approval widen <id> --max-ttl s --max-concurrent n --max-lifetime n --expires-at ms\n\
         approval revoke <id>"
    );
}
