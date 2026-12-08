//! `castellan-api serve --database-url <url> [--bind <addr>]` runs the control plane.
//! Every other verb is the client in [`castellan_api::cli`].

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

async fn serve(args: &[String]) -> Result<()> {
    let mut url = std::env::var("CASTELLAN_DATABASE_URL").ok();
    let mut bind = "127.0.0.1:8787".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--database-url" => {
                url = Some(
                    args.get(i + 1)
                        .ok_or(Error::BadRequest("--database-url needs a value"))?
                        .clone(),
                );
                i += 2;
            }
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
    let url = url.ok_or(Error::BadRequest("--database-url required"))?;
    // Fails closed: a foreign or unknown schema version aborts here, before any listener.
    let db = Db::open(&url).await?;
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| Error::Db(e.to_string()))?;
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
        "castellan-api serve --database-url <url> [--bind <addr>]\n\
         env: CASTELLAN_API_URL, CASTELLAN_TOKEN\n\n\
         sandbox create <image> [--kind ephemeral] [--ttl s] [--key k]\n\
         sandbox list | show <id> | destroy <id>\n\
         sandbox exec <id> -- <cmd>...\n\
         sandbox put <id> <local> <remote>\n\
         sandbox get <id> <remote> [--out file]\n\
         sandbox snapshot <id> <name> [--key k]\n\
         sandbox branch <snapshot-id> [--key k]\n\
         token mint <principal-id> | list | revoke <id>\n\
         approval mint"
    );
}
