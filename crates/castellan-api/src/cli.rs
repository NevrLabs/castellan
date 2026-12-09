//! Thin CLI skeleton over the HTTP API.
//!
//! One binary, two doors: `serve` runs the control plane, every other verb is a client.
//! ponytail: the client speaks plain HTTP/1.1 to a loopback address itself. No TLS stack
//! before there is a TLS door; no JSON framework beyond serde.
//!
//! Every id goes into the request line percent-encoded and the idempotency key is validated
//! before it becomes a header, so a caller-supplied value cannot inject CRLF into the
//! request this client builds. The response is read under a deadline and a cap.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use serde_json::json;

use crate::{Error, Result, random_hex};

/// Bound on the response this client will buffer.
const RESPONSE_CAP: u64 = 4 * 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn run(base: &str, token: &str, args: &[String]) -> Result<(u16, String)> {
    let Parsed {
        group,
        verb,
        pos,
        flags,
    } = parse(args)?;
    let some = |i: usize, what: &'static str| pos.get(i).cloned().ok_or(Error::BadRequest(what));
    let key = |flags: &BTreeMap<String, String>| {
        flags
            .get("key")
            .cloned()
            .unwrap_or_else(|| format!("cli-{}", random_hex(8)))
    };

    match (group.as_str(), verb.as_str()) {
        ("sandbox", "create") => {
            let mut body = json!({ "image": some(0, "image required")? });
            if let Some(kind) = flags.get("kind") {
                body["kind"] = json!(kind);
            }
            if let Some(ttl) = flags.get("ttl") {
                let ttl: u64 = ttl.parse().map_err(|_| Error::BadRequest("invalid_ttl"))?;
                body["ttl_seconds"] = json!(ttl);
            }
            if let Some(approval) = flags.get("approval") {
                body["approval"] = json!(approval);
            }
            if let Some(class) = flags.get("resource-class") {
                body["resource_class"] = json!(class);
            }
            send(
                base,
                token,
                "POST",
                "/v1/sandboxes",
                Some(body.to_string()),
                Some(&key(&flags)),
            )
            .await
        }
        ("sandbox", "list") => send(base, token, "GET", "/v1/sandboxes", None, None).await,
        ("sandbox", "show") => {
            let id = segment(&some(0, "sandbox id required")?);
            send(
                base,
                token,
                "GET",
                &format!("/v1/sandboxes/{id}"),
                None,
                None,
            )
            .await
        }
        ("sandbox", "destroy") => {
            let id = segment(&some(0, "sandbox id required")?);
            send(
                base,
                token,
                "DELETE",
                &format!("/v1/sandboxes/{id}"),
                None,
                None,
            )
            .await
        }
        ("sandbox", "start") => {
            let id = segment(&some(0, "sandbox id required")?);
            send(
                base,
                token,
                "POST",
                &format!("/v1/sandboxes/{id}/start"),
                None,
                None,
            )
            .await
        }
        ("sandbox", "exec") => {
            let id = segment(&some(0, "sandbox id required")?);
            let argv: Vec<String> = pos.into_iter().skip(1).collect();
            if argv.is_empty() {
                return Err(Error::BadRequest("argv required"));
            }
            let body = json!({ "argv": argv }).to_string();
            send(
                base,
                token,
                "POST",
                &format!("/v1/sandboxes/{id}/exec"),
                Some(body),
                None,
            )
            .await
        }
        ("sandbox", "put") => {
            let id = segment(&some(0, "sandbox id required")?);
            let local = some(1, "local path required")?;
            let remote = some(2, "remote path required")?;
            let data = std::fs::read(&local).map_err(|_| Error::BadRequest("local_unreadable"))?;
            if data.len() > crate::BODY_CAP {
                return Err(Error::TooLarge("body_cap_exceeded"));
            }
            let path = format!("/v1/sandboxes/{id}/files?path={}", urlencode(&remote));
            call(base, token, "PUT", &path, Some(data), None)
                .await
                .map(|(status, body)| (status, String::from_utf8_lossy(&body).into_owned()))
        }
        ("sandbox", "get") => {
            let id = segment(&some(0, "sandbox id required")?);
            let remote = some(1, "remote path required")?;
            let path = format!("/v1/sandboxes/{id}/files?path={}", urlencode(&remote));
            let (status, body) = call(base, token, "GET", &path, None, None).await?;
            let text = String::from_utf8_lossy(&body).into_owned();
            // A refused read returns its status and writes nothing: the file must not end up
            // holding `{"error":"not_found"}` while the command exits 0.
            if !(200..300).contains(&status) {
                return Ok((status, text));
            }
            match flags.get("out") {
                Some(out) => {
                    std::fs::write(out, &body)
                        .map_err(|_| Error::BadRequest("local_unwritable"))?;
                    Ok((status, format!("wrote {} bytes to {}", body.len(), out)))
                }
                None => Ok((status, text)),
            }
        }
        ("sandbox", "snapshot") => {
            let id = segment(&some(0, "sandbox id required")?);
            let name = some(1, "snapshot name required")?;
            let body = json!({ "name": name }).to_string();
            send(
                base,
                token,
                "POST",
                &format!("/v1/sandboxes/{id}/snapshots"),
                Some(body),
                Some(&key(&flags)),
            )
            .await
        }
        ("sandbox", "branch") => {
            let id = segment(&some(0, "snapshot id required")?);
            let mut body = json!({});
            if let Some(approval) = flags.get("approval") {
                body["approval"] = json!(approval);
            }
            if let Some(ttl) = flags.get("ttl") {
                let ttl: i64 = ttl.parse().map_err(|_| Error::BadRequest("invalid_ttl"))?;
                body["ttl_seconds"] = json!(ttl);
            }
            if let Some(class) = flags.get("resource-class") {
                body["resource_class"] = json!(class);
            }
            send(
                base,
                token,
                "POST",
                &format!("/v1/snapshots/{id}/branches"),
                Some(body.to_string()),
                Some(&key(&flags)),
            )
            .await
        }
        ("token", "mint") => {
            // A JSON body value, not a path segment: percent-encoding it would mint a
            // token for a principal id like `p%2Dagent`.
            let principal = some(0, "principal id required")?;
            let mut body = json!({ "principal_id": principal });
            if let Some(expiry) = flags.get("expires-at") {
                let at: i64 = expiry
                    .parse()
                    .map_err(|_| Error::BadRequest("invalid_expiry"))?;
                body["expires_at"] = json!(at);
            }
            send(
                base,
                token,
                "POST",
                "/v1/tokens",
                Some(body.to_string()),
                None,
            )
            .await
        }
        ("token", "list") => send(base, token, "GET", "/v1/tokens", None, None).await,
        ("token", "revoke") => {
            let id = segment(&some(0, "token id required")?);
            send(
                base,
                token,
                "DELETE",
                &format!("/v1/tokens/{id}"),
                None,
                None,
            )
            .await
        }
        // A grant needs its ceilings: the server refuses an empty body (400), so the CLI
        // sends the real contract instead of a request that can only fail.
        ("approval", "mint") => {
            let image = some(0, "image required")?;
            let (ttl, concurrent, lifetime, expires) = approval_body(&flags)?;
            let mut body = json!({
                "image": image,
                "max_ttl_seconds": ttl,
                "max_concurrent": concurrent,
                "max_lifetime": lifetime,
                "expires_at": expires,
            });
            if let Some(class) = flags.get("resource-class") {
                body["resource_class"] = json!(class);
            }
            send(
                base,
                token,
                "POST",
                "/v1/approvals",
                Some(body.to_string()),
                None,
            )
            .await
        }
        ("approval", "widen") => {
            let id = segment(&some(0, "approval id required")?);
            let (ttl, concurrent, lifetime, expires) = approval_body(&flags)?;
            let body = json!({
                "max_ttl_seconds": ttl,
                "max_concurrent": concurrent,
                "max_lifetime": lifetime,
                "expires_at": expires,
            });
            send(
                base,
                token,
                "PATCH",
                &format!("/v1/approvals/{id}"),
                Some(body.to_string()),
                None,
            )
            .await
        }
        ("approval", "revoke") => {
            let id = segment(&some(0, "approval id required")?);
            send(
                base,
                token,
                "DELETE",
                &format!("/v1/approvals/{id}"),
                None,
                None,
            )
            .await
        }
        _ => Err(Error::BadRequest("unknown_command")),
    }
}

/// The four ceilings every approval body carries, from `--max-ttl`, `--max-concurrent`,
/// `--max-lifetime` and `--expires-at`. A missing flag is a usage error, not a silent 1.
fn approval_body(flags: &BTreeMap<String, String>) -> Result<(i64, i32, i32, i64)> {
    let num = |name: &str| -> Result<i64> {
        flags
            .get(name)
            .ok_or(Error::BadRequest("approval flags required"))
            .and_then(|v| {
                v.parse()
                    .map_err(|_| Error::BadRequest("invalid_approval_limits"))
            })
    };
    let ttl = num("max-ttl")?;
    let concurrent: i32 = num("max-concurrent")?
        .try_into()
        .map_err(|_| Error::BadRequest("invalid_approval_limits"))?;
    let lifetime: i32 = num("max-lifetime")?
        .try_into()
        .map_err(|_| Error::BadRequest("invalid_approval_limits"))?;
    Ok((ttl, concurrent, lifetime, num("expires-at")?))
}

struct Parsed {
    group: String,
    verb: String,
    pos: Vec<String>,
    flags: BTreeMap<String, String>,
}

fn parse(args: &[String]) -> Result<Parsed> {
    let mut it = args.iter();
    let group = it.next().ok_or(Error::BadRequest("usage"))?.clone();
    let verb = it.next().ok_or(Error::BadRequest("usage"))?.clone();
    let mut pos = Vec::new();
    let mut flags = BTreeMap::new();
    let mut argv = false;
    let rest: Vec<&String> = it.collect();
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i];
        if argv {
            pos.push(arg.clone());
        } else if arg == "--" {
            argv = true;
        } else if let Some(flag) = arg.strip_prefix("--") {
            match flag.split_once('=') {
                Some((k, v)) => {
                    flags.insert(k.to_string(), v.to_string());
                }
                None => {
                    let k = flag.to_string();
                    match rest.get(i + 1) {
                        Some(value) if !value.starts_with('-') => {
                            flags.insert(k, (*value).clone());
                            i += 1;
                        }
                        _ => {
                            flags.insert(k, String::new());
                        }
                    }
                }
            }
        } else {
            pos.push(arg.clone());
        }
        i += 1;
    }
    Ok(Parsed {
        group,
        verb,
        pos,
        flags,
    })
}

async fn send(
    base: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<String>,
    idem: Option<&str>,
) -> Result<(u16, String)> {
    let (status, bytes) = call(
        base,
        token,
        method,
        path,
        body.map(String::into_bytes),
        idem,
    )
    .await?;
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

async fn call(
    base: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
    idem: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // A key becomes a header: refuse anything that could end the header early.
    if let Some(k) = idem
        && (k.is_empty() || k.len() > 128 || !k.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(Error::BadRequest("idempotency_key_invalid"));
    }
    let host = base
        .strip_prefix("http://")
        .ok_or(Error::BadRequest("api_url_must_be_http"))?;
    let addr: SocketAddr = tokio::net::lookup_host(host)
        .await
        .map_err(|_| Error::BadRequest("api_url_unresolvable"))?
        .next()
        .ok_or(Error::BadRequest("api_url_unresolvable"))?;
    if !addr.ip().is_loopback() {
        return Err(Error::BadRequest("loopback_only"));
    }

    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if let Some(k) = idem {
        request.push_str(&format!("Idempotency-Key: {k}\r\n"));
    }
    if let Some(data) = &body {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            data.len()
        ));
    }
    request.push_str("\r\n");

    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(addr),
    )
    .await
    .map_err(|_| Error::Db("api_unreachable".into()))?
    .map_err(|e| Error::Db(e.to_string()))?;
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| Error::Db(e.to_string()))?;
    if let Some(data) = &body {
        stream
            .write_all(data)
            .await
            .map_err(|e| Error::Db(e.to_string()))?;
    }
    // The response is read under a deadline and a cap: a hostile or wedged server cannot
    // make this client buffer without bound.
    let mut limited = stream.take(RESPONSE_CAP);
    let mut raw = Vec::new();
    tokio::time::timeout(READ_TIMEOUT, limited.read_to_end(&mut raw))
        .await
        .map_err(|_| Error::Db("api_read_timeout".into()))?
        .map_err(|e| Error::Db(e.to_string()))?;

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Db("malformed_response".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| Error::Db("malformed_status".into()))?;
    let mut payload = &raw[split + 4..];
    if let Some(len) = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        payload = &payload[..payload.len().min(len)];
    }
    let payload = payload.to_vec();
    if status >= 400 {
        eprintln!("HTTP {status}");
    }
    Ok((status, payload))
}

fn urlencode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A path segment: like [`urlencode`], but a slash is data, not a separator.
fn segment(raw: &str) -> String {
    urlencode(raw).replace('/', "%2F")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn flags_and_positionals_split() {
        let Parsed {
            group,
            verb,
            pos,
            flags,
        } = parse(&args("sandbox create img --ttl 4")).unwrap();
        assert_eq!((group.as_str(), verb.as_str()), ("sandbox", "create"));
        assert_eq!(pos, vec!["img"]);
        assert_eq!(flags.get("ttl").map(String::as_str), Some("4"));
    }

    #[test]
    fn dashdash_passes_through_argv() {
        let Parsed { pos, .. } = parse(&args("sandbox exec sb-1 -- --flag")).unwrap();
        assert_eq!(pos, vec!["sb-1", "--flag"]);
    }

    #[test]
    fn paths_are_percent_encoded() {
        assert_eq!(urlencode("/w/a b.txt"), "/w/a%20b.txt");
        assert_eq!(segment("sb-1/../x"), "sb-1%2F..%2Fx");
    }
}
