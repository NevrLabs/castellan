//! Token auth: `Authorization: Bearer cst.<id>.<secret>`.
//!
//! The secret is 32 random bytes, so sha256 at rest is the right hash (a slow KDF protects
//! low-entropy passwords, and the control plane never sees one). Only the hash is stored;
//! the plaintext exists in the mint response and nowhere else.

use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use sha2::{Digest, Sha256};

use crate::catalog::Db;
use crate::{Error, Result, cipher};

pub const PREFIX: &str = "cst";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Human,
    Agent,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        match s {
            "human" => Some(Kind::Human),
            "agent" => Some(Kind::Agent),
            _ => None,
        }
    }
}

/// The authenticated caller. Every handler authorises against `tenant_id`; `token_id` is
/// the credential that authenticated, so an agent can act on its own token and no other.
#[derive(Debug, Clone)]
pub struct Principal {
    pub id: String,
    pub tenant_id: String,
    pub kind: Kind,
    pub token_id: String,
}

pub fn hash(secret: &str) -> String {
    cipher::hex(&Sha256::digest(secret.as_bytes()))
}

/// A fresh credential: `(public id, secret, full token)`.
pub fn mint() -> (String, String, String) {
    let id = crate::random_hex(8);
    let secret = crate::random_hex(32);
    let token = format!("{PREFIX}.{id}.{secret}");
    (id, secret, token)
}

fn split(token: &str) -> Option<(&str, &str)> {
    let mut parts = token.split('.');
    if parts.next()? != PREFIX {
        return None;
    }
    let id = parts.next()?;
    let secret = parts.next()?;
    if parts.next().is_some() || id.len() != 16 || secret.len() != 64 {
        return None;
    }
    if !id
        .bytes()
        .chain(secret.bytes())
        .all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some((id, secret))
}

/// Constant-time compare of two hex digests: no early exit on the distance.
fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Resolve the one Authorization header. Missing, duplicated, malformed, unknown, expired
/// and revoked all refuse with 401 and no distinction beyond the code.
pub async fn authenticate(db: &Db, headers: &HeaderMap) -> Result<Principal> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Err(Error::Unauthorized("bearer_required"));
    };
    if values.next().is_some() {
        return Err(Error::Unauthorized("ambiguous_credential"));
    }
    let raw = value
        .to_str()
        .map_err(|_| Error::Unauthorized("invalid_credential"))?
        .strip_prefix("Bearer ")
        .ok_or(Error::Unauthorized("invalid_credential"))?;
    let (id, secret) = split(raw).ok_or(Error::Unauthorized("invalid_credential"))?;

    let row = db.token(id).await?;
    let Some(row) = row else {
        return Err(Error::Unauthorized("invalid_credential"));
    };
    // The secret first: a caller that only knows a token id learns nothing about its state.
    if !same(&row.hash, &hash(secret)) {
        return Err(Error::Unauthorized("invalid_credential"));
    }
    if row.revoked_at.is_some() {
        return Err(Error::Unauthorized("revoked"));
    }
    // A clock that cannot be read is a refusal, never "not expired".
    let now = crate::clock_ms()?;
    if row.expires_at.is_some_and(|t| t <= now) {
        return Err(Error::Unauthorized("expired"));
    }
    let kind = Kind::parse(&row.kind).ok_or_else(|| Error::Db("unknown principal kind".into()))?;
    Ok(Principal {
        id: row.principal_id,
        tenant_id: row.tenant_id,
        kind,
        token_id: id.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_parse_and_reject_junk() {
        let (id, secret, token) = mint();
        assert_eq!(split(&token), Some((id.as_str(), secret.as_str())));
        assert!(split("cst.short.short").is_none());
        assert!(split("bearer.abc.def").is_none());
        assert!(split(&format!("{token}.extra")).is_none());
    }

    #[test]
    fn same_is_byte_equality() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "ab"));
    }
}
