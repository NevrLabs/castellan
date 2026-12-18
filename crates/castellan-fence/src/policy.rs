//! Per-tenant egress proxy allow-list and private-range / DNS-rebinding refusal engine
//! (concept §8 row A5, §9 "Egress", port-inventory F4 & X-9).
//!
//! Every [`EgressPolicy`] is bound to an explicit `tenant_id` (addressing port-inventory X-9 at
//! the policy layer; authenticated per-tenant proxy client identity arrives under Q6). Before any
//! CONNECT/HTTP tunnel opens, the proxy resolves the hostname and passes the full set of resolved
//! IPs into [`evaluate_egress`]; if ANY resolved IP is private, loopback, link-local, metadata,
//! CGNAT, multicast, reserved, IPv6 (unless opted in), IPv4-mapped/compatible IPv6, NAT64, 6to4,
//! Teredo, or inside an operator-configured deny CIDR, the entire request is refused.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::{Refusal, valid_id};

/// IPv4 CIDR block (`addr/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrV4 {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl CidrV4 {
    pub fn new(addr: Ipv4Addr, prefix_len: u8) -> Result<Self, Refusal> {
        if prefix_len > 32 {
            return Err(Refusal::new(
                "invalid_cidr",
                format!("IPv4 prefix_len {prefix_len} > 32"),
            ));
        }
        Ok(Self { addr, prefix_len })
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefix_len == 0 {
            return true;
        }
        let mask = u32::MAX << (32 - self.prefix_len);
        (u32::from(self.addr) & mask) == (u32::from(ip) & mask)
    }
}

/// IPv6 CIDR block (`addr/prefix_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrV6 {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

impl CidrV6 {
    pub fn new(addr: Ipv6Addr, prefix_len: u8) -> Result<Self, Refusal> {
        if prefix_len > 128 {
            return Err(Refusal::new(
                "invalid_cidr",
                format!("IPv6 prefix_len {prefix_len} > 128"),
            ));
        }
        Ok(Self { addr, prefix_len })
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        if self.prefix_len == 0 {
            return true;
        }
        let mask = u128::MAX << (128 - self.prefix_len);
        (u128::from(self.addr) & mask) == (u128::from(ip) & mask)
    }
}

/// Per-tenant egress proxy allow-list policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Required tenant binding (closes port-inventory X-9 at the policy layer).
    pub tenant_id: String,
    /// Exact lowercase hostnames (`github.com`) or left-label wildcards (`*.github.com`).
    pub allowed_domains: Vec<String>,
    /// Allowed destination TCP ports (v1 default: `[443]`; port 53 is always forbidden).
    pub allowed_ports: Vec<u16>,
    /// Default `false` per concept §9 ("no IPv6").
    pub allow_ipv6: bool,
    /// Default `false` per concept §9 ("no public IPs... the proxy resolves names").
    pub allow_ip_literals: bool,
    /// Additional operator-denied IPv4 CIDRs (control plane, S3 endpoint, node, peer isolates).
    pub extra_deny_v4: Vec<CidrV4>,
    /// Additional operator-denied IPv6 CIDRs.
    pub extra_deny_v6: Vec<CidrV6>,
}

/// One proxy request to evaluate after host-side DNS resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRequest<'a> {
    pub tenant_id: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub resolved_ips: &'a [IpAddr],
}

impl EgressPolicy {
    pub fn validate(&self) -> Result<(), Refusal> {
        if !valid_id(&self.tenant_id) {
            return Err(Refusal::new(
                "invalid_tenant_id",
                format!("policy tenant_id {:?} is invalid", self.tenant_id),
            ));
        }
        for &p in &self.allowed_ports {
            if p == 0 || p == 53 {
                return Err(Refusal::new(
                    "forbidden_policy_port",
                    format!("port {p} cannot be allowed in egress policy"),
                ));
            }
        }
        for pat in &self.allowed_domains {
            validate_domain_pattern(pat)?;
        }
        for c in &self.extra_deny_v4 {
            if c.prefix_len > 32 {
                return Err(Refusal::new(
                    "invalid_cidr",
                    "extra_deny_v4 prefix_len > 32",
                ));
            }
        }
        for c in &self.extra_deny_v6 {
            if c.prefix_len > 128 {
                return Err(Refusal::new(
                    "invalid_cidr",
                    "extra_deny_v6 prefix_len > 128",
                ));
            }
        }
        Ok(())
    }
}

fn validate_label(label: &str) -> bool {
    let b = label.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-')
}

fn validate_domain_pattern(pat: &str) -> Result<(), Refusal> {
    if pat.is_empty() || pat.len() > 253 || pat != pat.to_ascii_lowercase() {
        return Err(Refusal::new(
            "invalid_domain_pattern",
            format!("domain pattern {pat:?} must be non-empty lowercase ASCII (<= 253 chars)"),
        ));
    }
    let rest = pat.strip_prefix("*.").unwrap_or(pat);
    // Reject bare wildcard "*" or single-label TLD wildcard like "*.com"
    if pat.starts_with("*.") && !rest.contains('.') {
        return Err(Refusal::new(
            "wildcard_too_broad",
            format!("wildcard pattern {pat:?} must include at least two labels after '*.'"),
        ));
    }
    let labels: Vec<&str> = rest.split('.').collect();
    if labels.len() < 2
        || !labels.iter().all(|l| validate_label(l))
        || labels
            .last()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(Refusal::new(
            "invalid_domain_pattern",
            format!("domain pattern {pat:?} has invalid labels or numeric TLD"),
        ));
    }
    Ok(())
}

fn normalize_host(host: &str) -> Result<String, Refusal> {
    if host.is_empty() || host.len() > 254 {
        return Err(Refusal::new("invalid_host", "empty or overlong host"));
    }
    if host.bytes().any(|b| !b.is_ascii_graphic() || b == b'/') {
        return Err(Refusal::new(
            "invalid_host",
            format!("host {host:?} contains non-graphic or path characters"),
        ));
    }
    // Strip at most one trailing DNS root dot; reject double dots.
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.ends_with('.') || trimmed.starts_with('.') {
        return Err(Refusal::new(
            "invalid_host",
            format!("host {host:?} has invalid leading/trailing dots"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn host_matches_pattern(host: &str, pat: &str) -> bool {
    if let Some(suffix) = pat.strip_prefix("*.") {
        // Must match at least one subdomain label before `.suffix`, never `suffix` itself
        // and never `evil-suffix`.
        if let Some(prefix) = host.strip_suffix(suffix) {
            if let Some(sub) = prefix.strip_suffix('.') {
                return !sub.is_empty() && sub.split('.').all(validate_label);
            }
        }
        false
    } else {
        host == pat
    }
}

/// Returns `true` if `ip` is private, loopback, link-local, metadata, CGNAT, unspecified,
/// multicast, broadcast, documentation/benchmark, or reserved (unroutable to the public Internet).
pub fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 unspecified
    a == 0
        // 10.0.0.0/8 RFC 1918
        || a == 10
        // 100.64.0.0/10 RFC 6598 CGNAT (also isolate tap subnet)
        || (a == 100 && (64..=127).contains(&b))
        // 127.0.0.0/8 loopback
        || a == 127
        // 169.254.0.0/16 link-local & cloud metadata (169.254.169.254)
        || (a == 169 && b == 254)
        // 172.16.0.0/12 RFC 1918
        || (a == 172 && (16..=31).contains(&b))
        // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 0)
        // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 0 && c == 2)
        // 192.168.0.0/16 RFC 1918
        || (a == 192 && b == 168)
        // 198.18.0.0/15 benchmarking
        || (a == 198 && (b == 18 || b == 19))
        // 198.51.100.0/24 TEST-NET-2
        || (a == 198 && b == 51 && c == 100)
        // 203.0.113.0/24 TEST-NET-3
        || (a == 203 && b == 0 && c == 113)
        // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved/broadcast
        || a >= 224
}

/// Returns `true` if `ip` is forbidden under `allow_ipv6` and non-global / transition-prefix checks.
pub fn is_forbidden_ip(ip: IpAddr, allow_ipv6: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if !allow_ipv6 {
                return true;
            }
            // Refuse ALL IPv4-mapped IPv6 (::ffff:0:0/96) unconditionally so IPv4-mapped smuggling
            // can never bypass IPv4 checks or ADR 0012 Decision 2.
            if v6.to_ipv4_mapped().is_some() {
                return true;
            }
            let s = v6.segments();
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                // ::/96 deprecated IPv4-compatible addresses
                || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
                // fe80::/10 link-local
                || (s[0] & 0xffc0) == 0xfe80
                // fec0::/10 deprecated site-local
                || (s[0] & 0xffc0) == 0xfec0
                // fc00::/7 unique local (ULA)
                || (s[0] & 0xfe00) == 0xfc00
                // 64:ff9b::/96 well-known NAT64 & 64:ff9b:1::/48 local-use NAT64
                || (s[0] == 0x0064
                    && s[1] == 0xff9b
                    && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 1))
                // 2001::/32 Teredo
                || (s[0] == 0x2001 && s[1] == 0x0000)
                // 2001:db8::/32 documentation
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                // 2002::/16 6to4
                || s[0] == 0x2002
                // 100::/64 discard-only
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        }
    }
}

/// Decide whether `req` is permitted by `policy`. Returns the verified destination IP list on
/// approval or a named [`Refusal`] on any violation.
pub fn evaluate_egress(
    policy: &EgressPolicy,
    req: &EgressRequest<'_>,
) -> Result<Vec<IpAddr>, Refusal> {
    policy.validate()?;

    if req.tenant_id != policy.tenant_id {
        return Err(Refusal::new(
            "tenant_policy_mismatch",
            format!(
                "request tenant {:?} != policy tenant {:?}",
                req.tenant_id, policy.tenant_id
            ),
        ));
    }
    if req.port == 0 || req.port == 53 || !policy.allowed_ports.contains(&req.port) {
        return Err(Refusal::new(
            "port_not_allowed",
            format!("destination port {} is not permitted by policy", req.port),
        ));
    }

    let host = normalize_host(req.host)?;
    let stripped_brackets = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host);
    if let Ok(lit_ip) = stripped_brackets.parse::<IpAddr>() {
        if !policy.allow_ip_literals {
            return Err(Refusal::new(
                "ip_literal_forbidden",
                format!(
                    "direct IP destination {host:?} is forbidden; proxy requires DNS allow-list"
                ),
            ));
        }
        if req.resolved_ips != [lit_ip] {
            return Err(Refusal::new(
                "ip_literal_mismatch",
                format!(
                    "direct IP literal {lit_ip} must match resolved_ips exactly (got {:?})",
                    req.resolved_ips
                ),
            ));
        }
    } else {
        if !host.split('.').all(validate_label) {
            return Err(Refusal::new(
                "invalid_host",
                format!("host {host:?} has invalid DNS labels"),
            ));
        }
        if !policy
            .allowed_domains
            .iter()
            .any(|pat| host_matches_pattern(&host, pat))
        {
            return Err(Refusal::new(
                "domain_not_allowed",
                format!(
                    "host {host:?} is not in tenant {:?} allow-list",
                    policy.tenant_id
                ),
            ));
        }
    }

    if req.resolved_ips.is_empty() {
        return Err(Refusal::new(
            "no_resolved_ips",
            format!("DNS resolution for {host:?} returned zero addresses"),
        ));
    }

    for &ip in req.resolved_ips {
        if is_forbidden_ip(ip, policy.allow_ipv6) {
            return Err(Refusal::new(
                "resolved_ip_forbidden",
                format!("host {host:?} resolved to forbidden/non-global IP {ip}"),
            ));
        }
        match ip {
            IpAddr::V4(v4) => {
                if policy.extra_deny_v4.iter().any(|c| c.contains(v4)) {
                    return Err(Refusal::new(
                        "resolved_ip_operator_denied",
                        format!("host {host:?} resolved to operator-denied IPv4 {v4}"),
                    ));
                }
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    if policy.extra_deny_v4.iter().any(|c| c.contains(mapped)) {
                        return Err(Refusal::new(
                            "resolved_ip_operator_denied",
                            format!(
                                "host {host:?} resolved to operator-denied IPv4-mapped IPv6 {v6}"
                            ),
                        ));
                    }
                }
                if policy.extra_deny_v6.iter().any(|c| c.contains(v6)) {
                    return Err(Refusal::new(
                        "resolved_ip_operator_denied",
                        format!("host {host:?} resolved to operator-denied IPv6 {v6}"),
                    ));
                }
            }
        }
    }

    Ok(req.resolved_ips.to_vec())
}
