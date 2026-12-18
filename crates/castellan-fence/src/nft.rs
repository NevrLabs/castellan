//! Per-isolate `nftables` rule generation, structural JSON verification (`nft -j list table`),
//! and host link-state verification (`ip -d -j link`).
//!
//! Answers ADR 0009's deferred A5 placement choice with a dedicated host-owned point-to-point
//! interface per isolate (no shared L2 bridge, no `br_netfilter`) and one `table inet` per
//! isolate whose `input` and `forward` chains default to `policy drop`.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Refusal, valid_id, valid_iface, valid_local_unicast_mac};

/// Where the egress proxy listens relative to the isolate's host-owned tap/veth interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPlacement {
    /// Proxy listens on the host side of the point-to-point link (`input` chain). `forward`
    /// remains pure `policy drop` with zero `accept` rules.
    HostEndpoint,
    /// Proxy listens behind routing (`forward` chain). `input` remains pure `policy drop` with
    /// zero `accept` rules.
    RoutedEndpoint,
}

/// Operational fence mode for an isolate interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenceMode {
    /// Deny-all quarantine (branch boot before identity reset): zero `accept` rules on every
    /// chain, paired with interface link administratively `DOWN`.
    Quarantine,
    /// Post-identity-reset egress mode: allow ONLY TCP from exact `guest_ip` to exact
    /// `proxy_ip:proxy_port` on the designated chain, dropping spoofed source IPs, all IPv6,
    /// all UDP/DNS, all ICMP, and every other destination.
    ProxyOnly,
}

/// Host-observed operational/administrative link state from `ip -d -j link`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    Down,
    Up,
}

/// Validated network specification for one fenced isolate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolateNetSpec {
    pub isolate_id: String,
    pub tenant_id: String,
    pub iface: String,
    pub guest_ip: Ipv4Addr,
    pub guest_mac: String,
    pub proxy_ip: Ipv4Addr,
    pub proxy_port: u16,
    pub proxy_placement: ProxyPlacement,
}

fn is_usable_unicast_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Refuse unspecified (0.0.0.0/8), loopback (127.0.0.0/8), link-local/metadata (169.254.0.0/16),
    // multicast (224.0.0.0/4), and reserved/broadcast (240.0.0.0/4).
    o[0] != 0 && o[0] != 127 && !(o[0] == 169 && o[1] == 254) && o[0] < 224
}

impl IsolateNetSpec {
    /// Validate every field strictly before rendering or verifying any kernel rule.
    pub fn validate(&self) -> Result<(), Refusal> {
        if !valid_id(&self.isolate_id) {
            return Err(Refusal::new(
                "invalid_isolate_id",
                format!(
                    "isolate_id {:?} must be 1..=64 ASCII [A-Za-z0-9_-]",
                    self.isolate_id
                ),
            ));
        }
        if !valid_id(&self.tenant_id) {
            return Err(Refusal::new(
                "invalid_tenant_id",
                format!(
                    "tenant_id {:?} must be 1..=64 ASCII [A-Za-z0-9_-]",
                    self.tenant_id
                ),
            ));
        }
        if !valid_iface(&self.iface) {
            return Err(Refusal::new(
                "invalid_iface",
                format!(
                    "iface {:?} must match ^[A-Za-z][A-Za-z0-9_-]{{0,14}}$",
                    self.iface
                ),
            ));
        }
        if self.iface == "lo" {
            return Err(Refusal::new(
                "reserved_iface",
                "loopback interface 'lo' cannot be used as an isolate tap",
            ));
        }
        if !valid_local_unicast_mac(&self.guest_mac) {
            return Err(Refusal::new(
                "invalid_guest_mac",
                format!(
                    "guest_mac {:?} must be lowercase locally-administered unicast",
                    self.guest_mac
                ),
            ));
        }
        if !is_usable_unicast_v4(self.guest_ip) {
            return Err(Refusal::new(
                "invalid_guest_ip",
                format!(
                    "guest_ip {} is not a usable unicast IPv4 address",
                    self.guest_ip
                ),
            ));
        }
        if !is_usable_unicast_v4(self.proxy_ip) {
            return Err(Refusal::new(
                "invalid_proxy_ip",
                format!(
                    "proxy_ip {} is not a usable unicast IPv4 address",
                    self.proxy_ip
                ),
            ));
        }
        if self.guest_ip == self.proxy_ip {
            return Err(Refusal::new(
                "guest_equals_proxy_ip",
                format!("guest_ip and proxy_ip must differ (both {})", self.guest_ip),
            ));
        }
        if self.proxy_port == 0 || self.proxy_port == 53 {
            return Err(Refusal::new(
                "invalid_proxy_port",
                format!(
                    "proxy_port {} is forbidden (must be non-zero and never DNS port 53)",
                    self.proxy_port
                ),
            ));
        }
        Ok(())
    }

    /// Deterministic per-isolate nftables table name (`castellan_iso_<sanitized>_<8hex>`).
    /// Appends an 8-hex FNV-1a-64 tag of the exact raw `isolate_id` so IDs differing only in
    /// `-` vs `_` (e.g. `iso-1` vs `iso_1`) never collide.
    pub fn table_name(&self) -> Result<String, Refusal> {
        self.validate()?;
        let safe: String = self
            .isolate_id
            .chars()
            .map(|c| if c == '-' { '_' } else { c })
            .collect();
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in self.isolate_id.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        Ok(format!(
            "castellan_iso_{safe}_{:08x}",
            (h ^ (h >> 32)) as u32
        ))
    }
}

/// Render an atomic per-isolate `nftables` ruleset for `spec` in `mode`.
///
/// The script creates-if-absent and flushes ONLY the isolate's own `table inet <table_name>` so
/// reloading is atomic without touching any host or cluster ruleset (concept §9 "Network-rule
/// boundary").
pub fn render_nft_ruleset(spec: &IsolateNetSpec, mode: FenceMode) -> Result<String, Refusal> {
    let table = spec.table_name()?;
    let iface = &spec.iface;
    let guest_ip = spec.guest_ip;
    let proxy_ip = spec.proxy_ip;
    let proxy_port = spec.proxy_port;

    let (input_rules, forward_rules) = match mode {
        FenceMode::Quarantine => (
            format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop"
            ),
            format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop"
            ),
        ),
        FenceMode::ProxyOnly => {
            let allow_chain_rules = format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" ct state invalid counter name drop_invalid drop\n\
                 \x20       iifname \"{iface}\" ip saddr != {guest_ip} counter name drop_spoof drop\n\
                 \x20       iifname \"{iface}\" ip saddr {guest_ip} ip daddr {proxy_ip} tcp dport {proxy_port} ct state new,established counter name allow_proxy accept\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop"
            );
            let deny_chain_rules = format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop"
            );
            match spec.proxy_placement {
                ProxyPlacement::HostEndpoint => (allow_chain_rules, deny_chain_rules),
                ProxyPlacement::RoutedEndpoint => (deny_chain_rules, allow_chain_rules),
            }
        }
    };

    Ok(format!(
        "table inet {table} {{\n\
         }}\n\
         flush table inet {table}\n\
         table inet {table} {{\n\
         \x20   counter allow_proxy {{}}\n\
         \x20   counter drop_spoof {{}}\n\
         \x20   counter drop_v6 {{}}\n\
         \x20   counter drop_invalid {{}}\n\
         \x20   counter drop_other {{}}\n\
         \n\
         \x20   chain input {{\n\
         \x20       type filter hook input priority 0; policy drop;\n\
         {input_rules}\n\
         \x20   }}\n\
         \n\
         \x20   chain forward {{\n\
         \x20       type filter hook forward priority 0; policy drop;\n\
         {forward_rules}\n\
         \x20   }}\n\
         }}\n"
    ))
}

/// Render the atomic teardown script that deletes the isolate's nftables table.
pub fn render_nft_teardown(spec: &IsolateNetSpec) -> Result<String, Refusal> {
    let table = spec.table_name()?;
    Ok(format!("delete table inet {table}\n"))
}

/// Structurally verify `nft -j list table inet <table_name>` JSON output against `spec` and
/// `mode`. Fails closed on any missing table/chain, non-`drop` policy, extra `accept` rule,
/// wrong source/destination IP or port, IPv6/UDP/DNS allow, or malformed JSON.
pub fn verify_nft_json(
    spec: &IsolateNetSpec,
    mode: FenceMode,
    nft_json: &str,
) -> Result<(), Refusal> {
    let expected_table = spec.table_name()?;
    let root: Value = serde_json::from_str(nft_json)
        .map_err(|e| Refusal::new("nft_json_invalid", format!("parse nft JSON: {e}")))?;
    let items = root
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| Refusal::new("nft_json_invalid", "missing top-level 'nftables' array"))?;

    let mut saw_table = false;
    let mut saw_input_drop = false;
    let mut saw_forward_drop = false;
    let mut allow_rule_count: usize = 0;

    let expected_allow_chain = match spec.proxy_placement {
        ProxyPlacement::HostEndpoint => "input",
        ProxyPlacement::RoutedEndpoint => "forward",
    };

    for item in items {
        if let Some(t) = item.get("table") {
            let fam = t.get("family").and_then(Value::as_str).unwrap_or("");
            let name = t.get("name").and_then(Value::as_str).unwrap_or("");
            if fam == "inet" && name == expected_table {
                saw_table = true;
            }
        }
        if let Some(c) = item.get("chain") {
            let fam = c.get("family").and_then(Value::as_str).unwrap_or("");
            let table = c.get("table").and_then(Value::as_str).unwrap_or("");
            if fam != "inet" || table != expected_table {
                continue;
            }
            let name = c.get("name").and_then(Value::as_str).unwrap_or("");
            let hook = c.get("hook").and_then(Value::as_str).unwrap_or("");
            let ctype = c.get("type").and_then(Value::as_str).unwrap_or("");
            let policy = c.get("policy").and_then(Value::as_str).unwrap_or("");
            if ctype != "filter" || policy != "drop" {
                return Err(Refusal::new(
                    "nft_chain_not_drop",
                    format!(
                        "chain {name:?} has type={ctype:?} policy={policy:?} (must be filter/drop)"
                    ),
                ));
            }
            if name == "input" && hook == "input" {
                saw_input_drop = true;
            } else if name == "forward" && hook == "forward" {
                saw_forward_drop = true;
            } else {
                return Err(Refusal::new(
                    "nft_unexpected_chain",
                    format!(
                        "unexpected chain {name:?} (hook={hook:?}) in table {expected_table:?}"
                    ),
                ));
            }
        }
        if let Some(r) = item.get("rule") {
            let fam = r.get("family").and_then(Value::as_str).unwrap_or("");
            let table = r.get("table").and_then(Value::as_str).unwrap_or("");
            if fam != "inet" || table != expected_table {
                continue;
            }
            let chain = r.get("chain").and_then(Value::as_str).unwrap_or("");
            let exprs = r
                .get("expr")
                .and_then(Value::as_array)
                .ok_or_else(|| Refusal::new("nft_json_invalid", "rule missing 'expr' array"))?;

            let has_accept = exprs.iter().any(|e| e.get("accept").is_some());
            let has_return = exprs.iter().any(|e| e.get("return").is_some());
            let has_jump = exprs
                .iter()
                .any(|e| e.get("jump").is_some() || e.get("goto").is_some());
            if has_return || has_jump {
                return Err(Refusal::new(
                    "nft_unexpected_control_flow",
                    format!("chain {chain:?} contains a return/jump/goto verdict"),
                ));
            }
            if !has_accept {
                continue;
            }
            if mode == FenceMode::Quarantine {
                return Err(Refusal::new(
                    "nft_quarantine_has_accept",
                    format!(
                        "quarantine table {expected_table:?} contains an accept rule in chain {chain:?}"
                    ),
                ));
            }
            if chain != expected_allow_chain {
                return Err(Refusal::new(
                    "nft_accept_wrong_chain",
                    format!(
                        "accept rule found in chain {chain:?}, expected only {expected_allow_chain:?}"
                    ),
                ));
            }
            verify_proxy_only_accept_exprs(spec, exprs)?;
            allow_rule_count += 1;
        }
    }

    if !saw_table {
        return Err(Refusal::new(
            "nft_table_missing",
            format!("expected table inet {expected_table:?} not found in nft JSON"),
        ));
    }
    if !saw_input_drop || !saw_forward_drop {
        return Err(Refusal::new(
            "nft_chains_incomplete",
            format!(
                "table {expected_table:?} missing drop-policy input ({saw_input_drop}) or forward ({saw_forward_drop}) chain"
            ),
        ));
    }
    if mode == FenceMode::ProxyOnly && allow_rule_count != 1 {
        return Err(Refusal::new(
            "nft_proxy_accept_count",
            format!("expected exactly 1 proxy-only accept rule, found {allow_rule_count}"),
        ));
    }
    Ok(())
}

fn verify_proxy_only_accept_exprs(spec: &IsolateNetSpec, exprs: &[Value]) -> Result<(), Refusal> {
    let mut matched_iif = false;
    let mut matched_saddr = false;
    let mut matched_daddr = false;
    let mut matched_tcp_dport = false;

    let want_saddr = spec.guest_ip.to_string();
    let want_daddr = spec.proxy_ip.to_string();
    let want_port = u64::from(spec.proxy_port);

    for e in exprs {
        if let Some(m) = e.get("match") {
            let op = m.get("op").and_then(Value::as_str).unwrap_or("");
            if op != "==" {
                return Err(Refusal::new(
                    "nft_accept_non_eq_match",
                    format!("proxy accept rule uses non-equality operator {op:?}"),
                ));
            }
            let left = m.get("left").unwrap_or(&Value::Null);
            let right = m.get("right").unwrap_or(&Value::Null);

            if let Some(meta) = left.get("meta") {
                let key = meta.get("key").and_then(Value::as_str).unwrap_or("");
                if key == "iifname" && right.as_str() == Some(spec.iface.as_str()) {
                    matched_iif = true;
                } else if key == "nfproto" && right.as_str() == Some("ipv6") {
                    return Err(Refusal::new(
                        "nft_accept_ipv6",
                        "proxy accept rule matches IPv6",
                    ));
                }
            } else if let Some(payload) = left.get("payload") {
                let proto = payload
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let field = payload.get("field").and_then(Value::as_str).unwrap_or("");
                match (proto, field) {
                    ("ip", "saddr") => {
                        if right.as_str() != Some(want_saddr.as_str()) {
                            return Err(Refusal::new(
                                "nft_accept_wrong_saddr",
                                format!("accept rule saddr {right} != expected {want_saddr}"),
                            ));
                        }
                        matched_saddr = true;
                    }
                    ("ip", "daddr") => {
                        if right.as_str() != Some(want_daddr.as_str()) {
                            return Err(Refusal::new(
                                "nft_accept_wrong_daddr",
                                format!("accept rule daddr {right} != expected {want_daddr}"),
                            ));
                        }
                        matched_daddr = true;
                    }
                    ("tcp", "dport") => {
                        if right.as_u64() != Some(want_port) {
                            return Err(Refusal::new(
                                "nft_accept_wrong_dport",
                                format!("accept rule tcp dport {right} != expected {want_port}"),
                            ));
                        }
                        matched_tcp_dport = true;
                    }
                    ("ip6", _) | ("udp", _) | ("icmp", _) | ("icmpv6", _) => {
                        return Err(Refusal::new(
                            "nft_accept_forbidden_proto",
                            format!("accept rule matches forbidden protocol {proto:?}"),
                        ));
                    }
                    _ => {}
                }
            }
        }
    }

    if !(matched_iif && matched_saddr && matched_daddr && matched_tcp_dport) {
        return Err(Refusal::new(
            "nft_accept_underconstrained",
            format!(
                "proxy accept rule missing required matches: iif={matched_iif} saddr={matched_saddr} daddr={matched_daddr} tcp_dport={matched_tcp_dport}"
            ),
        ));
    }
    Ok(())
}

/// Verify host `ip -d -j link show dev <iface>` JSON reports the expected administrative state
/// (`LinkState::Down` during branch quarantine, `LinkState::Up` after identity reset) and that
/// the interface is NOT enslaved to any L2 bridge (`master` absent).
pub fn verify_link_json(
    spec: &IsolateNetSpec,
    expected_state: LinkState,
    ip_link_json: &str,
) -> Result<(), Refusal> {
    spec.validate()?;
    let entries: Value = serde_json::from_str(ip_link_json)
        .map_err(|e| Refusal::new("link_json_invalid", format!("parse ip link JSON: {e}")))?;
    let arr = entries
        .as_array()
        .ok_or_else(|| Refusal::new("link_json_invalid", "ip link JSON must be an array"))?;
    let entry = arr
        .iter()
        .find(|e| e.get("ifname").and_then(Value::as_str) == Some(spec.iface.as_str()))
        .ok_or_else(|| {
            Refusal::new(
                "link_iface_missing",
                format!("interface {:?} not found in ip link JSON", spec.iface),
            )
        })?;

    if entry.get("master").is_some() {
        return Err(Refusal::new(
            "link_enslaved_to_bridge",
            format!(
                "interface {:?} must be point-to-point, not enslaved to a bridge/master",
                spec.iface
            ),
        ));
    }
    let flags = entry
        .get("flags")
        .and_then(Value::as_array)
        .ok_or_else(|| Refusal::new("link_json_invalid", "ip link entry missing 'flags' array"))?;
    let is_admin_up = flags.iter().any(|f| f.as_str() == Some("UP"));
    let operstate = entry
        .get("operstate")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN");

    match expected_state {
        LinkState::Down => {
            if is_admin_up || operstate != "DOWN" {
                return Err(Refusal::new(
                    "link_not_down",
                    format!(
                        "quarantined interface {:?} must be administratively DOWN (flags_up={is_admin_up}, operstate={operstate:?})",
                        spec.iface
                    ),
                ));
            }
        }
        LinkState::Up => {
            if !is_admin_up
                || matches!(
                    operstate,
                    "DOWN" | "LOWERLAYERDOWN" | "DORMANT" | "NOTPRESENT"
                )
            {
                return Err(Refusal::new(
                    "link_not_up",
                    format!(
                        "active fenced interface {:?} must be UP (flags_up={is_admin_up}, operstate={operstate:?})",
                        spec.iface
                    ),
                ));
            }
        }
    }
    Ok(())
}
