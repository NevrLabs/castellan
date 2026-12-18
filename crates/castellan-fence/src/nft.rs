//! Per-isolate `nftables` rule generation, structural JSON verification (`nft -j list table`),
//! and host link-state verification (`ip -d -j link`).
//!
//! Answers ADR 0009's deferred A5 placement choice with a dedicated host-owned point-to-point
//! interface per isolate (no shared L2 bridge, no `br_netfilter`) and one `table inet` per
//! isolate. Explicit [`RuleScope`] prevents a host-namespace `policy drop` hook from
//! blackholing unrelated node interfaces while guaranteeing every packet from `iifname "<iface>"`
//! is fail-closed dropped unless it matches the single `ProxyOnly` allow rule.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Refusal, valid_id, valid_iface, valid_local_unicast_mac};

/// Hard byte cap on untrusted/collector JSON inputs parsed by this module (1 MiB).
pub const MAX_JSON_BYTES: usize = 1024 * 1024;

/// Which network namespace owns the generated `table inet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleScope {
    /// Table lives inside the isolate's own network namespace (ADR 0009): base `input` and
    /// `forward` chains use `policy drop` without affecting host interfaces.
    IsolateNetns,
    /// Table lives in the node's host network namespace: base `input` and `forward` chains keep
    /// `policy accept` so unrelated host traffic (SSH, control plane, S3) is untouched, and
    /// every chain MUST end with an unconditional `iifname "<iface>" ... drop` catch-all rule.
    HostNamespace,
}

/// Where the egress proxy listens relative to the isolate's host-owned tap/veth interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPlacement {
    /// Proxy listens on the host side of the point-to-point link (`input` chain). `forward`
    /// allows zero traffic from the isolate interface.
    HostEndpoint,
    /// Proxy listens behind routing (`forward` chain). `input` allows zero traffic from the
    /// isolate interface; `forward` also permits strictly `ct state established` return traffic
    /// from `proxy_ip:proxy_port` back to `guest_ip` on `oifname "<iface>"`.
    RoutedEndpoint,
}

/// Operational fence mode for an isolate interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FenceMode {
    /// Deny-all quarantine (branch boot before identity reset): zero `accept` rules on every
    /// chain (not even `established`), paired with interface link administratively `DOWN`.
    Quarantine,
    /// Post-identity-reset egress mode: allow ONLY TCP from exact `guest_ip` (and `guest_mac`)
    /// to exact `proxy_ip:proxy_port` on the designated chain, dropping spoofed MACs/IPs, all
    /// IPv6, all UDP/DNS, all ICMP, and every other destination.
    ProxyOnly,
}

/// Host-observed operational/administrative link state from `ip -d -j link`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    Down,
    Up,
}

/// Live named-counter packet totals extracted from `nft -j list table`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedNftCounters {
    pub allow_proxy: u64,
    pub allow_proxy_reply: u64,
    pub drop_spoof: u64,
    pub drop_v6: u64,
    pub drop_invalid: u64,
    pub drop_other: u64,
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
    pub rule_scope: RuleScope,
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

    /// Deterministic per-isolate nftables table name (`castellan_iso_<sanitized>_<16hex>`).
    /// Appends a 64-bit FNV-1a hex tag of the exact raw `isolate_id` so IDs differing only in
    /// `-` vs `_` never collide.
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
        Ok(format!("castellan_iso_{safe}_{h:016x}"))
    }
}

/// Render an atomic per-isolate `nftables` ruleset for `spec` in `mode`.
///
/// The script creates-if-absent and flushes ONLY the isolate's own `table inet <table_name>`.
pub fn render_nft_ruleset(spec: &IsolateNetSpec, mode: FenceMode) -> Result<String, Refusal> {
    let table = spec.table_name()?;
    let iface = &spec.iface;
    let guest_ip = spec.guest_ip;
    let guest_mac = &spec.guest_mac;
    let proxy_ip = spec.proxy_ip;
    let proxy_port = spec.proxy_port;

    let base_policy = match spec.rule_scope {
        RuleScope::IsolateNetns => "drop",
        RuleScope::HostNamespace => "accept",
    };

    let (input_rules, forward_rules) = match mode {
        FenceMode::Quarantine => (
            format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop"
            ),
            format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop\n\
                 \x20       oifname \"{iface}\" counter name drop_other drop"
            ),
        ),
        FenceMode::ProxyOnly => {
            let allow_in_rules = format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" ct state invalid counter name drop_invalid drop\n\
                 \x20       iifname \"{iface}\" ether saddr != {guest_mac} counter name drop_spoof drop\n\
                 \x20       iifname \"{iface}\" ip saddr != {guest_ip} counter name drop_spoof drop\n\
                 \x20       iifname \"{iface}\" ether saddr {guest_mac} ip saddr {guest_ip} ip daddr {proxy_ip} tcp dport {proxy_port} ct state new,established counter name allow_proxy accept\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop"
            );
            let deny_in_rules = format!(
                "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                 \x20       iifname \"{iface}\" counter name drop_other drop"
            );
            match spec.proxy_placement {
                ProxyPlacement::HostEndpoint => (
                    allow_in_rules,
                    format!(
                        "        iifname \"{iface}\" meta nfproto ipv6 counter name drop_v6 drop\n\
                         \x20       iifname \"{iface}\" counter name drop_other drop\n\
                         \x20       oifname \"{iface}\" counter name drop_other drop"
                    ),
                ),
                ProxyPlacement::RoutedEndpoint => (
                    deny_in_rules,
                    format!(
                        "{allow_in_rules}\n\
                         \x20       oifname \"{iface}\" ip saddr {proxy_ip} tcp sport {proxy_port} ip daddr {guest_ip} ct state established counter name allow_proxy_reply accept\n\
                         \x20       oifname \"{iface}\" counter name drop_other drop"
                    ),
                ),
            }
        }
    };

    Ok(format!(
        "table inet {table} {{\n\
         }}\n\
         flush table inet {table}\n\
         table inet {table} {{\n\
         \x20   counter allow_proxy {{}}\n\
         \x20   counter allow_proxy_reply {{}}\n\
         \x20   counter drop_spoof {{}}\n\
         \x20   counter drop_v6 {{}}\n\
         \x20   counter drop_invalid {{}}\n\
         \x20   counter drop_other {{}}\n\
         \n\
         \x20   chain input {{\n\
         \x20       type filter hook input priority 0; policy {base_policy};\n\
         {input_rules}\n\
         \x20   }}\n\
         \n\
         \x20   chain forward {{\n\
         \x20       type filter hook forward priority 0; policy {base_policy};\n\
         {forward_rules}\n\
         \x20   }}\n\
         }}\n"
    ))
}

/// Render an idempotent teardown script that deletes the isolate's nftables table even if it is
/// already absent (`table inet <t> {}` followed by `delete table inet <t>`).
pub fn render_nft_teardown(spec: &IsolateNetSpec) -> Result<String, Refusal> {
    let table = spec.table_name()?;
    Ok(format!(
        "table inet {table} {{}}\ndelete table inet {table}\n"
    ))
}

/// Structurally verify `nft -j list table inet <table_name>` JSON output against `spec` and
/// `mode`, returning the live named-counter packet totals from the same snapshot.
///
/// Fails closed on oversized JSON, missing table/chains, unexpected chains, wrong chain priority
/// or policy for [`RuleScope`], missing named counters, forbidden verdicts anywhere in any rule's
/// expression tree (`vmap`/`map`/`queue`/`return`/`jump`/`goto`/`continue`/NAT/`fwd`), missing
/// catch-all `iifname` drops, extra `accept` rules, wrong MAC/IP/port/ct-state, or malformed JSON.
pub fn verify_nft_json(
    spec: &IsolateNetSpec,
    mode: FenceMode,
    nft_json: &str,
) -> Result<ParsedNftCounters, Refusal> {
    let expected_table = spec.table_name()?;
    if nft_json.len() > MAX_JSON_BYTES {
        return Err(Refusal::new(
            "nft_json_too_large",
            format!("nft JSON exceeds {} bytes", MAX_JSON_BYTES),
        ));
    }
    let root: Value = serde_json::from_str(nft_json)
        .map_err(|e| Refusal::new("nft_json_invalid", format!("parse nft JSON: {e}")))?;
    let items = root
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| Refusal::new("nft_json_invalid", "missing top-level 'nftables' array"))?;

    let mut saw_table = false;
    let mut saw_input_chain = false;
    let mut saw_forward_chain = false;
    let mut saw_input_catchall_drop = false;
    let mut saw_forward_catchall_drop = false;
    let mut saw_v6_drop_rule = false;
    let mut saw_spoof_drop_rule = false;
    let mut egress_allow_count: usize = 0;
    let mut reply_allow_count: usize = 0;

    let mut ctr_allow_proxy: Option<u64> = None;
    let mut ctr_allow_reply: Option<u64> = None;
    let mut ctr_drop_spoof: Option<u64> = None;
    let mut ctr_drop_v6: Option<u64> = None;
    let mut ctr_drop_invalid: Option<u64> = None;
    let mut ctr_drop_other: Option<u64> = None;

    let expected_policy = match spec.rule_scope {
        RuleScope::IsolateNetns => "drop",
        RuleScope::HostNamespace => "accept",
    };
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
        if let Some(ctr) = item.get("counter") {
            let fam = ctr.get("family").and_then(Value::as_str).unwrap_or("");
            let table = ctr.get("table").and_then(Value::as_str).unwrap_or("");
            if fam == "inet" && table == expected_table {
                let name = ctr.get("name").and_then(Value::as_str).unwrap_or("");
                let packets = ctr.get("packets").and_then(Value::as_u64).ok_or_else(|| {
                    Refusal::new(
                        "nft_counter_missing_packets",
                        format!("named counter {name:?} missing integer 'packets' field"),
                    )
                })?;
                match name {
                    "allow_proxy" => ctr_allow_proxy = Some(packets),
                    "allow_proxy_reply" => ctr_allow_reply = Some(packets),
                    "drop_spoof" => ctr_drop_spoof = Some(packets),
                    "drop_v6" => ctr_drop_v6 = Some(packets),
                    "drop_invalid" => ctr_drop_invalid = Some(packets),
                    "drop_other" => ctr_drop_other = Some(packets),
                    _ => {}
                }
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
            let prio = c.get("prio").and_then(Value::as_i64);
            if ctype != "filter" || policy != expected_policy || prio != Some(0) {
                return Err(Refusal::new(
                    "nft_chain_wrong_policy",
                    format!(
                        "chain {name:?} has type={ctype:?} policy={policy:?} prio={prio:?} (expected filter/{expected_policy}/0 for {:?})",
                        spec.rule_scope
                    ),
                ));
            }
            if name == "input" && hook == "input" {
                saw_input_chain = true;
            } else if name == "forward" && hook == "forward" {
                saw_forward_chain = true;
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

            // M3: recursively reject hidden verdicts (`vmap`, `map`, `queue`, `jump`, `goto`,
            // `return`, NAT, `fwd`, or any nested `accept`) across EVERY rule in the table.
            for e in exprs {
                reject_forbidden_expr_recursive(e, true)?;
            }

            if is_unconditional_iif_drop(&spec.iface, exprs) {
                if chain == "input" {
                    saw_input_catchall_drop = true;
                } else if chain == "forward" {
                    saw_forward_catchall_drop = true;
                }
            }
            if chain == expected_allow_chain && is_v6_drop_rule(&spec.iface, exprs) {
                saw_v6_drop_rule = true;
            }
            if chain == expected_allow_chain && is_spoof_drop_rule(&spec.iface, exprs) {
                saw_spoof_drop_rule = true;
            }

            let has_accept = exprs.iter().any(|e| e.get("accept").is_some());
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

            let matches_oif = exprs.iter().any(|e| {
                e.get("match").is_some_and(|m| {
                    m.get("op").and_then(Value::as_str) == Some("==")
                        && m.get("left")
                            .and_then(|l| l.get("meta"))
                            .and_then(|me| me.get("key"))
                            .and_then(Value::as_str)
                            == Some("oifname")
                })
            });
            if matches_oif {
                if spec.proxy_placement != ProxyPlacement::RoutedEndpoint {
                    return Err(Refusal::new(
                        "nft_unexpected_reply_accept",
                        "oifname reply accept rule is only permitted for RoutedEndpoint",
                    ));
                }
                verify_routed_reply_accept_exprs(spec, exprs)?;
                reply_allow_count += 1;
            } else {
                verify_proxy_only_accept_exprs(spec, exprs)?;
                egress_allow_count += 1;
            }
        }
    }

    if !saw_table {
        return Err(Refusal::new(
            "nft_table_missing",
            format!("expected table inet {expected_table:?} not found in nft JSON"),
        ));
    }
    if !saw_input_chain || !saw_forward_chain {
        return Err(Refusal::new(
            "nft_chains_incomplete",
            format!(
                "table {expected_table:?} missing input ({saw_input_chain}) or forward ({saw_forward_chain}) chain"
            ),
        ));
    }
    let counters = ParsedNftCounters {
        allow_proxy: ctr_allow_proxy.ok_or_else(|| {
            Refusal::new(
                "nft_missing_named_counter",
                "missing named counter 'allow_proxy'",
            )
        })?,
        allow_proxy_reply: ctr_allow_reply.ok_or_else(|| {
            Refusal::new(
                "nft_missing_named_counter",
                "missing named counter 'allow_proxy_reply'",
            )
        })?,
        drop_spoof: ctr_drop_spoof.ok_or_else(|| {
            Refusal::new(
                "nft_missing_named_counter",
                "missing named counter 'drop_spoof'",
            )
        })?,
        drop_v6: ctr_drop_v6.ok_or_else(|| {
            Refusal::new(
                "nft_missing_named_counter",
                "missing named counter 'drop_v6'",
            )
        })?,
        drop_invalid: ctr_drop_invalid.ok_or_else(|| {
            Refusal::new(
                "nft_missing_named_counter",
                "missing named counter 'drop_invalid'",
            )
        })?,
        drop_other: ctr_drop_other.ok_or_else(|| {
            Refusal::new(
                "nft_missing_named_counter",
                "missing named counter 'drop_other'",
            )
        })?,
    };

    if spec.rule_scope == RuleScope::HostNamespace
        && (!saw_input_catchall_drop || !saw_forward_catchall_drop)
    {
        return Err(Refusal::new(
            "nft_host_scope_missing_catchall_drop",
            format!(
                "HostNamespace table {expected_table:?} must end both input ({saw_input_catchall_drop}) and forward ({saw_forward_catchall_drop}) with unconditional iifname drop"
            ),
        ));
    }
    if mode == FenceMode::ProxyOnly {
        if !saw_v6_drop_rule || !saw_spoof_drop_rule {
            return Err(Refusal::new(
                "nft_missing_required_drop_rules",
                format!(
                    "ProxyOnly allow chain missing required drop_v6 ({saw_v6_drop_rule}) or drop_spoof ({saw_spoof_drop_rule}) rule"
                ),
            ));
        }
        if egress_allow_count != 1 {
            return Err(Refusal::new(
                "nft_proxy_accept_count",
                format!("expected exactly 1 proxy-only accept rule, found {egress_allow_count}"),
            ));
        }
        let want_reply = usize::from(spec.proxy_placement == ProxyPlacement::RoutedEndpoint);
        if reply_allow_count != want_reply {
            return Err(Refusal::new(
                "nft_reply_accept_count",
                format!(
                    "expected {want_reply} routed reply accept rule(s), found {reply_allow_count}"
                ),
            ));
        }
    }
    Ok(counters)
}

/// Recursively reject dangerous/unrecognized verdicts and nested `accept` statements anywhere in
/// a rule's JSON expression tree (closes M3: `vmap`/`map`/`queue`/`jump`/`goto`/NAT/`fwd`).
fn reject_forbidden_expr_recursive(val: &Value, is_top_level: bool) -> Result<(), Refusal> {
    const FORBIDDEN_KEYS: &[&str] = &[
        "vmap",
        "map",
        "queue",
        "return",
        "jump",
        "goto",
        "continue",
        "masquerade",
        "snat",
        "dnat",
        "redirect",
        "dup",
        "fwd",
    ];
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_KEYS.contains(&k.as_str()) {
                    return Err(Refusal::new(
                        "nft_forbidden_expr",
                        format!("rule contains forbidden expression/verdict key {k:?}"),
                    ));
                }
                if !is_top_level && k == "accept" {
                    return Err(Refusal::new(
                        "nft_nested_accept",
                        "rule contains nested 'accept' verdict inside expression",
                    ));
                }
                reject_forbidden_expr_recursive(v, false)?;
            }
        }
        Value::Array(arr) => {
            for elem in arr {
                reject_forbidden_expr_recursive(elem, false)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// True iff `exprs` is a pure catch-all `iifname == <iface> [counter] drop` with no extra
/// narrowing match expressions.
fn is_unconditional_iif_drop(iface: &str, exprs: &[Value]) -> bool {
    let mut saw_iif = false;
    let mut saw_drop = false;
    for e in exprs {
        if let Some(m) = e.get("match") {
            let is_iif = m.get("op").and_then(Value::as_str) == Some("==")
                && m.get("left")
                    .and_then(|l| l.get("meta"))
                    .and_then(|me| me.get("key"))
                    .and_then(Value::as_str)
                    == Some("iifname")
                && m.get("right").and_then(Value::as_str) == Some(iface);
            if !is_iif {
                return false;
            }
            saw_iif = true;
        } else if e.get("drop").is_some() {
            saw_drop = true;
        } else if e.get("counter").is_none() {
            return false;
        }
    }
    saw_iif && saw_drop
}

fn is_v6_drop_rule(iface: &str, exprs: &[Value]) -> bool {
    let mut saw_iif = false;
    let mut saw_v6 = false;
    let mut saw_drop_v6_ctr = false;
    let mut saw_drop = false;
    for e in exprs {
        if let Some(m) = e.get("match") {
            let left = m.get("left").unwrap_or(&Value::Null);
            let right = m.get("right").unwrap_or(&Value::Null);
            if let Some(meta) = left.get("meta") {
                match meta.get("key").and_then(Value::as_str) {
                    Some("iifname") if right.as_str() == Some(iface) => saw_iif = true,
                    Some("nfproto") if right.as_str() == Some("ipv6") => saw_v6 = true,
                    _ => {}
                }
            }
        } else if e.get("counter").and_then(Value::as_str) == Some("drop_v6") {
            saw_drop_v6_ctr = true;
        } else if e.get("drop").is_some() {
            saw_drop = true;
        }
    }
    saw_iif && saw_v6 && saw_drop_v6_ctr && saw_drop
}

fn is_spoof_drop_rule(iface: &str, exprs: &[Value]) -> bool {
    let mut saw_iif = false;
    let mut saw_spoof_ctr = false;
    let mut saw_drop = false;
    for e in exprs {
        if let Some(m) = e.get("match") {
            let left = m.get("left").unwrap_or(&Value::Null);
            let right = m.get("right").unwrap_or(&Value::Null);
            if left
                .get("meta")
                .and_then(|me| me.get("key"))
                .and_then(Value::as_str)
                == Some("iifname")
                && right.as_str() == Some(iface)
            {
                saw_iif = true;
            }
        } else if e.get("counter").and_then(Value::as_str) == Some("drop_spoof") {
            saw_spoof_ctr = true;
        } else if e.get("drop").is_some() {
            saw_drop = true;
        }
    }
    saw_iif && saw_spoof_ctr && saw_drop
}

fn verify_ct_state_value(right: &Value, allowed: &[&str]) -> bool {
    if let Some(s) = right.as_str() {
        return allowed.contains(&s);
    }
    if let Some(arr) = right.as_array() {
        return !arr.is_empty()
            && arr
                .iter()
                .all(|v| v.as_str().is_some_and(|s| allowed.contains(&s)));
    }
    if let Some(set) = right.get("set").and_then(Value::as_array) {
        return !set.is_empty()
            && set
                .iter()
                .all(|v| v.as_str().is_some_and(|s| allowed.contains(&s)));
    }
    false
}

fn verify_proxy_only_accept_exprs(spec: &IsolateNetSpec, exprs: &[Value]) -> Result<(), Refusal> {
    let mut matched_iif = false;
    let mut matched_saddr = false;
    let mut matched_daddr = false;
    let mut matched_tcp_dport = false;
    let mut matched_allow_ctr = false;

    let want_saddr = spec.guest_ip.to_string();
    let want_daddr = spec.proxy_ip.to_string();
    let want_port = u64::from(spec.proxy_port);

    for e in exprs {
        if e.get("counter").and_then(Value::as_str) == Some("allow_proxy") {
            matched_allow_ctr = true;
            continue;
        }
        if let Some(m) = e.get("match") {
            let op = m.get("op").and_then(Value::as_str).unwrap_or("");
            let left = m.get("left").unwrap_or(&Value::Null);
            let right = m.get("right").unwrap_or(&Value::Null);

            // M1: real `nft -j` emits `"op": "in"` with an array/set for `ct state new,established`.
            if let Some(ct) = left.get("ct") {
                if ct.get("key").and_then(Value::as_str) == Some("state")
                    && matches!(op, "==" | "in")
                    && verify_ct_state_value(right, &["new", "established"])
                {
                    continue;
                }
                return Err(Refusal::new(
                    "nft_accept_bad_ct_state",
                    format!("proxy accept rule has disallowed ct match: op={op:?} right={right}"),
                ));
            }

            if op != "==" {
                return Err(Refusal::new(
                    "nft_accept_non_eq_match",
                    format!("proxy accept rule uses non-equality operator {op:?}"),
                ));
            }

            if let Some(meta) = left.get("meta") {
                let key = meta.get("key").and_then(Value::as_str).unwrap_or("");
                match key {
                    "iifname" if right.as_str() == Some(spec.iface.as_str()) => {
                        matched_iif = true;
                    }
                    "nfproto" if right.as_str() == Some("ipv4") => {}
                    "l4proto" if right.as_str() == Some("tcp") => {}
                    "nfproto" => {
                        return Err(Refusal::new(
                            "nft_accept_ipv6",
                            format!("proxy accept rule matches forbidden nfproto {right}"),
                        ));
                    }
                    "l4proto" => {
                        return Err(Refusal::new(
                            "nft_accept_forbidden_proto",
                            format!("proxy accept rule matches forbidden l4proto {right}"),
                        ));
                    }
                    _ => {}
                }
            } else if let Some(payload) = left.get("payload") {
                let proto = payload
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let field = payload.get("field").and_then(Value::as_str).unwrap_or("");
                match (proto, field) {
                    ("ether", "saddr") => {
                        if right.as_str() != Some(spec.guest_mac.as_str()) {
                            return Err(Refusal::new(
                                "nft_accept_wrong_mac",
                                format!("accept rule ether saddr {right} != {}", spec.guest_mac),
                            ));
                        }
                    }
                    ("ether", "type") if right.as_str() == Some("ip") => {}
                    ("ip", "protocol") if right.as_str() == Some("tcp") => {}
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

    if !(matched_iif && matched_saddr && matched_daddr && matched_tcp_dport && matched_allow_ctr) {
        return Err(Refusal::new(
            "nft_accept_underconstrained",
            format!(
                "proxy accept rule missing required matches: iif={matched_iif} saddr={matched_saddr} daddr={matched_daddr} tcp_dport={matched_tcp_dport} counter={matched_allow_ctr}"
            ),
        ));
    }
    Ok(())
}

fn verify_routed_reply_accept_exprs(spec: &IsolateNetSpec, exprs: &[Value]) -> Result<(), Refusal> {
    let mut matched_oif = false;
    let mut matched_saddr = false;
    let mut matched_daddr = false;
    let mut matched_tcp_sport = false;
    let mut matched_ct_established = false;

    let want_saddr = spec.proxy_ip.to_string();
    let want_daddr = spec.guest_ip.to_string();
    let want_port = u64::from(spec.proxy_port);

    for e in exprs {
        if let Some(m) = e.get("match") {
            let op = m.get("op").and_then(Value::as_str).unwrap_or("");
            let left = m.get("left").unwrap_or(&Value::Null);
            let right = m.get("right").unwrap_or(&Value::Null);

            if let Some(ct) = left.get("ct") {
                if ct.get("key").and_then(Value::as_str) == Some("state")
                    && matches!(op, "==" | "in")
                    && verify_ct_state_value(right, &["established"])
                {
                    matched_ct_established = true;
                    continue;
                }
                return Err(Refusal::new(
                    "nft_reply_ct_not_established",
                    format!("reply accept ct state must be strictly 'established', got {right}"),
                ));
            }
            if op != "==" {
                return Err(Refusal::new(
                    "nft_reply_non_eq_match",
                    format!("reply accept rule uses non-equality operator {op:?}"),
                ));
            }

            if let Some(meta) = left.get("meta") {
                let key = meta.get("key").and_then(Value::as_str).unwrap_or("");
                if key == "oifname" && right.as_str() == Some(spec.iface.as_str()) {
                    matched_oif = true;
                }
            } else if let Some(payload) = left.get("payload") {
                let proto = payload
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let field = payload.get("field").and_then(Value::as_str).unwrap_or("");
                match (proto, field) {
                    ("ip", "protocol") if right.as_str() == Some("tcp") => {}
                    ("ip", "saddr") if right.as_str() == Some(want_saddr.as_str()) => {
                        matched_saddr = true;
                    }
                    ("ip", "daddr") if right.as_str() == Some(want_daddr.as_str()) => {
                        matched_daddr = true;
                    }
                    ("tcp", "sport") if right.as_u64() == Some(want_port) => {
                        matched_tcp_sport = true;
                    }
                    _ => {
                        return Err(Refusal::new(
                            "nft_reply_unexpected_payload",
                            format!(
                                "reply accept rule has unexpected payload match {proto}.{field}={right}"
                            ),
                        ));
                    }
                }
            }
        }
    }

    if !(matched_oif
        && matched_saddr
        && matched_daddr
        && matched_tcp_sport
        && matched_ct_established)
    {
        return Err(Refusal::new(
            "nft_reply_underconstrained",
            format!(
                "reply accept rule missing required matches: oif={matched_oif} saddr={matched_saddr} daddr={matched_daddr} sport={matched_tcp_sport} ct_est={matched_ct_established}"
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
    if ip_link_json.len() > MAX_JSON_BYTES {
        return Err(Refusal::new(
            "link_json_too_large",
            format!("ip link JSON exceeds {} bytes", MAX_JSON_BYTES),
        ));
    }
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
