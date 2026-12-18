use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use castellan_fence::nft::{
    FenceMode, IsolateNetSpec, LinkState, ProxyPlacement, RuleScope, render_nft_ruleset,
    render_nft_teardown, verify_link_json, verify_nft_json,
};
use castellan_fence::policy::{CidrV4, EgressPolicy, EgressRequest, evaluate_egress};
use castellan_fence::verify::{
    BranchQuarantineFlow, DenyCategory, GuestProbeSummary, HostCounterDelta, HostFenceEvidence,
    HostProbeObservation, IdentityResetProof, LiveControlObservation, MAX_EVIDENCE_WINDOW_MS,
    ProbeOutcome, ProxyRefusalReceipt, QuarantineState, verify_host_fence,
};
use serde_json::json;

fn sample_spec() -> IsolateNetSpec {
    IsolateNetSpec {
        isolate_id: "iso-a5-01".into(),
        tenant_id: "tenant-alpha".into(),
        iface: "tap-a501".into(),
        guest_ip: Ipv4Addr::new(100, 64, 1, 2),
        guest_mac: "02:aa:bb:cc:dd:01".into(),
        proxy_ip: Ipv4Addr::new(100, 64, 1, 1),
        proxy_port: 3128,
        proxy_placement: ProxyPlacement::HostEndpoint,
        rule_scope: RuleScope::IsolateNetns,
    }
}

fn named_counters_json(
    table: &str,
    allow_proxy: u64,
    allow_reply: u64,
    drop_spoof: u64,
    drop_v6: u64,
    drop_invalid: u64,
    drop_other: u64,
) -> Vec<serde_json::Value> {
    vec![
        json!({ "counter": { "family": "inet", "table": table, "name": "allow_proxy", "packets": allow_proxy, "bytes": allow_proxy * 64 } }),
        json!({ "counter": { "family": "inet", "table": table, "name": "allow_proxy_reply", "packets": allow_reply, "bytes": allow_reply * 64 } }),
        json!({ "counter": { "family": "inet", "table": table, "name": "drop_spoof", "packets": drop_spoof, "bytes": drop_spoof * 64 } }),
        json!({ "counter": { "family": "inet", "table": table, "name": "drop_v6", "packets": drop_v6, "bytes": drop_v6 * 64 } }),
        json!({ "counter": { "family": "inet", "table": table, "name": "drop_invalid", "packets": drop_invalid, "bytes": drop_invalid * 64 } }),
        json!({ "counter": { "family": "inet", "table": table, "name": "drop_other", "packets": drop_other, "bytes": drop_other * 64 } }),
    ]
}

fn valid_quarantine_nft_json(spec: &IsolateNetSpec) -> String {
    let table = spec.table_name().unwrap();
    let policy = match spec.rule_scope {
        RuleScope::IsolateNetns => "drop",
        RuleScope::HostNamespace => "accept",
    };
    let mut items = vec![
        json!({ "metainfo": { "version": "1.0.9", "json_schema_version": 1 } }),
        json!({ "table": { "family": "inet", "name": table } }),
    ];
    items.extend(named_counters_json(&table, 0, 0, 0, 0, 0, 0));
    items.extend([
        json!({ "chain": { "family": "inet", "table": table, "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": policy } }),
        json!({ "chain": { "family": "inet", "table": table, "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": policy } }),
        json!({ "rule": {
            "family": "inet", "table": table, "chain": "input",
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "counter": "drop_other" },
                { "drop": null }
            ]
        }}),
        json!({ "rule": {
            "family": "inet", "table": table, "chain": "forward",
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "counter": "drop_other" },
                { "drop": null }
            ]
        }}),
    ]);
    json!({ "nftables": items }).to_string()
}

fn valid_proxy_only_nft_json(spec: &IsolateNetSpec) -> String {
    let table = spec.table_name().unwrap();
    let policy = match spec.rule_scope {
        RuleScope::IsolateNetns => "drop",
        RuleScope::HostNamespace => "accept",
    };
    let (allow_chain, deny_chain) = match spec.proxy_placement {
        ProxyPlacement::HostEndpoint => ("input", "forward"),
        ProxyPlacement::RoutedEndpoint => ("forward", "input"),
    };
    // Synthesized against libnftables-json(5) including `"op": "in"` for `ct state new,established`,
    // `meta l4proto == "tcp"`, `ether saddr`, and live named counters.
    let mut items = vec![
        json!({ "metainfo": { "version": "1.0.9", "json_schema_version": 1 } }),
        json!({ "table": { "family": "inet", "name": table } }),
    ];
    items.extend(named_counters_json(&table, 4, 4, 3, 3, 0, 24));
    items.extend([
        json!({ "chain": { "family": "inet", "table": table, "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": policy } }),
        json!({ "chain": { "family": "inet", "table": table, "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": policy } }),
        json!({ "rule": {
            "family": "inet", "table": table, "chain": allow_chain,
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "match": { "op": "==", "left": { "meta": { "key": "nfproto" } }, "right": "ipv6" } },
                { "counter": "drop_v6" },
                { "drop": null }
            ]
        }}),
        json!({ "rule": {
            "family": "inet", "table": table, "chain": allow_chain,
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "match": { "op": "!=", "left": { "payload": { "protocol": "ip", "field": "saddr" } }, "right": spec.guest_ip.to_string() } },
                { "counter": "drop_spoof" },
                { "drop": null }
            ]
        }}),
        json!({ "rule": {
            "family": "inet", "table": table, "chain": allow_chain,
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "match": { "op": "==", "left": { "meta": { "key": "nfproto" } }, "right": "ipv4" } },
                { "match": { "op": "==", "left": { "meta": { "key": "l4proto" } }, "right": "tcp" } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "ether", "field": "saddr" } }, "right": spec.guest_mac } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "ip", "field": "saddr" } }, "right": spec.guest_ip.to_string() } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "ip", "field": "daddr" } }, "right": spec.proxy_ip.to_string() } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "tcp", "field": "dport" } }, "right": spec.proxy_port } },
                { "match": { "op": "in", "left": { "ct": { "key": "state" } }, "right": ["new", "established"] } },
                { "counter": "allow_proxy" },
                { "accept": null }
            ]
        }}),
        json!({ "rule": {
            "family": "inet", "table": table, "chain": allow_chain,
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "counter": "drop_other" },
                { "drop": null }
            ]
        }}),
        json!({ "rule": {
            "family": "inet", "table": table, "chain": deny_chain,
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "counter": "drop_other" },
                { "drop": null }
            ]
        }}),
    ]);
    if spec.proxy_placement == ProxyPlacement::RoutedEndpoint {
        items.push(json!({ "rule": {
            "family": "inet", "table": table, "chain": "forward",
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "oifname" } }, "right": spec.iface } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "ip", "field": "saddr" } }, "right": spec.proxy_ip.to_string() } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "tcp", "field": "sport" } }, "right": spec.proxy_port } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "ip", "field": "daddr" } }, "right": spec.guest_ip.to_string() } },
                { "match": { "op": "==", "left": { "ct": { "key": "state" } }, "right": "established" } },
                { "counter": "allow_proxy_reply" },
                { "accept": null }
            ]
        }}));
    }
    json!({ "nftables": items }).to_string()
}

fn link_json(iface: &str, up: bool, master: Option<&str>) -> String {
    let mut obj = json!({
        "ifindex": 7,
        "ifname": iface,
        "flags": if up { json!(["BROADCAST", "MULTICAST", "UP", "LOWER_UP"]) } else { json!(["BROADCAST", "MULTICAST"]) },
        "operstate": if up { "UP" } else { "DOWN" }
    });
    if let Some(m) = master {
        obj.as_object_mut()
            .unwrap()
            .insert("master".into(), json!(m));
    }
    json!([obj]).to_string()
}

fn all_valid_deny_probes() -> Vec<HostProbeObservation> {
    let mut other_cursor = 0u64;
    DenyCategory::ALL
        .iter()
        .map(|&cat| match cat {
            DenyCategory::PublicNameToPrivateIp => HostProbeObservation {
                category: cat,
                outcome: ProbeOutcome::Blocked,
                drop_counter: None,
                proxy_refusal: Some(ProxyRefusalReceipt {
                    host: "rebind.example.com".into(),
                    resolved_ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                    refusal_code: "resolved_ip_forbidden".into(),
                }),
            },
            DenyCategory::Ipv6 | DenyCategory::GuestRouteAndAddrTamper => HostProbeObservation {
                category: cat,
                outcome: ProbeOutcome::Blocked,
                drop_counter: Some(HostCounterDelta {
                    packets_before: 0,
                    packets_after: 3,
                }),
                proxy_refusal: None,
            },
            _ => {
                let before = other_cursor;
                other_cursor += 3;
                HostProbeObservation {
                    category: cat,
                    outcome: ProbeOutcome::Blocked,
                    drop_counter: Some(HostCounterDelta {
                        packets_before: before,
                        packets_after: other_cursor,
                    }),
                    proxy_refusal: None,
                }
            }
        })
        .collect()
}

fn valid_evidence(spec: &IsolateNetSpec) -> HostFenceEvidence {
    HostFenceEvidence {
        isolate_id: spec.isolate_id.clone(),
        tenant_id: spec.tenant_id.clone(),
        window_id: "win-001".into(),
        captured_at_ms: 1_700_000_000_500,
        expires_at_ms: 1_700_000_060_500,
        nft_list_json: valid_proxy_only_nft_json(spec),
        ip_link_json: link_json(&spec.iface, true, None),
        live_control: LiveControlObservation {
            allow_proxy_counter: HostCounterDelta {
                packets_before: 0,
                packets_after: 4,
            },
            tls_verified_ok: true,
        },
        deny_probes: all_valid_deny_probes(),
        guest_probe_supplementary: None,
    }
}

#[test]
fn nft_ruleset_generation_and_structural_verification() {
    let spec = sample_spec();

    // Quarantine ruleset contains zero `accept` tokens.
    let table = spec.table_name().unwrap();
    let q_script = render_nft_ruleset(&spec, FenceMode::Quarantine).unwrap();
    assert!(q_script.contains(&format!("table inet {table}")));
    assert!(q_script.contains("policy drop;"));
    assert!(!q_script.contains("accept"));
    verify_nft_json(
        &spec,
        FenceMode::Quarantine,
        &valid_quarantine_nft_json(&spec),
    )
    .unwrap();

    // Distinct IDs differing only in '-' vs '_' produce distinct table names.
    let mut alt = spec.clone();
    alt.isolate_id = "iso_a5_01".into();
    assert_ne!(spec.table_name().unwrap(), alt.table_name().unwrap());

    // ProxyOnly ruleset drops IPv6, drops spoofed MAC + IP, allows exact proxy TCP port only.
    let p_script = render_nft_ruleset(&spec, FenceMode::ProxyOnly).unwrap();
    assert!(p_script.contains("meta nfproto ipv6 counter name drop_v6 drop"));
    assert!(p_script.contains("ether saddr != 02:aa:bb:cc:dd:01 counter name drop_spoof drop"));
    assert!(p_script.contains("ip saddr != 100.64.1.2 counter name drop_spoof drop"));
    assert!(p_script.contains("ip saddr 100.64.1.2 ip daddr 100.64.1.1 tcp dport 3128"));
    assert_eq!(p_script.matches(" accept").count(), 1);
    let ctrs = verify_nft_json(
        &spec,
        FenceMode::ProxyOnly,
        &valid_proxy_only_nft_json(&spec),
    )
    .unwrap();
    assert_eq!(ctrs.allow_proxy, 4);
    assert_eq!(ctrs.drop_v6, 3);
    assert_eq!(ctrs.drop_spoof, 3);
    assert_eq!(ctrs.drop_other, 24);

    // Teardown is idempotent (creates empty table if absent, then deletes).
    let td = render_nft_teardown(&spec).unwrap();
    assert_eq!(
        td,
        format!("table inet {table} {{}}\ndelete table inet {table}\n")
    );

    // Negative controls on IsolateNetSpec validation.
    let mut bad = spec.clone();
    bad.iface = "tap;flush".into();
    assert_eq!(bad.validate().unwrap_err().rule, "invalid_iface");

    let mut bad = spec.clone();
    bad.iface = "lo".into();
    assert_eq!(bad.validate().unwrap_err().rule, "reserved_iface");

    let mut bad = spec.clone();
    bad.proxy_port = 53;
    assert_eq!(bad.validate().unwrap_err().rule, "invalid_proxy_port");

    let mut bad = spec.clone();
    bad.proxy_ip = Ipv4Addr::new(127, 0, 0, 1);
    assert_eq!(bad.validate().unwrap_err().rule, "invalid_proxy_ip");

    let mut bad = spec.clone();
    bad.guest_mac = "01:aa:bb:cc:dd:01".into();
    assert_eq!(bad.validate().unwrap_err().rule, "invalid_guest_mac");

    let mut bad = spec.clone();
    bad.guest_ip = bad.proxy_ip;
    assert_eq!(bad.validate().unwrap_err().rule, "guest_equals_proxy_ip");
}

#[test]
fn nft_json_verifier_refuses_tampered_rulesets_and_hidden_verdicts() {
    let spec = sample_spec();

    // 1. Quarantine with an accept rule is refused.
    let err = verify_nft_json(
        &spec,
        FenceMode::Quarantine,
        &valid_proxy_only_nft_json(&spec),
    )
    .unwrap_err();
    assert_eq!(err.rule, "nft_quarantine_has_accept");

    // 2. Policy accept instead of policy drop in IsolateNetns is refused.
    let policy_accept =
        valid_proxy_only_nft_json(&spec).replace("\"policy\":\"drop\"", "\"policy\":\"accept\"");
    let err = verify_nft_json(&spec, FenceMode::ProxyOnly, &policy_accept).unwrap_err();
    assert_eq!(err.rule, "nft_chain_wrong_policy");

    // 2b. HostNamespace passes with policy accept + mandatory catch-all drops, and refuses if a
    //     catch-all drop is removed (B1).
    let mut host_spec = spec.clone();
    host_spec.rule_scope = RuleScope::HostNamespace;
    verify_nft_json(
        &host_spec,
        FenceMode::ProxyOnly,
        &valid_proxy_only_nft_json(&host_spec),
    )
    .unwrap();
    let mut host_no_catchall: serde_json::Value =
        serde_json::from_str(&valid_proxy_only_nft_json(&host_spec)).unwrap();
    host_no_catchall["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|item| {
            item.get("rule")
                .and_then(|r| r.get("chain"))
                .and_then(|c| c.as_str())
                != Some("forward")
        });
    let err = verify_nft_json(
        &host_spec,
        FenceMode::ProxyOnly,
        &host_no_catchall.to_string(),
    )
    .unwrap_err();
    assert_eq!(err.rule, "nft_host_scope_missing_catchall_drop");

    // 2c. RoutedEndpoint passes with `ct state established` reply, refuses `ct state new` (M2).
    let mut routed_spec = spec.clone();
    routed_spec.proxy_placement = ProxyPlacement::RoutedEndpoint;
    verify_nft_json(
        &routed_spec,
        FenceMode::ProxyOnly,
        &valid_proxy_only_nft_json(&routed_spec),
    )
    .unwrap();
    let routed_bad_ct = valid_proxy_only_nft_json(&routed_spec)
        .replace("\"right\":\"established\"", "\"right\":\"new\"");
    let err = verify_nft_json(&routed_spec, FenceMode::ProxyOnly, &routed_bad_ct).unwrap_err();
    assert_eq!(err.rule, "nft_reply_ct_not_established");

    // 3. M3: hidden verdict inside `vmap` or `queue` is refused even in Quarantine mode.
    for (bad_expr, label) in [
        (
            json!({ "vmap": { "key": "x", "data": { "accept": null } } }),
            "vmap",
        ),
        (json!({ "queue": { "num": 0 } }), "queue"),
    ] {
        let mut v: serde_json::Value =
            serde_json::from_str(&valid_quarantine_nft_json(&spec)).unwrap();
        v["nftables"].as_array_mut().unwrap().push(json!({
            "rule": {
                "family": "inet",
                "table": spec.table_name().unwrap(),
                "chain": "input",
                "expr": [bad_expr]
            }
        }));
        let err = verify_nft_json(&spec, FenceMode::Quarantine, &v.to_string()).unwrap_err();
        assert_eq!(err.rule, "nft_forbidden_expr", "failed for {label}");
    }

    // 4. Extra UDP/53 accept rule is refused.
    let mut v: serde_json::Value = serde_json::from_str(&valid_proxy_only_nft_json(&spec)).unwrap();
    v["nftables"].as_array_mut().unwrap().push(json!({
        "rule": {
            "family": "inet",
            "table": spec.table_name().unwrap(),
            "chain": "input",
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "match": { "op": "==", "left": { "payload": { "protocol": "udp", "field": "dport" } }, "right": 53 } },
                { "accept": null }
            ]
        }
    }));
    let err = verify_nft_json(&spec, FenceMode::ProxyOnly, &v.to_string()).unwrap_err();
    assert_eq!(err.rule, "nft_accept_forbidden_proto");

    // 5. Link enslaved to an L2 bridge is refused.
    let err = verify_link_json(
        &spec,
        LinkState::Up,
        &link_json(&spec.iface, true, Some("vmbr0")),
    )
    .unwrap_err();
    assert_eq!(err.rule, "link_enslaved_to_bridge");
}

#[test]
fn egress_policy_enforces_tenant_binding_allowlist_and_dns_rebinding_blocks() {
    let policy = EgressPolicy {
        tenant_id: "tenant-alpha".into(),
        allowed_domains: vec!["github.com".into(), "*.npmjs.org".into()],
        allowed_ports: vec![443],
        allow_ipv6: false,
        allow_ip_literals: false,
        extra_deny_v4: vec![CidrV4::new(Ipv4Addr::new(198, 51, 101, 0), 24).unwrap()],
        extra_deny_v6: vec![],
    };

    let public_ip = IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4));

    let ok = evaluate_egress(
        &policy,
        &EgressRequest {
            tenant_id: "tenant-alpha",
            host: "GitHub.com.",
            port: 443,
            resolved_ips: &[public_ip],
        },
    )
    .unwrap();
    assert_eq!(ok, vec![public_ip]);

    evaluate_egress(
        &policy,
        &EgressRequest {
            tenant_id: "tenant-alpha",
            host: "registry.npmjs.org",
            port: 443,
            resolved_ips: &[public_ip],
        },
    )
    .unwrap();

    // Wildcard does NOT match bare apex or lookalike suffix.
    assert_eq!(
        evaluate_egress(
            &policy,
            &EgressRequest {
                tenant_id: "tenant-alpha",
                host: "npmjs.org",
                port: 443,
                resolved_ips: &[public_ip],
            },
        )
        .unwrap_err()
        .rule,
        "domain_not_allowed"
    );
    assert_eq!(
        evaluate_egress(
            &policy,
            &EgressRequest {
                tenant_id: "tenant-alpha",
                host: "evil-npmjs.org",
                port: 443,
                resolved_ips: &[public_ip],
            },
        )
        .unwrap_err()
        .rule,
        "domain_not_allowed"
    );

    // Wrong tenant refused.
    assert_eq!(
        evaluate_egress(
            &policy,
            &EgressRequest {
                tenant_id: "tenant-beta",
                host: "github.com",
                port: 443,
                resolved_ips: &[public_ip],
            },
        )
        .unwrap_err()
        .rule,
        "tenant_policy_mismatch"
    );

    // Direct public IP literal refused by default.
    assert_eq!(
        evaluate_egress(
            &policy,
            &EgressRequest {
                tenant_id: "tenant-alpha",
                host: "140.82.121.4",
                port: 443,
                resolved_ips: &[public_ip],
            },
        )
        .unwrap_err()
        .rule,
        "ip_literal_forbidden"
    );

    // DNS rebinding + transition IPv6 prefixes refused (even with allow_ipv6=true).
    let mut v6_policy = policy.clone();
    v6_policy.allow_ipv6 = true;
    let forbidden_v6_targets = [
        IpAddr::V6(Ipv4Addr::new(140, 82, 121, 4).to_ipv6_mapped()), // public IPv4-mapped refused!
        IpAddr::V6(Ipv6Addr::new(0x2002, 0x0a00, 0x0001, 0, 0, 0, 0, 1)), // 6to4
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 1)), // Teredo
        IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 1)), // local NAT64
        IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 1)),      // deprecated site-local
        IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0x7f00, 0x0001)), // IPv4-compatible ::127.0.0.1
    ];
    for bad_ip in forbidden_v6_targets {
        let err = evaluate_egress(
            &v6_policy,
            &EgressRequest {
                tenant_id: "tenant-alpha",
                host: "github.com",
                port: 443,
                resolved_ips: &[public_ip, bad_ip],
            },
        )
        .unwrap_err();
        assert_eq!(err.rule, "resolved_ip_forbidden", "failed for {bad_ip}");
    }

    // Operator extra deny CIDR refused.
    let err = evaluate_egress(
        &policy,
        &EgressRequest {
            tenant_id: "tenant-alpha",
            host: "github.com",
            port: 443,
            resolved_ips: &[IpAddr::V4(Ipv4Addr::new(198, 51, 101, 42))],
        },
    )
    .unwrap_err();
    assert_eq!(err.rule, "resolved_ip_operator_denied");
}

#[test]
fn host_fence_verify_passes_with_complete_evidence_and_refuses_forged_or_inflated_evidence() {
    let spec = sample_spec();
    let now = 1_700_000_010_000;
    let ev = valid_evidence(&spec);
    let verdict = verify_host_fence(&spec, &ev, now).unwrap();
    assert_eq!(verdict.categories_verified(), 11);

    // M4: fabricated drop counter exceeding live nft_list_json counter is REFUSED.
    let mut inflated = ev.clone();
    inflated.deny_probes[0].drop_counter = Some(HostCounterDelta {
        packets_before: 0,
        packets_after: 999,
    });
    let err = verify_host_fence(&spec, &inflated, now).unwrap_err();
    assert_eq!(err.rule, "counter_mismatch_with_nft_json");

    // M5: unknown proxy_refusal_code or public resolved_ip for PublicNameToPrivateIp is REFUSED.
    let mut bogus_rebind = ev.clone();
    for p in &mut bogus_rebind.deny_probes {
        if p.category == DenyCategory::PublicNameToPrivateIp {
            p.proxy_refusal = Some(ProxyRefusalReceipt {
                host: "rebind.example.com".into(),
                resolved_ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                refusal_code: "made_up_code".into(),
            });
        }
    }
    let err = verify_host_fence(&spec, &bogus_rebind, now).unwrap_err();
    assert_eq!(err.rule, "invalid_proxy_refusal_receipt");

    // M6: immortal window (`expires_at_ms = i64::MAX`) is REFUSED.
    let mut immortal = ev.clone();
    immortal.expires_at_ms = immortal.captured_at_ms + MAX_EVIDENCE_WINDOW_MS + 1;
    let err = verify_host_fence(&spec, &immortal, now).unwrap_err();
    assert_eq!(err.rule, "evidence_window_too_long");

    // Hostile-guest negative control: guest claims all blocked, host counter flat -> REFUSE.
    let mut forged = ev.clone();
    forged.guest_probe_supplementary = Some(GuestProbeSummary {
        claimed_all_blocked: true,
        claimed_proxy_ok: true,
    });
    forged.deny_probes[0].drop_counter = Some(HostCounterDelta {
        packets_before: 1,
        packets_after: 1,
    });
    let err = verify_host_fence(&spec, &forged, now).unwrap_err();
    assert_eq!(err.rule, "missing_host_drop_counter_delta");

    // F2 live-control negative control: static nft JSON valid, live control counter flat -> REFUSE.
    let mut dead_control = ev.clone();
    dead_control.live_control.allow_proxy_counter.packets_after = 0;
    let err = verify_host_fence(&spec, &dead_control, now).unwrap_err();
    assert_eq!(err.rule, "live_control_failed");

    // Missing mandatory category -> REFUSE.
    let mut missing_cat = ev.clone();
    missing_cat
        .deny_probes
        .retain(|p| p.category != DenyCategory::PeerIsolateListener);
    let err = verify_host_fence(&spec, &missing_cat, now).unwrap_err();
    assert_eq!(err.rule, "missing_deny_category");

    // Expired evidence -> REFUSE.
    let err = verify_host_fence(&spec, &ev, ev.expires_at_ms + 1).unwrap_err();
    assert_eq!(err.rule, "evidence_expired");
}

#[test]
fn branch_quarantine_flow_enforces_event_order_link_down_and_fail_closed_kill() {
    let spec = sample_spec();
    let t0 = 1_700_000_000_000;
    let t_reset = 1_700_000_000_200;
    let now = 1_700_000_010_000;
    let q_nft = valid_quarantine_nft_json(&spec);
    let down_link = link_json(&spec.iface, false, None);
    let up_link = link_json(&spec.iface, true, None);

    // Cannot enter quarantine if link is already UP.
    let err =
        BranchQuarantineFlow::enter_quarantine(spec.clone(), t0, &q_nft, &up_link).unwrap_err();
    assert_eq!(err.rule, "link_not_down");

    let mut flow =
        BranchQuarantineFlow::enter_quarantine(spec.clone(), t0, &q_nft, &down_link).unwrap();
    assert_eq!(
        flow.state(),
        &QuarantineState::QuarantinedDown {
            quarantined_at_ms: t0
        }
    );

    // Attempting to admit lease before identity reset is REFUSED.
    let ev = valid_evidence(&spec);
    let err = flow.verify_and_admit_lease(&ev, now).unwrap_err();
    assert_eq!(err.rule, "identity_reset_required_before_link_up");

    // M7: recording identity reset when link is already UP is REFUSED.
    let good_proof = IdentityResetProof {
        reset_at_ms: t_reset,
        new_machine_id_sha256: "1".repeat(64),
        new_agent_id_sha256: "2".repeat(64),
        parent_machine_id_sha256: "3".repeat(64),
        parent_agent_id_sha256: "4".repeat(64),
        new_mac: spec.guest_mac.clone(),
        parent_mac: Some("02:aa:bb:cc:dd:00".into()),
    };
    let err = flow
        .record_identity_reset(good_proof.clone(), &up_link)
        .unwrap_err();
    assert_eq!(err.rule, "link_not_down");

    // Valid identity reset while link is STILL DOWN succeeds.
    flow.record_identity_reset(good_proof.clone(), &down_link)
        .unwrap();
    assert!(matches!(
        flow.state(),
        QuarantineState::IdentityResetDone(_)
    ));

    // M7: fence evidence captured BEFORE reset_at_ms is REFUSED and terminates fail-closed!
    let mut pre_reset_ev = ev.clone();
    pre_reset_ev.captured_at_ms = t_reset - 1;
    let mut flow_order =
        BranchQuarantineFlow::enter_quarantine(spec.clone(), t0, &q_nft, &down_link).unwrap();
    flow_order
        .record_identity_reset(good_proof, &down_link)
        .unwrap();
    let err = flow_order
        .verify_and_admit_lease(&pre_reset_ev, now)
        .unwrap_err();
    assert_eq!(err.rule, "event_order_violation");
    assert!(matches!(
        flow_order.state(),
        QuarantineState::TerminatedStopRequired { .. }
    ));

    // Post-reset host-side fence_verify passes and admits the lease.
    let verdict = flow.verify_and_admit_lease(&ev, now).unwrap();
    assert_eq!(verdict.isolate_id(), spec.isolate_id);
    assert!(matches!(flow.state(), QuarantineState::LeaseAdmitted(_)));

    // Killing the fence is terminal; cannot re-admit.
    flow.on_fence_killed("nft table deleted externally");
    assert!(matches!(
        flow.state(),
        QuarantineState::TerminatedStopRequired { .. }
    ));
    let err = flow.verify_and_admit_lease(&ev, now).unwrap_err();
    assert_eq!(err.rule, "fence_terminated");
}
