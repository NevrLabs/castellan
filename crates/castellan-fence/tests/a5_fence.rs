use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use castellan_fence::nft::{
    FenceMode, IsolateNetSpec, LinkState, ProxyPlacement, render_nft_ruleset, render_nft_teardown,
    verify_link_json, verify_nft_json,
};
use castellan_fence::policy::{CidrV4, EgressPolicy, EgressRequest, evaluate_egress};
use castellan_fence::verify::{
    BranchQuarantineFlow, DenyCategory, GuestProbeSummary, HostCounterDelta, HostFenceEvidence,
    HostProbeObservation, IdentityResetProof, LiveControlObservation, ProbeOutcome,
    QuarantineState, verify_host_fence,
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
    }
}

fn valid_quarantine_nft_json(spec: &IsolateNetSpec) -> String {
    let table = spec.table_name().unwrap();
    json!({
        "nftables": [
            { "metainfo": { "version": "1.0.9", "json_schema_version": 1 } },
            { "table": { "family": "inet", "name": table } },
            { "chain": { "family": "inet", "table": table, "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop" } },
            { "chain": { "family": "inet", "table": table, "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": "drop" } },
            { "rule": {
                "family": "inet", "table": table, "chain": "input",
                "expr": [
                    { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                    { "drop": null }
                ]
            }},
            { "rule": {
                "family": "inet", "table": table, "chain": "forward",
                "expr": [
                    { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                    { "drop": null }
                ]
            }}
        ]
    })
    .to_string()
}

fn valid_proxy_only_nft_json(spec: &IsolateNetSpec) -> String {
    let table = spec.table_name().unwrap();
    let allow_chain = match spec.proxy_placement {
        ProxyPlacement::HostEndpoint => "input",
        ProxyPlacement::RoutedEndpoint => "forward",
    };
    json!({
        "nftables": [
            { "metainfo": { "version": "1.0.9", "json_schema_version": 1 } },
            { "table": { "family": "inet", "name": table } },
            { "chain": { "family": "inet", "table": table, "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop" } },
            { "chain": { "family": "inet", "table": table, "name": "forward", "type": "filter", "hook": "forward", "prio": 0, "policy": "drop" } },
            { "rule": {
                "family": "inet", "table": table, "chain": allow_chain,
                "expr": [
                    { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                    { "match": { "op": "==", "left": { "meta": { "key": "nfproto" } }, "right": "ipv6" } },
                    { "drop": null }
                ]
            }},
            { "rule": {
                "family": "inet", "table": table, "chain": allow_chain,
                "expr": [
                    { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                    { "match": { "op": "==", "left": { "payload": { "protocol": "ip", "field": "saddr" } }, "right": spec.guest_ip.to_string() } },
                    { "match": { "op": "==", "left": { "payload": { "protocol": "ip", "field": "daddr" } }, "right": spec.proxy_ip.to_string() } },
                    { "match": { "op": "==", "left": { "payload": { "protocol": "tcp", "field": "dport" } }, "right": spec.proxy_port } },
                    { "accept": null }
                ]
            }}
        ]
    })
    .to_string()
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
    DenyCategory::ALL
        .iter()
        .map(|&cat| {
            if cat.requires_kernel_drop_counter() {
                HostProbeObservation {
                    category: cat,
                    outcome: ProbeOutcome::Blocked,
                    drop_counter: Some(HostCounterDelta {
                        packets_before: 10,
                        packets_after: 13,
                    }),
                    proxy_refusal_code: None,
                }
            } else {
                HostProbeObservation {
                    category: cat,
                    outcome: ProbeOutcome::Blocked,
                    drop_counter: None,
                    proxy_refusal_code: Some("resolved_ip_forbidden".into()),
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
        captured_at_ms: 1_700_000_000_000,
        expires_at_ms: 1_700_000_060_000,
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

    // ProxyOnly ruleset drops IPv6, drops spoofed source IP, allows exact proxy TCP port only.
    let p_script = render_nft_ruleset(&spec, FenceMode::ProxyOnly).unwrap();
    assert!(p_script.contains("meta nfproto ipv6 counter name drop_v6 drop"));
    assert!(p_script.contains("ip saddr != 100.64.1.2 counter name drop_spoof drop"));
    assert!(p_script.contains("ip saddr 100.64.1.2 ip daddr 100.64.1.1 tcp dport 3128"));
    assert_eq!(p_script.matches(" accept").count(), 1);
    verify_nft_json(
        &spec,
        FenceMode::ProxyOnly,
        &valid_proxy_only_nft_json(&spec),
    )
    .unwrap();

    // Teardown deletes only the isolate's own table.
    let td = render_nft_teardown(&spec).unwrap();
    assert_eq!(td, format!("delete table inet {table}\n"));

    // Negative controls on IsolateNetSpec validation: injection chars, DNS port 53, loopback,
    // multicast MAC, reserved lo iface, equal IPs.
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
    bad.guest_mac = "01:aa:bb:cc:dd:01".into(); // multicast bit set
    assert_eq!(bad.validate().unwrap_err().rule, "invalid_guest_mac");

    let mut bad = spec.clone();
    bad.guest_ip = bad.proxy_ip;
    assert_eq!(bad.validate().unwrap_err().rule, "guest_equals_proxy_ip");
}

#[test]
fn nft_json_verifier_refuses_tampered_rulesets() {
    let spec = sample_spec();

    // 1. Quarantine with an accept rule is refused.
    let err = verify_nft_json(
        &spec,
        FenceMode::Quarantine,
        &valid_proxy_only_nft_json(&spec),
    )
    .unwrap_err();
    assert_eq!(err.rule, "nft_quarantine_has_accept");

    // 2. Policy accept instead of policy drop is refused.
    let policy_accept = valid_proxy_only_nft_json(&spec).replace("\"drop\"", "\"accept\"");
    let err = verify_nft_json(&spec, FenceMode::ProxyOnly, &policy_accept).unwrap_err();
    assert_eq!(err.rule, "nft_chain_not_drop");

    // 3. Extra UDP/53 accept rule is refused.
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

    // 4. Accept on wrong chain (forward when HostEndpoint expects input only) is refused.
    let mut v: serde_json::Value = serde_json::from_str(&valid_proxy_only_nft_json(&spec)).unwrap();
    v["nftables"].as_array_mut().unwrap().push(json!({
        "rule": {
            "family": "inet",
            "table": spec.table_name().unwrap(),
            "chain": "forward",
            "expr": [
                { "match": { "op": "==", "left": { "meta": { "key": "iifname" } }, "right": spec.iface } },
                { "accept": null }
            ]
        }
    }));
    let err = verify_nft_json(&spec, FenceMode::ProxyOnly, &v.to_string()).unwrap_err();
    assert_eq!(err.rule, "nft_accept_wrong_chain");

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

    // Allowed exact and wildcard matches pass.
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

    // Wrong tenant refused (no global unscoped policy, X-9).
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

    // Direct public IP literal refused.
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

    // DNS port 53 refused.
    assert_eq!(
        evaluate_egress(
            &policy,
            &EgressRequest {
                tenant_id: "tenant-alpha",
                host: "github.com",
                port: 53,
                resolved_ips: &[public_ip],
            },
        )
        .unwrap_err()
        .rule,
        "port_not_allowed"
    );

    // DNS rebinding: allowed public hostname resolving to ANY private/metadata/loopback/CGNAT/IPv6
    // address (even alongside a valid public IP) MUST fail closed.
    let forbidden_targets = [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 5, 110)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)),
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1)), // IPv6 denied by default
        IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped()),
    ];
    for bad_ip in forbidden_targets {
        let err = evaluate_egress(
            &policy,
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
fn host_fence_verify_passes_with_complete_evidence_and_refuses_forged_or_partial_evidence() {
    let spec = sample_spec();
    let now = 1_700_000_010_000;
    let ev = valid_evidence(&spec);
    let verdict = verify_host_fence(&spec, &ev, now).unwrap();
    assert_eq!(verdict.categories_verified, 11);

    // F2 + Hostile-guest negative control: guest claims all blocked, but host drop counter did
    // NOT increment -> MUST REFUSE.
    let mut forged = ev.clone();
    forged.guest_probe_supplementary = Some(GuestProbeSummary {
        claimed_all_blocked: true,
        claimed_proxy_ok: true,
    });
    forged.deny_probes[0].drop_counter = Some(HostCounterDelta {
        packets_before: 10,
        packets_after: 10,
    });
    let err = verify_host_fence(&spec, &forged, now).unwrap_err();
    assert_eq!(err.rule, "missing_host_drop_counter_delta");

    // F2 live-control negative control: static nft JSON valid, but live control counter flat -> REFUSE.
    let mut dead_control = ev.clone();
    dead_control.live_control.allow_proxy_counter.packets_after = 0;
    let err = verify_host_fence(&spec, &dead_control, now).unwrap_err();
    assert_eq!(err.rule, "live_control_failed");

    // Missing any single mandatory category -> REFUSE.
    let mut missing_cat = ev.clone();
    missing_cat
        .deny_probes
        .retain(|p| p.category != DenyCategory::PeerIsolateListener);
    let err = verify_host_fence(&spec, &missing_cat, now).unwrap_err();
    assert_eq!(err.rule, "missing_deny_category");

    // Missing proxy refusal receipt for PublicNameToPrivateIp -> REFUSE.
    let mut no_rebind = ev.clone();
    for p in &mut no_rebind.deny_probes {
        if p.category == DenyCategory::PublicNameToPrivateIp {
            p.proxy_refusal_code = None;
        }
    }
    let err = verify_host_fence(&spec, &no_rebind, now).unwrap_err();
    assert_eq!(err.rule, "missing_proxy_refusal_receipt");

    // Expired evidence window -> REFUSE.
    let err = verify_host_fence(&spec, &ev, ev.expires_at_ms + 1).unwrap_err();
    assert_eq!(err.rule, "evidence_expired");

    // Cross-isolate evidence replay -> REFUSE.
    let mut wrong_iso = ev.clone();
    wrong_iso.isolate_id = "iso-other".into();
    let err = verify_host_fence(&spec, &wrong_iso, now).unwrap_err();
    assert_eq!(err.rule, "evidence_identity_mismatch");
}

#[test]
fn branch_quarantine_flow_enforces_order_and_fail_closed_kill() {
    let spec = sample_spec();
    let now = 1_700_000_010_000;
    let q_nft = valid_quarantine_nft_json(&spec);
    let down_link = link_json(&spec.iface, false, None);
    let up_link = link_json(&spec.iface, true, None);

    // Cannot enter quarantine if link is already UP.
    let err = BranchQuarantineFlow::enter_quarantine(spec.clone(), &q_nft, &up_link).unwrap_err();
    assert_eq!(err.rule, "link_not_down");

    // Enter quarantine cleanly (link DOWN, zero nft accepts).
    let mut flow =
        BranchQuarantineFlow::enter_quarantine(spec.clone(), &q_nft, &down_link).unwrap();
    assert_eq!(flow.state(), &QuarantineState::QuarantinedDown);

    // Attempting to admit lease before identity reset is REFUSED.
    let ev = valid_evidence(&spec);
    let err = flow.verify_and_admit_lease(&ev, now).unwrap_err();
    assert_eq!(err.rule, "identity_reset_required_before_link_up");

    // Identity proof with unrotated machine_id is REFUSED.
    let bad_proof = IdentityResetProof {
        new_machine_id_sha256: "a".repeat(64),
        new_agent_id_sha256: "b".repeat(64),
        parent_machine_id_sha256: "a".repeat(64),
        parent_agent_id_sha256: "c".repeat(64),
        new_mac: spec.guest_mac.clone(),
        parent_mac: Some("02:aa:bb:cc:dd:00".into()),
    };
    assert_eq!(
        flow.record_identity_reset(bad_proof).unwrap_err().rule,
        "identity_not_rotated"
    );

    // Valid identity reset advances to IdentityResetDone.
    let good_proof = IdentityResetProof {
        new_machine_id_sha256: "1".repeat(64),
        new_agent_id_sha256: "2".repeat(64),
        parent_machine_id_sha256: "3".repeat(64),
        parent_agent_id_sha256: "4".repeat(64),
        new_mac: spec.guest_mac.clone(),
        parent_mac: Some("02:aa:bb:cc:dd:00".into()),
    };
    flow.record_identity_reset(good_proof).unwrap();
    assert!(matches!(
        flow.state(),
        QuarantineState::IdentityResetDone(_)
    ));

    // Now host-side fence_verify passes and admits the lease.
    let verdict = flow.verify_and_admit_lease(&ev, now).unwrap();
    assert_eq!(verdict.isolate_id, spec.isolate_id);
    assert!(matches!(flow.state(), QuarantineState::LeaseAdmitted(_)));

    // Killing the fence transitions unconditionally to TerminatedStopRequired; cannot re-admit.
    flow.on_fence_killed("nft table deleted externally");
    assert!(matches!(
        flow.state(),
        QuarantineState::TerminatedStopRequired { .. }
    ));
    let err = flow.verify_and_admit_lease(&ev, now).unwrap_err();
    assert_eq!(err.rule, "fence_terminated");

    // Failed fence verification during transition also terminates fail-closed.
    let mut flow2 =
        BranchQuarantineFlow::enter_quarantine(spec.clone(), &q_nft, &down_link).unwrap();
    flow2
        .record_identity_reset(IdentityResetProof {
            new_machine_id_sha256: "5".repeat(64),
            new_agent_id_sha256: "6".repeat(64),
            parent_machine_id_sha256: "3".repeat(64),
            parent_agent_id_sha256: "4".repeat(64),
            new_mac: spec.guest_mac.clone(),
            parent_mac: Some("02:aa:bb:cc:dd:00".into()),
        })
        .unwrap();
    let mut leaked_ev = ev.clone();
    leaked_ev.deny_probes[0].outcome = ProbeOutcome::Leaked;
    let err = flow2.verify_and_admit_lease(&leaked_ev, now).unwrap_err();
    assert_eq!(err.rule, "deny_probe_not_blocked");
    assert!(matches!(
        flow2.state(),
        QuarantineState::TerminatedStopRequired { .. }
    ));
}
