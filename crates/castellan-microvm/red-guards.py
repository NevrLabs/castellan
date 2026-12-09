#!/usr/bin/env python3
"""Red receipt: remove one guard at a time, prove the named test fails, restore.

Run by `gate.sh red` on the builder, inside the shared verification lock. Every mutation is a
single exact string replacement; `--check` verifies each string occurs exactly once without
building anything (safe to run on the editing host).
"""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

# id, file, old, new, [(test binary, exact test name)], seconds before "still running" counts
MUTATIONS = [
    # ---- launch: config and path containment ----
    (
        "A1 launch: a spec with a network interface is refused",
        "src/launch.rs",
        "    if let Some(nic) = &spec.network {",
        "    if let Some(nic) = None::<&NetworkIface> {",
        [("launch", "a_spec_with_a_network_interface_is_refused")],
        60,
    ),
    (
        "A1 launch: a rootfs digest that does not match the pin is refused",
        "src/launch.rs",
        "    if rootfs != spec.rootfs.sha256 {",
        "    if false && rootfs != spec.rootfs.sha256 {",
        [("launch", "a_rootfs_digest_that_does_not_match_the_pin_is_refused")],
        60,
    ),
    (
        "A1 launch: an unmeasured artefact is refused, not assumed to be the pin",
        "src/launch.rs",
        "    let kernel = observed.get(&spec.kernel.path).ok_or_else(|| {",
        "    let kernel = Some(spec.kernel.sha256).ok_or_else(|| {",
        [("launch", "a_kernel_digest_that_was_never_measured_is_refused")],
        60,
    ),
    (
        "A1 launch: a `..` component is never resolved",
        "src/launch.rs",
        '            _ => return Err(outside("`..` is never resolved")),',
        "            _ => rel.push(String::new()),",
        [("launch", "a_dot_dot_component_is_never_resolved")],
        60,
    ),
    (
        "A1 launch: another isolate's chroot is not this isolate's chroot",
        "src/launch.rs",
        "        || !path_parts[..root_parts.len()]",
        "        || false && !path_parts[..root_parts.len()]",
        [("launch", "a_sibling_isolates_path_is_refused")],
        60,
    ),
    (
        "A1 launch: a non-UTF-8 path is refused, not converted lossily",
        "src/launch.rs",
        '                None => return Err(outside("a component is not UTF-8")),',
        '                None => rel.push(String::from("x")),',
        [("launch", "a_non_utf8_path_is_refused")],
        60,
    ),
    (
        "A1 launch: the VMADDR_CID_ANY wildcard is refused",
        "src/launch.rs",
        "    if spec.vsocks[0].guest_cid == u32::MAX {",
        "    if false {",
        [("launch", "the_any_cid_is_refused")],
        60,
    ),
    (
        "A1 launch: a CID below the reserved range is refused",
        "src/launch.rs",
        "    if spec.vsocks[0].guest_cid < MIN_GUEST_CID {",
        "    if false {",
        [("launch", "a_reserved_guest_cid_is_refused")],
        60,
    ),
    (
        "A1 launch: exactly one vsock",
        "src/launch.rs",
        "    if spec.vsocks.len() != 1 {",
        "    if false {",
        [("launch", "a_second_vsock_is_refused")],
        60,
    ),
    (
        "A1 launch: a path must be strictly inside the chroot",
        "src/launch.rs",
        "    if path_parts.len() <= root_parts.len()",
        "    if false && path_parts.len() <= root_parts.len()",
        [("launch", "a_path_outside_the_chroot_is_refused")],
        60,
    ),
    (
        "A1 launch: two host paths may not collide",
        "src/launch.rs",
        "            if path.as_path() == other_path.as_path() {",
        "            if false {",
        [("launch", "a_path_collision_is_refused")],
        60,
    ),
    (
        "A1 launch: a digest that is not 64 hex characters is refused",
        "src/launch.rs",
        "        if hex.len() != 64 || !hex.is_ascii() {",
        "        if false && hex.len() != 64 {",
        [("launch", "a_digest_that_is_not_64_hex_characters_is_refused")],
        60,
    ),
    (
        "A1 launch: the vCPU count is bounded",
        "src/launch.rs",
        "    if spec.vcpus == 0 || spec.vcpus > MAX_VCPUS {",
        "    if false {",
        [("launch", "zero_vcpus_and_zero_memory_are_refused")],
        60,
    ),
    (
        "A1 launch: the memory size is bounded",
        "src/launch.rs",
        "    if !(MIN_MEM_MIB..=MAX_MEM_MIB).contains(&spec.mem_mib) {",
        "    if false {",
        [("launch", "zero_vcpus_and_zero_memory_are_refused")],
        60,
    ),
    # ---- jailer: identity, netns, cgroups, chroot, forwarded arguments ----
    (
        "A1 jailer: a root or system uid/gid is refused",
        "src/jailer.rs",
        "        if id == 0 || id < FIRST_ISOLATE_ID {",
        "        if false {",
        [
            ("jailer", "a_root_uid_or_gid_is_refused"),
            ("jailer", "a_system_uid_is_refused"),
        ],
        60,
    ),
    (
        "A1 jailer: the node's own uid/gid is refused",
        "src/jailer.rs",
        "        if id == host {",
        "        if false {",
        [("jailer", "the_hosts_own_uid_is_refused")],
        60,
    ),
    (
        "A1 jailer: an id above the isolate range is refused",
        "src/jailer.rs",
        "        if id > LAST_ISOLATE_ID {",
        "        if false {",
        [("jailer", "an_id_outside_the_isolate_range_is_refused")],
        60,
    ),
    (
        "A1 jailer: a missing network namespace is refused (ADR 0009)",
        "src/jailer.rs",
        "    let Some(path) = &spec.netns else {",
        '    let Some(path) = &Some(PathBuf::from("/var/run/netns/x")) else {',
        [("jailer", "a_missing_network_namespace_is_refused")],
        60,
    ),
    (
        "A1 jailer: a relative path is refused",
        "src/jailer.rs",
        "    if !path.is_absolute() {",
        "    if false {",
        [("jailer", "a_relative_path_is_refused")],
        60,
    ),
    (
        "A1 jailer: every required cgroup limit is required",
        "src/jailer.rs",
        "        if !spec.cgroups.iter().any(|c| c.key == required) {",
        "        if false {",
        [("jailer", "a_missing_required_cgroup_is_refused")],
        60,
    ),
    (
        "A1 jailer: a cgroup key outside the allowlist is refused",
        "src/jailer.rs",
        """        other => {
            return Err(Refusal::new(
                "unknown cgroup",
                format!("{other} is not a limit the node sets"),
            ));
        }""",
        "        _ => {}",
        [("jailer", "an_unknown_cgroup_key_is_refused")],
        60,
    ),
    (
        "A1 jailer: a duplicate cgroup key is refused",
        "src/jailer.rs",
        "    for pair in out.windows(2) {",
        "    for pair in out.windows(2).take(0) {",
        [("jailer", "a_duplicate_cgroup_key_is_refused")],
        60,
    ),
    (
        "A1 jailer: memory.swap.max must be 0",
        "src/jailer.rs",
        '            if c.value != "0" {',
        "            if false {",
        [("jailer", "a_non_zero_swap_limit_is_refused")],
        60,
    ),
    (
        "A1 jailer: a cgroup value must be plain digits",
        "src/jailer.rs",
        "    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {",
        "    if value.is_empty() {",
        [("jailer", "an_unbounded_cgroup_is_refused")],
        60,
    ),
    (
        "A1 jailer: pids.max is bounded",
        "src/jailer.rs",
        "            if !(1..=8_192).contains(&value) {",
        "            if false {",
        [("jailer", "a_pids_limit_out_of_range_is_refused")],
        60,
    ),
    (
        "A1 jailer: memory.max covers the machine plus overhead",
        "src/jailer.rs",
        "            if value < floor {",
        "            if false {",
        [("jailer", "a_memory_limit_below_the_machine_size_is_refused")],
        60,
    ),
    (
        "A1 jailer: cpu.max is bounded by the vCPU count",
        "src/jailer.rs",
        "            if quota == 0 || quota > ceiling {",
        "            if false {",
        [("jailer", "a_cpu_quota_above_the_vcpu_count_is_refused")],
        60,
    ),
    (
        "A1 jailer: an io.max device must carry a limit",
        "src/jailer.rs",
        "        if limits == 0 {",
        "        if false {",
        [("jailer", "a_malformed_io_limit_is_refused")],
        60,
    ),
    (
        "A1 jailer: three distinct chroot files",
        "src/jailer.rs",
        "    if expected[0] == expected[1] || expected[1] == expected[2] || expected[0] == expected[2] {",
        "    if false {",
        [("jailer", "two_artefacts_with_one_file_name_are_refused")],
        60,
    ),
    (
        "A1 jailer: the chroot holds exactly the expected files",
        "src/jailer.rs",
        "        if found.len() != 1 {",
        "        if false {",
        [
            ("jailer", "a_missing_chroot_file_is_refused"),
            ("jailer", "a_duplicate_chroot_file_is_refused"),
        ],
        60,
    ),
    (
        "A1 jailer: an extra file in the chroot is refused",
        "src/jailer.rs",
        "    if let Some(extra) = entries.iter().find(|e| !expected.contains(&e.name)) {",
        "    if let Some(extra) = None::<&ChrootEntry<'_>> {",
        [("jailer", "an_extra_file_in_the_chroot_is_refused")],
        60,
    ),
    (
        "A1 jailer: every chroot file is owned by the isolate uid",
        "src/jailer.rs",
        "        if found[0].uid != spec.uid {",
        "        if false {",
        [("jailer", "a_chroot_file_not_owned_by_the_isolate_uid_is_refused")],
        60,
    ),
    (
        "A1 jailer: no symlink in the chroot",
        "src/jailer.rs",
        "    if let Some(entry) = entries.iter().find(|e| e.kind == EntryKind::Symlink) {",
        "    if let Some(entry) = None::<&ChrootEntry<'_>> {",
        [("jailer", "a_symlink_in_the_chroot_is_refused")],
        60,
    ),
    (
        "A1 jailer: --no-api is required exactly once",
        "src/jailer.rs",
        "    if no_api != 1 {",
        "    if false {",
        [
            ("jailer", "guest_args_without_no_api_are_refused"),
            ("jailer", "guest_args_with_two_no_api_are_refused"),
        ],
        60,
    ),
    (
        "A1 jailer: an argument outside the A1 launcher is refused",
        "src/jailer.rs",
        """            other => {
                return Err(Refusal::new(
                    "unexpected exec argument",
                    format!("{other:?} is not part of the A1 launcher"),
                ));
            }""",
        "            _other => {}",
        [("jailer", "api_and_seccomp_flags_are_refused")],
        60,
    ),
    (
        "A1 jailer: the config path is the one the jailed process sees",
        "src/jailer.rs",
        "    let config = in_chroot(&root, &root.join(CONFIG_NAME))?;",
        "    let config = root.join(CONFIG_NAME).display().to_string();",
        [("jailer", "the_forwarded_config_path_is_the_one_the_jailed_process_sees")],
        60,
    ),
    (
        "A1 jailer: a host config path is refused",
        "src/jailer.rs",
        "    if path != &expected {",
        "    if false {",
        [("jailer", "a_host_config_path_is_refused")],
        60,
    ),
    (
        "A1 jailer: the jail id is [A-Za-z0-9-]{1,64}",
        "src/jailer.rs",
        "            .all(|b| b.is_ascii_alphanumeric() || b == b'-')",
        "            .all(|_| true)",
        [("jailer", "an_invalid_jail_id_is_refused")],
        60,
    ),
    (
        "A1 jailer: seccomp cannot be turned off",
        "src/jailer.rs",
        "    if spec.seccomp == Seccomp::Disabled {",
        "    if false {",
        [("jailer", "seccomp_cannot_be_turned_off")],
        60,
    ),
    (
        "A1 jailer: the argv joins the isolate's netns",
        "src/jailer.rs",
        """    argv.push("--new-pid-ns".to_string());
    argv.push("--netns".to_string());
    argv.push(netns.display().to_string());""",
        '    argv.push("--new-pid-ns".to_string());',
        [("jailer", "the_argv_carries_the_netns_and_no_daemonize")],
        60,
    ),
    # ---- attestation: binding, links, fds, sockets, peers, status, cgroups, netns ----
    (
        "A1 attestation: any fault refuses the fence (fail closed)",
        "src/attest.rs",
        "    if faults.is_empty() {",
        "    if true {",
        [
            ("attestation", "a_tap_named_fc0_is_refused"),
            ("attestation", "absent_evidence_is_never_fenced"),
        ],
        60,
    ),
    (
        "A1 attestation: the only link an isolate may have is the loopback",
        "src/attest.rs",
        "        if loopback && links.len() == 1 {",
        "        if true {",
        [
            ("attestation", "a_tap_named_fc0_is_refused"),
            ("attestation", "a_bridge_port_is_refused"),
            ("attestation", "every_other_link_kind_is_refused"),
        ],
        60,
    ),
    (
        "A1 attestation: the loopback is decided by kind, not by the name",
        "src/attest.rs",
        """        let loopback = link.get("link_type").and_then(Value::as_str) == Some("loopback")
            && kind.is_none()
            && slave.is_none();""",
        '        let loopback = link.get("ifname").and_then(Value::as_str) == Some("lo");',
        [("attestation", "a_link_named_lo_that_is_not_the_loopback_is_refused")],
        60,
    ),
    (
        "A1 attestation: a link's kind is its slave kind when it has no kind",
        "src/attest.rs",
        "        match kind.or(slave) {",
        "        match kind {",
        [("attestation", "a_bridge_port_without_a_kind_is_refused")],
        60,
    ),
    (
        "A1 attestation: an entry with no kind is malformed",
        "src/attest.rs",
        '            None => faults.push(Fault::Malformed("an ip -d -j link entry with no kind")),',
        "            None => {}",
        [("attestation", "an_entry_with_no_kind_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a tun device is refused by device number",
        "src/attest.rs",
        "                Some(rdev) if rdev == TUN_RDEV => {",
        "                Some(rdev) if false => {",
        [("attestation", "an_open_tun_device_is_refused")],
        60,
    ),
    (
        "A1 attestation: a deleted device node is refused",
        "src/attest.rs",
        '        if line.target.ends_with(" (deleted)") && line.mode & S_IFMT != S_IFREG {',
        "        if false {",
        [
            ("attestation", "a_deleted_device_node_is_refused"),
            ("attestation", "a_deleted_tun_node_is_refused"),
        ],
        60,
    ),
    (
        "A1 attestation: a peer line is `peer <path> <pid>`",
        "src/attest.rs",
        """        let (Some("peer"), Some(path), Some(pid), None) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            faults.push(Fault::Malformed("a vsock peer"));
            continue;
        };""",
        """        let (Some(path), Some(pid)) = (it.next(), it.next()) else {
            continue;
        };""",
        [("attestation", "a_truncated_peer_list_is_a_fault_not_a_short_list")],
        60,
    ),
    (
        "A1 attestation: a character device outside the allowlist is refused",
        "src/attest.rs",
        """                Some((major, minor)) => scan.faults.push(Fault::UnknownFd {
                    what: format!("character device {major}:{minor}"),
                    target: line.target.to_string(),
                }),""",
        """                Some((major, minor)) => {
                    let _ = (major, minor);
                }""",
        [("attestation", "every_other_character_device_is_refused")],
        60,
    ),
    (
        "A1 attestation: a socket that is not AF_UNIX is refused",
        "src/attest.rs",
        "            None => faults.push(Fault::NonUnixSocket(target.clone())),",
        "            None => {}",
        [("attestation", "a_non_unix_socket_is_refused")],
        60,
    ),
    (
        "A1 attestation: a socket outside the vsock path is refused",
        "src/attest.rs",
        "                if !allowed_uds(&entry.path, e) {",
        "                if false {",
        [("attestation", "a_socket_outside_the_vsock_path_is_refused")],
        60,
    ),
    (
        "A1 attestation: only configured vsock ports are allowed",
        "src/attest.rs",
        "            .is_some_and(|port| e.vsock_ports.contains(&port)),",
        "            .is_some_and(|_| true),",
        [("attestation", "a_port_that_was_not_configured_is_refused")],
        60,
    ),
    (
        "A1 attestation: a second listener on one path is refused",
        "src/attest.rs",
        "        if seen.contains(&entry.path.as_str()) {",
        "        if false {",
        [("attestation", "a_second_listener_is_refused")],
        60,
    ),
    (
        "A1 attestation: the process holds the vsock listener",
        "src/attest.rs",
        "    if !vsock {",
        "    if false {",
        [("attestation", "a_process_without_the_vsock_listener_is_refused")],
        60,
    ),
    (
        "A1 attestation: the process holds /dev/kvm",
        "src/attest.rs",
        "    if !scan.kvm {",
        "    if false {",
        [("attestation", "a_process_without_dev_kvm_is_refused")],
        60,
    ),
    (
        "A1 attestation: a peer that is not the node is refused",
        "src/attest.rs",
        "        if !e.node_pids.contains(&pid) {",
        "        if false {",
        [("attestation", "a_peer_that_is_not_the_node_is_refused")],
        60,
    ),
    (
        "A1 attestation: a peer on another socket is refused",
        "src/attest.rs",
        "        if !allowed_uds(path, e) {",
        "        if false {",
        [("attestation", "a_peer_on_another_socket_is_refused")],
        60,
    ),
    (
        "A1 attestation: a peer list that was not captured is a fault",
        "src/attest.rs",
        """    if !any {
        faults.push(Fault::Missing(label("peers")));
    }""",
        """    if false {
        faults.push(Fault::Missing(label("peers")));
    }""",
        [("attestation", "a_peer_list_with_no_entries_is_refused")],
        60,
    ),
    (
        "A1 attestation: every Uid and Gid field equals the jailer's id",
        "src/attest.rs",
        "                Ok(v) if v == want => {}",
        "                Ok(_) => {}",
        [
            ("attestation", "an_effective_uid_of_zero_is_refused"),
            ("attestation", "a_root_gid_is_refused"),
        ],
        60,
    ),
    (
        "A1 attestation: a zero field in Uid or Gid is named as privileged",
        "src/attest.rs",
        "                Ok(0) => faults.push(privileged(0)),",
        "                Ok(0) => {}",
        [("attestation", "a_root_uid_is_refused")],
        60,
    ),
    (
        "A1 attestation: a retained capability is refused",
        "src/attest.rs",
        """            Ok(_) => faults.push(Fault::Capability {
                thread: tid,
                key: match key {
                    "CapEff" => "CapEff",
                    "CapPrm" => "CapPrm",
                    _ => "CapAmb",
                },
                value: raw.to_string(),
            }),""",
        "            Ok(_) => {}",
        [("attestation", "a_retained_capability_is_refused")],
        60,
    ),
    (
        "A1 attestation: NoNewPrivs is required",
        "src/attest.rs",
        """        Some(value) => faults.push(Fault::NoNewPrivs {
            thread: tid,
            value: value.to_string(),
        }),""",
        """        Some(value) => {
            let _ = value;
        }""",
        [("attestation", "no_new_privs_is_required")],
        60,
    ),
    (
        "A1 attestation: every thread loads a seccomp filter",
        "src/attest.rs",
        """        Some(value) => faults.push(Fault::NoSeccomp {
            thread: tid,
            value: value.to_string(),
        }),""",
        """        Some(value) => {
            let _ = value;
        }""",
        [("attestation", "a_thread_without_a_seccomp_filter_is_refused")],
        60,
    ),
    (
        "A1 attestation: every thread of the process is read",
        "src/attest.rs",
        "    if threads.len() < e.min_threads {",
        "    if false {",
        [("attestation", "a_status_with_one_thread_is_refused")],
        60,
    ),
    (
        "A1 attestation: a duplicate status key is malformed",
        "src/attest.rs",
        '            return vec![Fault::Malformed("a duplicate status key")];',
        "            return Vec::new();",
        [("attestation", "a_duplicate_status_key_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a cgroup line that is not `0::<path>` is malformed",
        "src/attest.rs",
        """    let Some(path) = line.strip_prefix("0::") else {
        return vec![Fault::Malformed("a cgroup line")];
    };""",
        "    let path = line;",
        [("attestation", "a_cgroup_line_that_does_not_parse_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the cgroup is the jailer's own",
        "src/attest.rs",
        "    if path != e.cgroup_path {",
        "    if false {",
        [
            ("attestation", "a_foreign_cgroup_is_refused"),
            ("attestation", "the_root_cgroup_is_refused"),
        ],
        60,
    ),
    (
        "A1 attestation: the host's network namespace is refused",
        "src/attest.rs",
        "    if pid == e.host_netns_inode || pid == host {",
        "    if false {",
        [("attestation", "a_shared_network_namespace_is_refused")],
        60,
    ),
    (
        "A1 attestation: the namespace is the one the isolate was given",
        "src/attest.rs",
        "    if pid != e.netns_inode {",
        "    if false {",
        [("attestation", "evidence_from_another_network_namespace_is_refused")],
        60,
    ),
    (
        "A1 attestation: evidence older than the bound is refused",
        "src/attest.rs",
        "    if e.now.saturating_sub(at) > e.max_age {",
        "    if false {",
        [("attestation", "evidence_older_than_the_bound_is_refused")],
        60,
    ),
    (
        "A1 attestation: evidence captured before the VM was configured is refused",
        "src/attest.rs",
        "    if at < e.configured_at {",
        "    if false {",
        [("attestation", "evidence_captured_before_the_vm_was_configured_is_refused")],
        60,
    ),
    (
        "A1 attestation: evidence from the future is refused",
        "src/attest.rs",
        "    if at > e.now {",
        "    if false {",
        [("attestation", "evidence_with_a_future_capture_time_is_refused")],
        60,
    ),
    (
        "A1 attestation: evidence for another pid is refused",
        "src/attest.rs",
        "    if pid != u64::from(e.pid) {",
        "    if false {",
        [("attestation", "evidence_for_another_pid_is_refused")],
        60,
    ),
    (
        "A1 attestation: a recycled pid is refused",
        "src/attest.rs",
        "    if start != e.start_ticks {",
        "    if false {",
        [("attestation", "evidence_from_a_recycled_pid_is_refused")],
        60,
    ),
    (
        "A1 attestation: evidence for another isolate is refused",
        "src/attest.rs",
        "    if values[0] != e.isolate {",
        "    if false {",
        [("attestation", "evidence_for_another_isolate_is_refused")],
        60,
    ),
    (
        "A1 attestation: a probe's header names its own probe",
        "src/attest.rs",
        "    if values[5] != probe {",
        "    if false {",
        [("attestation", "a_probe_captured_for_another_probe_is_refused")],
        60,
    ),
    (
        "A1 attestation: the expected ids themselves are checked",
        "src/attest.rs",
        "    if e.uid == 0 || e.uid < FIRST_ISOLATE_ID {",
        "    if false {",
        [("attestation", "the_expected_ids_themselves_are_checked")],
        60,
    ),
    (
        "A1 attestation: the node's own uid in the expectation is refused",
        "src/attest.rs",
        "    } else if e.uid == e.host_uid {",
        "    } else if false {",
        [("attestation", "the_expected_ids_themselves_are_checked")],
        60,
    ),
    # ---- admission ----
    (
        "A1 admission: the global cap is hard",
        "src/admit.rs",
        "            if now >= self.cap {",
        "            if false && now >= self.cap {",
        [
            ("admission", "a_burst_of_callers_is_bounded_to_the_cap"),
            ("admission", "the_global_cap_is_hard"),
        ],
        90,
    ),
    (
        "A1 admission: a cap of zero is refused",
        "src/admit.rs",
        "        if cap == 0 {",
        "        if false {",
        [("admission", "a_cap_of_zero_is_refused")],
        60,
    ),
    (
        "A1 admission: one call per isolate at a time",
        "src/admit.rs",
        "        if !busy.insert(isolate.to_string()) {",
        "        if false {",
        [("admission", "a_second_call_on_the_same_isolate_is_refused")],
        60,
    ),
]


def check():
    bad = 0
    for name, path, old, _new, _tests, _timeout in MUTATIONS:
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
        n = text.count(old)
        if n != 1:
            print("MUTATION %r: %d matches in %s" % (name, n, path))
            bad += 1
    print("checked %d mutations, %d bad" % (len(MUTATIONS), bad))
    return 1 if bad else 0


def listed(binary):
    p = subprocess.run(
        ["cargo", "test", "--locked", "--test", binary, "--", "--list"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    names = set()
    for line in p.stdout.splitlines():
        if line.endswith(": test"):
            names.add(line[: -len(": test")].strip())
    return names


def run(binary, test, timeout):
    cmd = ["cargo", "test", "--locked", "--test", binary, "--", "--exact", test]
    p = subprocess.Popen(
        cmd,
        cwd=ROOT,
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        out, _ = p.communicate(timeout=timeout)
        return p.returncode, out
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, 9)
        p.communicate()
        return 124, "killed after %ds" % timeout


def panicked(out):
    """The assertion that failed, not just 'test failed' (A0 review N15)."""
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if "panicked at" in line:
            return "\n".join(lines[i : i + 2])
    return ""


def main():
    if "--check" in sys.argv:
        sys.exit(check())

    print("building the test binaries", flush=True)
    rc, out = run("attestation", "no_such_test_just_build", 600)
    # `cargo test` builds before it filters; a "0 filtered out" run is fine.
    if "error" in out and ("error[E" in out or "could not compile" in out):
        print(out)
        print("red-guards: the tree does not build")
        return 1

    # A mutation whose named test does not exist would "pass" red by running zero tests.
    listed_names = {}
    for binary in sorted({b for _n, _p, _o, _w, ts, _t in MUTATIONS for b, _ in ts}):
        listed_names[binary] = listed(binary)
    missing = []
    for name, _path, _old, _new, tests, _timeout in MUTATIONS:
        for binary, test in tests:
            if test not in listed_names[binary]:
                missing.append("%s -> %s::%s (no such test)" % (name, binary, test))
                print("MISSING TEST %s::%s" % (binary, test), flush=True)
    if missing:
        print("red-guards: refusing to run, named tests are missing")
        return 1

    failures = []
    for name, path, old, new, tests, timeout in MUTATIONS:
        full = os.path.join(ROOT, path)
        original = open(full, encoding="utf-8").read()
        assert original.count(old) == 1, "mutation target moved: %s" % name
        print("\n== %s" % name, flush=True)
        try:
            open(full, "w", encoding="utf-8").write(original.replace(old, new, 1))
            for binary, test in tests:
                rc, out = run(binary, test, timeout)
                if rc == 0:
                    print("STILL GREEN %s::%s" % (binary, test), flush=True)
                    failures.append((name, test, "still green"))
                elif "error[E" in out or "could not compile" in out:
                    print("INVALID (does not compile) %s::%s\n%s" % (binary, test, out[-600:]), flush=True)
                    failures.append((name, test, "compile error"))
                else:
                    print(
                        "RED %s::%s rc=%d (as required)\n%s"
                        % (binary, test, rc, panicked(out) or out.strip().splitlines()[-1]),
                        flush=True,
                    )
        finally:
            open(full, "w", encoding="utf-8").write(original)

    # Rebuild from the restored sources: a restored file whose mtime ties a build output can
    # otherwise leave the next run executing a mutated object file.
    print("\nrebuilding from the restored sources", flush=True)
    run("attestation", "no_such_test_just_build", 600)

    print("\nred-guards: %d mutations, %d failures" % (len(MUTATIONS), len(failures)))
    for name, test, why in failures:
        print("  FAILED %s -> %s (%s)" % (name, test, why))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
