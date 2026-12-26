#!/usr/bin/env python3
"""Red receipt: remove one guard at a time, prove the named test fails, restore.

Run by `gate.sh red` on the builder, inside the shared verification lock. Every mutation is a
single exact string replacement; `--check` verifies each string occurs exactly once without
building anything (safe to run on the editing host).

A mutation whose name starts with `backup:` removes a guard that a **named backstop** also covers
for the same case: the case stays refused, but for a different named reason, so the mutation is a
backup proof and not an independent one. README's table lists every one with the guard that still
refuses the case. Every other mutation turns the case `Fenced`, which is the proof the guard is
load bearing.
"""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

# id, file, old, new, [(test binary, exact test name)], seconds before "still running" counts
MUTATIONS = [
    (
        "duplicate PSI average accepted",
        "src/mem_admit.rs",
        "if slot.replace(parse_pct_bp(v)?).is_some() {",
        "if slot.replace(parse_pct_bp(v)?).is_some() && false {",
        [("a8_admission_escape", "memory_admission_admits_3_concurrent_isolates_and_refuses_stale_missing_or_over_capacity")],
        120,
    ),
    (
        "host GID accepted",
        "src/escape.rs",
        " || host_ids.host_gids.contains(&ev.jailer_gid)",
        "",
        [("a8_admission_escape", "escape_checklist_verifies_3_concurrent_isolates_and_refuses_every_violation")],
        120,
    ),
    # ---- launch: config and path containment (unchanged by A1 fix round 2) ----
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
        "    if path_parts.len() < root_parts.len()",
        [("launch", "a_dot_dot_component_is_never_resolved")],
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
        "        if bytes.len() != 64 || !hex.is_ascii() {",
        "        if false {",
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
    # ---- jailer: identity, netns, cgroups, chroot identity, forwarded arguments ----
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
        "A1 jailer: memory.max has a ceiling",
        "src/jailer.rs",
        "            if value > ceiling {",
        "            if false {",
        [("jailer", "a_memory_limit_above_the_ceiling_is_refused")],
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
        "A1 jailer: cpu.max period is bounded",
        "src/jailer.rs",
        "            if !(1_000..=1_000_000).contains(&period) {",
        "            if false {",
        [("jailer", "a_cpu_period_out_of_range_is_refused")],
        60,
    ),
    (
        "A1 jailer: the cpu bound is the machine the config boots",
        "src/jailer.rs",
        "        vcpus: launch.vcpus,",
        "        vcpus: 2,",
        [("jailer", "the_cpu_bound_is_the_machines_vcpus")],
        60,
    ),
    (
        "A1 jailer: the memory bound is the machine the config boots",
        "src/jailer.rs",
        "        mem_mib: launch.mem_mib,",
        "        mem_mib: 1024,",
        [("jailer", "the_memory_bound_is_the_machines_ram")],
        60,
    ),
    (
        "backup: A1 jailer: a cgroup value carrying `=` is refused (v1.18 CgroupFormat)",
        "src/jailer.rs",
        "    if c.key.contains('=') || c.value.contains('=') {",
        "    if false {",
        [("jailer", "an_io_limit_is_refused"), ("jailer", "a_cgroup_value_with_an_equals_sign_is_refused")],
        60,
    ),
    (
        "backup: A1 jailer: a cgroup key that is a path is refused",
        "src/jailer.rs",
        '    if c.key.contains(\'/\') || c.key == "." || c.key == ".." {',
        "    if false {",
        [("jailer", "a_cgroup_key_that_is_a_path_is_refused")],
        60,
    ),
    (
        "A1 jailer: every `--cgroup` argument splits into exactly two parts",
        "src/jailer.rs",
        "            if parts.len() != 2 || parts[1].is_empty() {",
        "            if false {",
        [("jailer", "every_cgroup_argument_is_two_parts")],
        60,
    ),
    (
        "A1 jailer: the argv names the cgroup parent the attestation expects",
        "src/jailer.rs",
        '    argv.push("--parent-cgroup".to_string());',
        '    argv.push("--parent-cgroup-unset".to_string());',
        [("jailer", "the_cgroup_is_the_one_the_jailer_creates")],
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
        "A1 jailer: a chroot file that is missing is refused",
        "src/jailer.rs",
        "        if found.is_empty() {",
        "        if false {",
        [("jailer", "a_missing_chroot_file_is_refused"), ("jailer", "an_empty_chroot_plan_is_refused")],
        60,
    ),
    (
        "A1 jailer: a duplicated chroot file is refused",
        "src/jailer.rs",
        "        if found.len() > 1 {",
        "        if false {",
        [("jailer", "a_duplicate_chroot_file_is_refused")],
        60,
    ),
    (
        "A1 jailer: a chroot entry is a regular file",
        "src/jailer.rs",
        "    if !entry.kind.is_file() {",
        "            if false {",
        [
            ("jailer", "a_symlink_in_the_chroot_is_refused"),
            ("jailer", "a_fifo_in_the_chroot_is_refused"),
        ],
        60,
    ),
    (
        "A1 jailer: a chroot file has one hard link",
        "src/jailer.rs",
        "    if entry.nlink != 1 {",
        "            if false {",
        [("jailer", "a_hard_linked_rootfs_is_refused")],
        60,
    ),
    (
        "A1 jailer: the chroot files are on the parent's filesystem",
        "src/jailer.rs",
        "    if entry.dev != parent.dev {",
        "    if false {",
        [("jailer", "a_bind_mounted_file_is_refused")],
        60,
    ),
    (
        "A1 jailer: no group- or world-writable chroot file",
        "src/jailer.rs",
        "    if entry.mode & 0o022 != 0 {",
        "            if false {",
        [("jailer", "a_group_writable_chroot_file_is_refused")],
        60,
    ),
    (
        "A1 jailer: no setuid, setgid or sticky chroot file",
        "src/jailer.rs",
        "    if entry.mode & 0o7000 != 0 {",
        "            if false {",
        [("jailer", "a_setuid_chroot_file_is_refused")],
        60,
    ),
    (
        "A1 jailer: every chroot file is owned by the isolate uid",
        "src/jailer.rs",
        "    if entry.uid != owner.uid {",
        "    if false {",
        [("jailer", "a_chroot_file_not_owned_by_the_isolate_uid_is_refused")],
        60,
    ),
    (
        "A1 jailer: every chroot file is in the isolate gid",
        "src/jailer.rs",
        "    if entry.gid != owner.gid {",
        "    if false {",
        [("jailer", "a_chroot_file_in_another_group_is_refused")],
        60,
    ),
    (
        "A1 jailer: an extra file in the chroot is refused",
        "src/jailer.rs",
        """    if let Some(extra) = entries
        .iter()
        .find(|e| !expected.contains(&e.name.as_str()))
    {""",
        "    if let Some(extra) = None::<&ChrootEntry> {",
        [("jailer", "an_extra_file_in_the_chroot_is_refused")],
        60,
    ),
    (
        "A1 jailer: the chroot parent is a directory",
        "src/jailer.rs",
        "    if !parent.kind.is_dir() {",
        "    if false {",
        [("jailer", "a_chroot_parent_that_is_not_a_directory_is_refused")],
        60,
    ),
    (
        "A1 jailer: the chroot parent is not group- or world-writable",
        "src/jailer.rs",
        "    if parent.mode & 0o022 != 0 {",
        "    if false {",
        [("jailer", "a_writable_chroot_parent_is_refused")],
        60,
    ),
    (
        "A1 jailer: the chroot parent is owned by the node, not the isolate",
        "src/jailer.rs",
        "    if parent.uid != 0 && parent.uid != owner.host_uid {",
        "    if false {",
        [("jailer", "a_chroot_parent_not_owned_by_the_node_is_refused")],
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
        [
            ("jailer", "the_forwarded_config_path_is_the_one_the_jailed_process_sees"),
            ("jailer", "the_golden_invocation_is_exactly_what_the_jailer_is_exec_d_with"),
        ],
        60,
    ),
    (
        "A1 jailer: more than one --config-file is refused",
        "src/jailer.rs",
        "                if config.replace(value).is_some() {",
        "                let _ = config.replace(value);\n                if false {",
        [("jailer", "config_file_argument_forms_are_refused")],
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
        "A1 jailer: the jail id is [A-Za-z0-9-]{1,32}",
        "src/jailer.rs",
        "id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')",
        "id.bytes().all(|_| true)",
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
    # ---- attestation: completeness, binding, links, fds, sockets, peers, status, cgroups ----
    (
        "A1 attestation: a section must agree with its own trailer (truncation refuses)",
        "src/attest.rs",
        "    if body_bytes(body) != bytes || body_lines(body) != lines {",
        "    if false {",
        [("attestation", "a_section_that_is_truncated_at_a_line_boundary_is_malformed")],
        60,
    ),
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
        """        let loopback =
            link_type == Some("loopback") && kind.is_none() && slave.is_none() && index == Some(1);""",
        '        let loopback = link.get("ifname").and_then(Value::as_str) == Some("lo");',
        [("attestation", "a_link_named_lo_that_is_not_the_loopback_is_refused")],
        60,
    ),
    (
        "A1 attestation: the loopback is ifindex 1",
        "src/attest.rs",
        """            link_type == Some("loopback") && kind.is_none() && slave.is_none() && index == Some(1);""",
        """            link_type == Some("loopback") && kind.is_none() && slave.is_none();""",
        [("attestation", "a_loopback_that_is_not_ifindex_one_is_refused")],
        60,
    ),
    (
        "backup: A1 attestation: an entry with no kind is malformed",
        "src/attest.rs",
        '            None => faults.push(Fault::Malformed("an ip -d -j link entry with no kind")),',
        "            None => {}",
        [("attestation", "an_entry_with_no_kind_is_malformed")],
        60,
    ),
    (
        "backup: A1 attestation: a link list that does not parse is malformed",
        "src/attest.rs",
        "    let Ok(value) = serde_json::from_str::<Value>(body) else {",
        "    let Ok(value) = Ok::<Value, ()>(Value::Array(Vec::new())) else {",
        [("attestation", "a_link_list_that_does_not_parse_is_malformed")],
        60,
    ),
    (
        "backup: A1 attestation: a tun device is refused by device number",
        "src/attest.rs",
        "                Some(rdev) if rdev == TUN_RDEV => {",
        "                Some(rdev) if false => {",
        [("attestation", "an_open_tun_device_is_refused")],
        60,
    ),
    (
        "backup: A1 attestation: a deleted device node is refused",
        "src/attest.rs",
        '        if line.target.ends_with(" (deleted)") && line.mode & S_IFMT != S_IFREG {',
        "        if false {",
        [
            ("attestation", "a_deleted_tun_node_is_refused"),
            ("attestation", "a_deleted_device_node_is_refused"),
        ],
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
        "A1 attestation: an anonymous inode is allowlisted by name (fail closed)",
        "src/attest.rs",
        "    if ANON_INODES.contains(&target) {",
        "    if true {",
        [("attestation", "every_unknown_descriptor_type_is_refused")],
        60,
    ),
    (
        "A1 attestation: an unknown descriptor type fails closed",
        "src/attest.rs",
        """            _ => scan.faults.push(Fault::UnknownFd {
                what: "file type".to_string(),
                target: line.target.to_string(),
            }),""",
        "            _ => {}",
        [("attestation", "every_unknown_descriptor_type_is_refused")],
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
        "A1 attestation: a socket in neither table is refused",
        "src/attest.rs",
        "            (None, None) => faults.push(Fault::NonUnixSocket(target.clone())),",
        "            (None, None) => {}",
        [("attestation", "a_non_unix_socket_is_refused")],
        60,
    ),
    (
        "A1 attestation: every socket in the isolate's table is one the process holds",
        "src/attest.rs",
        """    for entry in &tables.isolate {
        if !held.contains(&entry.inode) {
            faults.push(Fault::ExtraSocket(describe(entry)));
        }
    }""",
        """    for entry in &tables.isolate {
        let _ = entry;
    }""",
        [
            ("attestation", "a_socket_in_the_isolates_table_that_it_does_not_hold_is_refused"),
            ("attestation", "a_second_listener_is_refused"),
        ],
        60,
    ),
    (
        "A1 attestation: a host socket on the vsock path must be held",
        "src/attest.rs",
        """    for entry in &tables.host {
        if entry.path == e.vsock_uds && !held.contains(&entry.inode) {
            faults.push(Fault::ExtraSocket(describe(entry)));
        }
    }""",
        """    for entry in &tables.host {
        let _ = entry;
    }""",
        [("attestation", "a_host_socket_on_the_vsock_name_that_the_process_does_not_hold_is_refused")],
        60,
    ),
    (
        "A1 attestation: the process holds the vsock listener",
        "src/attest.rs",
        '        0 => faults.push(Fault::Missing("the vsock listener")),',
        "        0 => {}",
        [("attestation", "a_process_without_the_vsock_listener_is_refused")],
        60,
    ),
    (
        "backup: A1 attestation: exactly one accepted connection (a second peer refuses)",
        "src/attest.rs",
        "    for extra in accepted.iter().skip(1) {",
        "    for extra in accepted.iter().skip(9) {",
        [("attestation", "a_second_process_connected_to_the_listener_is_refused")],
        60,
    ),
    (
        "A1 attestation: an accepted socket has exactly one peer, in the host's table, not held",
        "src/attest.rs",
        "            [peer] => {",
        "            [peer, ..] => {",
        [("attestation", "a_connection_with_two_peers_is_refused")],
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
        "A1 attestation: the main thread is Firecracker",
        "src/attest.rs",
        """            Some(value) => faults.push(Fault::WrongName {
                thread: tid,
                value: value.to_string(),
            }),""",
        """            Some(value) => {
                let _ = value;
            }""",
        [("attestation", "a_main_thread_that_is_not_firecracker_is_refused")],
        60,
    ),
    (
        "A1 attestation: no supplementary groups",
        "src/attest.rs",
        """        Some(raw) => faults.push(Fault::SupplementaryGroup {
            thread: tid,
            value: raw.to_string(),
        }),""",
        """        Some(raw) => {
            let _ = raw;
        }""",
        [("attestation", "a_supplementary_group_is_refused")],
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
        [("attestation", "a_vcpu_thread_without_a_seccomp_filter_is_refused")],
        60,
    ),
    (
        "A1 attestation: the status thread count is the kernel's own",
        "src/attest.rs",
        """    match field(main, "Threads").and_then(|v| v.parse::<usize>().ok()) {
        Some(n) if n == threads.len() => {}
        _ => faults.push(Fault::Malformed("the thread count")),
    }""",
        "    let _ = field(main, \"Threads\");",
        [("attestation", "a_thread_count_that_does_not_match_the_blocks_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a repeated thread id is malformed",
        "src/attest.rs",
        "        if threads[..i].iter().any(|(other, _)| other == tid) {",
        "        if false {",
        [("attestation", "a_repeated_thread_block_is_malformed")],
        60,
    ),
    (
        "A1 attestation: every thread of the process is read",
        "src/attest.rs",
        "    if threads.len() < e.vcpus.saturating_add(1) {",
        "    if false {",
        [("attestation", "a_status_with_one_thread_is_refused")],
        60,
    ),
    (
        "A1 attestation: a status line before any thread is malformed",
        "src/attest.rs",
        '            None => faults.push(Fault::Malformed("a status line before any thread")),',
        "            None => {}",
        [("attestation", "a_status_line_before_any_thread_is_malformed")],
        60,
    ),
    (
        "A1 attestation: an fd mode that does not parse is malformed",
        "src/attest.rs",
        """        let Some(mode) = u32::from_str_radix(mode, 8).ok() else {
            scan.faults.push(Fault::Malformed("an fd mode"));
            continue;
        };""",
        """        let Some(mode) = u32::from_str_radix(mode, 8).ok() else {
            continue;
        };""",
        [("attestation", "an_fd_mode_that_does_not_parse_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a thread without a seccomp field is refused",
        "src/attest.rs",
        '        None => faults.push(Fault::Missing("the seccomp filter")),',
        "        None => {}",
        [("attestation", "a_thread_without_a_seccomp_field_is_refused")],
        60,
    ),
    (
        "A1 attestation: the host namespace in the probe is the host's",
        "src/attest.rs",
        "    if host != e.host_netns_inode {",
        "    if false {",
        [("attestation", "a_host_namespace_that_is_not_the_hosts_is_refused")],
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
        [("attestation", "an_isolate_given_the_hosts_namespace_is_refused")],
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
        "A1 attestation: evidence from the future is refused",
        "src/attest.rs",
        "    if at > e.now {",
        "    if false {",
        [("attestation", "evidence_with_a_future_capture_time_is_refused")],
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
        "backup: A1 attestation: the expected ids themselves are checked",
        "src/attest.rs",
        "    if e.uid == 0 || e.uid < FIRST_ISOLATE_ID || e.uid > LAST_ISOLATE_ID {",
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
    (
        "backup: A1 attestation: max_age is a bounded window",
        "src/attest.rs",
        "    if e.max_age == 0 || e.max_age > MAX_AGE_SECS {",
        "    if false {",
        [("attestation", "an_expectation_that_would_disable_a_binding_is_refused")],
        60,
    ),
    (
        "backup: A1 attestation: configured_at may not be after now",
        "src/attest.rs",
        "    if e.configured_at > e.now {",
        "    if false {",
        [("attestation", "an_expectation_that_would_disable_a_binding_is_refused")],
        60,
    ),
    # ---- attestation: the node's identity, the per-isolate channel, the wire formats (round 3) ----
    (
        "A1 attestation: the accepted socket's peer is the node's own socket",
        "src/attest.rs",
        "                let stranger = *peer != e.node_socket_inode;",
        "                let stranger = false;",
        [("attestation", "a_peer_that_is_not_the_node_is_refused")],
        60,
    ),
    (
        "A1 attestation: another isolate's connection is not this isolate's peer",
        "src/attest.rs",
        """        if !a_held && !b_held && !on_channel(a) && !on_channel(b) {
            continue;
        }""",
        """        if !a_held && !b_held && !on_channel(a) && !on_channel(b) {
            faults.push(Fault::ExtraPeer(a));
        }""",
        [("attestation", "a_second_isolate_on_the_node_is_not_this_isolates_channel")],
        60,
    ),
    (
        "A1 attestation: the node has a connection to the listener",
        "src/attest.rs",
        "    if accepted.is_empty() {",
        "    if false {",
        [("attestation", "a_process_without_a_connection_to_the_listener_is_refused")],
        60,
    ),
    (
        "A1 attestation: a held socket that is not the listener is refused",
        "src/attest.rs",
        """                } else {
                    // Firecracker never listens on `<uds>_<port>`: it connects there. A connecting
                    // socket it holds is a guest-initiated channel, which concept §9 forbids.
                    faults.push(Fault::ExtraSocket(describe(entry)));
                }""",
        "                } else {}",
        [("attestation", "a_held_socket_that_is_not_the_listener_is_refused")],
        60,
    ),
    (
        "A1 attestation: a held host socket is the accepted connection on the vsock name",
        "src/attest.rs",
        """                if entry.path == e.vsock_uds && !entry.listening {
                    accepted.push(*inode);
                } else {
                    faults.push(Fault::ExtraSocket(describe(entry)));
                }""",
        """                if entry.path == e.vsock_uds && !entry.listening {
                    accepted.push(*inode);
                }""",
        [("attestation", "a_socket_outside_the_vsock_path_is_refused")],
        60,
    ),
    (
        "A1 attestation: the peer of an accepted socket is in the host's table",
        "src/attest.rs",
        "                let unknown = in_host(*peer).is_none() || held.contains(peer);",
        "                let unknown = false;",
        [("attestation", "a_peer_that_names_an_unknown_socket_is_refused")],
        60,
    ),
    (
        "A1 attestation: a vCPU descriptor id is below the machine's vCPU count",
        "src/attest.rs",
        "    if id as usize >= vcpus {",
        "    if false {",
        [("attestation", "a_vcpu_descriptor_above_the_machine_is_refused")],
        60,
    ),
    (
        "A1 attestation: a vCPU descriptor appears once",
        "src/attest.rs",
        "    if seen.contains(&id) {",
        "    if false {",
        [("attestation", "a_repeated_vcpu_descriptor_is_refused")],
        60,
    ),
    (
        "A1 attestation: an anonymous inode name is one the kernel writes",
        "src/attest.rs",
        "        _ => return Some(unknown()),",
        "        _ => return None,",
        [
            ("attestation", "every_unknown_descriptor_type_is_refused"),
            ("attestation", "a_vcpu_descriptor_without_an_id_is_refused"),
        ],
        60,
    ),
    (
        "A1 attestation: a unix socket name may not carry a control byte",
        "src/attest.rs",
        "        if name.bytes().any(is_control) {",
        "        if false {",
        [("attestation", "a_unix_name_with_a_control_byte_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a unix socket name is bounded by sun_path",
        "src/attest.rs",
        "        if name.len() > SUN_PATH_MAX {",
        "        if false {",
        [("attestation", "a_unix_name_that_is_too_long_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a socket inode appears once per table",
        "src/attest.rs",
        "        if first_duplicate(table).is_some() {",
        "        if false {",
        [("attestation", "a_repeated_socket_inode_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the sock_diag dump finishes with NLMSG_DONE",
        "src/attest.rs",
        "    if !ended {",
        "    if false {",
        [("attestation", "a_sock_diag_dump_that_does_not_finish_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a sock_diag message is an AF_UNIX family dump",
        "src/attest.rs",
        "    if message.len() < 16 || message[0] != AF_UNIX {",
        "    if message.len() < 16 {",
        [("attestation", "a_sock_diag_message_that_is_not_a_unix_family_dump_is_malformed")],
        60,
    ),
    (
        "backup: A1 attestation: a sock_diag message fits in the capture",
        "src/attest.rs",
        """        let Some(message) = message else {
            faults.push(Fault::Malformed("a sock_diag message"));
            break;
        };""",
        """        let Some(message) = message else {
            break;
        };""",
        [("attestation", "a_sock_diag_message_that_runs_past_the_capture_is_malformed")],
        60,
    ),
    (
        "backup: A1 attestation: a sock_diag attribute fits in its message",
        "src/attest.rs",
        """        if len < 4 || at + len > message.len() {
            return Err(bad());
        }""",
        """        if len < 4 || at + len > message.len() {
            return Ok(None);
        }""",
        [("attestation", "a_sock_diag_attribute_that_runs_past_its_message_is_malformed")],
        60,
    ),
    (
        "backup: A1 attestation: a socket is not its own peer",
        "src/attest.rs",
        "                    if a == b {",
        "                    if false {",
        [("attestation", "a_peer_connected_to_itself_is_malformed")],
        60,
    ),
    (
        "backup: A1 attestation: a peer list with no pairs is missing, not empty",
        "src/attest.rs",
        """    if pairs.is_empty() {
        faults.push(Fault::Missing(label("peers")));
    }""",
        "    if pairs.is_empty() {}",
        [("attestation", "a_peer_list_with_no_entries_is_refused")],
        60,
    ),
    (
        "A1 attestation: the trailer names the probe it closes",
        "src/attest.rs",
        "    if n != TRAILER_KEYS.len() || values[0] != probe {",
        "    if n != TRAILER_KEYS.len() {",
        [("attestation", "a_section_whose_trailer_names_another_probe_is_malformed")],
        60,
    ),
    (
        "backup: A1 attestation: the process identity in the expectation is not empty",
        "src/attest.rs",
        "    if e.pid == 0 || e.start_ticks == 0 {",
        "    if false {",
        [("attestation", "an_expectation_that_would_disable_a_binding_is_refused")],
        60,
    ),
    (
        "A1 attestation: the VM-configured marker is set",
        "src/attest.rs",
        "    if e.configured_at == 0 {",
        "    if false {",
        [("attestation", "an_expectation_that_would_disable_a_binding_is_refused")],
        60,
    ),
    (
        "backup: A1 attestation: the node's socket identity in the expectation is not empty",
        "src/attest.rs",
        "    if e.node_socket_inode == 0 {",
        "    if false {",
        [("attestation", "an_expectation_that_would_disable_a_binding_is_refused")],
        60,
    ),
    (
        "backup: A1 attestation: the machine has at least one vCPU",
        "src/attest.rs",
        "    if e.vcpus == 0 {",
        "    if false {",
        [("attestation", "an_expectation_that_would_disable_a_binding_is_refused")],
        60,
    ),
    (
        "A1 launch: the vsock socket is named for its isolate",
        "src/launch.rs",
        "    if named != &expected {",
        "    if false {",
        [("launch", "a_shared_vsock_socket_name_is_refused")],
        60,
    ),
    (
        "A1 launch: a spec's id is a path component",
        "src/launch.rs",
        "    if !crate::jailer::valid_id(&spec.id) {",
        "    if false {",
        [("launch", "an_id_that_is_not_a_path_component_is_refused")],
        60,
    ),
    (
        "A1 jailer: the plan's ids are this invocation's",
        "src/jailer.rs",
        "    if spec.chroot.owner() != wanted {",
        "    if false {",
        [("jailer", "a_plan_for_another_isolate_is_refused")],
        60,
    ),
    # ---- attestation: capture binding, byte-level rows and the peer-on-listener guard (N19-N22) ----
    (
        "A1 attestation: a peers capture is bound to its full-dump request",
        "src/attest.rs",
        """    let seq = match full_dump_request(&request) {
        Ok(seq) => seq,
        Err(fault) => return (pairs, vec![fault]),
    };""",
        "    let seq = full_dump_request(&request).unwrap_or(1);",
        [
            ("attestation", "a_narrowed_sock_diag_request_is_malformed"),
            ("attestation", "a_request_that_is_not_a_dump_is_malformed"),
        ],
        60,
    ),
    (
        "A1 attestation: a peers capture names the request it answers",
        "src/attest.rs",
        """    let request_hex = match request_line.trim().strip_prefix("request ") {
        Some(hex) => hex,
        None => return (pairs, vec![Fault::Malformed("a sock_diag request")]),
    };""",
        "    let request_hex = request_line.trim().strip_prefix(\"request \").unwrap_or(request_line.trim());",
        [(
            "attestation",
            "a_peer_capture_that_does_not_name_its_request_is_malformed",
        )],
        60,
    ),
    # One mutation per request condition (N26), each refused by that condition alone.
    (
        "A1 attestation: the request asks for every socket state",
        "src/attest.rs",
        "        || le_u32(request, 20) != u32::MAX",
        "        || false",
        [("attestation", "a_narrowed_sock_diag_request_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request is a full dump",
        "src/attest.rs",
        "    if le_u16(request, 6) & NLM_F_DUMP != NLM_F_DUMP {",
        "    if false {",
        [("attestation", "a_request_that_is_not_a_dump_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request is the unix family",
        "src/attest.rs",
        "    if request[NLMSG_HEADER] != AF_UNIX",
        "    if false",
        [("attestation", "a_request_narrowed_by_one_field_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request has no inode filter",
        "src/attest.rs",
        "        || le_u32(request, 24) != 0",
        "        || false",
        [("attestation", "a_request_narrowed_by_one_field_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request asks for peer inodes",
        "src/attest.rs",
        "        || (le_u32(request, 28) & UDIAG_SHOW_PEER) == 0",
        "        || false",
        [("attestation", "a_request_narrowed_by_one_field_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request carries no first cookie",
        "src/attest.rs",
        "        || le_u32(request, 32) != 0",
        "        || false",
        [("attestation", "a_request_narrowed_by_one_field_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request carries no second cookie",
        "src/attest.rs",
        "        || le_u32(request, 36) != 0",
        "        || false",
        [("attestation", "a_request_narrowed_by_one_field_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request's message type",
        "src/attest.rs",
        "        || le_u16(request, 4) != SOCK_DIAG_BY_FAMILY",
        "        || false",
        [("attestation", "a_request_that_is_not_the_full_dump_shape_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request's nlmsg_len matches its bytes",
        "src/attest.rs",
        "        || le_u32(request, 0) as usize != request.len()",
        "        || false",
        [("attestation", "a_request_that_is_not_the_full_dump_shape_is_malformed")],
        60,
    ),
    (
        "A1 attestation: the request is exactly header plus unix_diag_req",
        "src/attest.rs",
        "    if request.len() != NLMSG_HEADER + UNIX_DIAG_REQ_LEN",
        "    if false",
        [("attestation", "a_request_that_is_not_the_full_dump_shape_is_malformed")],
        60,
    ),
    (
        "A1 attestation: a sock_diag reply belongs to the request's sequence",
        "src/attest.rs",
        "        if le_u32(header, 8) != seq {",
        "        if false {",
        [(
            "attestation",
            "a_sock_diag_message_from_another_request_is_malformed",
        )],
        60,
    ),
    (
        "A1 attestation: a sock_diag dump part is marked NLM_F_MULTI",
        "src/attest.rs",
        "        if flags & NLM_F_MULTI == 0 {",
        "        if false {",
        [(
            "attestation",
            "a_sock_diag_answer_that_is_not_part_of_a_dump_is_malformed",
        )],
        60,
    ),
    (
        "A1 attestation: the end-of-dump errno is zero",
        "src/attest.rs",
        "                    Some(errno) if le_u32(errno, 0) == 0 => {}",
        "                    Some(_) => {}",
        [(
            "attestation",
            "a_sock_diag_dump_that_ended_with_an_error_is_malformed",
        )],
        60,
    ),
    (
        "A1 attestation: a row keeps every byte a line reader would strip",
        "src/attest.rs",
        "    for line in body.split('\\n') {",
        "    for line in body.lines() {",
        [(
            "attestation",
            "a_unix_name_with_a_trailing_carriage_return_is_malformed",
        )],
        60,
    ),
    (
        "A1 attestation: every unix row has the table's seven-column shape",
        "src/attest.rs",
        """        let Some((cols, name)) = split_fields(line, 7) else {
            faults.push(Fault::Malformed("a unix socket line"));
            continue;
        };""",
        """        let Some((cols, name)) = split_fields(line, 7) else {
            continue;
        };""",
        [(
            "attestation",
            "a_unix_row_injected_through_a_newline_is_malformed",
        )],
        60,
    ),
    (
        "A1 attestation: a unix row's columns are the kernel's own",
        "src/attest.rs",
        """        let Some((inode, flags)) = unix_columns(&cols) else {
            faults.push(Fault::Malformed("a unix socket line"));
            continue;
        };""",
        """        let Some((inode, flags)) = unix_columns(&cols) else {
            continue;
        };""",
        [(
            "attestation",
            "a_unix_row_that_does_not_have_the_column_shape_is_malformed",
        )],
        60,
    ),
    (
        "A1 attestation: an edge into a held socket is the accepted connection",
        "src/attest.rs",
        "        if !accepted.contains(&held_end) {",
        "        if false {",
        [("attestation", "a_peer_on_the_listener_is_refused")],
        60,
    ),
    (
        "A1 launch: an id is short enough for the twice-embedded socket path",
        "src/jailer.rs",
        "        && id.len() <= MAX_ID_LEN",
        "        && true",
        [
            ("launch", "an_id_that_is_not_a_path_component_is_refused"),
            ("jailer", "an_invalid_jail_id_is_refused"),
        ],
        60,
    ),
    (
        "A1 launch: a socket path that does not fit sun_path is refused",
        "src/launch.rs",
        "    if bytes >= SUN_PATH_MAX {",
        "    if false {",
        [("launch", "a_socket_path_that_cannot_be_bound_is_refused")],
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

    cases = MUTATIONS
    if "--a8" in sys.argv:
        cases = [case for case in cases if case[4][0][0] == "a8_admission_escape"]
        if not cases:
            return 1
    else:
        print("building the test binaries", flush=True)
        rc, out = run("attestation", "no_such_test_just_build", 600)
        # `cargo test` builds before it filters; a "0 filtered out" run is fine.
        if "error" in out and ("error[E" in out or "could not compile" in out):
            print(out)
            print("red-guards: the tree does not build")
            return 1

    # A mutation whose named test does not exist would "pass" red by running zero tests.
    listed_names = {}
    for binary in sorted({b for _n, _p, _o, _w, ts, _t in cases for b, _ in ts}):
        listed_names[binary] = listed(binary)
    missing = []
    for name, _path, _old, _new, tests, _timeout in cases:
        for binary, test in tests:
            if test not in listed_names[binary]:
                missing.append("%s -> %s::%s (no such test)" % (name, binary, test))
                print("MISSING TEST %s::%s" % (binary, test), flush=True)
    if missing:
        print("red-guards: refusing to run, named tests are missing")
        return 1

    failures = []
    for name, path, old, new, tests, timeout in cases:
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
                elif binary == "a8_admission_escape" and (
                    rc != 101 or f"test {test} ... FAILED" not in out.splitlines()
                    or name + ":" not in panicked(out)
                ):
                    print("INVALID A8 failure", out[-900:], flush=True)
                    failures.append((name, test, "missing expected assertion"))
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
    binary = "a8_admission_escape" if "--a8" in sys.argv else "attestation"
    if run(binary, "no_such_test_just_build", 600)[0]:
        return 1

    print("\nred-guards: %d mutations, %d failures" % (len(cases), len(failures)))
    for name, test, why in failures:
        print("  FAILED %s -> %s (%s)" % (name, test, why))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
