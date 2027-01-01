#!/usr/bin/env python3
"""M4 red receipt: remove one guard at a time, prove the named test fails, restore.

Run by `gate.sh red` on the disposable PR runner, after the green gate. Every mutation is a
single exact string replacement; `--check` verifies each string occurs exactly once without
building anything (safe to run on the editing host).
"""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

# id, file, old, new, [(test binary, exact test name)], seconds before "still running" counts
MUTATIONS = [
    (
        "M1 a read that stops sends hits the operation deadline (poll timeout is the time left)",
        "src/client.rs",
        "            let ms = left.as_millis().min(i32::MAX as u128) as i32;",
        "            let ms = 60_000;",
        [("guards", "a_peer_that_stops_sending_hits_the_deadline")],
        60,
    ),
    (
        "M1 an endless chunk stream is bounded by a frame budget",
        "src/client.rs",
        "                    chunks += 1;\n"
        "                    if chunks > MAX_CHUNKS {\n"
        '                        return Err(self.fault(ProtoError::BadFrame("too many output chunks")));\n'
        "                    }",
        "                    chunks += 1;\n"
        "                    if false && chunks > MAX_CHUNKS {\n"
        '                        return Err(self.fault(ProtoError::BadFrame("too many output chunks")));\n'
        "                    }",
        [("guards", "an_endless_chunk_stream_is_bounded_by_frames")],
        90,
    ),
    (
        "M1 empty chunk is refused",
        "src/client.rs",
        "                    if data.is_empty() {\n"
        '                        return Err(self.fault(ProtoError::BadFrame("empty output chunk")));\n'
        "                    }",
        "                    if false && data.is_empty() {\n"
        '                        return Err(self.fault(ProtoError::BadFrame("empty output chunk")));\n'
        "                    }",
        [("guards", "an_empty_chunk_flood_is_refused_immediately")],
        60,
    ),
    (
        "M2 over-cap output is refused before the callback and immediately",
        "src/client.rs",
        "                    if dst.len() + data.len() > cap {",
        "                    if false && dst.len() + data.len() > cap {",
        [
            ("guards", "over_cap_output_is_refused_at_once_not_drained_to_the_end"),
            ("guards", "the_callback_never_sees_a_byte_past_the_cap"),
        ],
        60,
    ),
    (
        "M2 node output cap is min(request, limits.max_output)",
        "src/client.rs",
        "        let out_cap = (req.stdout_cap as usize).min(self.limits.max_output);\n"
        "        let err_cap = (req.stderr_cap as usize).min(self.limits.max_output);",
        "        let out_cap = req.stdout_cap as usize;\n"
        "        let err_cap = req.stderr_cap as usize;",
        [("guards", "the_node_enforces_its_own_output_cap_over_the_requested_one")],
        60,
    ),
    (
        "M2 exit total cannot be smaller than the bytes that arrived",
        "src/client.rs",
        "                    if exit.stdout_total < kept_out || exit.stderr_total < kept_err {",
        "                    if false && (exit.stdout_total < kept_out || exit.stderr_total < kept_err) {",
        [
            ("guards", "an_exit_total_smaller_than_the_bytes_that_arrived_is_refused"),
            ("guards", "an_exit_stderr_total_smaller_than_the_bytes_that_arrived_is_refused"),
        ],
        60,
    ),
    (
        "M2 truncation flag must agree with the totals",
        "src/client.rs",
        "                    if exit.stdout_truncated != (exit.stdout_total > kept_out)",
        "                    if false && exit.stdout_truncated != (exit.stdout_total > kept_out)",
        [("guards", "a_truncation_flag_that_contradicts_the_totals_is_refused")],
        60,
    ),
    (
        "M2 exit may not carry both a code and a signal",
        "src/client.rs",
        "                    if exit.code.is_some() && exit.signal.is_some() {",
        "                    if false && exit.code.is_some() && exit.signal.is_some() {",
        [("guards", "an_exit_with_both_a_code_and_a_signal_is_refused")],
        60,
    ),
    (
        "M2 Limits.max_file is read and enforced on get",
        "src/client.rs",
        "        let max = max.min(self.limits.max_file);",
        "        let max = max;",
        [("guards", "get_refuses_more_than_limits_max_file_even_when_the_caller_asks_for_more")],
        60,
    ),
    (
        "[linux] m7 MSG_DONTWAIT alone bounds a send whose O_NONBLOCK was cleared",
        "src/client.rs",
        "                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,",
        "                    libc::MSG_NOSIGNAL,",
        [("guards", "a_send_after_the_flag_is_cleared_still_holds_the_deadline")],
        60,
    ),
    (
        "m1 a protocol fault poisons the client",
        "src/client.rs",
        "        if !matches!(e, ProtoError::Remote { .. }) {\n"
        "            self.poisoned = true;\n"
        "            close_half(self.stream.as_raw_fd());\n"
        "        }",
        "        if !matches!(e, ProtoError::Remote { .. }) {\n"
        "            self.poisoned = false;\n"
        "            close_half(self.stream.as_raw_fd());\n"
        "        }",
        [("guards", "a_wrong_id_on_a_response_refuses_and_poisons_the_client")],
        60,
    ),
    (
        "M4 wrong-id refusal on a response frame",
        "src/client.rs",
        "        if frame.id != id {\n"
        '            return Err(self.fault(ProtoError::BadFrame("response for another request")));\n'
        "        }",
        "        if false && frame.id != id {\n"
        '            return Err(self.fault(ProtoError::BadFrame("response for another request")));\n'
        "        }",
        [("guards", "get_refuses_a_chunk_for_another_request")],
        60,
    ),
    (
        "M4 unexpected response kind to exec",
        "src/client.rs",
        '                _ => return Err(self.fault(ProtoError::BadFrame("unexpected response to exec"))),',
        "                _ => {}",
        [("guards", "an_unexpected_response_kind_is_refused")],
        60,
    ),
    (
        "M4 get refuses more than its max",
        "src/client.rs",
        "                    if out.len() + data.len() > max {",
        "                    if false && out.len() + data.len() > max {",
        [("guards", "get_refuses_more_than_its_max")],
        60,
    ),
    (
        "M4 get total must equal the bytes that arrived",
        "src/client.rs",
        "                    if total != out.len() as u64 {",
        "                    if false && total != out.len() as u64 {",
        [("guards", "get_refuses_a_total_that_disagrees_with_the_bytes_that_arrived")],
        60,
    ),
    (
        "M4 put refuses a frame for another request",
        "src/server.rs",
        "        let frame = proto::read_frame(s, policy.max_frame)?;\n        if frame.id != id {",
        "        let frame = proto::read_frame(s, policy.max_frame)?;\n        if false && frame.id != id {",
        [("guards", "a_put_frame_for_another_request_is_refused")],
        45,
    ),
    (
        "M4 put refuses an unexpected frame kind",
        "src/server.rs",
        "            _ => {\n"
        "                sink.take();\n"
        '                let _ = send_error(s, id, code::BAD_FRAME, "unexpected frame during put");\n'
        '                return Err(ProtoError::BadFrame("unexpected frame during put"));\n'
        "            }",
        "            _ => break,",
        [("guards", "an_unexpected_frame_during_put_is_refused")],
        60,
    ),
    (
        "M4 put refuses more bytes than declared",
        "src/server.rs",
        "                } else if written.saturating_add(len) > declared {",
        "                } else if false && written.saturating_add(len) > declared {",
        [("guards", "a_put_with_more_bytes_than_declared_is_refused")],
        60,
    ),
    (
        "M4 put drains a refused stream only up to a bound",
        "src/server.rs",
        "                    if drained_bytes > declared || drained_frames > declared.saturating_add(2) {",
        "                    if false && (drained_bytes > declared || drained_frames > declared.saturating_add(2)) {",
        [("guards", "a_refused_put_that_keeps_streaming_is_cut_off")],
        45,
    ),
    (
        "M4 exec clears the agent environment",
        "src/exec.rs",
        "    cmd.env_clear();",
        "    // cmd.env_clear();  // mutated: the agent's environment leaks",
        [("guards", "exec_clears_the_agent_environment")],
        60,
    ),
    (
        "M4 temp-then-rename protects an existing file",
        "src/server.rs",
        "        let path = temp_path(target, id);\n"
        "        let file = OpenOptions::new()\n"
        "            .write(true)\n"
        "            .create_new(true)\n"
        "            .mode(0o600)\n"
        "            .open(&path)?;",
        "        let path = target.to_path_buf();\n"
        "        let file = OpenOptions::new()\n"
        "            .write(true)\n"
        "            .create(true)\n"
        "            .truncate(true)\n"
        "            .mode(0o600)\n"
        "            .open(&path)?;",
        [("guards", "a_refused_put_never_touches_an_existing_file")],
        60,
    ),
    (
        "M4 quiesce action outside the wire enum is refused",
        "src/proto.rs",
        '            _ => Err(ProtoError::BadPayload("not a quiesce action")),',
        "            _ => Ok(QuiesceAction::Freeze),",
        [("guards", "a_quiesce_action_outside_the_wire_enum_is_refused")],
        60,
    ),
    (
        "m2 a framing fault is reported under id 0",
        "src/server.rs",
        "                let _ = send_error(s, 0, e.code(), &e.to_string());",
        "                let _ = send_error(s, last, e.code(), &e.to_string());",
        [("guards", "a_framing_fault_is_reported_under_reserved_id_zero")],
        60,
    ),
    (
        "m3 an error code above u16::MAX is carried whole",
        "src/proto.rs",
        "        let code = d.u32()?;\n        let message = String::from_utf8_lossy",
        "        let code = d.u32()? as u16 as u32;\n        let message = String::from_utf8_lossy",
        [("guards", "an_error_code_above_u16_max_is_carried_whole")],
        60,
    ),
    (
        "m13 an invalid env key is refused at decode",
        "src/proto.rs",
        "            if k.is_empty() || k.contains('=') || k.contains('\\0') || v.contains('\\0') {",
        "            if false {",
        [("guards", "an_env_key_with_an_equals_sign_is_refused")],
        60,
    ),
    (
        "m4 the temp file is removed on every exit path",
        "src/server.rs",
        "        if self.armed {\n"
        "            self.file.take();\n"
        "            let _ = std::fs::remove_file(&self.path);\n"
        "        }",
        "        if self.armed {\n            self.file.take();\n        }",
        [
            ("guards", "a_refused_put_never_touches_an_existing_file"),
            ("guards", "a_put_that_breaks_mid_stream_leaves_no_temp_file"),
            ("stop", "a_stop_during_a_put_removes_the_temporary_file"),
        ],
        60,
    ),
    (
        "m5 the put mode is exact, not umask-reduced",
        "src/server.rs",
        "            f.set_permissions(Permissions::from_mode(mode & 0o777))?;",
        "            let _ = (f, mode);",
        [("guards", "a_put_writes_exactly_the_mode_it_was_given_not_a_umasked_one")],
        60,
    ),
    (
        "m6 get accepts a regular file only",
        "src/server.rs",
        "    if !meta.file_type().is_file() {",
        "    if false && !meta.file_type().is_file() {",
        [("guards", "get_refuses_a_fifo_instead_of_blocking_forever")],
        45,
    ),
    (
        "m6 get opens with O_NOFOLLOW|O_NONBLOCK",
        "src/server.rs",
        "        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)",
        "        .custom_flags(libc::O_CLOEXEC)",
        [("guards", "get_refuses_a_symlink_instead_of_following_it")],
        60,
    ),
    (
        "M3 the drain after a setsid escape is time-bounded",
        "src/exec.rs",
        "        if now >= drain_deadline {\n            drain_uncertain = true;\n            break;\n        }",
        "        if false && now >= drain_deadline {\n            drain_uncertain = true;\n            break;\n        }",
        [("escapes", "an_escapee_whose_leader_exits_first_cannot_pin_the_exec")],
        90,
    ),
    (
        "[linux] M3 the /proc sweep kills a descendant that left the group",
        "src/exec.rs",
        "        None => group.sweep_descendants(),\n    }\n    group.kill();",
        "        None => (),\n    }\n    group.kill();",
        [
            ("escapes", "a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed"),
            (
                "stop",
                "a_stop_ends_a_live_exec_with_the_sweep_when_there_is_no_cgroup",
            ),
        ],
        60,
    ),
    (
        "[linux] M3 the /proc sweep walks below the first level",
        "src/exec.rs",
        "        while next < tree.len() {",
        "        while next < 1 {",
        [("escapes", "a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed")],
        60,
    ),
    (
        "[linux] M3 a process name that is not UTF-8 does not hide it from the sweep",
        "src/exec.rs",
        'std::fs::read(format!("/proc/{pid}/stat"))',
        'std::fs::read_to_string(format!("/proc/{pid}/stat")).map(String::into_bytes)',
        [("escapes", "a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed")],
        60,
    ),
    (
        "M3 the group kill reaches a child the sweep cannot trace",
        "src/exec.rs",
        "    group.kill();\n    let status = group.reap(KILL_GRACE);",
        "    let status = group.reap(KILL_GRACE);",
        [("channel", "a_background_child_dies_with_the_group_after_the_leader_exits")],
        60,
    ),
    (
        "N1 a pipe at EOF is removed from the poll set",
        "src/exec.rs",
        "                    self.eof = true;\n"
        "                    // A closed pipe reports POLLHUP on every poll. Stop polling it, or the loop\n"
        "                    // wakes immediately for ever while the other pipe is still open.\n"
        "                    self.fd = -1;",
        "                    self.eof = true;",
        [("spin", "a_closed_output_pipe_does_not_spin_the_poll_loop")],
        60,
    ),
    (
        "N2 every poll waits only for the time left of one operation deadline",
        "src/client.rs",
        "            let left = self.left()?;",
        "            let left = Duration::from_secs(60);",
        [
            ("guards", "a_guest_that_trickles_a_frame_hits_the_operation_deadline"),
            ("guards", "a_guest_that_reads_a_put_slowly_hits_the_operation_deadline"),
        ],
        30,
    ),
    (
        "N3 the EXEC_CHUNK decoder refuses trailing bytes",
        "src/proto.rs",
        "    let data = d.bytes(CHUNK)?;\n    d.end()?;\n    Ok((which, data))",
        "    let data = d.bytes(CHUNK)?;\n    Ok((which, data))",
        [("guards", "chunk_decoders_refuse_trailing_bytes")],
        60,
    ),
    (
        "N3 the FILE_CHUNK decoder refuses trailing bytes",
        "src/proto.rs",
        "    let data = d.bytes(CHUNK)?;\n    d.end()?;\n    Ok(data)",
        "    let data = d.bytes(CHUNK)?;\n    Ok(data)",
        [("guards", "chunk_decoders_refuse_trailing_bytes")],
        60,
    ),
    (
        "N10 the stderr truncation flag must agree with the stderr totals",
        "src/client.rs",
        "                        || exit.stderr_truncated != (exit.stderr_total > kept_err)",
        "                        || false && exit.stderr_truncated != (exit.stderr_total > kept_err)",
        [("guards", "a_stderr_truncation_flag_that_contradicts_the_totals_is_refused")],
        60,
    ),
    (
        "N10 get refuses an unexpected response kind",
        "src/client.rs",
        '                _ => return Err(self.fault(ProtoError::BadFrame("unexpected response to get"))),',
        "                _ => return Ok(Vec::new()),",
        [("guards", "get_refuses_an_unexpected_response_kind")],
        60,
    ),
    (
        "N10 get refuses an empty file chunk",
        "src/client.rs",
        "                    if data.is_empty() {\n"
        '                        return Err(self.fault(ProtoError::BadFrame("empty file chunk")));\n'
        "                    }",
        "                    if false && data.is_empty() {\n"
        '                        return Err(self.fault(ProtoError::BadFrame("empty file chunk")));\n'
        "                    }",
        [("guards", "get_refuses_an_empty_file_chunk")],
        60,
    ),
    (
        "N10 get bounds the number of file chunks",
        "src/client.rs",
        "                proto::FILE_CHUNK => {\n"
        "                    chunks += 1;\n"
        "                    if chunks > MAX_CHUNKS {",
        "                proto::FILE_CHUNK => {\n"
        "                    chunks += 1;\n"
        "                    if false && chunks > MAX_CHUNKS {",
        [("guards", "an_endless_file_chunk_stream_is_bounded_by_frames")],
        60,
    ),
    (
        "N10 expect_ok refuses an unexpected response kind",
        "src/client.rs",
        '            _ => Err(self.fault(ProtoError::BadFrame("unexpected response"))),',
        "            _ => Ok(0),",
        [("guards", "put_refuses_an_unexpected_response_kind")],
        60,
    ),
    (
        "N10 get opens with O_NONBLOCK too",
        "src/server.rs",
        "        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)",
        "        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)",
        [("guards", "get_refuses_a_fifo_instead_of_blocking_forever")],
        45,
    ),
    (
        "O8 (N11) the client closes its half when it fails, so the guest's serve returns",
        "src/client.rs",
        "            self.poisoned = true;\n"
        "            close_half(self.stream.as_raw_fd());",
        "            self.poisoned = true;",
        [
            (
                "guards",
                "a_put_that_times_out_shuts_the_socket_so_the_guest_serve_returns",
            )
        ],
        90,
    ),
    (
        "O8 (N12) the client sets O_NONBLOCK itself while it works",
        "src/client.rs",
        "            Ok(f) => set_flags(fd, f | libc::O_NONBLOCK).map_err(|e| self.fault(ProtoError::Io(e))),",
        "            Ok(f) => {\n"
        "                let _ = f;\n"
        "                Ok(())\n"
        "            }",
        # On Linux `MSG_DONTWAIT` alone keeps the write bound, so the flag is checked directly.
        [("guards", "the_client_restores_the_flags_the_socket_arrived_with")],
        60,
    ),
    (
        "O8 (N12) into_inner hands the socket back with the flags it arrived with",
        "src/client.rs",
        "        if let Some(orig) = self.orig_flags {\n"
        "            let _ = set_flags(self.stream.as_raw_fd(), orig);\n"
        "        }",
        "        // mutated: the socket goes back non-blocking",
        [("guards", "the_client_restores_the_flags_the_socket_arrived_with")],
        60,
    ),
    (
        "N5 the escape test's descriptor assertion is load-bearing (injected leak)",
        "src/exec.rs",
        "    Ok(Outcome {\n        code: status.code(),",
        '    std::mem::forget(std::fs::File::open("/dev/null").unwrap());\n'
        "    Ok(Outcome {\n        code: status.code(),",
        [("escapes", "a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed")],
        90,
    ),
    (
        "[linux] N5 the escape test's thread assertion is load-bearing (injected leak)",
        "src/exec.rs",
        "    Ok(Outcome {\n        code: status.code(),",
        "    std::thread::spawn(|| std::thread::sleep(Duration::from_secs(60)));\n"
        "    Ok(Outcome {\n        code: status.code(),",
        [("escapes", "a_setsid_grandchild_holding_a_pipe_is_bounded_and_closed")],
        90,
    ),
    (
        "[cgroup] O6 the exec ends with cgroup.kill",
        "src/exec.rs",
        '        std::fs::write(self.dir.join("cgroup.kill"), b"1")',
        "        Ok(())",
        [
            ("escapes", "a_command_runs_in_its_own_cgroup_and_an_orphan_dies_with_it"),
            ("escapes", "a_nested_cgroup_left_by_the_command_is_removed_with_the_exec"),
            (
                "stop",
                "a_stop_ends_a_live_exec_in_its_cgroup_and_sends_its_frame",
            ),
        ],
        60,
    ),
    (
        "[cgroup] O6 the child joins the exec cgroup before it execs",
        "src/exec.rs",
        "                let rc = libc::write(fd, ptr.cast::<libc::c_void>(), len);",
        "                let rc = len as isize;",
        [("escapes", "a_command_runs_in_its_own_cgroup_and_an_orphan_dies_with_it")],
        60,
    ),
    (
        "[cgroup] O6 a populated cgroup is killed until it is empty",
        "src/exec.rs",
        "            let _ = self.kill();\n            std::thread::sleep(Duration::from_millis(20));",
        "            std::thread::sleep(Duration::from_millis(20));",
        [("escapes", "stale_exec_cgroups_are_killed_and_removed_at_startup")],
        60,
    ),
    (
        "[cgroup] O6 a cgroup the command made under its own is removed with the exec",
        "src/exec.rs",
        "            if entry.file_type()?.is_dir() {\n"
        "                Self::remove_tree(&entry.path())?;\n"
        "            }",
        "            let _ = entry.path();",
        [("escapes", "a_nested_cgroup_left_by_the_command_is_removed_with_the_exec")],
        60,
    ),
    (
        "[cgroup] O6 a base the agent cannot create a cgroup in is refused when opened",
        "src/exec.rs",
        "        let probe = new_dir(&root)?;\n        std::fs::remove_dir(&probe.dir)?;",
        "        let _probe = root.clone();",
        [("escapes", "an_unwritable_base_is_refused_when_opened")],
        60,
    ),
    (
        "[cgroup] O6 a base the agent cannot list is refused when opened",
        "src/exec.rs",
        "        std::fs::read_dir(&root)?;\n        Ok(CgroupBase { root })",
        "        Ok(CgroupBase { root })",
        [("escapes", "an_unlistable_base_is_refused_when_opened")],
        60,
    ),
    (
        "O6 a relative cgroup root is refused before anything is created",
        "src/exec.rs",
        "        if !root.is_absolute() {",
        "        if false && !root.is_absolute() {",
        [("escapes", "a_relative_cgroup_root_is_refused_before_anything_is_created")],
        60,
    ),
    (
        "O6 --require-cgroup refuses exec without a cgroup base",
        "src/server.rs",
        "    if policy.require_cgroup && policy.cgroup.is_none() {",
        "    if false && policy.require_cgroup && policy.cgroup.is_none() {",
        [("escapes", "require_cgroup_refuses_exec_without_a_base")],
        60,
    ),
    (
        "[linux] PID 1 the subreaper call makes an orphan reparent to the init",
        "src/init.rs",
        "    let rc = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };",
        "    let rc = 0;",
        [
            (
                "init",
                "an_orphan_is_reparented_to_the_init_and_reaped_when_it_dies",
            )
        ],
        60,
    ),
    (
        "[linux] PID 1 every child is reaped in the loop",
        "src/init.rs",
        "        let pid = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };",
        "        let pid = 0;",
        [
            (
                "init",
                "an_orphan_is_reparented_to_the_init_and_reaped_when_it_dies",
            )
        ],
        60,
    ),
    (
        "[linux] PID 1 SIGTERM and SIGINT are forwarded to the child",
        "src/init.rs",
        "            libc::kill(child_pid, sig);",
        "            let _ = (child_pid, sig);",
        [
            (
                "init",
                "sigterm_to_the_init_reaches_the_child_and_the_orphan_is_killed",
            )
        ],
        60,
    ),
    (
        "[linux] PID 1 the final sweep kills what is left under the init",
        "src/init.rs",
        "                libc::kill(pid, libc::SIGKILL);",
        "                let _ = pid;",
        [
            (
                "init",
                "sigterm_to_the_init_reaches_the_child_and_the_orphan_is_killed",
            )
        ],
        60,
    ),
    (
        "[linux] PID 1 the 5 s SIGKILL escalation kills a child that ignores SIGTERM",
        "src/init.rs",
        "                libc::kill(-child_pid, libc::SIGKILL);",
        "                let _ = child_pid;",
        [(
            "init",
            "a_child_that_ignores_sigterm_is_sigkilled_and_the_init_exits",
        )],
        60,
    ),
    (
        "[linux] PID 1 the 5 s SIGKILL escalation also kills the child by pid",
        "src/init.rs",
        "                    libc::kill(child_pid, libc::SIGKILL);",
        "                    let _ = child_pid;",
        [(
            "init",
            "a_child_that_leaves_the_process_group_is_still_sigkilled_and_the_init_exits",
        )],
        60,
    ),
    (
        "[linux] PID 1 as PID 1 the init calls reboot(RB_AUTOBOOT)",
        "src/init.rs",
        "            let rc = libc::reboot(libc::RB_AUTOBOOT);",
        "            let rc = 0;",
        [(
            "init",
            "as_pid_1_the_init_reboots_its_namespace_instead_of_exiting",
        )],
        60,
    ),
    (
        "[linux] PID 1 the init unblocks SIGTERM, SIGINT and SIGCHLD before spawning",
        "src/init.rs",
        "        if libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) != 0 {",
        "        if false && libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) != 0 {",
        [(
            "init",
            "a_sigterm_blocked_in_the_parent_mask_still_reaches_the_child",
        )],
        60,
    ),
    (
        "[linux] O1 the agent bounds every reply write with a timeout",
        "src/server.rs",
        "        self.stream.set_reply_timeout(Some(bound))?;",
        "        let _ = bound;",
        [(
            "channel",
            "a_stalled_node_ends_the_exec_within_deadline_plus_5s",
        )],
        60,
    ),
    (
        "[linux] O1 exec replies are bounded by the absolute deadline plus the write bound",
        "src/server.rs",
        "    let deadline = Instant::now() + spec.deadline + REPLY_WRITE_BOUND;",
        "    let deadline = Instant::now() + spec.deadline;",
        [(
            "channel",
            "a_slow_live_node_still_gets_the_timed_out_outcome",
        )],
        60,
    ),
    (
        "[linux] O2 the background reaper waits for the child",
        "src/exec.rs",
        "    std::thread::spawn(move || {\n        let _ = child.wait();\n    });",
        "    std::thread::spawn(move || {\n        let _ = &mut child;\n    });",
        [("escapes", "the_background_reaper_reaps_a_killed_child")],
        60,
    ),
    (
        "[linux] L9 the agent installs the stop handlers (the frame never arrives without them)",
        "src/stop.rs",
        "        action.sa_sigaction = on_signal as *const () as libc::sighandler_t;",
        "        action.sa_sigaction = libc::SIG_DFL;",
        [
            (
                "stop",
                "a_stop_ends_a_live_exec_in_its_cgroup_and_sends_its_frame",
            ),
            ("stop", "a_stop_with_no_live_exec_exits_promptly"),
        ],
        60,
    ),
    (
        "[linux] L9 a stop cuts the reply write limit to the signal plus 3 s",
        "src/server.rs",
        "                Some(at) => base.min(at),",
        "                Some(_) => base,",
        [("stop", "a_stop_ends_a_blocked_write_and_exits_within_the_grace")],
        60,
    ),
    (
        "[linux] L9 the stop watchdog exits the process",
        "src/stop.rs",
        "                libc::_exit(0);",
        "                std::thread::sleep(Duration::from_secs(3600));",
        [
            ("stop", "a_stop_with_no_live_exec_exits_promptly"),
            ("stop", "a_stop_exits_at_four_seconds_when_the_main_thread_cannot_progress"),
        ],
        90,
    ),
    (
        "[linux] L9 a request read wakes on the stop",
        "src/stop.rs",
        "        if fds[1].revents != 0 {\n            return Ok(true);\n        }",
        "        if fds[1].revents != 0 {\n            return Ok(false);\n        }",
        [("stop", "a_stop_ends_an_agent_parked_in_a_request_read")],
        90,
    ),
    (
        "[linux] L9 a stop refuses a queued request",
        "src/server.rs",
        "        if stop::stopped() {\n            // A stop refuses every request, not only an exec: the existing `IO` code, then close.",
        "        if false && stop::stopped() {\n            // A stop refuses every request, not only an exec: the existing `IO` code, then close.",
        [("stop", "a_queued_request_after_a_stop_is_refused")],
        90,
    ),
    (
        "[linux] L9 a stop ends the exec between chunks",
        "src/exec.rs",
        "        if stop::stopped() {\n            return Ok(false);\n        }\n        if out.eof && err.eof {",
        "        if out.eof && err.eof {",
        [
            (
                "stop",
                "a_stop_ends_a_live_exec_in_its_cgroup_and_sends_its_frame",
            ),
            (
                "stop",
                "a_stop_ends_a_live_exec_with_the_sweep_when_there_is_no_cgroup",
            ),
        ],
        90,
    ),
    (
        "[linux] L9 a stop ends the exec after the chunk in hand",
        "src/exec.rs",
        "                        if stop::stopped() {\n"
        "                            return Ok(());\n"
        "                        }",
        "                        if false && stop::stopped() {\n"
        "                            return Ok(());\n"
        "                        }",
        [("stop", "a_stop_ends_a_live_exec_for_a_slow_reader_and_sends_its_frame")],
        90,
    ),
    (
        "[linux] O6b the exec child drops to the exec uid (setuid)",
        "src/exec.rs",
        "    let rc = unsafe { libc::setuid(uid) };",
        "    let rc = 0;\n    let _ = uid;",
        [("exec_uid", "exec_uid_cannot_write_cgroup_procs")],
        90,
    ),
    (
        "[linux] O6b the exec child clears supplementary groups (setgroups)",
        "src/exec.rs",
        "    let rc = unsafe { libc::setgroups(0, std::ptr::null()) };",
        "    let rc = 0;",
        [("exec_uid", "exec_uid_clears_supplementary_groups")],
        90,
    ),
    (
        "[linux] O6b the exec child sets PR_SET_NO_NEW_PRIVS",
        "src/exec.rs",
        "    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };",
        "    let rc = 0;",
        [("exec_uid", "setuid_root_binary_does_not_regain_root")],
        90,
    ),
    (
        "[linux] O6b --require-exec-uid refuses startup without the flags",
        "src/bin/castellan-agent.rs",
        "    if require_exec_uid && exec_uid.is_none() {",
        "    if false && require_exec_uid && exec_uid.is_none() {",
        [(
            "exec_uid",
            "agent_reports_exec_uid_fallback_and_require_refuses_without_flags",
        )],
        60,
    ),
    (
        "[linux] O6b the transfer child drops to the exec uid",
        "src/file_child.rs",
        "        cmd.pre_exec(move || crate::exec::drop_exec_uid(uid, gid));",
        "        cmd.pre_exec(move || {\n            let _ = (uid, gid);\n            Ok(())\n        });",
        [
            ("exec_uid", "put_and_get_run_as_the_exec_uid"),
            ("exec_uid", "get_refuses_a_root_only_file"),
        ],
        90,
    ),
    (
        "[linux] O6b the transfer child removes its temp file when aborted",
        "src/file_child.rs",
        "    if result.is_err() {\n        let _ = std::fs::remove_file(temp);\n    }",
        "    if result.is_err() {\n        let _ = temp;\n    }",
        [
            (
                "stop",
                "a_stop_during_a_put_under_exec_uid_leaves_no_temp_and_owner_is_exec_uid",
            ),
            ("stop", "a_stop_during_a_put_removes_the_temporary_file"),
        ],
        90,
    ),
    (
        "[linux] L9 a stop before the put commit aborts the put",
        "src/server.rs",
        "    // A stop seen before the commit aborts the put: dropping the sink closes the child's byte\n    // stream (it removes its temp file) or removes the temp file. After the commit byte the file\n    // is complete and may land, with or without the OK reaching the node (ADR 0016).\n    if stop::stopped() {",
        "    // A stop seen before the commit aborts the put: dropping the sink closes the child's byte\n    // stream (it removes its temp file) or removes the temp file. After the commit byte the file\n    // is complete and may land, with or without the OK reaching the node (ADR 0016).\n    if false && stop::stopped() {",
        [("stop", "a_stop_before_put_end_aborts_the_put")],
        90,
    ),
    (
        "[boot] the agent as PID 1 (no init)",
        "../castellan-image/src/pins.rs",
        "exec /usr/local/bin/castellan-init /usr/local/bin/castellan-agent",
        "exec /usr/local/bin/castellan-agent",
        [("boot", "boot_proves_l8h")],
        240,
    ),
    (
        "[boot] the agent started without all three uid flags",
        "../castellan-image/src/pins.rs",
        " --require-exec-uid --exec-uid 1000 --exec-gid 1000",
        "",
        [("boot", "boot_proves_l8h")],
        240,
    ),
    (
        "[boot] the sync removed from the init",
        "src/init.rs",
        "            libc::sync();",
        "            // mutated: no sync",
        [("boot", "boot_proves_l8h")],
        240,
    ),
    (
        "[boot] the STOP handler answers without raising the signal",
        "src/bin/castellan-agent.rs",
        "        unsafe {\n            libc::kill(libc::getpid(), libc::SIGTERM);\n        }",
        "        unsafe {\n            let _ = libc::getpid();\n        }",
        [("boot", "boot_proves_l8h")],
        240,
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


def build():
    """Compile first, so a test's timeout measures a hang and never a slow build."""
    p = subprocess.run(
        ["cargo", "test", "--locked", "--tests", "--no-run"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return p.returncode, p.stdout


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
    global MUTATIONS
    if "--check" in sys.argv:
        sys.exit(check())

    # The boot mutations need KVM and the assembled image; the hosted boot job applies them with
    # its own driver. `--check` still verifies every one of their target strings.
    boot = [m for m in MUTATIONS if m[0].startswith("[boot]")]
    MUTATIONS = [m for m in MUTATIONS if not m[0].startswith("[boot]")]
    if boot:
        print("skipping %d [boot] mutations here (the hosted boot job applies them)" % len(boot),
              flush=True)

    # A Linux-only or cgroup-only mutation names a test that does not exist or cannot fail on this
    # gate host; the hosted Linux gate runs it. Never report a false STILL GREEN.
    if not sys.platform.startswith("linux"):
        skipped = [m for m in MUTATIONS if m[0].startswith(("[linux]", "[cgroup]"))]
        MUTATIONS = [m for m in MUTATIONS if not m[0].startswith(("[linux]", "[cgroup]"))]
        if skipped:
            print("skipping %d Linux-only mutations on %s (the hosted Linux gate runs them)"
                  % (len(skipped), sys.platform), flush=True)
    # The hosted Linux gate always exports CASTELLAN_CGROUP_ROOT (see offline.yml). On Linux
    # without it the cgroup guards cannot be proven, so refuse rather than skip: never a false
    # STILL GREEN. Elsewhere the [cgroup] mutations were skipped above with the [linux] ones.
    if not os.environ.get("CASTELLAN_CGROUP_ROOT") and any(
        m[0].startswith("[cgroup]") for m in MUTATIONS
    ):
        print("red-guards: refusing to run, CASTELLAN_CGROUP_ROOT is unset; "
              "the hosted gate sets it")
        return 1

    print("building the test binaries", flush=True)
    rc, out = build()
    if rc:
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
            rc, out = build()
            if rc:
                print("INVALID (does not compile)\n%s" % out[-2000:], flush=True)
                failures.append((name, "build", "compile error"))
                continue
            for binary, test in tests:
                rc, out = run(binary, test, timeout)
                tail = "\n".join(out.strip().splitlines()[-3:])
                if rc == 0:
                    print("STILL GREEN %s::%s" % (binary, test), flush=True)
                    failures.append((name, test, "still green"))
                elif not panicked(out):
                    # A hang or a crash is not the named test failing.
                    print("NO PANIC %s::%s rc=%d\n%s" % (binary, test, rc, tail), flush=True)
                    failures.append((name, test, "no panic"))
                else:
                    print(
                        "RED %s::%s rc=%d (as required)\n%s"
                        % (binary, test, rc, panicked(out)),
                        flush=True,
                    )
        finally:
            open(full, "w", encoding="utf-8").write(original)

    # Rebuild from the restored sources: a restored file whose mtime ties a build output can
    # otherwise leave the next run executing a mutated object file.
    print("\nrebuilding from the restored sources", flush=True)
    build()

    print("\nred-guards: %d mutations, %d failures" % (len(MUTATIONS), len(failures)))
    for name, test, why in failures:
        print("  FAILED %s -> %s (%s)" % (name, test, why))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
