#!/usr/bin/env python3
"""Red receipt: remove one guard at a time, prove the named test fails, restore.

Run by `gate.sh red` on the MacBook, inside the shared verification lock. Every mutation is a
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
        "A1 launch: an unmeasured artefact is refused, not assumed",
        "src/launch.rs",
        "        self.0.get(path).copied()",
        "        Some(self.0.get(path).copied().unwrap_or(Sha256([0u8; 32])))",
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
        "A1 jailer: a root uid or gid is refused",
        "src/jailer.rs",
        "    if spec.uid == 0 || spec.gid == 0 {",
        "    if false && (spec.uid == 0 || spec.gid == 0) {",
        [("jailer", "a_root_uid_or_gid_is_refused")],
        60,
    ),
    (
        "A1 jailer: an existing chroot is refused",
        "src/jailer.rs",
        "    if chroot_exists {",
        "    if false && chroot_exists {",
        [("jailer", "an_existing_chroot_is_refused")],
        60,
    ),
    (
        "A1 jailer: an unbounded cgroup value is refused",
        "src/jailer.rs",
        "        let bounded = c.value != \"max\"",
        "        let bounded = true || c.value != \"max\"",
        [("jailer", "an_unbounded_cgroup_is_refused")],
        60,
    ),
    (
        "A1 attestation: any fault refuses the fence (fail closed)",
        "src/attest.rs",
        "    if faults.is_empty() {",
        "    if true {",
        [
            ("attestation", "an_isolate_given_a_tap_is_refused"),
            ("attestation", "absent_evidence_is_never_fenced"),
        ],
        60,
    ),
    (
        "A1 attestation: a tap or veth in the host namespace is refused",
        "src/attest.rs",
        "        if name.starts_with(\"tap\") || name.starts_with(\"veth\") {",
        "        if false {",
        [("attestation", "an_isolate_given_a_tap_is_refused")],
        60,
    ),
    (
        "A1 attestation: a vsock peer besides the node is refused",
        "src/attest.rs",
        "            Ok(cid) => faults.push(Fault::ExtraVsockPeer(cid)),",
        "            Ok(cid) => {\n                let _ = cid;\n            }",
        [("attestation", "an_isolate_given_a_second_vsock_peer_is_refused")],
        60,
    ),
    (
        "A1 attestation: an fd table that was not captured is a fault",
        "src/attest.rs",
        "    if links.clone().next().is_none() {",
        "    if false {",
        [("attestation", "absent_evidence_is_never_fenced")],
        60,
    ),
    (
        "A1 attestation: a missing seccomp line is a fault",
        "src/attest.rs",
        '        None => faults.push(Fault::Missing("the seccomp filter")),',
        "        None => {}",
        [("attestation", "a_missing_seccomp_line_is_refused")],
        60,
    ),
    (
        "A1 admission: the global cap is hard",
        "src/admit.rs",
        "            if now >= self.cap {",
        "            if false && now >= self.cap {",
        [("admission", "a_burst_of_callers_is_bounded_to_the_cap")],
        90,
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
