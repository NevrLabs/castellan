#!/usr/bin/env python3
"""Apply each `[boot]` mutation from castellan-guest's red-guards table, rebuild, boot, and
require the named boot assertion to fail (ADR 0017 decision 6).

Run by the hosted `verify (boot)` job after the green boot. One boot per mutation; the console
and Firecracker log of every boot stay in `CASTELLAN_BOOT_MUTATIONS` for the job artifact.
"""

import importlib.util
import os
import signal
import subprocess
import sys
import time

REPO = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
GUEST = os.path.join(REPO, "crates", "castellan-guest")
IMAGE = os.path.join(REPO, "crates", "castellan-image")
MICROVM = os.path.join(REPO, "crates", "castellan-microvm")
MUSL = os.path.join(GUEST, "target", "x86_64-unknown-linux-musl", "release")
ASSEMBLE = os.path.join(IMAGE, "target", "release", "castellan-assemble")

EXPECT = {
    "the agent as PID 1 (no init)": "PID 1 is castellan-init",
    "the agent started without all three uid flags": "exec runs as uid 1000",
    "the sync removed from the init": "marker is on disk after the stop",
    "the STOP handler answers without raising the signal": "timed_out false",
}


def load_boot_mutations():
    path = os.path.join(GUEST, "red-guards.py")
    spec = importlib.util.spec_from_file_location("guest_red_guards", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return [m for m in mod.MUTATIONS if m[0].startswith("[boot]")]


def run(cmd, cwd, env=None, timeout=300, log_path=None):
    print("+ %s" % " ".join(cmd), flush=True)
    p = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        out, _ = p.communicate()
        out += "\nkilled after %ds\n" % timeout
        rc = 124
    else:
        rc = p.returncode
    if log_path:
        with open(log_path, "w", encoding="utf-8") as f:
            f.write(out)
    return rc, out


def expected_for(name):
    for key, phrase in EXPECT.items():
        if key in name:
            return phrase
    raise SystemExit("boot-mutations: no expected assertion for mutation %r" % name)


def main():
    work_env = os.environ.get("CASTELLAN_BOOT_WORK")
    kernel = os.environ.get("CASTELLAN_BOOT_KERNEL")
    firecracker = os.environ.get("CASTELLAN_BOOT_FIRECRACKER")
    squashfs = os.environ.get("CASTELLAN_BOOT_SQUASHFS")
    if not all([work_env, kernel, firecracker, squashfs]):
        print(
            "boot-mutations: CASTELLAN_BOOT_WORK, CASTELLAN_BOOT_KERNEL, "
            "CASTELLAN_BOOT_FIRECRACKER and CASTELLAN_BOOT_SQUASHFS are required"
        )
        return 2
    artifacts = os.environ.get(
        "CASTELLAN_BOOT_MUTATIONS", os.path.join(os.path.dirname(work_env), "mutations")
    )
    os.makedirs(artifacts, exist_ok=True)
    mutations = load_boot_mutations()
    if len(mutations) != 4:
        print("boot-mutations: expected 4 [boot] mutations, found %d" % len(mutations))
        return 1
    failures = []
    for index, (name, rel_path, old, new, _tests, _timeout) in enumerate(mutations, 1):
        slug = "m%d" % index
        root = os.path.join(artifacts, slug)
        run_dir = os.path.join(root, "run")
        image_work = os.path.join(root, "image-work")
        os.makedirs(run_dir, exist_ok=True)
        os.makedirs(image_work, exist_ok=True)
        target = os.path.normpath(os.path.join(GUEST, rel_path))
        expected = expected_for(name)
        print("\n== %s (%s)" % (name, slug), flush=True)
        original = open(target, encoding="utf-8").read()
        if original.count(old) != 1:
            failures.append((name, "target string occurs %d times" % original.count(old)))
            continue
        started = time.time()
        try:
            open(target, "w", encoding="utf-8").write(original.replace(old, new, 1))
            rc, out = run(
                ["cargo", "build", "--locked", "--release", "--target", "x86_64-unknown-linux-musl"],
                GUEST,
                timeout=300,
                log_path=os.path.join(root, "build-guest.log"),
            )
            if rc:
                failures.append((name, "guest build failed"))
                print("FAIL: guest build failed", flush=True)
                continue
            rc, out = run(
                ["cargo", "build", "--locked", "--release", "--bin", "castellan-assemble"],
                IMAGE,
                timeout=300,
                log_path=os.path.join(root, "build-image.log"),
            )
            if rc:
                failures.append((name, "image build failed"))
                print("FAIL: image build failed", flush=True)
                continue
            rc, out = run(
                [
                    ASSEMBLE,
                    "--squashfs",
                    squashfs,
                    "--init",
                    os.path.join(MUSL, "castellan-init"),
                    "--agent",
                    os.path.join(MUSL, "castellan-agent"),
                    "--work-dir",
                    image_work,
                    "--output",
                    os.path.join(root, "root.raw"),
                    "--size-mib",
                    "2048",
                ],
                REPO,
                timeout=300,
                log_path=os.path.join(root, "assemble.log"),
            )
            if rc:
                failures.append((name, "rootfs assembly failed"))
                print("FAIL: rootfs assembly failed", flush=True)
                continue
            env = dict(
                os.environ,
                CASTELLAN_BOOT="1",
                CASTELLAN_BOOT_IMAGE=os.path.join(root, "root.raw"),
                CASTELLAN_BOOT_KERNEL=kernel,
                CASTELLAN_BOOT_FIRECRACKER=firecracker,
                CASTELLAN_BOOT_WORK=run_dir,
            )
            rc, out = run(
                [
                    "cargo",
                    "test",
                    "--locked",
                    "--test",
                    "boot",
                    "--",
                    "--exact",
                    "boot_proves_l8h",
                    "--nocapture",
                ],
                MICROVM,
                env=env,
                timeout=240,
                log_path=os.path.join(root, "boot-test.log"),
            )
            elapsed = time.time() - started
            if rc == 0:
                failures.append((name, "STILL GREEN"))
                print("STILL GREEN after %.1fs" % elapsed, flush=True)
            elif "panicked at" not in out:
                failures.append((name, "failed without a panic (rc=%d)" % rc))
                print("NO PANIC rc=%d" % rc, flush=True)
            elif expected not in out:
                failures.append((name, "red at the wrong assertion (wanted %r)" % expected))
                print("WRONG ASSERTION (wanted %r) rc=%d" % (expected, rc), flush=True)
            else:
                line = ""
                lines = out.splitlines()
                for i, text in enumerate(lines):
                    if "panicked at" in text:
                        line = " ".join(lines[i : i + 2])
                        break
                print("RED after %.1fs: %s" % (elapsed, line), flush=True)
        finally:
            open(target, "w", encoding="utf-8").write(original)
    print("\nboot-mutations: %d mutations, %d failures" % (len(mutations), len(failures)))
    for name, why in failures:
        print("  FAILED %s (%s)" % (name, why))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
