#!/bin/bash
# Gate for castellan-microvm. GitHub-hosted Ubuntu builds musl from the exact PR head.
# For a MacBook cross-build under the shared lock:
#
#   rsync -a --delete --exclude target --exclude receipts \
#       crates/castellan-guest/ macbook:castellan-work/castellan-guest/
#   rsync -a --delete --exclude target --exclude receipts \
#       crates/castellan-microvm/ macbook:castellan-work/microvm/
#   ssh macbook 'bash -s -- gate' < crates/castellan-microvm/gate.sh \
#       > crates/castellan-microvm/receipts/gate.log 2>&1
#
# The guest rsync keeps the `../castellan-guest` path dependency resolvable on the MacBook. This
# crate compiles it, so the receipt hashes and touches its sources too (N7): a stale guest rlib
# would otherwise be invisible here, and the guest receipt binds the guest bytes on its own.
#
# Modes: gate (default) = fmt --check, clippy -D warnings, tests, musl cross build.
#        dev  = resolve Cargo.lock if missing, format, tests only (to watch checks fail, then pass).
#        fmt  = resolve Cargo.lock if missing, format.
#        red  = remove one guard at a time and prove the named test fails (red-guards.py).
#        red-a8 = only A8 after the locked gate on the disposable PR runner.
# After dev or fmt, copy Cargo.lock, src/, tests/ and fixtures/ back before running the gate.
# Everything runs under the shared verification lock. Output ends with exit=<rc>.
exec 2>&1
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
MODE=${1:-gate} exec python3 - <<'EOF'
import fcntl, os, signal, subprocess, sys

MODE = os.environ["MODE"]
# CASTELLAN_GATE_DIR selects the synced tree, so concurrent lanes cannot overwrite each other's
# rsync. It must be a sibling of the shared `castellan-guest` checkout (N7).
W = os.environ.get("CASTELLAN_GATE_DIR") or os.path.expanduser("~/castellan-work/microvm")
LOCK = "test -f Cargo.lock || cargo generate-lockfile"
TEST = "cargo test --locked --no-fail-fast -- --nocapture"
# The guest crate's pinned kernel is x86_64; aarch64 is the fallback if zig lacks that target.
CROSS = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"]
INPUTS = (
    "Cargo.toml Cargo.lock src/*.rs tests/*.rs gate.sh red-guards.py "
    "fixtures/config.json fixtures/jailer.invocation.json fixtures/attest/*/* "
    "../castellan-guest/Cargo.toml ../castellan-guest/src/*.rs "
    "../castellan-guest/tests/*.rs"
)


def sh(cmd, limit=1800):
    """Run in its own process group so a hang cannot hold the shared lock for ever."""
    print("+ " + cmd, flush=True)
    p = subprocess.Popen(cmd, shell=True, cwd=W, start_new_session=True)
    try:
        rc = p.wait(limit)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        print("killed after %d s" % limit, flush=True)
        rc = 124
    print("rc=%d" % rc, flush=True)
    return rc


def cross():
    """One musl build. Missing toolchain is a failure, never a pass."""
    if sys.platform == "linux":
        return sh("cargo build --locked --release --target x86_64-unknown-linux-musl")
    if subprocess.call("command -v cargo-zigbuild >/dev/null 2>&1", shell=True) != 0:
        print("cross=SKIPPED: cargo-zigbuild not installed (this gate fails, it does not pass)", flush=True)
        return 1
    for target in CROSS:
        rc = sh("cargo zigbuild --locked --release --target " + target)
        if rc == 0:
            print("cross=%s ok" % target, flush=True)
            return 0
        if rc == 127:
            print("cross=SKIPPED: %s unsupported by this toolchain (this gate fails)" % target, flush=True)
            return 1
        print("cross=%s FAILED rc=%d" % (target, rc), flush=True)
    return 1


STEPS = {
    "fmt": [LOCK, "cargo fmt"],
    "dev": [LOCK, "cargo fmt", "cargo test --no-fail-fast -- --nocapture"],
    "red": [LOCK, "python3 red-guards.py"],
    "red-a8": ["python3 -B red-guards.py --a8"],
    "gate": [
        "cargo fmt --check",
        "cargo clippy --locked --all-targets -- -D warnings",
        TEST,
        cross,
    ],
}[MODE]

rc = 0
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    print("mode=%s" % MODE, flush=True)
    try:
        rc = sh("date -u && uname -sm && rustc -vV && cargo -V")
        if not rc and MODE in ("gate", "red", "red-a8"):
            rc = sh("shasum -a 256 " + INPUTS)
        # rsync preserves the sender's mtime, which can be older than this host's build outputs
        # when the two clocks disagree; without this, a gate can pass on a stale binary. Touch every
        # source so the build is always this tree's.
        if not rc:
            rc = sh(
                "find . ../castellan-guest -path '*/target' -prune -o -name '*.rs' -print0 "
                "| xargs -0 touch"
            )
        for step in STEPS:
            if rc:
                break
            rc = step() if callable(step) else sh(step)
    except (OSError, subprocess.SubprocessError) as err:
        print("FAIL: runner error (%s)" % type(err).__name__, flush=True)
        rc = 1
print("exit=%d" % rc, flush=True)
sys.exit(rc)
EOF
