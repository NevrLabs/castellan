#!/bin/bash
# Gate for castellan-guest. GitHub-hosted Ubuntu runs it from the exact PR head.
# For a MacBook cross-build under the shared lock:
#
#   rsync -a --delete --exclude target --exclude receipts \
#       crates/castellan-guest/ macbook:castellan-work/guest/
#   ssh macbook 'bash -s -- gate' < crates/castellan-guest/gate.sh \
#       > crates/castellan-guest/receipts/gate.log 2>&1
#
# Modes: gate (default) = fmt --check, clippy -D warnings, tests, musl cross build.
#        dev  = resolve Cargo.lock if missing, format, tests only (to watch checks fail, then pass).
#        fmt  = resolve Cargo.lock if missing, format.
#        red  = remove one guard at a time and prove the named test fails (red-guards.py).
# After dev or fmt, copy Cargo.lock and src/ back before running the gate.
# Everything runs under the shared verification lock. Output ends with exit=<rc>.
exec 2>&1
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
MODE=${1:-gate} exec python3 - <<'EOF'
import fcntl, os, signal, subprocess, sys

MODE = os.environ["MODE"]
W = os.environ.get("CASTELLAN_GATE_DIR") or os.path.expanduser("~/castellan-work/guest")
LOCK = "test -f Cargo.lock || cargo generate-lockfile"
TEST = "cargo test --locked --no-fail-fast -- --nocapture"
# The pinned kernel in concept r0.6.6 is x86_64; aarch64 is the fallback if zig lacks that target.
CROSS = ["x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"]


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
    """One musl build of the guest binary. Missing toolchain is a failure, never a pass."""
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
        if not rc and MODE in ("gate", "red"):
            rc = sh("shasum -a 256 Cargo.toml Cargo.lock src/*.rs src/bin/*.rs tests/*.rs gate.sh red-guards.py")
        # rsync preserves the sender's mtime, which can be older than this host's build outputs
        # when the two clocks disagree; without this, a gate can pass on a stale binary.
        if not rc:
            rc = sh("find . -path ./target -prune -o -name '*.rs' -print0 | xargs -0 touch")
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
