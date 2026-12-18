#!/bin/bash
# Gate for castellan-fence (slice A5 offline). Runs on the MacBook under the shared verification
# lock, from the synced copy:
#
#   ssh macbook mkdir -p castellan-work/castellan-fence
#   rsync -a --delete --exclude target --exclude receipts \
#       crates/castellan-fence/ macbook:castellan-work/castellan-fence/
#   ssh macbook 'bash -s -- gate' < crates/castellan-fence/gate.sh \
#       > crates/castellan-fence/receipts/gate-1.log 2>&1
#
# Modes: gate (default) = fmt --check, clippy -D warnings, tests --locked, linux x86_64 cross build.
#        fmt            = generate Cargo.lock if missing, cargo fmt.
exec 2>&1
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
MODE=${1:-gate} exec python3 - <<'EOF'
import fcntl, os, signal, subprocess, sys

MODE = os.environ["MODE"]
W = os.path.expanduser("~/castellan-work/castellan-fence")


def sh(cmd, limit=1800):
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


rc = 0
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    print("mode=%s" % MODE, flush=True)
    try:
        rc = sh(
            "date -u && sw_vers -productVersion && uname -m && rustc -vV && cargo -V && "
            "cargo-zigbuild --version && zig version"
        )
        if not rc and MODE == "fmt":
            rc = sh("test -f Cargo.lock || cargo generate-lockfile")
            if not rc:
                rc = sh("cargo fmt")
        elif not rc and MODE == "gate":
            rc = sh("shasum -a 256 Cargo.toml Cargo.lock src/*.rs tests/*.rs gate.sh")
            if not rc:
                rc = sh("find . -path ./target -prune -o -name '*.rs' -print0 | xargs -0 touch")
            for step in [
                "cargo fmt --check",
                "cargo clippy --locked --all-targets -- -D warnings",
                "cargo test --locked --no-fail-fast -- --nocapture",
                "cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu",
            ]:
                if rc:
                    break
                rc = sh(step)
        else:
            print("unknown MODE=%s" % MODE, flush=True)
            rc = 2
    except (OSError, subprocess.SubprocessError) as err:
        print("FAIL: runner error (%s)" % type(err).__name__, flush=True)
        rc = 1
print("exit=%d" % rc, flush=True)
sys.exit(rc)
EOF
