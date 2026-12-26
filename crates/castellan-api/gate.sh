#!/bin/bash
# Gate for castellan-api. GitHub-hosted Ubuntu runs it from the exact PR head.
# For a MacBook verification under the shared lock, from this directory on Terminus:
#
#   ssh macbook mkdir -p castellan-work/api
#   rsync -a --delete --exclude target --exclude receipts ./ macbook:castellan-work/api/
#   ssh macbook 'bash -s' < gate.sh > receipts/gate.log 2>&1
#
# Modes:
#   prepare (default here for the first run) = lockfile if missing, fmt, tests, clippy.
#   gate                                     = fmt --check, clippy -D warnings, tests --locked,
#                                              linux cross-build. Never writes the sources.
#   fmt                                      = lockfile if missing, fmt.
#   tests [filter]                           = tests only, optionally one check by name. Used
#                                              for a per-guard red receipt: the same check
#                                              against a tree with the guard removed.
# After prepare or fmt, copy Cargo.lock, src/ and tests/ back before running the gate.
#
# The Postgres fixture is a throwaway cluster in this run's own directory: initdb into a
# fresh data dir, one database, trust auth on 127.0.0.1, removed on exit. No shared instance.
exec 2>&1
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
MODE=${1:-gate} FILTER=${2:-} exec python3 - <<'EOF'
import fcntl, os, secrets, signal, socket, subprocess, sys, tempfile, time

MODE = os.environ["MODE"]
FILTER = os.environ.get("FILTER", "")
# The fixed directory keeps every lane on one tree; `CASTELLAN_GATE_DIR` lets a driver run this
# gate in a per-run directory instead, so a red round never syncs over another lane's tree.
W = os.environ.get("CASTELLAN_GATE_DIR") or os.path.expanduser("~/castellan-work/api")

def sh(cmd, env=None, limit=3600):
    """Run in its own process group so a hang cannot hold the shared lock for ever."""
    print("+ " + cmd, flush=True)
    p = subprocess.Popen(cmd, shell=True, cwd=W, env=env, start_new_session=True)
    try:
        rc = p.wait(limit)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
        print("killed after %d s" % limit, flush=True)
        rc = 124
    print("rc=%d" % rc, flush=True)
    return rc

def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]

def tests():
    """The suite against a throwaway cluster this run owns; removed on exit."""
    os.makedirs(W, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="run-pg-", dir=W) as own:
        data = own + "/data"
        port = free_port()
        subprocess.run(
            ["initdb", "-D", data, "-U", "castellan", "--auth=trust", "--no-locale", "-E", "UTF8"],
            check=True, capture_output=True)
        log = open(own + "/postgres.log", "x")
        server = subprocess.Popen(
            ["postgres", "-D", data, "-h", "127.0.0.1", "-p", str(port),
             "-k", own, "-c", "max_connections=100", "-c", "fsync=off"],
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            ready = False
            for _ in range(60):
                if server.poll() is not None:
                    break
                probe = subprocess.run(
                    ["pg_isready", "-h", "127.0.0.1", "-p", str(port), "-q"],
                    capture_output=True)
                if probe.returncode == 0:
                    ready = True
                    break
                time.sleep(0.5)
            if not ready:
                print("FAIL: throwaway Postgres did not become ready", flush=True)
                print(open(own + "/postgres.log").read()[-4000:], flush=True)
                return 4
            subprocess.run(
                ["createdb", "-h", "127.0.0.1", "-p", str(port), "-U", "castellan", "castellan"],
                check=True, capture_output=True)
            env = dict(os.environ,
                       CASTELLAN_TEST_DATABASE_URL="postgres://castellan@127.0.0.1:%d/castellan" % port)
            print("throwaway Postgres %d created in a run-owned directory" % port, flush=True)
            cmd = "cargo test --locked --no-fail-fast -- --nocapture"
            if FILTER:
                cmd += " " + FILTER
                print("filter=%s (a filter that matches nothing exits 0: read the counts)" % FILTER,
                      flush=True)
            return sh(cmd, env=env, limit=1800)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(30)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
            print("throwaway Postgres stopped; private run directory will be removed", flush=True)

LINUX = sys.platform == "linux"
LOCKFILE = "test -f Cargo.lock || cargo generate-lockfile"
STEPS = {
    "prepare": ["cargo fmt", tests,
                "cargo clippy --locked --all-targets -- -D warnings"],
    "fmt": ["cargo fmt"],
    "tests": [tests],
    # A compile-only pass over every target: the fast loop for a fix round, since `gate`
    # rebuilds for clippy and again for the tests.
    "check": ["cargo check --locked --all-targets"],
    "gate": ["cargo fmt --check",
             "cargo clippy --locked --all-targets -- -D warnings",
             tests,
             ("cargo build" if LINUX else "cargo zigbuild") +
             " --locked --release --target x86_64-unknown-linux-gnu"],
}[MODE]

rc = 0
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as lock:
    signal.alarm(300)  # die rather than queue without bound behind another lane
    fcntl.flock(lock, fcntl.LOCK_EX)
    signal.alarm(0)
    print("mode=%s" % MODE, flush=True)
    try:
        platform = "uname -sm" if LINUX else "sw_vers -productVersion && uname -m && cargo-zigbuild --version && zig version"
        rc = sh(f"date -u && {platform} && rustc -vV && cargo -V && pg_ctl --version")
        if not rc and MODE != "gate":
            # The gate itself is --locked and must not create a lock file.
            rc = sh(LOCKFILE)
        if not rc:
            rc = sh("shasum -a 256 Cargo.toml Cargo.lock src/*.rs tests/*.rs "
                    "migrations/*.sql gate.sh red.py red_a7.py")
        for step in STEPS:
            if rc:
                break
            rc = step() if callable(step) else sh(step)
    except (OSError, subprocess.SubprocessError) as err:
        print("FAIL: fixture or runner error (%s)" % type(err).__name__, flush=True)
        rc = 1
print("exit=%d" % rc, flush=True)
sys.exit(rc)
EOF
