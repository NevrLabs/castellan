#!/bin/bash
# Gate for castellan-image (A2 offline). Runs on the hosted Linux gate and on the MacBook under
# the shared verification lock:
#
#   rsync -a --delete --exclude target --exclude 'run-*' --exclude receipts \
#       crates/castellan-store/ macbook:castellan-work/castellan-store/
#   rsync -a --delete --exclude target --exclude 'run-*' --exclude receipts \
#       crates/castellan-image/ macbook:castellan-work/castellan-image/
#   ssh macbook 'bash -s -- gate' < crates/castellan-image/gate.sh \
#       > crates/castellan-image/receipts/gate.log 2>&1
#
# Modes: gate (default) = fmt --check, clippy -D warnings, tests incl. SeaweedFS A2 isolation on
#                         macOS (the loopback fixture is skipped on Linux), release build.
#        prepare        = lockfile if missing, fmt, tests, clippy.
#        fmt            = lockfile if missing, fmt.
# Output ends with exit=<rc>.
exec 2>&1
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
MODE=${1:-gate} exec python3 - <<'EOF'
import fcntl, json, os, secrets, signal, socket, subprocess, sys, tempfile, time

MODE = os.environ["MODE"]
IS_MAC = sys.platform == "darwin"
W = os.environ.get("CASTELLAN_GATE_DIR") or os.path.expanduser("~/castellan-work/castellan-image")
S = os.path.expanduser("~/castellan-storage-spike")
TEST = "cargo test --locked --release --no-fail-fast -- --include-ignored --nocapture --test-threads=1"
TEST_LINUX = "cargo test --locked --release --no-fail-fast -- --nocapture --test-threads=1"

def sh(cmd, env=None, limit=3600):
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

def tests():
    if not IS_MAC:
        print("linux gate: the SeaweedFS A2 tests are ignored here; running the crate tests without the local fixture", flush=True)
        return sh(TEST_LINUX)
    if subprocess.call(["pgrep", "-f", "weed server"], stdout=subprocess.DEVNULL) == 0:
        print("FAIL: another weed server is running; not starting a second one", flush=True)
        return 3
    ports = (19333, 29333, 18080, 28080, 18888, 28888, 18333, 19324)
    for port in ports:
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                print(f"FAIL: fixture port {port} unavailable", flush=True)
                return 3

    def mk_cred():
        return {"accessKey": secrets.token_hex(12), "secretKey": secrets.token_hex(24)}

    admin_c = mk_cred()
    node_a = mk_cred()
    maint_a = mk_cred()
    node_b = mk_cred()
    pfx_a = mk_cred()
    pfx_b = mk_cred()

    with tempfile.TemporaryDirectory(prefix="run-a2-", dir=W) as own:
        config = own + "/s3.json"
        s3_cfg = {
            "identities": [
                {
                    "name": "fixture-admin",
                    "credentials": [admin_c],
                    "actions": ["Admin", "Read", "List", "Tagging", "Write"],
                },
                {
                    "name": "node-a",
                    "credentials": [node_a],
                    "actions": ["Read:tenant-a", "List:tenant-a", "Write:tenant-a"],
                },
                {
                    "name": "maint-a",
                    "credentials": [maint_a],
                    "actions": ["Admin:tenant-a", "Read:tenant-a", "List:tenant-a", "Write:tenant-a"],
                },
                {
                    "name": "node-b",
                    "credentials": [node_b],
                    "actions": ["Read:tenant-b", "List:tenant-b", "Write:tenant-b"],
                },
                {
                    "name": "pfx-a",
                    "credentials": [pfx_a],
                    "actions": [
                        "Read:shared-tenants/tenant-a/*",
                        "List:shared-tenants/tenant-a/*",
                        "Write:shared-tenants/tenant-a/*",
                    ],
                },
                {
                    "name": "pfx-b",
                    "credentials": [pfx_b],
                    "actions": [
                        "Read:shared-tenants/tenant-b/*",
                        "List:shared-tenants/tenant-b/*",
                        "Write:shared-tenants/tenant-b/*",
                    ],
                },
            ]
        }
        with os.fdopen(os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump(s3_cfg, f)

        env = dict(
            os.environ,
            CASTELLAN_A2_TEST_ENDPOINT="http://127.0.0.1:18333",
            CASTELLAN_A2_TEST_BUCKET_A="tenant-a",
            CASTELLAN_A2_TEST_BUCKET_B="tenant-b",
            CASTELLAN_A2_TEST_BUCKET_SHARED="shared-tenants",
            CASTELLAN_A2_TEST_NODE_A_KEY=node_a["accessKey"],
            CASTELLAN_A2_TEST_NODE_A_SECRET=node_a["secretKey"],
            CASTELLAN_A2_TEST_MAINT_A_KEY=maint_a["accessKey"],
            CASTELLAN_A2_TEST_MAINT_A_SECRET=maint_a["secretKey"],
            CASTELLAN_A2_TEST_NODE_B_KEY=node_b["accessKey"],
            CASTELLAN_A2_TEST_NODE_B_SECRET=node_b["secretKey"],
            CASTELLAN_A2_TEST_PFX_A_KEY=pfx_a["accessKey"],
            CASTELLAN_A2_TEST_PFX_A_SECRET=pfx_a["secretKey"],
            CASTELLAN_A2_TEST_PFX_B_KEY=pfx_b["accessKey"],
            CASTELLAN_A2_TEST_PFX_B_SECRET=pfx_b["secretKey"],
            CASTELLAN_A2_TEST_PASS_A=secrets.token_hex(24),
            CASTELLAN_A2_TEST_PASS_B=secrets.token_hex(24),
            CASTELLAN_A2_TEST_WORK=own,
        )
        os.mkdir(own + "/sw")
        with open(own + "/weed.log", "x") as log:
            weed = subprocess.Popen(
                [
                    S + "/bin/weed", "server", "-dir=" + own + "/sw", "-ip=127.0.0.1",
                    "-ip.bind=127.0.0.1", "-master.port=19333", "-master.volumeSizeLimitMB=1024",
                    "-volume.port=18080", "-volume.max=30", "-filer.port=18888", "-s3",
                    "-s3.port=18333", "-s3.config=" + config, "-metricsPort=19324",
                ],
                stdout=log, stderr=subprocess.STDOUT,
            )
        try:
            ls = lambda port: subprocess.run(
                ["/usr/sbin/lsof", "-nP", "-t", f"-iTCP:{port}", "-sTCP:LISTEN"],
                capture_output=True, text=True, timeout=5,
            ).stdout.split()
            for _ in range(40):
                if weed.poll() is not None:
                    break
                if all(set(ls(port)) == {str(weed.pid)} for port in ports[:-1]):
                    break
                time.sleep(1)
            else:
                print("FAIL: fixture listeners not ready", flush=True)
                return 4
            if weed.poll() is not None:
                print("FAIL: fixture exited before bucket creation", flush=True)
                return 4
            shell_cmds = (
                b"s3.bucket.create -name tenant-a\n"
                b"s3.bucket.create -name tenant-b\n"
                b"s3.bucket.create -name shared-tenants\n"
            )
            r = subprocess.run(
                [S + "/bin/weed", "shell", "-master=127.0.0.1:19333"],
                input=shell_cmds, capture_output=True, timeout=30,
            )
            ok = (
                r.returncode == 0
                and b"created bucket tenant-a" in r.stdout
                and b"created bucket tenant-b" in r.stdout
                and b"created bucket shared-tenants" in r.stdout
            )
            print("seaweedfs multi-tenant buckets create: %s" % ("ok" if ok else "FAILED"), flush=True)
            if not ok or weed.poll() is not None:
                return 4
            return sh(TEST, env=env, limit=1800)
        finally:
            weed.terminate()
            try:
                weed.wait(30)
            except subprocess.TimeoutExpired:
                weed.kill()
                weed.wait()
            print("seaweedfs stopped; private run directory will be removed", flush=True)

LOCK = "test -f Cargo.lock || { cp ../castellan-store/Cargo.lock . && cargo metadata --format-version 1 >/dev/null; }"
RELEASE = "cargo build --locked --release" if not IS_MAC else "cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu"
STEPS = {
    "fmt": [LOCK, "cargo fmt"],
    "prepare": [LOCK, "cargo fmt", tests, "cargo clippy --locked --all-targets -- -D warnings"],
    "gate": [
        "cargo fmt --check",
        "cargo clippy --locked --all-targets -- -D warnings",
        tests,
        RELEASE,
    ],
}[MODE]

rc = 0
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as lock:
    signal.alarm(300)
    fcntl.flock(lock, fcntl.LOCK_EX)
    signal.alarm(0)
    print("mode=%s" % MODE, flush=True)
    try:
        if IS_MAC:
            rc = sh("date -u && sw_vers -productVersion && uname -m && rustc -vV && cargo -V && cargo-zigbuild --version && zig version")
        else:
            rc = sh("date -u && uname -sm && rustc -vV && cargo -V")
        if not rc and MODE != "gate":
            rc = sh(LOCK)
        if not rc:
            digest = "shasum -a 256" if IS_MAC else "sha256sum"
            rc = sh(digest + " Cargo.toml Cargo.lock src/*.rs src/bin/*.rs tests/*.rs gate.sh ../castellan-store/Cargo.toml ../castellan-store/Cargo.lock ../castellan-store/src/lib.rs")
        for step in STEPS:
            if rc:
                break
            rc = step() if callable(step) else sh(step)
    except (OSError, subprocess.SubprocessError) as err:
        print(f"FAIL: fixture or runner error ({type(err).__name__})", flush=True)
        rc = 1
print("exit=%d" % rc, flush=True)
sys.exit(rc)
EOF
