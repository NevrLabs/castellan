#!/bin/bash
# Gate for castellan-store. Runs on the MacBook, from this host:
#
#   rsync -a --delete --exclude target --exclude 'run-*' --exclude receipts \
#       crates/castellan-store/ macbook:castellan-work/store/
#   ssh macbook 'bash -s -- gate' < crates/castellan-store/verify.sh > crates/castellan-store/receipts/<name>.log 2>&1
#
# Modes: gate (default) = fmt --check, clippy, tests incl. P1 on SeaweedFS, linux build. Changes no source.
#        dev  = lock file if missing, format, tests only (to watch new checks fail, then pass).
#        fmt  = lock file if missing, format.
# After dev or fmt, copy Cargo.lock, src/ and tests/ back before running the gate.
# Everything runs under the shared verification lock. The S3 store is a fresh loopback SeaweedFS in a
# directory this run creates and removes. It generates its own throwaway credentials.
# Output ends with exit=<rc>.
exec 2>&1
export PATH=$HOME/.cargo/bin:/opt/homebrew/bin:$PATH
MODE=${1:-gate} exec python3 - <<'EOF'
import fcntl, json, os, secrets, signal, socket, subprocess, sys, tempfile, time

MODE = os.environ["MODE"]
W = os.path.expanduser("~/castellan-work/store")
S = os.path.expanduser("~/castellan-storage-spike")
TEST = "cargo test --locked --release --no-fail-fast -- --include-ignored --nocapture"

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

def tests():
    """The test suite against a fresh SeaweedFS that only this run owns."""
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
    s3 = {"accessKey": secrets.token_hex(12), "secretKey": secrets.token_hex(24)}
    with tempfile.TemporaryDirectory(prefix="run-", dir=W) as own:
        config = own + "/s3.json"
        with os.fdopen(os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump({"identities": [{"name": "fixture", "credentials": [s3],
                "actions": ["Admin", "Read", "List", "Tagging", "Write"]}]}, f)
        env = dict(os.environ,
                   CASTELLAN_STORE_TEST_ENDPOINT="http://127.0.0.1:18333", CASTELLAN_STORE_TEST_BUCKET="castellan",
                   CASTELLAN_STORE_TEST_S3_KEY=s3["accessKey"], CASTELLAN_STORE_TEST_S3_SECRET=s3["secretKey"],
                   CASTELLAN_STORE_TEST_PASSWORD=secrets.token_hex(24), CASTELLAN_STORE_TEST_IMAGE=S + "/img/disk.raw",
                   CASTELLAN_STORE_TEST_WORK=own)
        os.mkdir(own + "/sw")
        with open(own + "/weed.log", "x") as log:
            weed = subprocess.Popen([S + "/bin/weed", "server", "-dir=" + own + "/sw", "-ip=127.0.0.1",
                "-ip.bind=127.0.0.1", "-master.port=19333", "-master.volumeSizeLimitMB=1024",
                "-volume.port=18080", "-volume.max=30", "-filer.port=18888", "-s3", "-s3.port=18333",
                "-s3.config=" + config, "-metricsPort=19324"], stdout=log, stderr=subprocess.STDOUT)
        try:
            ls = lambda port: subprocess.run(["/usr/sbin/lsof", "-nP", "-t", f"-iTCP:{port}",
                "-sTCP:LISTEN"], capture_output=True, text=True, timeout=5).stdout.split()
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
            r = subprocess.run([S + "/bin/weed", "shell", "-master=127.0.0.1:19333"],
                               input=b"s3.bucket.create -name castellan\n", capture_output=True, timeout=30)
            ok = r.returncode == 0 and b"created bucket castellan" in r.stdout
            print("seaweedfs started in a run-owned directory; bucket create: %s" % ("ok" if ok else "FAILED"), flush=True)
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

LOCK = "test -f Cargo.lock || { cp ~/castellan-p1/Cargo.lock . && cargo metadata --format-version 1 >/dev/null; }"
STEPS = {
    "fmt": [LOCK, "cargo fmt"],
    "dev": [LOCK, "cargo fmt", tests],
    "gate": ["cargo fmt --check", "cargo clippy --locked --all-targets -- -D warnings", tests,
             "cargo zigbuild --locked --release --target x86_64-unknown-linux-gnu"],
}[MODE]

rc = 0
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    print("mode=%s" % MODE, flush=True)
    try:
        rc = sh("date -u && sw_vers -productVersion && uname -m && rustc -vV && cargo -V && cargo-zigbuild --version && zig version")
        if not rc and MODE == "gate":
            rc = sh("shasum -a 256 Cargo.toml Cargo.lock src/lib.rs tests/p1.rs verify.sh")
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
