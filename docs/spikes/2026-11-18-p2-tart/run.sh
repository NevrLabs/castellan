#!/bin/bash
# Tart spikes on the MacBook: build snap, start a fresh loopback SeaweedFS, run $P2_SCRIPT (default p2_tart.py)
# for guest $P2_OS under the shared verification lock. Log <script prefix>-<os>.log ends with exit=<rc>, and the
# wrapper itself exits with that rc. SeaweedFS data lives in a fresh sw-* dir that only this run removes.
cd ~/castellan-p2 && exec python3 - <<'EOF'
import fcntl, subprocess, os, shutil, tempfile, time, urllib.request
S = os.path.expanduser("~/castellan-storage-spike"); P = os.path.expanduser("~/castellan-p2")
env = dict(os.environ, PATH=os.path.expanduser("~/.cargo/bin") + ":/opt/homebrew/bin:" + os.environ["PATH"])
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as l:
    fcntl.flock(l, fcntl.LOCK_EX)
    OS = os.environ.get("P2_OS", "linux"); SCRIPT = os.environ.get("P2_SCRIPT", "p2_tart.py")
    out = open(f"{P}/{SCRIPT.split('_')[0]}-{OS}.log", "w")
    def log(s): out.write(s + "\n"); out.flush()
    rc = 1
    for cmd in (["cargo", "fmt"], ["cargo", "build", "--release"], ["cargo", "clippy", "--release", "--", "-D", "warnings"]):
        log("+ " + " ".join(cmd)); r = subprocess.call(cmd, cwd=f"{P}/snap", stdout=out, stderr=subprocess.STDOUT, env=env)
        log(f"rc={r}")
        if r: log(f"exit={r}"); raise SystemExit(r)
    log("snap sha256 " + subprocess.check_output(["shasum", "-a", "256", f"{P}/snap/target/release/snap"]).decode().split()[0])
    log("toolchain: " + " | ".join(l for l in subprocess.check_output(["rustc", "-vV"], env=env, text=True).splitlines()
                                   if l.startswith(("rustc ", "host:"))))
    for f in (SCRIPT, "p2_tart.py", "run.sh", "snap/src/main.rs", "snap/Cargo.toml", "snap/Cargo.lock"):
        log(f"source sha256 {subprocess.check_output(['shasum', '-a', '256', f'{P}/{f}']).decode().split()[0]}  {f}")
    if subprocess.call(["pgrep", "-f", "bin/weed server"], stdout=subprocess.DEVNULL) == 0:
        log("FAIL: another SeaweedFS is running"); log("exit=3"); raise SystemExit(3)
    sw = tempfile.mkdtemp(prefix="sw-", dir=P)
    weed = subprocess.Popen([f"{S}/bin/weed", "server", f"-dir={sw}", "-ip=127.0.0.1", "-master.port=19333",
        "-master.volumeSizeLimitMB=1024", "-volume.port=18080", "-volume.max=100", "-filer.port=18888", "-s3",
        "-s3.port=18333", f"-s3.config={S}/s3.json", "-metricsPort=19324"], stdout=open(f"{P}/weed.log", "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            try: urllib.request.urlopen("http://127.0.0.1:18333/", timeout=1); break
            except Exception as e:
                if getattr(e, "code", None): break
                time.sleep(1)
        time.sleep(4)
        r = subprocess.run([f"{S}/bin/weed", "shell", "-master=127.0.0.1:19333"], input=b"s3.bucket.create -name castellan\n", capture_output=True)
        if b"created bucket castellan" not in r.stdout: log("FAIL bucket"); log("exit=4"); raise SystemExit(4)
        log("bucket create: ok")
        plist = "/Library/Preferences/SystemConfiguration/com.apple.InternetSharing.default.plist"
        h0 = subprocess.run(["shasum", "-a", "256", plist], capture_output=True, text=True).stdout.split()[:1]
        rc = subprocess.call(["python3", "-u", f"{P}/{SCRIPT}", OS], stdout=out, stderr=subprocess.STDOUT, env=env)
        h1 = subprocess.run(["shasum", "-a", "256", plist], capture_output=True, text=True).stdout.split()[:1]
        log(f"InternetSharing plist sha256 before={h0} after={h1} (Softnet rewrites bootpd lease time; same values each run)")
        log(f"exit={rc}")
    finally:
        weed.terminate(); weed.wait(30)
        shutil.rmtree(sw)
        left = subprocess.run(["/opt/homebrew/bin/tart", "list"], capture_output=True, text=True).stdout
        log("tart vms left: " + ",".join(l.split()[1] for l in left.splitlines()[1:] if l.startswith("local")))
    raise SystemExit(rc)
EOF
