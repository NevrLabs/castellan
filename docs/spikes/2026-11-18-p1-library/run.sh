#!/bin/bash
# Run P1 on the MacBook: fresh loopback SeaweedFS, then the library spike. Log ends with exit=<rc>.
# Credentials are throwaway values for a loopback-only SeaweedFS destroyed after the run; they are read
# from the storage spike's s3.json and rustic-t1.toml and passed via env, never printed.
cd ~/castellan-p1 && exec python3 - <<'EOF'
import fcntl, subprocess, os, json, re, tempfile, time, shutil, urllib.request
S = os.path.expanduser("~/castellan-storage-spike")
P = os.path.expanduser("~/castellan-p1")
s3 = json.load(open(f"{S}/s3.json"))["identities"][0]["credentials"][0]
pw = re.search(r'^password\s*=\s*"([^"]*)"', open(f"{S}/rustic-t1.toml").read(), re.M).group(1)
env = dict(os.environ, P1_ENDPOINT="http://127.0.0.1:18333", P1_BUCKET="castellan",
           P1_S3_KEY=s3["accessKey"], P1_S3_SECRET=s3["secretKey"], P1_PASSWORD=pw, RUST_LOG="warn")
with open(os.path.expanduser("~/.cache/hermes-verification.lock")) as l:
    fcntl.flock(l, fcntl.LOCK_EX)
    out = open(f"{P}/p1.log", "w")
    def log(s): out.write(s + "\n"); out.flush()
    if subprocess.call(["pgrep", "-f", f"bin/weed server -dir={S}/sw"], stdout=subprocess.DEVNULL) == 0:
        log("FAIL: a SeaweedFS from the storage spike is still running"); log("exit=3"); raise SystemExit(3)
    own = tempfile.mkdtemp(prefix="run-", dir=P)  # the only directory this run deletes
    sw = f"{own}/sw"; os.makedirs(sw)
    weed = subprocess.Popen([f"{S}/bin/weed", "server", f"-dir={sw}", "-ip=127.0.0.1", "-master.port=19333",
        "-master.volumeSizeLimitMB=1024", "-volume.port=18080", "-volume.max=30", "-filer.port=18888", "-s3",
        "-s3.port=18333", f"-s3.config={S}/s3.json", "-metricsPort=19324"],
        stdout=open(f"{P}/weed.log", "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            try: urllib.request.urlopen("http://127.0.0.1:18333/", timeout=1); break
            except Exception as e:
                if getattr(e, "code", None): break
                time.sleep(1)
        time.sleep(4)
        r = subprocess.run([f"{S}/bin/weed", "shell", "-master=127.0.0.1:19333"], input=b"s3.bucket.create -name castellan\n", capture_output=True)
        ok = b"created bucket castellan" in r.stdout
        log(f"bucket create: {'ok' if ok else r.stdout[-200:]!r}")
        if not ok: log("exit=4"); raise SystemExit(4)
        log(f"binary sha256: {subprocess.check_output(['shasum','-a','256',f'{P}/target/release/castellan-p1']).decode().split()[0]}")
        rc = subprocess.call([f"{P}/target/release/castellan-p1", f"{S}/img/disk.raw", f"{own}/work"],
                             stdout=out, stderr=subprocess.STDOUT, env=env)
        log(f"exit={rc}")
    finally:
        weed.terminate(); weed.wait(30)
        shutil.rmtree(own)
    raise SystemExit(rc)
EOF
