#!/usr/bin/env python3
"""Castellan spike P2 firecracker, outer part. Runs ON akasha as root.

Builds the nested Firecracker host VM 7104 (template 7000's disk + a 12 GiB artifacts disk holding firecracker,
the CI guest kernel and rootfs, snap, weed and the inner harness p2_fc.py), boots it with cpu=host (nested KVM),
runs p2_fc.py inside through the guest agent, copies its log to p2-fc.log, then destroys the VM.
"""
import hashlib, os, subprocess, tarfile, tempfile, time

import p2_pve as h

VM = 7104
h.NAMES = {VM: "castellan-p2-fchost"}
FC_VER = "v1.18.0"
REL = f"https://github.com/firecracker-microvm/firecracker/releases/download/{FC_VER}/firecracker-{FC_VER}-x86_64.tgz"
CI = "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261118-6d7cfa9c6b53-0/x86_64"
ART_SIZE = 12 << 30
log, ok, check, run, sha = h.log, h.ok, h.check, h.run, h.sha


def fetch(url, out):
    run(["curl", "-fsSL", "-o", out, url], timeout=900)
    log(f"fetched {url}: {os.path.getsize(out)} B, sha256 {sha(out)}")


def build_artifacts():
    W = h.W
    art = f"{W}/art"
    os.mkdir(art)
    fetch(REL, f"{W}/fc.tgz")
    want = run(["curl", "-fsSL", REL + ".sha256.txt"]).split()[0]
    check(sha(f"{W}/fc.tgz") == want, "firecracker release tarball sha256 differs from the published one")
    ok(f"firecracker {FC_VER} tarball matches its published sha256")
    with tarfile.open(f"{W}/fc.tgz") as t:
        m = t.getmember(f"release-{FC_VER}-x86_64/firecracker-{FC_VER}-x86_64")
        with t.extractfile(m) as src, open(f"{art}/firecracker", "xb") as dst:
            dst.write(src.read())
    os.chmod(f"{art}/firecracker", 0o755)
    fetch(f"{CI}/vmlinux-6.1.188", f"{art}/vmlinux")
    fetch(f"{CI}/ubuntu-24.04.squashfs", f"{W}/rootfs.squashfs")
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "castellan-p2-fc", "-f", f"{art}/fc_key"])
    mnt, tree = f"{W}/sq", f"{W}/rootfs-tree"
    os.mkdir(mnt)
    run(["mount", "-t", "squashfs", "-o", "loop,ro", f"{W}/rootfs.squashfs", mnt])
    try:
        run(["cp", "-a", f"{mnt}/.", tree + "/"] if os.path.isdir(tree) else ["cp", "-a", mnt, tree], timeout=900)
    finally:
        run(["umount", mnt])
    os.makedirs(f"{tree}/root/.ssh", exist_ok=True)
    with open(f"{art}/fc_key.pub") as k, open(f"{tree}/root/.ssh/authorized_keys", "w") as f:
        f.write(k.read())
    os.chmod(f"{tree}/root/.ssh/authorized_keys", 0o600)
    run(["mke2fs", "-q", "-F", "-t", "ext4", "-E", "root_owner=0:0", "-d", tree, f"{art}/rootfs.ext4", "2G"], timeout=900)
    run(["rm", "-rf", tree, f"{W}/rootfs.squashfs", f"{W}/fc.tgz"])
    for f in ("snap", "weed", "p2_pve.py", "p2_fc.py"):
        run(["cp", "-p", f"{h.HERE}/{f}", f"{art}/{f}"])
    img = f"{W}/artifacts.raw"
    run(["mke2fs", "-q", "-F", "-t", "ext4", "-E", "root_owner=0:0", "-d", art, img, f"{ART_SIZE >> 30}G"], timeout=1800)
    run(["rm", "-rf", art])
    log(f"artifacts disk built: {ART_SIZE} B ext4 image (firecracker, vmlinux, rootfs.ext4 2 GiB, snap, weed, harness)")
    return img


def stream_template():
    tc = h.pj(f"/nodes/{h.TEMPLATE_NODE}/qemu/{h.TEMPLATE}/config")
    check(tc.get("template") == 1, "7000 is not a template")
    tdev = run(["ssh", "-o", "BatchMode=yes", f"root@{h.TEMPLATE_HOST}", "pvesm", "path", tc["scsi0"].split(",")[0]]).strip()
    out, hs, size = f"{h.W}/template-root.raw", hashlib.sha256(), 0
    p = subprocess.Popen(["ssh", "-o", "BatchMode=yes", f"root@{h.TEMPLATE_HOST}", "dd", f"if={tdev}", "bs=4M", "status=none"],
                         stdout=subprocess.PIPE)
    with open(out, "xb") as f:
        while b := p.stdout.read(1 << 20):
            hs.update(b)
            f.seek(len(b), 1) if b.count(0) == len(b) else f.write(b)
            size += len(b)
        f.truncate(size)
    check(p.wait() == 0 and size == 8 << 30, f"template stream rc={p.returncode} size={size}")
    log(f"template {h.TEMPLATE} disk streamed from {h.TEMPLATE_NODE}: {size} B, sha256 {hs.hexdigest()}")
    return tc, out, hs.hexdigest(), size


def main():
    log(f"node {h.NODE}; {run(['pveversion']).strip()}; workspace {h.W}")
    log(f"outer harness {sha(os.path.abspath(__file__))}; inner {sha(h.HERE + '/p2_fc.py')}; helpers {sha(h.__file__)}")
    log(f"load {h.NODE}: {run(['sh', '-c', 'uptime; head -1 /proc/pressure/cpu']).strip()}")
    check(open("/sys/module/kvm_amd/parameters/nested").read().strip() in ("1", "Y"), "nested virtualisation is off")
    check(h.free(VM), f"VMID {VM} is not free; refusing to adopt it")
    img = build_artifacts()
    art_hash = sha(img)
    tc, troot, thash, tsize = stream_template()
    tc.update({"cpu": "host", "memory": 4096, "cores": 2})
    h.install(VM, tc, open(f"/etc/pve/firewall/{h.TEMPLATE}.fw").read(), {"root": troot, "data": img},
              {"root": thash, "data": art_hash}, {"root": tsize, "data": ART_SIZE}, branch=True)
    h.boot(VM)
    out = h.gexec(VM, "set -e; dev=$(lsblk -bdpno NAME,SIZE | awk '$2==%d{print $1}'); test -n \"$dev\"; mkdir /fc; "
                      "mount $dev /fc; test -c /dev/kvm; grep -c svm /proc/cpuinfo; python3 --version; uname -r" % ART_SIZE)
    log(f"host VM ready: {' '.join(out.split())}")
    ok("host VM has /dev/kvm (nested), python3 and the artifacts disk mounted at /fc")
    h.gexec(VM, "cd /fc && (setsid nohup sh -c 'python3 -u p2_fc.py > p2-fc.log 2>&1; echo exit=$? >> p2-fc.log' "
                "</dev/null >/dev/null 2>&1 &)")
    t0, last = time.time(), ""
    while True:
        check(time.time() - t0 < 5400, "inner harness did not finish in 90 min")
        time.sleep(30)
        cur = h.gexec(VM, "tail -n1 /fc/p2-fc.log").strip()
        if cur != last:
            log(f"  inner| {cur[:200]}")
            last = cur
        if cur.startswith("exit="):
            break
    full = h.gexec(VM, "cat /fc/p2-fc.log")
    with open(f"{h.HERE}/p2-fc.log", "w") as f:
        f.write(full)
    log(f"inner log copied to p2-fc.log ({len(full.splitlines())} lines)")
    check(last == "exit=0", f"inner harness ended with {last}")
    ok("inner Firecracker P2 harness passed")
    h.stop(VM)
    h.destroy(VM)
    log("\n=== DONE P2 firecracker (outer)")


if __name__ == "__main__":
    rc = 1
    try:
        os.makedirs(f"{h.HERE}/runs", exist_ok=True)
        h.W = tempfile.mkdtemp(prefix="run-", dir=f"{h.HERE}/runs")
        main()
        rc = 0
    except SystemExit as e:
        log(str(e))
    finally:
        h.finish(rc)
