#!/usr/bin/env python3
"""Castellan spike P2, provider `proxmox-lxc`. Runs ON a Proxmox node (akasha) as root.

Concept §9 P2 for proxmox-lxc, with a machine of TWO disks: rootfs + mp0 (data volume at /data).
Unprivileged CT (UID/GID shifted by 100000). A CT has no block devices, so each member is stored as a raw ext4
image of the volume's filesystem (the "root partition as the CT rootfs volume" form of §5.3):
  capture = mke2fs -d <mounted volume> into a fresh raw image (stdin to snap) - captured while the CT is stopped;
  restore = image from S3 -> new subvol -> copy the tree back, numeric owners and xattrs preserved.
Byte-level checks: image SHA-256 equal to the capture before anything is created; a numeric file manifest
(path, mode, uid, gid, size, sha256) of each restored volume equal to the source manifest BEFORE boot.

  create (pct create from the Debian 13 template, fenced NIC on cast0) -> exec (pct exec)
  -> capture (stopped) -> commit generation 1
  -> failure case: kill the coordinator mid-upload; no generation 2; a NEW process reconciles
  -> destroy ALL local state (CT config, both subvols, firewall file)
  -> wake into the same VMID -> manifests equal before boot -> boot -> exec (markers, MAC, ownership)
  -> branch into a new VMID: new MAC, same fence.

Usage: p2_lxc.py | p2_lxc.py coordinator <W> <gen> | p2_lxc.py reconcile <W>
Shares helpers with p2_pve.py (same directory on the node).
"""
import hashlib, json, os, re, shutil, signal, stat, subprocess, sys, tempfile, time

import p2_pve as h

h.ROOT = ROOT = "/p2/proxmox-lxc"
h.NAMES = NAMES = {7102: "castellan-p2-lxc-a", 7103: "castellan-p2-lxc-b"}
A, B = 7102, 7103
STORE = h.STORE
OSTEMPLATE = "local:vztmpl/debian-13-standard_13.6-1_amd64.tar.zst"
FW_TEXT = open("/etc/pve/firewall/7000.fw").read()  # the template VM's fence: default-drop, in tcp/22 from 10.62.0.1
DATA_GB = 2
log, ok, check, run, pj, free, sha = h.log, h.ok, h.check, h.run, h.pj, h.free, h.sha
MARK = "/root/castellan-marker"


def ccfg(vmid):
    return h.pj(f"/nodes/{h.NODE}/lxc/{vmid}/config")


def cstatus(vmid):
    return h.pj(f"/nodes/{h.NODE}/lxc/{vmid}/status/current")["status"]


def cexec(vmid, script, timeout=300):
    return run(["pct", "exec", str(vmid), "--", "sh", "-c", script], timeout=timeout)


def boot(vmid):
    run(["pct", "start", str(vmid)])
    t0 = time.time()
    while time.time() - t0 < 120:
        if subprocess.run(["pct", "exec", str(vmid), "--", "true"], capture_output=True, timeout=30).returncode == 0:
            log(f"boot {vmid}: exec ready in {time.time() - t0:.1f} s")
            # exec works before systemd finishes first boot (machine-id still "uninitialized"); wait for it
            state = subprocess.run(["pct", "exec", str(vmid), "--", "systemctl", "is-system-running", "--wait"],
                                   capture_output=True, text=True, timeout=180).stdout.strip()
            check(state in ("running", "degraded"), f"CT {vmid} system state {state!r}")
            log(f"boot {vmid}: systemd {state} in {time.time() - t0:.1f} s")
            return
        time.sleep(1)
    raise SystemExit(f"ASSERT FAIL: CT {vmid} exec not ready in 120 s")


def stop(vmid):
    run(["pct", "shutdown", str(vmid), "--timeout", "120"], timeout=180)
    check(cstatus(vmid) == "stopped", f"{vmid} not stopped")
    log(f"stop {vmid}: stopped")


def vol_path(vmid, key):
    volid = ccfg(vmid)[key].split(",")[0].removeprefix("volume=")
    return volid, run(["pvesm", "path", volid]).strip()


def manifest(root, keep=None):
    """Numeric manifest of a tree as seen from the host (shifted ids): sorted lines, hashed (lines kept in a file)."""
    st = os.lstat(root)
    lines = [f".\t{st.st_mode:o}\t{st.st_uid}\t{st.st_gid}\t0\t"]
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for n in sorted(dns + fns):
            p = os.path.join(dp, n)
            st = os.lstat(p)
            rel = os.path.relpath(p, root)
            if stat.S_ISREG(st.st_mode):
                extra = sha(p)
            elif stat.S_ISLNK(st.st_mode):
                extra = os.readlink(p)
            elif stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
                extra = f"dev{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"
            else:
                extra = ""
            lines.append(f"{rel}\t{st.st_mode:o}\t{st.st_uid}\t{st.st_gid}\t{st.st_size if stat.S_ISREG(st.st_mode) else 0}\t{extra}")
    if keep:
        with open(f"{h.W}/manifest-{keep}.txt", "w") as f:
            f.write("\n".join(lines))
    return hashlib.sha256("\n".join(lines).encode()).hexdigest(), len(lines)


def image_of(tree, out, size_gb):
    """Raw ext4 image whose filesystem holds exactly the tree (numeric owners, modes, xattrs)."""
    st = os.stat(tree)  # mke2fs -d gives the image root dir the caller's ids unless told otherwise
    run(["mke2fs", "-q", "-F", "-t", "ext4", "-E", f"root_owner={st.st_uid}:{st.st_gid}", "-d", tree, out, f"{size_gb}G"],
        timeout=1800)


def unpack(img, dest):
    mnt = tempfile.mkdtemp(dir=h.W)
    run(["mount", "-o", "loop,ro", img, mnt])
    try:
        run(["cp", "-a", "--sparse=always", f"{mnt}/.", dest], timeout=1800)
    finally:
        run(["umount", mnt])
        os.rmdir(mnt)
    lf = os.path.join(dest, "lost+found")
    if os.path.isdir(lf) and not os.listdir(lf):
        os.rmdir(lf)  # created by mke2fs, not part of the source tree


def capture(vmid, gen):
    check(cstatus(vmid) == "stopped", "capture needs a stopped CT")
    rec = {"vmid": vmid, "generation": gen, "members": {}, "hashes": {}, "manifests": {}}
    for m, key, gb in (("root", "rootfs", 8), ("data", "mp0", DATA_GB)):
        _, path = vol_path(vmid, key)
        rec["manifests"][m] = manifest(path, f"gen{gen}-{m}")
        img = f"{h.W}/stage-{m}.raw"
        if os.path.exists(img):
            os.remove(img)
        image_of(path, img, gb)
        rec["hashes"][m] = sha(img)
        log(f"capture gen={gen} {m}: start (image of {path}, manifest {rec['manifests'][m]})")
        with open(img, "rb") as f:
            s = h.snap("backup", ROOT, "-", f"disk-{NAMES[vmid]}-{m}", f"gen={gen}", f"{m}.raw", stdin=f)
        os.remove(img)
        rec["members"][m] = s["id"]
        log(f"capture gen={gen} {m}: {s}")
    plat = f"{h.W}/stage/platform"
    shutil.rmtree(f"{h.W}/stage", ignore_errors=True)
    os.makedirs(plat)
    with open(f"{plat}/config.json", "w") as f:
        json.dump(ccfg(vmid), f, sort_keys=True)
    shutil.copy2(f"/etc/pve/firewall/{vmid}.fw", f"{plat}/firewall.fw")
    for f in ("config.json", "firewall.fw"):
        rec["hashes"][f"platform/{f}"] = sha(f"{plat}/{f}")
        log(f"platform bundle {f}: {os.path.getsize(f'{plat}/{f}')} B")
    s = h.snap("backup", ROOT, plat, f"disk-{NAMES[vmid]}-platform", f"gen={gen}")
    rec["members"]["platform"] = s["id"]
    log(f"capture gen={gen} platform: {s}")
    return rec


SKIP = re.compile(r"^(digest|hostname|rootfs|mp\d+|unused\d+|lock|template)$")


def install(vmid, src, fw_text, images, rec, branch):
    """Create a CT from restored images; verify manifests and fence on the host BEFORE boot."""
    check(free(vmid), f"VMID {vmid} is not free")
    params = []
    for k, v in sorted(src.items()):
        if SKIP.match(k):
            continue
        if branch and k == "net0":
            v = re.sub(r",hwaddr=[0-9A-Fa-f:]{17}", "", v)
        params += [f"--{k}", str(v)]
    # An empty CT shell (the restore target), not an OS install: rootfs from the template is replaced below.
    run(["pct", "create", str(vmid), OSTEMPLATE, "--hostname", NAMES[vmid], "--pool", h.POOL,
         "--rootfs", f"{STORE}:8", "--mp0", f"{STORE}:{DATA_GB},mp=/data", *params], timeout=900)
    h.OWNED.append(vmid)
    fw = f"/etc/pve/firewall/{vmid}.fw"
    with open(fw, "x") as f:
        f.write(fw_text)
    for m, key in (("root", "rootfs"), ("data", "mp0")):
        _, path = vol_path(vmid, key)
        for e in os.listdir(path):  # empty the fresh volume, then lay the stored tree in
            p = os.path.join(path, e)
            shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
        unpack(images[m], path)
        os.remove(images[m])
        got = manifest(path, f"{vmid}-{m}")
        if got != tuple(rec["manifests"][m]):
            a = open(f"{h.W}/manifest-gen{rec['generation']}-{m}.txt").read().splitlines()
            b = open(f"{h.W}/manifest-{vmid}-{m}.txt").read().splitlines()
            for x, y in [(x, y) for x, y in zip(a, b) if x != y][:12]:
                log(f"  manifest diff: captured {x!r}\n                 restored {y!r}")
        check(got == tuple(rec["manifests"][m]), f"{m}: restored tree manifest {got} != captured {rec['manifests'][m]}")
    c = ccfg(vmid)
    check("bridge=cast0" in c["net0"] and "firewall=1" in c["net0"], f"net0 not fenced: {c['net0']}")
    check(c.get("unprivileged") == 1, "CT is not unprivileged")
    check(open(fw).read() == fw_text, "firewall file differs")
    ok(f"{vmid}: both volume trees match the captured manifests (paths, modes, shifted uid/gid, sizes, sha256); "
       "fenced NIC, unprivileged, firewall file in place; before boot")
    return c


def destroy(vmid):
    c = ccfg(vmid)
    members = [m.get("vmid") for m in pj(f"/pools/{h.POOL}").get("members", [])]
    check(c.get("hostname") == NAMES[vmid] and vmid in members, f"refusing to destroy {vmid}: {c.get('hostname')}, {members}")
    if cstatus(vmid) != "stopped":
        run(["pct", "stop", str(vmid)])
    run(["pct", "destroy", str(vmid), "--purge", "1", "--destroy-unreferenced-disks", "0"], timeout=600)
    left = [v["volid"] for v in pj(f"/nodes/{h.NODE}/storage/{STORE}/content", "--vmid", str(vmid))]
    check(free(vmid) and not left and not os.path.exists(f"/etc/pve/firewall/{vmid}.fw"),
          f"{vmid} not fully gone: free={free(vmid)} volumes={left}")
    h.OWNED.remove(vmid)
    log(f"destroyed {vmid}: VMID free, no volumes, no firewall file")


def ident(vmid):
    out = cexec(vmid, "cat /etc/machine-id; cat /sys/class/net/eth0/address").split()
    check(len(out) == 2, f"identity {out}")
    return {"machine_id": out[0], "mac": out[1].lower()}


READBACK = f"sha256sum {MARK} | cut -c1-64; sha256sum /data/marker | cut -c1-64; stat -c %u:%g /data/marker /data/owned"


def coordinator(gen):
    h.commit(capture(A, int(gen)))
    log(f"committed generation {gen}")


def main():
    log(f"node {h.NODE}; {run(['pveversion']).strip()}; workspace {h.W}")
    log(f"snap sha256 {sha(f'{h.HERE}/snap')}; harness sha256 {sha(os.path.abspath(__file__))}; helpers sha256 {sha(h.__file__)}")
    log(f"load {h.NODE}: {run(['sh', '-c', 'uptime; head -1 /proc/pressure/cpu']).strip()}")
    for v in (A, B):
        check(free(v), f"VMID {v} is not free; refusing to adopt it")
    h.start_store()
    h.snap("init", ROOT)
    with open(f"{h.W}/catalog.json", "x") as f:
        json.dump([], f)

    log("\n=== P2-1 create (unprivileged CT, fenced NIC on cast0), exec")
    t = time.time()
    run(["pct", "create", str(A), OSTEMPLATE, "--hostname", NAMES[A], "--pool", h.POOL, "--unprivileged", "1",
         "--rootfs", f"{STORE}:8", "--mp0", f"{STORE}:{DATA_GB},mp=/data", "--memory", "512", "--cores", "1",
         "--net0", "name=eth0,bridge=cast0,firewall=1", "--onboot", "0"], timeout=900)  # no IP: nothing to collide with
    h.OWNED.append(A)
    with open(f"/etc/pve/firewall/{A}.fw", "x") as f:
        f.write(FW_TEXT)
    c = ccfg(A)
    check("bridge=cast0" in c["net0"] and "firewall=1" in c["net0"] and c.get("unprivileged") == 1, f"CT not fenced: {c}")
    ok("CT is unprivileged and fenced before first boot (cast0, firewall=1, per-CT firewall file)")
    log(f"created {A} in {time.time() - t:.1f} s: rootfs {c['rootfs']}, mp0 {c['mp0']}")
    boot(A)
    id_a = ident(A)
    check(id_a["mac"] in c["net0"].lower(), f"guest MAC {id_a['mac']} not in {c['net0']}")
    marker = cexec(A, f"set -e; head -c 4194304 /dev/urandom > {MARK}; head -c 8388608 /dev/urandom > /data/marker; "
                      "useradd -u 1234 castellan-owner; touch /data/owned; chown 1234:1234 /data/marker /data/owned; sync; "
                      + READBACK).split()
    check(marker[2:] == ["1234:1234", "1234:1234"], f"marker ownership {marker}")
    log(f"exec: root marker {marker[0][:16]}…, data marker {marker[1][:16]}…, owner {marker[2]}; identity {id_a}")
    stop(A)
    _, dpath = vol_path(A, "mp0")
    st = os.stat(f"{dpath}/marker")
    check(sha(f"{dpath}/marker") == marker[1] and (st.st_uid, st.st_gid) == (101234, 101234),
          f"host view of /data/marker: uid {st.st_uid} gid {st.st_gid}")
    ok("guest data write is on the host volume after stop, owned by the shifted uid/gid 101234")

    log("\n=== P2-2 capture (stopped) + commit machine generation 1")
    t = time.time()
    gen1 = capture(A, 1)
    h.commit(gen1)
    log(f"generation 1 committed in {time.time() - t:.1f} s: {gen1['members']}")

    log("\n=== P2-3 failure case: kill the coordinator mid-upload, reconcile in a new process")
    _, dpath = vol_path(A, "mp0")
    with open("/dev/urandom", "rb") as r, open(f"{dpath}/bulk", "xb") as f:
        for _ in range(1024):
            f.write(r.read(1 << 20))
        f.flush()
        os.fsync(f.fileno())
    os.chown(f"{dpath}/bulk", 100000, 100000)
    before = {m: manifest(vol_path(A, k)[1]) for m, k in (("root", "rootfs"), ("data", "mp0"))}
    coord = h.COORD = subprocess.Popen([sys.executable, "-u", os.path.abspath(__file__), "coordinator", h.W, "2"],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    seen = []
    for line in coord.stdout:
        seen.append(line.rstrip())
        log(f"  coordinator| {line.rstrip()}")
        if "capture gen=2 data: start" in line:
            break
    check(any("capture gen=2 data: start" in s for s in seen), f"coordinator never reached the data member: {seen[-5:]}")
    time.sleep(1.0)
    check(coord.poll() is None, f"coordinator finished before the kill (rc={coord.returncode})")
    up = run(["pgrep", "-g", str(coord.pid), "-f", f"{h.HERE}/snap backup"]).split()
    check(len(up) == 1, f"expected one running snap backup, got {up}")
    os.killpg(coord.pid, signal.SIGKILL)
    coord.wait()
    check(coord.returncode == -signal.SIGKILL and h.reap_coordinator(), "coordinator group not killed and reaped")
    log(f"coordinator pid {coord.pid} and its snap upload (pid {up[0]}) killed mid-upload with SIGKILL")
    check(len(h.load_catalog()) == 1, "generation 2 reached the persisted catalog despite the kill")
    check(before == {m: manifest(vol_path(A, k)[1]) for m, k in (("root", "rootfs"), ("data", "mp0"))}, "volumes changed")
    ok("killed coordinator: no generation 2 in the persisted catalog, both local volumes intact")
    r = subprocess.run([sys.executable, "-u", os.path.abspath(__file__), "reconcile", h.W], capture_output=True, text=True,
                       timeout=600)
    for line in r.stdout.splitlines():
        log(f"  reconciler| {line}")
    check(r.returncode == 0, f"reconciler failed rc={r.returncode}: {r.stderr[-500:]}")
    res = json.loads(r.stdout.strip().splitlines()[-1])
    check(len(res["forgotten"]) == 1, f"expected exactly 1 orphan, got {res['forgotten']}")
    referenced = {sid for g in h.load_catalog() for sid in g["members"].values()}
    check(sorted(s["id"] for s in h.snap("list", ROOT)) == sorted(referenced), "repository != catalog after reconcile")
    ok("restarted coordinator (new process, persisted catalog) forgot the orphan by exact ID; repository equals the catalog")

    log("\n=== P2-4 destroy ALL local state")
    destroy(A)
    ok(f"{A}: CT config, both subvols and firewall file gone; VMID free")

    for tag, vmid, branch in (("wake", A, False), ("branch", B, True)):
        log(f"\n=== P2-{5 if tag == 'wake' else 6} {tag} from S3 alone into {vmid}: verify before boot, then boot + exec")
        t = time.time()
        files = {}
        for m in ("root", "data", "platform"):
            for k, v in h.restore_member(gen1["members"][m], f"{h.W}/restore-{tag}/{m}").items():
                files[f"platform/{k}" if m == "platform" else k.removesuffix(".raw")] = v
        for k, p in files.items():
            check(sha(p) == gen1["hashes"][k], f"{tag}: restored {k} differs from the capture")
        ok(f"{tag}: all 4 members restored from S3 byte-identical (images and platform files)")
        c = install(vmid, json.load(open(files["platform/config.json"])), open(files["platform/firewall.fw"]).read(),
                    {"root": files["root"], "data": files["data"]}, gen1, branch)
        log(f"restore + install of {vmid} took {time.time() - t:.1f} s")
        boot(vmid)
        got = cexec(vmid, READBACK).split()
        check(got == marker, f"{tag}: markers/ownership {got} != {marker}")
        ok(f"{tag}: root and data markers identical inside the guest, /data owned by 1234:1234 in the guest")
        idv = ident(vmid)
        if branch:
            check(idv["mac"] != id_a["mac"], f"branch kept the MAC {idv['mac']}")
            ok(f"branch: new MAC {idv['mac']} (source {id_a['mac']})")
            log(f"OBSERVE branch machine-id {idv['machine_id']} (source {id_a['machine_id']}): reset belongs to first-boot provisioning (P7)")
        else:
            check(idv == id_a, f"wake identity {idv} != {id_a}")
            ok(f"wake: MAC {idv['mac']} and machine-id preserved")
        stop(vmid)
        destroy(vmid)

    log("\n=== P2-7 repository integrity, then clean up the interrupted upload's packs")
    c = h.snap("check", ROOT)
    unref = [f for f in c["findings"] if "not referenced in index" in f]
    log(f"check: no errors; packs left by the killed upload (warnings): {len(unref)}")
    p1 = h.snap("prune", ROOT, "23")
    check(p1["packs_unref_before"] == len(unref), f"prune saw {p1['packs_unref_before']}, check saw {len(unref)}")
    log(f"prune phase 1: {p1}")
    log(f"prune phase 2: {h.snap('prune', ROOT, '0')}")
    check(not h.snap("check", ROOT)["findings"], "findings after prune")
    ok(f"prune removed the {len(unref)} unreferenced pack(s); check is clean")
    log("\n=== DONE all P2 proxmox-lxc assertions passed")


h.capture, h.destroy = capture, destroy  # p2_pve's finish()/reconcile use these names

if __name__ == "__main__":
    if len(sys.argv) > 1:
        h.W = sys.argv[2]
        h.load_senv()
        {"coordinator": lambda: coordinator(sys.argv[3]), "reconcile": h.reconcile}[sys.argv[1]]()
        sys.exit(0)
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
