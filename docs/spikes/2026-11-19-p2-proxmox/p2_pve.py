#!/usr/bin/env python3
"""Castellan spike P2, provider `proxmox-vm`. Runs ON a Proxmox node (akasha) as root.

Concept §9 P2 for proxmox-vm, with a machine of TWO disks (scsi0 root, scsi1 data):
  create (template 7000's disk streamed once from its node, imported as a new VM) -> exec (QEMU guest agent) -> capture (stopped) -> commit generation 1
  -> failure case: kill the coordinator process group mid-upload; no generation 2; a NEW process reconciles
  -> destroy ALL local state (VM config, both volumes, cloud-init volume, firewall file)
  -> wake: restore from S3 alone into the same VMID; SHA-256 of every restored volume checked BEFORE boot
     (on the imported LV itself); MAC, SMBIOS UUID, firewall file preserved -> boot -> exec
  -> branch: new VMID, new MAC and SMBIOS UUID, same fence -> boot -> exec.

Usage: p2_pve.py                       (parent)
       p2_pve.py coordinator <W> <gen> (child: capture + commit)
       p2_pve.py reconcile <W>         (child: forget snapshots the persisted catalog lacks)
Deletes only its mkdtemp workspace and the VMIDs it created (re-validated by name and pool, destroyed with
--destroy-unreferenced-disks 0, absence proven by the free-VMID oracle).
"""
import hashlib, json, os, re, secrets, shutil, signal, subprocess, sys, tempfile, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))  # holds snap and weed
NODE = os.uname().nodename
TEMPLATE, TEMPLATE_NODE, TEMPLATE_HOST = 7000, "thinkcentre-01", "192.168.2.21"
POOL, STORE = "castellan", "local-zfs-vms"
A, B = 7100, 7101
NAMES = {A: "castellan-p2-a", B: "castellan-p2-b"}
ROOT = "/p2/proxmox-vm"
DATA_SIZE = 4 << 30
OWNED, W, COORD, WEED, SENV = [], None, None, None, None


def log(*a):
    print(*a, flush=True)


def ok(m):
    log(f"ASSERT PASS: {m}")


def check(c, m):
    if not c:
        raise SystemExit(f"ASSERT FAIL: {m}")


def run(cmd, timeout=900, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, **kw)
    if r.returncode:
        raise SystemExit(f"FAIL rc={r.returncode}: {' '.join(map(str, cmd))}\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}")
    return r.stdout


def pj(path, *a):
    return json.loads(run(["pvesh", "get", path, *a, "--output-format", "json"]))


def free(vmid):
    return subprocess.run(["pvesh", "get", "/cluster/nextid", "--vmid", str(vmid)], capture_output=True).returncode == 0


def snap(*args, stdin=None):
    out = run([f"{HERE}/snap", *args], env=SENV, stdin=stdin, timeout=3600)
    return json.loads(out.strip().splitlines()[-1])


def sha(path, size=None):
    h, left = hashlib.sha256(), size
    with open(path, "rb") as f:
        while left is None or left > 0:
            b = f.read(8 << 20 if left is None else min(8 << 20, left))
            if not b:
                break
            h.update(b)
            if left is not None:
                left -= len(b)
    check(left in (None, 0), f"short read of {path}")
    return h.hexdigest()


def cfg(vmid):
    return pj(f"/nodes/{NODE}/qemu/{vmid}/config")


def dev(vmid, key):
    volid = cfg(vmid)[key].split(",")[0]
    return run(["pvesm", "path", volid]).strip()


def devsize(path):
    return int(run(["blockdev", "--getsize64", path]))


def gexec(vmid, script, timeout=300):
    r = json.loads(run(["qm", "guest", "exec", str(vmid), "--timeout", str(timeout), "--", "sh", "-c", script],
                       timeout=timeout + 30))
    check(r.get("exited") == 1 and r.get("exitcode") == 0, f"guest exec on {vmid} failed: {r}")
    return r.get("out-data", "")


def boot(vmid):
    run(["qm", "start", str(vmid)])
    t0 = time.time()
    while time.time() - t0 < 300:
        if subprocess.run(["qm", "guest", "cmd", str(vmid), "ping"], capture_output=True, timeout=30).returncode == 0:
            log(f"boot {vmid}: guest agent ready in {time.time() - t0:.1f} s")
            return
        time.sleep(2)
    raise SystemExit(f"ASSERT FAIL: guest agent of {vmid} not ready in 300 s")


def stop(vmid):
    run(["qm", "shutdown", str(vmid), "--timeout", "180"], timeout=240)
    check(pj(f"/nodes/{NODE}/qemu/{vmid}/status/current")["status"] == "stopped", f"{vmid} not stopped")
    log(f"stop {vmid}: stopped")


FIND_DATA = "lsblk -bdpno NAME,SIZE | awk '$2==%d{print $1}'" % DATA_SIZE
MARK = "/root/castellan-marker"
READBACK = (f"set -e; dev=$({FIND_DATA}); test -n \"$dev\"; sha256sum {MARK} | cut -c1-64; "
            "dd if=$dev bs=1M skip=100 count=8 status=none | sha256sum | cut -c1-64")
IDENT = ("cat /sys/class/dmi/id/product_uuid; cat /etc/machine-id; "
         "for i in /sys/class/net/*; do [ -e $i/device ] && cat $i/address; done; true")  # NICs only, not docker0


def ident(vmid):
    out = gexec(vmid, IDENT).split()
    check(len(out) == 3, f"identity output {out}")
    return {"dmi_uuid": out[0].lower(), "machine_id": out[1], "mac": out[2].lower()}


def cfg_mac(c):
    return re.match(r"\w+=([0-9A-Fa-f:]{17})", c["net0"]).group(1).lower()


def load_catalog():
    with open(f"{W}/catalog.json") as f:
        return json.load(f)


def commit(rec):
    with open(f"{W}/catalog.json.tmp", "w") as f:
        json.dump(load_catalog() + [rec], f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f"{W}/catalog.json.tmp", f"{W}/catalog.json")


def capture(vmid, gen):
    """Back up every member of a STOPPED VM: raw volumes via stdin, plus the platform bundle."""
    check(pj(f"/nodes/{NODE}/qemu/{vmid}/status/current")["status"] == "stopped", "capture needs a stopped VM")
    rec = {"vmid": vmid, "generation": gen, "members": {}, "hashes": {}, "sizes": {}}
    for m, key in (("root", "scsi0"), ("data", "scsi1")):
        d = dev(vmid, key)
        rec["sizes"][m] = devsize(d)
        rec["hashes"][m] = sha(d)
        log(f"capture gen={gen} {m}: start")
        with open(d, "rb") as f:
            s = snap("backup", ROOT, "-", f"disk-{NAMES[vmid]}-{m}", f"gen={gen}", f"{m}.raw", stdin=f)
        rec["members"][m] = s["id"]
        log(f"capture gen={gen} {m}: {s}")
    plat = f"{W}/stage/platform"
    shutil.rmtree(f"{W}/stage", ignore_errors=True)
    os.makedirs(plat)
    with open(f"{plat}/config.json", "w") as f:
        json.dump(cfg(vmid), f, sort_keys=True)
    shutil.copy2(f"/etc/pve/firewall/{vmid}.fw", f"{plat}/firewall.fw")
    for f in ("config.json", "firewall.fw"):
        rec["hashes"][f"platform/{f}"] = sha(f"{plat}/{f}")
        log(f"platform bundle {f}: {os.path.getsize(f'{plat}/{f}')} B")
    s = snap("backup", ROOT, plat, f"disk-{NAMES[vmid]}-platform", f"gen={gen}")
    rec["members"]["platform"] = s["id"]
    log(f"capture gen={gen} platform: {s}")
    return rec


def restore_member(sid, outdir):
    snap("restore", ROOT, sid, outdir)
    files = {}
    for dp, _, fs in os.walk(outdir):
        for f in fs:
            files[f] = os.path.join(dp, f)
    return files


def restore_generation(rec, tag):
    base = f"{W}/restore-{tag}"
    files = {}
    for m in ("root", "data", "platform"):
        for k, v in restore_member(rec["members"][m], f"{base}/{m}").items():
            files[f"platform/{k}" if m == "platform" else k.removesuffix(".raw")] = v
    check(sorted(files) == ["data", "platform/config.json", "platform/firewall.fw", "root"], f"restored files {sorted(files)}")
    for k, p in files.items():
        check(sha(p) == rec["hashes"][k], f"{tag}: restored {k} differs from the capture")
    ok(f"{tag}: all 4 members restored from S3 byte-identical (files)")
    return files


SKIP = re.compile(r"^(digest|meta|name|scsi\d|ide\d|unused\d+|boot|template|lock)$")


def install(vmid, src, fw_text, disks, hashes, sizes, branch):
    """Create a VM from a config + firewall text + raw disk files; verify volumes and fence on the host BEFORE boot.
    disks: {"root": path, "data": path or None (None = allocate an empty data disk)}."""
    check(free(vmid), f"VMID {vmid} is not free")
    params = []
    for k, v in sorted(src.items()):
        if SKIP.match(k) or (branch and k in ("smbios1", "vmgenid")):
            continue
        if branch and k == "net0":
            v = re.sub(r"^(\w+)=[0-9A-Fa-f:]{17}", r"\1", v)
        params += [f"--{k}", str(v)]
    if "cloudinit" in src.get("ide2", ""):
        params += ["--ide2", f"{STORE}:cloudinit,media=cdrom"]
    run(["qm", "create", str(vmid), "--name", NAMES[vmid], "--pool", POOL, *params])
    OWNED.append(vmid)
    fw = f"/etc/pve/firewall/{vmid}.fw"
    with open(fw, "x") as f:
        f.write(fw_text)
    for m, key in (("root", "scsi0"), ("data", "scsi1")):
        if disks[m] is None:
            run(["qm", "set", str(vmid), f"--{key}", f"{STORE}:{DATA_SIZE >> 30},discard=on"])
            continue
        before = set(k for k in cfg(vmid) if k.startswith("unused"))
        run(["qm", "disk", "import", str(vmid), disks[m], STORE, "--format", "raw"], timeout=1800)
        new = [k for k in cfg(vmid) if k.startswith("unused") and k not in before]
        check(len(new) == 1, f"import of {m} added {new}")
        volid = cfg(vmid)[new[0]]
        # Attaching the volume removes its unusedN entry; `--delete unusedN` would FREE the volume itself.
        run(["qm", "set", str(vmid), f"--{key}", f"{volid},discard=on"])
        check(new[0] not in cfg(vmid), f"{new[0]} still listed after attaching {volid}")
        d = dev(vmid, key)
        check(devsize(d) == sizes[m], f"{m} volume size {devsize(d)} != {sizes[m]}")
        check(sha(d) == hashes[m], f"{m}: imported volume differs from its source")
        os.remove(disks[m])
    run(["qm", "set", str(vmid), "--boot", "order=scsi0"])
    c = cfg(vmid)
    check("firewall=1" in c["net0"] and "bridge=cast0" in c["net0"], f"net0 not fenced: {c['net0']}")
    check(open(fw).read() == fw_text, "firewall file differs from its source")
    ok(f"{vmid}: imported volumes hash equal to their source, fenced NIC and firewall file in place, before boot")
    return c


def destroy(vmid):
    """Destroy a VM this run created, after re-validating ownership; prove absence with the free-VMID oracle."""
    c = cfg(vmid)
    members = [m.get("vmid") for m in pj(f"/pools/{POOL}").get("members", [])]
    check(c.get("name") == NAMES[vmid] and vmid in members, f"refusing to destroy {vmid}: name {c.get('name')}, pool {members}")
    if pj(f"/nodes/{NODE}/qemu/{vmid}/status/current")["status"] != "stopped":
        run(["qm", "stop", str(vmid)])
    run(["qm", "destroy", str(vmid), "--purge", "1", "--destroy-unreferenced-disks", "0"], timeout=600)
    left = [v["volid"] for v in pj(f"/nodes/{NODE}/storage/{STORE}/content", "--vmid", str(vmid))]
    check(free(vmid) and not left and not os.path.exists(f"/etc/pve/firewall/{vmid}.fw"),
          f"{vmid} not fully gone: free={free(vmid)} volumes={left}")
    OWNED.remove(vmid)
    log(f"destroyed {vmid}: VMID free, no volumes, no firewall file")


def coordinator(gen):
    commit(capture(A, int(gen)))
    log(f"committed generation {gen}")


def reconcile():
    referenced = {sid for g in load_catalog() for sid in g["members"].values()}
    orphans = [s["id"] for s in snap("list", ROOT) if s["id"] not in referenced]
    if orphans:
        snap("forget", ROOT, *orphans)
    print(json.dumps({"forgotten": orphans}), flush=True)


def start_store():
    """Loopback SeaweedFS in the workspace with throwaway credentials (never printed)."""
    global WEED, SENV
    creds = {"key": secrets.token_hex(12), "secret": secrets.token_hex(24), "password": secrets.token_hex(24)}
    fd = os.open(f"{W}/creds.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, json.dumps(creds).encode())
    os.close(fd)
    s3 = {"identities": [{"name": "spike", "credentials": [{"accessKey": creds["key"], "secretKey": creds["secret"]}],
                          "actions": ["Admin", "Read", "List", "Tagging", "Write"]}]}
    fd = os.open(f"{W}/s3.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, json.dumps(s3).encode())
    os.close(fd)
    os.makedirs(f"{W}/sw")
    WEED = subprocess.Popen([f"{HERE}/weed", "server", f"-dir={W}/sw", "-ip=127.0.0.1", "-master.port=19333",
                             "-master.volumeSizeLimitMB=1024", "-volume.port=18080", "-volume.max=40", "-filer.port=18888",
                             "-s3", "-s3.port=18333", f"-s3.config={W}/s3.json", "-metricsPort=19324"],
                            stdout=open(f"{W}/weed.log", "w"), stderr=subprocess.STDOUT, start_new_session=True)
    for _ in range(60):
        try:
            urllib.request.urlopen("http://127.0.0.1:18333/", timeout=1)
            break
        except Exception as e:
            if getattr(e, "code", None):
                break
            time.sleep(1)
    time.sleep(4)
    r = subprocess.run([f"{HERE}/weed", "shell", "-master=127.0.0.1:19333"], input=b"s3.bucket.create -name castellan\n",
                       capture_output=True)
    check(b"created bucket castellan" in r.stdout, "bucket create failed")
    load_senv()


def load_senv():
    global SENV
    c = json.load(open(f"{W}/creds.json"))
    SENV = dict(os.environ, P2_ENDPOINT="http://127.0.0.1:18333", P2_BUCKET="castellan", P2_S3_KEY=c["key"],
                P2_S3_SECRET=c["secret"], P2_PASSWORD=c["password"], RUST_LOG="warn")


def main():
    log(f"node {NODE}; {run(['pveversion']).strip()}; workspace {W}")
    log(f"snap sha256 {sha(f'{HERE}/snap')}; weed sha256 {sha(f'{HERE}/weed')}; harness sha256 {sha(os.path.abspath(__file__))}")
    log(f"load {NODE}: {run(['sh', '-c', 'uptime; head -1 /proc/pressure/cpu']).strip()}")
    log(f"load {TEMPLATE_NODE}: {run(['ssh', '-o', 'BatchMode=yes', 'root@' + TEMPLATE_HOST, 'uptime; head -1 /proc/pressure/cpu']).strip()}")
    for v in (A, B):
        check(free(v), f"VMID {v} is not free; refusing to adopt it")
    start_store()
    snap("init", ROOT)
    with open(f"{W}/catalog.json", "x") as f:
        json.dump([], f)

    log("\n=== P2-1 create from the template, exec")
    t = time.time()
    tc = pj(f"/nodes/{TEMPLATE_NODE}/qemu/{TEMPLATE}/config")
    check(tc.get("template") == 1, "7000 is not a template")
    tdev = run(["ssh", "-o", "BatchMode=yes", f"root@{TEMPLATE_HOST}", "pvesm", "path", tc["scsi0"].split(",")[0]]).strip()
    troot = f"{W}/template-root.raw"
    h, size = hashlib.sha256(), 0
    p = subprocess.Popen(["ssh", "-o", "BatchMode=yes", f"root@{TEMPLATE_HOST}", "dd", f"if={tdev}", "bs=4M", "status=none"],
                         stdout=subprocess.PIPE)
    with open(troot, "xb") as f:
        while True:
            b = p.stdout.read(1 << 20)
            if not b:
                break
            h.update(b)
            if b.count(0) == len(b):
                f.seek(len(b), 1)
            else:
                f.write(b)
            size += len(b)
        f.truncate(size)
    check(p.wait() == 0 and size == 8 << 30, f"template stream rc={p.returncode} size={size}")
    log(f"template {TEMPLATE} disk streamed once from {TEMPLATE_NODE}: {size} B, sha256 {h.hexdigest()}, {time.time() - t:.1f} s")
    install(A, tc, open(f"/etc/pve/firewall/{TEMPLATE}.fw").read(), {"root": troot, "data": None},
            {"root": h.hexdigest()}, {"root": size}, branch=True)
    log(f"created {A} on {NODE} in {time.time() - t:.1f} s: scsi0 {cfg(A)['scsi0']}, scsi1 {cfg(A)['scsi1']}")
    c = cfg(A)
    boot(A)
    id_a = ident(A)
    check(id_a["mac"] == cfg_mac(c), f"guest MAC {id_a['mac']} != config {cfg_mac(c)}")
    marker = gexec(A, f"set -e; head -c 4194304 /dev/urandom > {MARK}; dev=$({FIND_DATA}); test -n \"$dev\"; "
                      "head -c 8388608 /dev/urandom | dd of=$dev bs=1M seek=100 conv=fsync status=none; sync; "
                      f"sha256sum {MARK} | cut -c1-64; dd if=$dev bs=1M skip=100 count=8 status=none | sha256sum | cut -c1-64; "
                      "echo $dev").split()
    check(len(marker) == 3, f"marker output {marker}")
    log(f"exec: root marker {marker[0][:16]}…, data marker {marker[1][:16]}… on {marker[2]}; identity {id_a}")
    stop(A)
    with open(dev(A, "scsi1"), "rb") as f:
        f.seek(100 << 20)
        check(hashlib.sha256(f.read(8 << 20)).hexdigest() == marker[1], "guest data write not on the host volume")
    ok("guest data-disk write is on the host volume after stop")

    log("\n=== P2-2 capture (stopped) + commit machine generation 1")
    t = time.time()
    gen1 = capture(A, 1)
    commit(gen1)
    log(f"generation 1 committed in {time.time() - t:.1f} s: {gen1['members']}")

    log("\n=== P2-3 failure case: kill the coordinator mid-upload, reconcile in a new process")
    with open("/dev/urandom", "rb") as r, open(dev(A, "scsi1"), "r+b") as f:
        f.seek(1 << 30)
        for _ in range(2048):
            f.write(r.read(1 << 20))
        f.flush()
        os.fsync(f.fileno())
    before = {m: sha(dev(A, k)) for m, k in (("root", "scsi0"), ("data", "scsi1"))}
    global COORD
    coord = COORD = subprocess.Popen([sys.executable, "-u", os.path.abspath(__file__), "coordinator", W, "2"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    seen = []
    for line in coord.stdout:
        seen.append(line.rstrip())
        log(f"  coordinator| {line.rstrip()}")
        if "capture gen=2 data: start" in line:
            break
    check(any("capture gen=2 data: start" in s for s in seen), f"coordinator never reached the data member: {seen[-5:]}")
    time.sleep(2.0)
    check(coord.poll() is None, f"coordinator finished before the kill (rc={coord.returncode})")
    up = run(["pgrep", "-g", str(coord.pid), "-f", f"{HERE}/snap backup"]).split()
    check(len(up) == 1, f"expected one running snap backup in the coordinator group, got {up}")
    os.killpg(coord.pid, signal.SIGKILL)
    coord.wait()
    check(coord.returncode == -signal.SIGKILL, f"coordinator not killed (rc={coord.returncode})")
    check(reap_coordinator(), "processes of the killed coordinator group survive")
    log(f"coordinator pid {coord.pid} and its snap upload (pid {up[0]}) killed mid-upload with SIGKILL")
    check(len(load_catalog()) == 1, "generation 2 reached the persisted catalog despite the kill")
    check(before == {m: sha(dev(A, k)) for m, k in (("root", "scsi0"), ("data", "scsi1"))}, "local volumes changed")
    ok("killed coordinator: no generation 2 in the persisted catalog, both local volumes intact")
    r = subprocess.run([sys.executable, "-u", os.path.abspath(__file__), "reconcile", W], capture_output=True, text=True,
                       timeout=600)
    for line in r.stdout.splitlines():
        log(f"  reconciler| {line}")
    check(r.returncode == 0, f"reconciler failed rc={r.returncode}: {r.stdout[-500:]} {r.stderr[-500:]}")
    res = json.loads(r.stdout.strip().splitlines()[-1])
    check(len(res["forgotten"]) == 1, f"expected exactly 1 orphan (the completed root member), got {res['forgotten']}")
    referenced = {sid for g in load_catalog() for sid in g["members"].values()}
    check(sorted(s["id"] for s in snap("list", ROOT)) == sorted(referenced), "repository != catalog after reconcile")
    ok("restarted coordinator (new process, persisted catalog) forgot the orphan by exact ID; repository equals the catalog")

    log("\n=== P2-4 destroy ALL local state")
    destroy(A)
    ok(f"{A}: config, both volumes, cloud-init volume and firewall file gone; VMID free")

    log("\n=== P2-5 wake from S3 alone into the same VMID: verify before boot, then boot + exec")
    t = time.time()
    files = restore_generation(gen1, "wake")
    c = install(A, json.load(open(files["platform/config.json"])), open(files["platform/firewall.fw"]).read(),
                {"root": files["root"], "data": files["data"]}, gen1["hashes"], gen1["sizes"], branch=False)
    log(f"restore + import of {A} took {time.time() - t:.1f} s")
    check(cfg_mac(c) == id_a["mac"], "wake config changed the MAC")
    boot(A)
    check(gexec(A, READBACK).split() == marker[:2], "markers after wake differ")
    ok("wake: root-fs marker and data-disk marker identical inside the guest")
    id_w = ident(A)
    check(id_w == id_a, f"wake identity {id_w} != {id_a}")
    ok(f"wake: MAC {id_w['mac']}, SMBIOS/DMI UUID and machine-id preserved")
    stop(A)
    destroy(A)

    log("\n=== P2-6 branch from the same generation: new VMID, new MAC and SMBIOS UUID, same fence")
    files = restore_generation(gen1, "branch")
    c = install(B, json.load(open(files["platform/config.json"])), open(files["platform/firewall.fw"]).read(),
                {"root": files["root"], "data": files["data"]}, gen1["hashes"], gen1["sizes"], branch=True)
    boot(B)
    id_b = ident(B)
    check(id_b["mac"] == cfg_mac(c) and id_b["mac"] != id_a["mac"], f"branch MAC {id_b['mac']} (source {id_a['mac']})")
    check(id_b["dmi_uuid"] != id_a["dmi_uuid"], "branch kept the SMBIOS UUID")
    ok(f"branch: new MAC {id_b['mac']} and DMI UUID {id_b['dmi_uuid']} (source {id_a['mac']}, {id_a['dmi_uuid']})")
    check(gexec(B, READBACK).split() == marker[:2], "branch markers differ")
    ok("branch: both markers identical inside the guest")
    log(f"OBSERVE branch machine-id {id_b['machine_id']} (source {id_a['machine_id']}): in-disk identity is reset by first-boot provisioning (P7), not by P2")
    stop(B)
    destroy(B)

    log("\n=== P2-7 repository integrity, then clean up the interrupted upload's packs")
    c = snap("check", ROOT)
    unref = [f for f in c["findings"] if "not referenced in index" in f]
    log(f"check: no errors; packs left by the killed upload (warnings): {len(unref)}")
    p1 = snap("prune", ROOT, "23")
    check(p1["packs_unref_before"] == len(unref), f"prune saw {p1['packs_unref_before']}, check saw {len(unref)}")
    log(f"prune phase 1: {p1}")
    log(f"prune phase 2: {snap('prune', ROOT, '0')}")
    c = snap("check", ROOT)
    check(not c["findings"], f"findings after prune: {c['findings']}")
    ok(f"prune removed the {len(unref)} unreferenced pack(s); check is clean")
    log("\n=== DONE all P2 proxmox-vm assertions passed")


def reap_coordinator():
    if COORD is None:
        return True
    try:
        os.killpg(COORD.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    COORD.wait()
    for _ in range(50):
        if subprocess.run(["pgrep", "-g", str(COORD.pid)], capture_output=True).returncode == 1:
            return True
        time.sleep(0.1)
    return False


def finish(rc):
    if not reap_coordinator():
        log("cleanup: coordinator group still alive; leaving VMs and workspace in place")
        sys.exit(rc or 1)
    for v in list(OWNED):
        try:
            destroy(v)
        except SystemExit as e:
            log(f"cleanup: {v} UNRESOLVED, left in place: {e}")
            rc = rc or 1
    if WEED:
        os.killpg(WEED.pid, signal.SIGTERM)
        WEED.wait(60)
    if W and not OWNED:
        shutil.rmtree(W)
        log(f"cleanup: removed workspace {W}")
    sys.exit(rc)


if __name__ == "__main__":
    if len(sys.argv) > 1:  # child roles share the parent's workspace and never clean it
        W = sys.argv[2]
        load_senv()
        {"coordinator": lambda: coordinator(sys.argv[3]), "reconcile": reconcile}[sys.argv[1]]()
        sys.exit(0)
    rc = 1
    try:
        os.makedirs(f"{HERE}/runs", exist_ok=True)
        W = tempfile.mkdtemp(prefix="run-", dir=f"{HERE}/runs")
        main()
        rc = 0
    except SystemExit as e:
        log(str(e))
    finally:
        finish(rc)
