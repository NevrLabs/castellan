#!/usr/bin/env python3
"""Castellan spike P2, provider `tart` (Linux and macOS guests), on the MacBook.

Usage: p2_tart.py linux|macos
       p2_tart.py <os> coordinator <workdir> <gen>   capture one generation, commit it to <workdir>/catalog.json
       p2_tart.py <os> reconcile <workdir>           fresh process: forget snapshots the persisted catalog lacks

Every run works in a fresh exclusive directory ~/castellan-p2/run-*/ and removes only that directory.
The catalog stand-in is a JSON file in it (outside the VM and the node's disks), so a coordinator restart
is a real new process reading persisted state.

Concept §9 P2 for one provider, with a machine of TWO disks (root disk + data disk):
  create -> exec -> capture (stopped) -> commit one machine generation (all members + platform bundle)
  -> destroy ALL local state (VM dir incl. NVRAM/config, data disk) -> restore the generation from S3 alone
  -> SHA-256 of every restored member equals the captured one BEFORE boot -> boot -> exec (markers, MAC).
  Wake preserves the MAC; branch gets a new MAC.
  Failure case: kill the upload of one member; no generation is published, both local disks stay intact,
  reconciliation forgets the orphan snapshot by exact ID.

Every check raises on failure; the run log ends with exit=<rc> (written by the caller).
Fence: every boot uses Softnet deny-all (block 0.0.0.0/0, allow only host->guest tcp/22); `tart exec`
talks to the guest agent over the VM control socket, not the network.
"""
import hashlib, json, os, re, shutil, signal, subprocess, sys, tempfile, time

HOME = os.path.expanduser("~")
P = f"{HOME}/castellan-p2"
TART = "/opt/homebrew/bin/tart"
OS = sys.argv[1] if len(sys.argv) > 1 else "linux"
IMAGES = {
    "linux": "ghcr.io/cirruslabs/debian@sha256:e3dae8c6c653070318b620502abe84df9a90372a2bbd6026e0138b23045c411d",
    "macos": "ghcr.io/cirruslabs/macos-sequoia-base@sha256:8386ef670c04b38e57bd0e97fe2cde6bc0598e1bcfba0212ecba1814e659a6b1",
}
IMAGE = IMAGES[OS]
VMS = f"{HOME}/.tart/vms"
ROOT = f"/p2/tart-{OS}"
DATA_DEV = 1 << 30  # 1 GiB data disk
# Guest commands per OS. {dev} is the data disk device. All run as root through `sudo sh -c`.
G = {
    "linux": {
        "find_dev": "lsblk -bdpno NAME,SIZE | awk '$2==%d{print $1}'" % DATA_DEV,
        "macs": "for i in /sys/class/net/*; do n=${i##*/}; [ $n = lo ] || cat $i/address; done",
        "marker": "/root/castellan-marker",
        "sha": "sha256sum",
        "dd_bs": "1M",
        "ident": "cat /sys/class/dmi/id/product_uuid 2>/dev/null || echo no-dmi-uuid",
    },
    "macos": {
        "find_dev": "for d in $(ls /dev/disk* | grep -E '^/dev/disk[0-9]+$'); do "
                    "diskutil info $d | grep -qF '(%d Bytes)' && echo /dev/r${d#/dev/}; done; true" % DATA_DEV,
        # Tart gives the VM one virtio NIC (en0); other "Ethernet Address" rows are macOS-internal ports.
        "macs": "ifconfig en0 | awk '/ether /{print $2}'",
        "marker": "/var/root/castellan-marker",
        "sha": "shasum -a 256",
        "dd_bs": "1m",
        "ident": "ioreg -rd1 -c IOPlatformExpertDevice | awk -F'\"' '/IOPlatformSerialNumber|IOPlatformUUID/{print $4}'",
    },
}[OS]
TENV = dict(os.environ, PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin", TART_NO_AUTO_PRUNE="1")
OWNED = []  # tart VM names this run created (appended only after a successful clone/install); only these are deleted
W = None  # this run's exclusive workspace; the only directory the harness deletes
COORD = None  # coordinator child (own process group); finish() reaps it before deleting anything


def log(*a):
    print(*a, flush=True)


def ok(msg):
    log(f"ASSERT PASS: {msg}")


def check(cond, msg):
    if not cond:
        raise SystemExit(f"ASSERT FAIL: {msg}")


def run(cmd, timeout=900, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env or TENV)
    if r.returncode != 0:
        raise SystemExit(f"FAIL rc={r.returncode}: {' '.join(cmd)}\n{r.stdout[-2000:]}\n{r.stderr[-2000:]}")
    return r.stdout


def senv():
    s3 = json.load(open(f"{HOME}/castellan-storage-spike/s3.json"))["identities"][0]["credentials"][0]
    pw = re.search(r'^password\s*=\s*"([^"]*)"', open(f"{HOME}/castellan-storage-spike/rustic-t1.toml").read(), re.M).group(1)
    return dict(os.environ, P2_ENDPOINT="http://127.0.0.1:18333", P2_BUCKET="castellan", P2_S3_KEY=s3["accessKey"],
                P2_S3_SECRET=s3["secretKey"], P2_PASSWORD=pw, RUST_LOG="warn")


def new_disk(path, size):
    """Create a sparse disk file; refuse to touch an existing path."""
    with open(path, "xb") as f:
        f.truncate(size)


def load_catalog():
    with open(f"{W}/catalog.json") as f:
        return json.load(f)


def commit(rec):
    """Publish a machine generation: atomic rewrite of the persisted catalog."""
    cat = load_catalog() + [rec]
    with open(f"{W}/catalog.json.tmp", "w") as f:
        json.dump(cat, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f"{W}/catalog.json.tmp", f"{W}/catalog.json")


def snap(*args):
    out = run([f"{P}/snap/target/release/snap", *args], env=SENV)
    return json.loads(out.strip().splitlines()[-1])


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(8 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def alloc_kib(path):
    return os.stat(path).st_blocks * 512 // 1024


def tart(*a, timeout=300):
    return run([TART, *a], timeout=timeout)


def vm_dir(name):
    return f"{VMS}/{name}"


def boot(name, data_disk):
    """Start the VM fenced (Softnet deny-all) with the data disk attached; wait for the guest agent."""
    logf = open(f"{W}/tart-run-{name}.log", "a")
    proc = subprocess.Popen(
        [TART, "run", "--no-graphics", "--no-audio", "--no-clipboard",
         "--net-softnet-block", "0.0.0.0/0", "--net-softnet-allow", "in proto tcp @host port 22",
         f"--disk={data_disk}", name],
        stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT, env=TENV)
    t0 = time.time()
    while time.time() - t0 < 300:
        check(proc.poll() is None, f"tart run {name} exited early rc={proc.returncode} (see run-{name}.log)")
        try:
            r = subprocess.run([TART, "exec", name, "true"], capture_output=True, env=TENV, timeout=20)
        except subprocess.TimeoutExpired:
            continue  # guest agent not answering yet (seen on macOS boot)
        if r.returncode == 0:
            log(f"boot {name}: guest agent ready in {time.time() - t0:.1f} s")
            return proc
        time.sleep(2)
    raise SystemExit(f"ASSERT FAIL: guest agent of {name} not ready in 300 s")


def gexec(name, script, timeout=120):
    return run([TART, "exec", name, "sudo", "sh", "-c", "PATH=/usr/bin:/bin:/usr/sbin:/sbin; " + script], timeout=timeout)


def stop(name, proc):
    tart("stop", name, timeout=120)
    proc.wait(60)
    check(proc.returncode is not None, f"{name} still running after stop")
    log(f"stop {name}: tart run exited rc={proc.returncode}")


def guest_mac(name):
    macs = gexec(name, G["macs"]).split()
    check(len(macs) == 1, f"expected one NIC in {name}, got {macs}")
    return macs[0].lower()


def capture(name, data_disk, gen):
    """Back up every member of a STOPPED machine and return the generation record (not yet committed)."""
    d = vm_dir(name)
    members = {"root": f"{d}/disk.img", "data": data_disk}
    plat = f"{W}/stage/platform"
    shutil.rmtree(plat, ignore_errors=True)
    os.makedirs(plat)
    for f in ("config.json", "nvram.bin"):
        shutil.copy2(f"{d}/{f}", f"{plat}/{f}")
    rec = {"machine": name, "generation": gen, "members": {}, "hashes": {}}
    for m, path in members.items():
        rec["hashes"][m] = sha(path)
        log(f"capture gen={gen} {m}: start")
        s = snap("backup", ROOT, path, f"disk-{name}-{m}", f"gen={gen}")
        rec["members"][m] = s["id"]
        log(f"capture gen={gen} {m}: {s}")
    for f in ("config.json", "nvram.bin"):
        rec["hashes"][f"platform/{f}"] = sha(f"{plat}/{f}")
        log(f"platform bundle {f}: {os.path.getsize(f'{plat}/{f}')} B")
    s = snap("backup", ROOT, plat, f"disk-{name}-platform", f"gen={gen}")
    rec["members"]["platform"] = s["id"]
    log(f"capture gen={gen} platform: {s}")
    return rec


def restore_member(sid, outdir):
    """Restore one member snapshot into a fresh dir; return {relative name: path} of the regular files."""
    shutil.rmtree(outdir, ignore_errors=True)
    snap("restore", ROOT, sid, outdir)
    files = {}
    for dp, _, fs in os.walk(outdir):
        for f in fs:
            files[os.path.relpath(os.path.join(dp, f), outdir)] = os.path.join(dp, f)
    return files


def restore_generation(rec, tag):
    """Restore every member of a generation from S3 alone; verify hashes BEFORE anything boots."""
    base = f"{W}/restore-{tag}"
    root = restore_member(rec["members"]["root"], f"{base}/root")
    data = restore_member(rec["members"]["data"], f"{base}/data")
    plat = restore_member(rec["members"]["platform"], f"{base}/platform")
    check(len(root) == 1 and len(data) == 1, f"member file counts {root} {data}")
    rp, dp = next(iter(root.values())), next(iter(data.values()))
    cfg = [v for k, v in plat.items() if k.endswith("config.json")]
    nv = [v for k, v in plat.items() if k.endswith("nvram.bin")]
    check(len(cfg) == 1 and len(nv) == 1, f"platform bundle files {sorted(plat)}")
    got = {"root": sha(rp), "data": sha(dp), "platform/config.json": sha(cfg[0]), "platform/nvram.bin": sha(nv[0])}
    for k, v in got.items():
        check(v == rec["hashes"][k], f"{tag}: {k} hash {v} != captured {rec['hashes'][k]}")
    ok(f"{tag}: all 4 members restored from S3 byte-identical before boot (root alloc {alloc_kib(rp)} KiB of {os.path.getsize(rp) // 1024} KiB)")
    return rp, dp, cfg[0], nv[0]


def install_vm(name, rp, cfg, nv):
    d = vm_dir(name)
    check(not os.path.exists(d), f"{d} exists")
    os.makedirs(d)
    OWNED.append(name)
    shutil.move(rp, f"{d}/disk.img")
    shutil.copy2(cfg, f"{d}/config.json")
    shutil.copy2(nv, f"{d}/nvram.bin")


def main():
    log(f"tart {tart('--version').strip()}; image {IMAGE}; workspace {W}")
    for n in ("castellan-p2-a", "castellan-p2-b"):
        check(not os.path.exists(vm_dir(n)), f"{n} already exists; refusing to adopt it")
    snap("init", ROOT)
    with open(f"{W}/catalog.json", "x") as f:  # stand-in for the control-plane catalog (Postgres)
        json.dump([], f)

    log("\n=== P2-1 create, exec")
    tart("clone", IMAGE, "castellan-p2-a", timeout=600)  # raises on failure, so OWNED never names a VM we did not make
    OWNED.append("castellan-p2-a")
    tart("set", "castellan-p2-a", "--cpu", "2", "--memory", "2048" if OS == "linux" else "4096")
    data = f"{W}/node/castellan-p2-a-data.raw"
    os.makedirs(os.path.dirname(data))
    new_disk(data, 1 << 30)  # 1 GiB sparse data disk
    proc = boot("castellan-p2-a", data)
    mac_a = guest_mac("castellan-p2-a")
    cfg_mac = json.load(open(f"{vm_dir('castellan-p2-a')}/config.json"))["macAddress"].lower()
    check(mac_a == cfg_mac, f"guest MAC {mac_a} != config {cfg_mac}")
    m, sh, bs = G["marker"], G["sha"], G["dd_bs"]
    marker = gexec("castellan-p2-a",
                   f"set -e; head -c 4194304 /dev/urandom > {m}; dev=$({G['find_dev']}); test -n \"$dev\"; "
                   f"head -c 8388608 /dev/urandom | dd of=$dev bs={bs} seek=100 2>/dev/null; sync; "
                   f"{sh} {m} | cut -c1-64; dd if=$dev bs={bs} skip=100 count=8 2>/dev/null | {sh} | cut -c1-64; echo $dev").split()
    check(len(marker) == 3, f"marker setup output {marker}")
    ident_a = gexec("castellan-p2-a", G["ident"]).split()
    ecid = lambda n: json.load(open(f"{vm_dir(n)}/config.json")).get("ecid")  # noqa: E731
    log(f"identity: guest {ident_a}, config ecid {'present' if ecid('castellan-p2-a') else 'absent'}")
    # Re-discover the data disk on every boot: macOS /dev/diskN numbering is not stable across boots.
    readback = (f"set -e; dev=$({G['find_dev']}); test -n \"$dev\"; {sh} {m} | cut -c1-64; "
                f"dd if=$dev bs={bs} skip=100 count=8 2>/dev/null | {sh} | cut -c1-64")
    log(f"exec: root marker {marker[0][:16]}…, data marker {marker[1][:16]}… on {marker[2]}, MAC {mac_a}")
    stop("castellan-p2-a", proc)
    with open(data, "rb") as f:
        f.seek(100 << 20)
        host = hashlib.sha256(f.read(8 << 20)).hexdigest()
    check(host == marker[1], f"guest data-disk write not in the host file after stop ({host} != {marker[1]})")
    ok("guest data-disk write is in the host file after stop")

    log("\n=== P2-2 capture (stopped) + commit machine generation 1")
    gen1_ecid = ecid("castellan-p2-a")
    t = time.time()
    gen1 = capture("castellan-p2-a", data, 1)
    commit(gen1)
    log(f"generation 1 committed in {time.time() - t:.1f} s: {gen1['members']}")

    log("\n=== P2-3 failure case: kill one member's upload")
    # New incompressible data on the (stopped) machine's data disk so its upload takes long enough to be
    # interrupted; the root disk is unchanged and completes at once through rustic's parent match.
    with open("/dev/urandom", "rb") as r, open(data, "r+b") as f:
        f.seek(300 << 20)
        for _ in range(512):
            f.write(r.read(1 << 20))
        f.flush()
        os.fsync(f.fileno())
    before = {"root": sha(f"{vm_dir('castellan-p2-a')}/disk.img"), "data": sha(data)}
    # The coordinator is its own process (own process group). Kill the whole group while the data member uploads.
    global COORD
    coord = COORD = subprocess.Popen([sys.executable, "-u", os.path.abspath(__file__), OS, "coordinator", W, "2"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    seen = []
    for line in coord.stdout:
        seen.append(line.rstrip())
        log(f"  coordinator| {line.rstrip()}")
        if "capture gen=2 data: start" in line:
            break
    check(any("capture gen=2 data: start" in s for s in seen), f"coordinator never reached the data member: {seen[-5:]}")
    time.sleep(1.0)
    check(coord.poll() is None, f"coordinator finished before the kill (rc={coord.returncode}); nothing was interrupted")
    snaps = subprocess.run(["pgrep", "-g", str(coord.pid), "-f", "snap/target/release/snap backup"],
                           capture_output=True, text=True).stdout.split()
    check(len(snaps) == 1, f"expected one running snap backup in the coordinator's group, got {snaps}")
    os.killpg(coord.pid, signal.SIGKILL)
    coord.wait()
    check(coord.returncode == -signal.SIGKILL, f"coordinator not killed (rc={coord.returncode})")
    for _ in range(50):
        if subprocess.run(["pgrep", "-g", str(coord.pid)], capture_output=True).returncode == 1:
            break
        time.sleep(0.1)
    check(subprocess.run(["pgrep", "-g", str(coord.pid)], capture_output=True).returncode == 1,
          "processes of the killed coordinator group survive")
    log(f"coordinator pid {coord.pid} and its snap upload (pid {snaps[0]}) killed mid-upload with SIGKILL")
    check(len(load_catalog()) == 1, "generation 2 reached the persisted catalog despite the kill")
    after = {"root": sha(f"{vm_dir('castellan-p2-a')}/disk.img"), "data": sha(data)}
    check(before == after, "local disks changed after a failed capture")
    ok("killed coordinator: no generation 2 in the persisted catalog, both local disks intact")
    r = subprocess.run([sys.executable, "-u", os.path.abspath(__file__), OS, "reconcile", W],
                       capture_output=True, text=True, timeout=600)
    for line in r.stdout.splitlines():
        log(f"  reconciler| {line}")
    check(r.returncode == 0, f"restarted reconciler failed rc={r.returncode}: {r.stdout[-800:]} {r.stderr[-800:]}")
    res = json.loads(r.stdout.strip().splitlines()[-1])
    check(len(res["forgotten"]) == 1, f"expected exactly 1 orphan (the completed root member), got {res['forgotten']}")
    referenced = {sid for g in load_catalog() for sid in g["members"].values()}
    left = [s["id"] for s in snap("list", ROOT)]
    check(sorted(left) == sorted(referenced), f"after reconcile {left} != catalog {referenced}")
    ok("restarted coordinator (new process, persisted catalog) forgot the orphan by exact ID; repository equals the catalog")

    log("\n=== P2-4 destroy ALL local state")
    tart("delete", "castellan-p2-a")
    OWNED.remove("castellan-p2-a")
    os.remove(data)
    shutil.rmtree(f"{W}/stage")
    check(not os.path.exists(vm_dir("castellan-p2-a")) and not os.path.exists(data), "local state remains")
    check("castellan-p2-a" not in tart("list"), "tart still lists castellan-p2-a")
    ok("VM dir (disk, config.json with MAC, nvram.bin) and data disk deleted")

    log("\n=== P2-5 wake from S3 alone: verify before boot, then boot + exec")
    t = time.time()
    rp, dp, cfg, nv = restore_generation(gen1, "wake")
    log(f"restore of 4 members took {time.time() - t:.1f} s")
    install_vm("castellan-p2-a", rp, cfg, nv)
    check(not os.path.exists(f"{W}/node/castellan-p2-a-data.raw"), "wake data path exists")
    wake_data = f"{W}/node/castellan-p2-a-data.raw"
    shutil.move(dp, wake_data)
    proc = boot("castellan-p2-a", wake_data)
    got = gexec("castellan-p2-a", readback).split()
    check(got == marker[:2], f"markers after wake {got} != {marker[:2]}")
    ok("wake: root-fs marker and data-disk marker identical inside the guest")
    check(guest_mac("castellan-p2-a") == mac_a, "wake changed the MAC")
    ok(f"wake: MAC preserved ({mac_a})")
    ident = gexec("castellan-p2-a", G["ident"]).split()
    if OS == "macos":
        check(ident == ident_a, f"wake changed the machine identity {ident} != {ident_a}")
        ok("wake: machine identity (serial, platform UUID) preserved")
    else:
        log(f"OBSERVE wake identity {ident} (before {ident_a}); Tart Linux config stores no machine identifier")
    stop("castellan-p2-a", proc)
    # Free the wake VM before the branch restore (host disk budget); it was verified above.
    tart("delete", "castellan-p2-a")
    OWNED.remove("castellan-p2-a")

    log("\n=== P2-6 branch from the same generation: new MAC, same data")
    rp, dp, cfg, nv = restore_generation(gen1, "branch")
    install_vm("castellan-p2-b", rp, cfg, nv)
    tart("set", "castellan-p2-b", "--random-mac", *(["--random-serial"] if OS == "macos" else []))
    if OS == "macos":
        check(ecid("castellan-p2-b") != gen1_ecid, "branch config kept the source ECID")
    mac_cfg_b = json.load(open(f"{vm_dir('castellan-p2-b')}/config.json"))["macAddress"].lower()
    check(mac_cfg_b != mac_a, "branch config kept the source MAC")
    br_data = f"{W}/node/castellan-p2-b-data.raw"
    shutil.move(dp, br_data)
    proc = boot("castellan-p2-b", br_data)
    mac_b = guest_mac("castellan-p2-b")
    check(mac_b == mac_cfg_b and mac_b != mac_a, f"branch guest MAC {mac_b}, config {mac_cfg_b}, source {mac_a}")
    ok(f"branch: new MAC {mac_b} (source {mac_a})")
    got = gexec("castellan-p2-b", readback).split()
    check(got == marker[:2], "branch markers differ")
    ident_b = gexec("castellan-p2-b", G["ident"]).split()
    if OS == "macos":
        check(ident_b != ident_a, f"branch kept the machine identity {ident_b}")
        ok(f"branch: macOS boots with a regenerated machine identifier and copied NVRAM; identity {ident_b} != {ident_a}")
    else:
        log(f"OBSERVE branch identity {ident_b} (source {ident_a})")
    ok("branch: both markers identical inside the guest")
    stop("castellan-p2-b", proc)

    log("\n=== P2-7 repository integrity, then clean up the interrupted upload's packs")
    c = snap("check", ROOT)
    log(f"check: {c}")
    ok("check (read all data) reports no errors")
    unref = [f for f in c["findings"] if "not referenced in index" in f]
    log(f"packs left by the killed upload (check warnings): {len(unref)}")
    p1 = snap("prune", ROOT, "23")
    log(f"prune phase 1: {p1}")
    check(p1["packs_unref_before"] == len(unref), f"prune saw {p1['packs_unref_before']} unreferenced packs, check saw {len(unref)}")
    p2 = snap("prune", ROOT, "0")
    log(f"prune phase 2: {p2}")
    c = snap("check", ROOT)
    check(not c["findings"], f"findings after prune: {c['findings']}")
    ok(f"two-phase prune removed the {len(unref)} unreferenced pack(s) of the killed upload; check is clean")
    log(f"\n=== DONE all P2 tart-{OS} assertions passed")


def coordinator(gen):
    """Capture generation <gen> of castellan-p2-a and commit it (killed mid-upload by the test)."""
    data = f"{W}/node/castellan-p2-a-data.raw"
    rec = capture("castellan-p2-a", data, int(gen))
    commit(rec)
    log(f"committed generation {gen}")


def reconcile():
    """Coordinator start-up step: forget every snapshot that no committed generation references."""
    referenced = {sid for g in load_catalog() for sid in g["members"].values()}
    orphans = [s["id"] for s in snap("list", ROOT) if s["id"] not in referenced]
    if orphans:
        snap("forget", ROOT, *orphans)
    print(json.dumps({"forgotten": orphans}), flush=True)


def begin():
    """Create this run's exclusive workspace (never reused, never pre-existing)."""
    global W
    W = tempfile.mkdtemp(prefix="run-", dir=P)
    return W


def reap_coordinator():
    """Kill and reap the coordinator's whole process group if it is still around; True when none remain."""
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
    for n in list(OWNED):
        subprocess.run([TART, "stop", n], capture_output=True, env=TENV, timeout=120)
        r = subprocess.run([TART, "delete", n], capture_output=True, env=TENV, timeout=120)
        log(f"cleanup: tart delete {n} rc={r.returncode}")
    if W:
        shutil.rmtree(W, ignore_errors=True)
        log(f"cleanup: removed workspace {W}")
    sys.exit(rc)


SENV = None
if __name__ == "__main__":
    SENV = senv()
    if len(sys.argv) > 2:  # child roles: share the parent's workspace, never clean it
        W = sys.argv[3]
        {"coordinator": lambda: coordinator(sys.argv[4]), "reconcile": reconcile}[sys.argv[2]]()
        sys.exit(0)
    rc = 1
    try:
        begin()
        main()
        rc = 0
    except SystemExit as e:
        log(str(e))
    finally:
        finish(rc)
