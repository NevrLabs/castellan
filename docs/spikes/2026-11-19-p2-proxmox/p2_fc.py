#!/usr/bin/env python3
"""Castellan spike P2, provider `firecracker`. Runs INSIDE the nested Firecracker host VM as root (see p2_fc_host.py).

Concept §9 P2 for firecracker, two-disk machine (root.raw 2 GiB ext4, data.raw 1 GiB) + platform member
(Firecracker config.json and the guest kernel, so a wake needs nothing but S3):
  create -> exec (ssh over a host-only tap) -> capture (stopped) -> commit generation 1
  -> kill the coordinator mid-upload; no generation 2; a NEW process reconciles
  -> destroy ALL local state (the machine directory) -> wake from S3 alone, same MAC, files hash-checked before boot
  -> branch: new directory, new MAC -> boot -> exec.
Usage: p2_fc.py | p2_fc.py coordinator <W> <gen> | p2_fc.py reconcile <W>
"""
import hashlib, json, os, shutil, signal, subprocess, sys, tempfile, time

import p2_pve as h

h.ROOT = ROOT = "/p2/firecracker"
HERE = h.HERE
FC, KEY = f"{HERE}/firecracker", f"{HERE}/fc_key"
# The CI rootfs (fcnet-setup.sh) configures only MACs 06:00:xx:xx:xx:xx, as IP xx.xx.xx.xx/30; the tap carries
# the host side of both /30s.
MAC_A, MAC_B = "06:00:ac:10:00:02", "06:00:ac:10:00:06"
DATA_SIZE = 1 << 30
MARK = "/root/castellan-marker"
FIND_DATA = "lsblk -bdpno NAME,SIZE | awk '$2==%d{print $1}'" % DATA_SIZE
READBACK = (f"set -e; dev=$({FIND_DATA}); test -n \"$dev\"; sha256sum {MARK} | cut -c1-64; "
            "dd if=$dev bs=1M skip=100 count=8 status=none | sha256sum | cut -c1-64")
RUNNING = {}
log, ok, check, run, sha = h.log, h.ok, h.check, h.run, h.sha


def ip_of(mac):
    return ".".join(str(int(x, 16)) for x in mac.split(":")[2:])


def ssh(mac, cmd, timeout=300, check_rc=True):
    r = subprocess.run(["ssh", "-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                        "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "-o", "LogLevel=ERROR", f"root@{ip_of(mac)}", cmd],
                       capture_output=True, text=True, timeout=timeout)
    if check_rc:
        check(r.returncode == 0, f"ssh {cmd[:60]!r} rc={r.returncode}: {r.stderr[-300:]}")
    return r


def fc_config(m, mac):
    return {"boot-source": {"kernel_image_path": f"{m}/platform/vmlinux", "boot_args": "console=ttyS0 reboot=k panic=1"},
            "drives": [{"drive_id": "rootfs", "path_on_host": f"{m}/root.raw", "is_root_device": True, "is_read_only": False},
                       {"drive_id": "data", "path_on_host": f"{m}/data.raw", "is_root_device": False, "is_read_only": False}],
            "network-interfaces": [{"iface_id": "eth0", "guest_mac": mac, "host_dev_name": "tap0"}],
            "machine-config": {"vcpu_count": 1, "mem_size_mib": 512}}


def mac_of(m):
    return json.load(open(f"{m}/platform/config.json"))["network-interfaces"][0]["guest_mac"]


def boot(m):
    check(not RUNNING, f"another microVM is running: {list(RUNNING)}")
    t0 = time.time()
    RUNNING[m] = subprocess.Popen([FC, "--no-api", "--config-file", f"{m}/platform/config.json"],
                                  stdout=open(f"{m}/console.log", "ab"), stderr=subprocess.STDOUT, start_new_session=True)
    mac = mac_of(m)
    while ssh(mac, "true", 30, check_rc=False).returncode != 0:
        check(time.time() - t0 < 180 and RUNNING[m].poll() is None, f"microVM {m} not reachable (rc={RUNNING[m].poll()})")
        time.sleep(0.5)
    t1 = time.time() - t0
    state = ssh(mac, "systemctl is-system-running --wait", 180, check_rc=False).stdout.strip()
    check(state in ("running", "degraded"), f"system state {state!r}")
    log(f"boot {os.path.basename(m)}: ssh ready in {t1:.1f} s, systemd {state} in {time.time() - t0:.1f} s")


def stop(m):
    try:  # reboot=k: the guest reset ends the Firecracker process
        ssh(mac_of(m), "sync; reboot", 30, check_rc=False)
    except subprocess.TimeoutExpired:
        pass
    rc = RUNNING[m].wait(120)
    del RUNNING[m]
    log(f"stop {os.path.basename(m)}: firecracker exited rc={rc}")


def ident(m):
    out = ssh(mac_of(m), "cat /etc/machine-id; cat /sys/class/net/eth0/address").stdout.split()
    check(len(out) == 2, f"identity {out}")
    return {"machine_id": out[0], "mac": out[1].lower()}


def capture(m, gen):
    check(m not in RUNNING, "capture needs a stopped microVM")
    rec = {"machine": m, "generation": gen, "members": {}, "hashes": {}, "sizes": {}}
    name = os.path.basename(m)
    for mem in ("root", "data"):
        p = f"{m}/{mem}.raw"
        rec["hashes"][mem], rec["sizes"][mem] = sha(p), os.path.getsize(p)
        log(f"capture gen={gen} {mem}: start")
        with open(p, "rb") as f:
            s = h.snap("backup", ROOT, "-", f"disk-fc-{name}-{mem}", f"gen={gen}", f"{mem}.raw", stdin=f)
        rec["members"][mem] = s["id"]
        log(f"capture gen={gen} {mem}: {s}")
    for f in ("config.json", "vmlinux"):
        rec["hashes"][f"platform/{f}"] = sha(f"{m}/platform/{f}")
        log(f"platform bundle {f}: {os.path.getsize(f'{m}/platform/{f}')} B")
    s = h.snap("backup", ROOT, f"{m}/platform", f"disk-fc-{name}-platform", f"gen={gen}")
    rec["members"]["platform"] = s["id"]
    log(f"capture gen={gen} platform: {s}")
    return rec


def coordinator(gen):
    h.commit(capture(f"{h.W}/a", int(gen)))
    log(f"committed generation {gen}")


def restore_into(rec, m, mac, tag):
    files = {}
    for mem in ("root", "data", "platform"):
        for k, v in h.restore_member(rec["members"][mem], f"{h.W}/restore-{tag}/{mem}").items():
            files[f"platform/{k}" if mem == "platform" else k.removesuffix(".raw")] = v
    check(sorted(files) == ["data", "platform/config.json", "platform/vmlinux", "root"], f"restored {sorted(files)}")
    for k, p in files.items():
        check(sha(p) == rec["hashes"][k], f"{tag}: restored {k} differs from the capture")
    ok(f"{tag}: all 4 members restored from S3 byte-identical")
    os.mkdir(m)
    os.mkdir(f"{m}/platform")
    for k, p in files.items():
        os.rename(p, f"{m}/{k}" if k.startswith("platform/") else f"{m}/{k}.raw")
    shutil.rmtree(f"{h.W}/restore-{tag}")
    if m != rec["machine"] or mac != mac_of(m):  # branch: new paths and MAC; the disks stay byte-identical
        with open(f"{m}/platform/config.json", "w") as f:
            json.dump(fc_config(m, mac), f)
    for mem in ("root", "data"):
        check(sha(f"{m}/{mem}.raw") == rec["hashes"][mem], f"{tag}: {mem} volume differs before boot")
    ok(f"{tag}: both volumes in {m} hash equal to the capture, before boot")


def main():
    log(f"host VM {h.NODE}; {run(['uname', '-r']).strip()}; firecracker {run([FC, '--version']).splitlines()[0]}; workspace {h.W}")
    log(f"snap {sha(f'{HERE}/snap')}; weed {sha(f'{HERE}/weed')}; firecracker {sha(FC)}; vmlinux {sha(f'{HERE}/vmlinux')}; "
        f"rootfs {sha(f'{HERE}/rootfs.ext4')}; harness {sha(os.path.abspath(__file__))}; helpers {sha(h.__file__)}")
    check(os.path.exists("/dev/kvm"), "no /dev/kvm in the host VM")
    fwd = open("/proc/sys/net/ipv4/ip_forward").read().strip()
    with open("/proc/sys/net/ipv4/ip_forward", "w") as f:  # scratch host VM: the template ships with forwarding on
        f.write("0")
    log(f"host VM ip_forward was {fwd}, set to 0")
    run(["ip", "tuntap", "add", "tap0", "mode", "tap"])
    run(["ip", "addr", "add", "172.16.0.1/30", "dev", "tap0"])
    run(["ip", "addr", "add", "172.16.0.5/30", "dev", "tap0"])
    run(["ip", "link", "set", "tap0", "up"])
    ok("fence: microVM NIC is a host-only tap (172.16.0.1/30, 172.16.0.5/30), host VM ip_forward=0, host VM itself fenced on cast0")
    h.start_store()
    h.snap("init", ROOT)
    with open(f"{h.W}/catalog.json", "x") as f:
        json.dump([], f)

    log("\n=== P2-1 create, exec")
    a = f"{h.W}/a"
    os.mkdir(a)
    os.mkdir(f"{a}/platform")
    run(["cp", "--sparse=always", f"{HERE}/rootfs.ext4", f"{a}/root.raw"])
    run(["cp", f"{HERE}/vmlinux", f"{a}/platform/vmlinux"])
    with open(f"{a}/data.raw", "xb") as f:
        f.truncate(DATA_SIZE)
    with open(f"{a}/platform/config.json", "x") as f:
        json.dump(fc_config(a, MAC_A), f)
    boot(a)
    id_a = ident(a)
    check(id_a["mac"] == MAC_A, f"guest MAC {id_a['mac']}")
    marker = ssh(MAC_A, f"set -e; head -c 4194304 /dev/urandom > {MARK}; dev=$({FIND_DATA}); test -n \"$dev\"; "
                 "head -c 8388608 /dev/urandom | dd of=$dev bs=1M seek=100 conv=fsync status=none; sync; "
                 f"sha256sum {MARK} | cut -c1-64; dd if=$dev bs=1M skip=100 count=8 status=none | sha256sum | cut -c1-64").stdout.split()
    check(len(marker) == 2, f"marker {marker}")
    log(f"exec: root marker {marker[0][:16]}…, data marker {marker[1][:16]}…; identity {id_a}")
    stop(a)
    with open(f"{a}/data.raw", "rb") as f:
        f.seek(100 << 20)
        check(hashlib.sha256(f.read(8 << 20)).hexdigest() == marker[1], "guest data write not in data.raw")
    ok("guest data-disk write is in data.raw after stop")

    log("\n=== P2-2 capture (stopped) + commit machine generation 1")
    t = time.time()
    gen1 = capture(a, 1)
    h.commit(gen1)
    log(f"generation 1 committed in {time.time() - t:.1f} s: {gen1['members']}")

    log("\n=== P2-3 failure case: kill the coordinator mid-upload, reconcile in a new process")
    with open("/dev/urandom", "rb") as r, open(f"{a}/data.raw", "r+b") as f:
        f.seek(128 << 20)
        for _ in range(896):
            f.write(r.read(1 << 20))
        f.flush()
        os.fsync(f.fileno())
    before = {mem: sha(f"{a}/{mem}.raw") for mem in ("root", "data")}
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
    up = run(["pgrep", "-g", str(coord.pid), "-f", f"{HERE}/snap backup"]).split()
    check(len(up) == 1, f"expected one running snap backup, got {up}")
    os.killpg(coord.pid, signal.SIGKILL)
    coord.wait()
    check(coord.returncode == -signal.SIGKILL and h.reap_coordinator(), "coordinator group not killed and reaped")
    log(f"coordinator pid {coord.pid} and its snap upload (pid {up[0]}) killed mid-upload with SIGKILL")
    check(len(h.load_catalog()) == 1, "generation 2 reached the persisted catalog despite the kill")
    check(before == {mem: sha(f"{a}/{mem}.raw") for mem in ("root", "data")}, "local volumes changed")
    ok("killed coordinator: no generation 2 in the persisted catalog, both local volumes intact")
    r = subprocess.run([sys.executable, "-u", os.path.abspath(__file__), "reconcile", h.W], capture_output=True, text=True,
                       timeout=600)
    for line in r.stdout.splitlines():
        log(f"  reconciler| {line}")
    check(r.returncode == 0, f"reconciler failed rc={r.returncode}: {r.stderr[-500:]}")
    check(len(json.loads(r.stdout.strip().splitlines()[-1])["forgotten"]) == 1, "expected exactly 1 orphan")
    referenced = {sid for g in h.load_catalog() for sid in g["members"].values()}
    check(sorted(s["id"] for s in h.snap("list", ROOT)) == sorted(referenced), "repository != catalog after reconcile")
    ok("restarted coordinator (new process, persisted catalog) forgot the orphan by exact ID; repository equals the catalog")

    log("\n=== P2-4 destroy ALL local state")
    shutil.rmtree(a)
    check(not os.path.exists(a) and not RUNNING, "machine directory or process left")
    ok("machine directory (disks, config, kernel, console log) removed; no firecracker process")

    for tag, m, mac in (("wake", a, MAC_A), ("branch", f"{h.W}/b", MAC_B)):
        log(f"\n=== P2-{5 if tag == 'wake' else 6} {tag} from S3 alone into {m}: verify before boot, then boot + exec")
        t = time.time()
        restore_into(gen1, m, mac, tag)
        log(f"restore of {os.path.basename(m)} took {time.time() - t:.1f} s")
        boot(m)
        check(ssh(mac, READBACK).stdout.split() == marker, f"{tag}: markers differ")
        ok(f"{tag}: root and data markers identical inside the guest")
        idv = ident(m)
        if tag == "wake":
            check(idv == id_a, f"wake identity {idv} != {id_a}")
            ok(f"wake: MAC {idv['mac']} and machine-id preserved")
        else:
            check(idv["mac"] == MAC_B, f"branch MAC {idv['mac']}")
            ok(f"branch: new MAC {idv['mac']} (source {id_a['mac']})")
            log(f"OBSERVE branch machine-id {idv['machine_id']} (source {id_a['machine_id']}): reset belongs to first-boot provisioning (P7)")
        stop(m)
        shutil.rmtree(m)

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
    log("\n=== DONE all P2 firecracker assertions passed")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        h.W = sys.argv[2]
        h.load_senv()
        {"coordinator": lambda: coordinator(sys.argv[3]), "reconcile": h.reconcile}[sys.argv[1]]()
        sys.exit(0)
    rc = 1
    try:
        os.makedirs(f"{HERE}/runs", exist_ok=True)
        h.W = tempfile.mkdtemp(prefix="run-", dir=f"{HERE}/runs")
        main()
        rc = 0
    except SystemExit as e:
        log(str(e))
    finally:
        for p in RUNNING.values():
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        h.finish(rc)
