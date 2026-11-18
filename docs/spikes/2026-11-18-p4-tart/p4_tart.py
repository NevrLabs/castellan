#!/usr/bin/env python3
"""Castellan spike P4 (only-needed-data) on provider `tart`, Linux and macOS guests.

Concept §9 P4 for one disk (the root disk), machine at rest for every capture:
  g0 -> write a unique, incompressible, fsynced 1 GiB file -> g1 (must add >= 1 GiB packed)
  -> delete the file + trim -> g2. Pass (reclaim=true): the raw export of g2, restored from S3,
  reads zero over every 4 KiB block the file occupied in g1, and g2 adds < 50 MiB packed over g1.
  Then expire g1 (exact-ID forget) + two-phase prune: >= 1 GiB of packed data becomes free.
  A provider that misses the criteria is reported reclaim=false; that is a result, not a harness error.

The file is an AES-128-CTR keystream (openssl, fixed key), so the host can locate each of its
262,144 4 KiB blocks in the raw disk image of g1 without any guest filesystem tooling.
Usage: p4_tart.py linux|macos ; uses p2_tart.py helpers (same directory).
"""
import hashlib, os, shutil, subprocess, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "2026-11-18-p2-tart"))
import p2_tart as h  # noqa: E402  (on the Mac both scripts share ~/castellan-p2)

OS = h.OS
ROOT = h.ROOT = f"/p4/tart-{OS}"  # p2 helpers (restore_member) read h.ROOT
NAME = "castellan-p4"
FILE_BYTES = 1 << 30
BLK = 4096
KEY, IV = "6361737465 6c6c616e2d7034000000".replace(" ", ""), "0" * 32
STREAM = f"openssl enc -aes-128-ctr -K {KEY} -iv {IV} -in /dev/zero 2>/dev/null | head -c {FILE_BYTES}"
GFILE = {"linux": "/root/p4-big", "macos": "/var/root/p4-big"}[OS]
log, ok, check = h.log, h.ok, h.check


def stream_index():
    """Map 4 KiB block of the keystream -> block number (keyed by first 16 bytes, verified by full digest)."""
    p = subprocess.Popen(["sh", "-c", STREAM], stdout=subprocess.PIPE)
    idx, n = {}, 0
    while True:
        b = p.stdout.read(BLK)
        if not b:
            break
        check(len(b) == BLK, "short keystream read")
        idx[b[:16]] = (n, hashlib.blake2b(b, digest_size=16).digest())
        n += 1
    p.wait()
    check(n == FILE_BYTES // BLK and len(idx) == n, f"keystream blocks {n}, distinct keys {len(idx)}")
    return idx


def locate(img, idx):
    """Return the sorted image offsets of every keystream block found in img (4 KiB-aligned scan)."""
    found = {}
    with open(img, "rb") as f:
        off = 0
        while True:
            buf = f.read(8 << 20)
            if not buf:
                break
            if buf.count(0) != len(buf):  # skip all-zero buffers quickly
                for i in range(0, len(buf), BLK):
                    e = idx.get(buf[i:i + 16])
                    if e and hashlib.blake2b(buf[i:i + BLK], digest_size=16).digest() == e[1]:
                        found.setdefault(e[0], off + i)
            off += len(buf)
    return found


def zero_check(img, offsets):
    nz = 0
    with open(img, "rb") as f:
        for o in offsets:
            f.seek(o)
            if f.read(BLK).count(0) != BLK:
                nz += 1
    return nz


def same_as_file(img, found, idx):
    """Count former file blocks whose bytes still equal the original keystream block (stale content)."""
    by_block = {v[0]: v[1] for v in idx.values()}
    same = 0
    with open(img, "rb") as f:
        for n, o in found.items():
            f.seek(o)
            if hashlib.blake2b(f.read(BLK), digest_size=16).digest() == by_block[n]:
                same += 1
    return same


def extents(offsets):
    ex, s = [], None
    for o in offsets:
        if s is None or o != e:
            if s is not None:
                ex.append((s, e - s))
            s = o
        e = o + BLK
    if s is not None:
        ex.append((s, e - s))
    return ex


def backup(gen):
    s = h.snap("backup", ROOT, f"{h.vm_dir(NAME)}/disk.img", f"disk-{NAME}-root", f"gen={gen}")
    log(f"capture {gen}: {s}")
    return s


def cycle(script, label):
    proc = h.boot(NAME, DATA)
    out = h.gexec(NAME, script, timeout=600)
    log(f"{label}: {out.strip()[-600:]}")
    h.stop(NAME, proc)
    return out


def main():
    global DATA
    log(f"tart {h.tart('--version').strip()}; image {h.IMAGE}; os {OS}; workspace {h.W}")
    check(not os.path.exists(h.vm_dir(NAME)), f"{NAME} exists; refusing to adopt it")
    t = time.time()
    idx = stream_index()
    log(f"host keystream index: {len(idx)} blocks in {time.time() - t:.1f} s")
    h.snap("init", ROOT)
    h.tart("clone", h.IMAGE, NAME, timeout=600)
    h.OWNED.append(NAME)
    h.tart("set", NAME, "--cpu", "2", "--memory", "2048" if OS == "linux" else "4096")
    DATA = f"{h.W}/{NAME}-data.raw"  # boot() attaches a data disk; this one is unused
    h.new_disk(DATA, 1 << 30)

    log("\n=== P4-0 g0 at rest")
    cycle("command -v openssl; openssl version", "guest openssl")
    g0 = backup("g0")

    log("\n=== P4-1 write 1 GiB keystream file, sync, clean shutdown -> g1")
    cycle(f"set -e; {STREAM} > {GFILE}; sync; ls -l {GFILE}; {h.G['sha']} {GFILE} | cut -c1-64", "write")
    g1 = backup("g1")
    check(g1["data_added_packed"] >= FILE_BYTES, f"g1 added {g1['data_added_packed']} B packed < 1 GiB")
    ok(f"g1 adds {g1['data_added_packed']:,} B packed (>= 1 GiB)")
    img = f"{h.vm_dir(NAME)}/disk.img"
    t = time.time()
    found = locate(img, idx)
    offs = sorted(found.values())
    ex = extents(offs)
    log(f"located {len(found)}/{len(idx)} file blocks in the g1 image in {time.time() - t:.1f} s; {len(ex)} extent(s); "
        f"first {ex[:3]}")
    located = len(found) == len(idx)
    if located:
        ok("every 4 KiB block of the file located in the raw g1 image")
    else:
        log(f"OBSERVE only {len(found)} of {len(idx)} file blocks located (filesystem encryption/compression?); "
            "the zero criterion is evaluated on the located blocks only")

    log("\n=== P4-2 delete + trim -> g2")
    trim = {"linux": f"set -e; rm {GFILE}; sync; fstrim -v / || echo FSTRIM_FAILED",
            "macos": f"set -e; rm {GFILE}; sync; echo deleted"}[OS]
    cycle(trim, "delete+trim")
    if OS == "macos":  # APFS trims free space at mount; give it one more mount cycle before the capture
        cycle("sleep 20; echo remounted", "mount cycle")
    nz_local = zero_check(img, offs)
    log(f"local image after delete+trim: {nz_local}/{len(offs)} former file blocks non-zero, "
        f"{same_as_file(img, found, idx)} of them still hold the original file block")
    sha_local = h.sha(img)
    g2 = backup("g2")

    log("\n=== P4-3 raw export of g2 from S3")
    files = h.restore_member(g2["id"], f"{h.W}/restore-p4")
    check(len(files) == 1, f"restored files {files}")
    rp = next(iter(files.values()))
    check(h.sha(rp) == sha_local, "restored g2 differs from the captured image")
    ok("g2 restored from S3 byte-identical to the captured image")
    nz = zero_check(rp, offs)
    stale = same_as_file(rp, found, idx)
    shutil.rmtree(f"{h.W}/restore-p4")
    zero_ok = located and nz == 0
    small_ok = g2["data_added_packed"] < 50 << 20
    log(f"g2 export: {nz}/{len(offs)} former file blocks non-zero, {stale} still hold the original file block; "
        f"g2 added {g2['data_added_packed']:,} B packed")
    reclaim = zero_ok and small_ok
    log(f"RESULT reclaim={'true' if reclaim else 'false'} (zero={zero_ok}, g2_added<50MiB={small_ok})")

    log("\n=== P4-4 expire g1 + two-phase prune")
    before = h.snap("stats", ROOT)["live_packed"]
    h.snap("forget", ROOT, g1["id"])
    log(f"prune phase 1: {h.snap('prune', ROOT, '23')}")
    log(f"prune phase 2: {h.snap('prune', ROOT, '0')}")
    after = h.snap("stats", ROOT)["live_packed"]
    freed = before - after
    log(f"live packed {before:,} -> {after:,} B; freed {freed:,} B")
    if reclaim:
        check(freed >= FILE_BYTES, f"reclaim=true but only {freed} B freed after expiring g1")
        ok("expire g1 + prune frees >= 1 GiB packed")
    else:
        log(f"OBSERVE reclaim=false: g2 still references the deleted data; freed {freed:,} B")
    c = h.snap("check", ROOT)
    check(not c["findings"], f"check findings {c['findings']}")
    ok("check (read all data) clean")
    for gen, s in (("g0", g0), ("g2", g2)):
        files = h.restore_member(s["id"], f"{h.W}/restore-p4")
        check(len(files) == 1, f"{gen} restore files {files}")
        shutil.rmtree(f"{h.W}/restore-p4")
    ok("g0 and g2 still restore after the prune")
    log(f"\n=== DONE P4 tart-{OS}: reclaim={'true' if reclaim else 'false'}")


if __name__ == "__main__":
    h.SENV = h.senv()
    rc = 1
    try:
        h.begin()
        main()
        rc = 0
    except SystemExit as e:
        log(str(e))
    finally:
        h.finish(rc)
