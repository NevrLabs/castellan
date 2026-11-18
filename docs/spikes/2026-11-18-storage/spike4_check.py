#!/usr/bin/env python3
"""Fail-closed checks for Castellan storage spike v4 (review r3 finding R3-01).

Every subcommand exits 0 only when its input parsed cleanly AND the claim holds.
Any parse error, missing input or failed claim exits non-zero. `selftest` proves this
with synthetic inputs (malformed JSON, missing metrics, index-only deletes, ID present).
"""
import json, re, sys

HEX = re.compile(r"[0-9a-f]{64}")


def jsonof(path):
    """First JSON value in a run() log: line 1 is '+ rustic ...', last line 'rc=N'."""
    lines = open(path).read().splitlines(True)
    for i, l in enumerate(lines):
        if l[:1] in "{[":
            return json.JSONDecoder().raw_decode("".join(lines[i:]))[0]  # raises on malformed JSON
    raise ValueError(f"no JSON in {path}")


def counters(path):
    """Prometheus text from the SeaweedFS metrics endpoint -> {type: count} for every type seen."""
    body = open(path).read()
    if "# TYPE " not in body:
        raise ValueError(f"{path}: not a Prometheus metrics body")
    t = {}
    for l in body.splitlines():
        if l.startswith("SeaweedFS_s3_request_total{"):
            m = re.search(r'type="([^"]*)"', l)
            if not m:
                raise ValueError(f"unlabelled counter line: {l}")
            t[m.group(1)] = t.get(m.group(1), 0) + int(float(l.rsplit(" ", 1)[1]))
    for k in ("PUT", "GET", "LIST", "DELETE", "HEAD"):
        t.setdefault(k, 0)
    return t


def snapids(path):
    d = jsonof(path)
    if not isinstance(d, list):
        raise ValueError("snapshots JSON is not a list")
    ids = set()
    for g in d:  # grouped output: [{group_key, snapshots:[...]}]; flat output: [{id,...}]
        for s in g.get("snapshots", [g]):
            if not HEX.fullmatch(s["id"]):
                raise ValueError(f"bad snapshot id {s['id']!r}")
            ids.add(s["id"])
    return ids


def packs(path):
    """`rustic list packs` output: one PackId(<hex>) per line."""
    lines = [l for l in open(path).read().splitlines()[1:] if not l.startswith("rc=")]
    ids = set()
    for l in lines:
        m = re.fullmatch(r"PackId\(([0-9a-f]{64})\)", l.strip())
        if not m:
            raise ValueError(f"unexpected line in pack list: {l!r}")
        ids.add(m.group(1))
    if not ids:
        raise ValueError("empty pack list")
    return ids


def index(paths):
    """`rustic cat index` logs -> (indexed pack IDs, packs_to_delete IDs)."""
    live, marked = set(), set()
    for p in paths:
        d = jsonof(p)
        live |= {x["id"] for x in d["packs"] or []}
        marked |= {x["id"] for x in d.get("packs_to_delete") or []}
    return live, marked


def readset(path):
    s = set(open(path).read().split())
    if not all(HEX.fullmatch(x) for x in s):
        raise ValueError(f"{path}: not a set of hex IDs")
    return s


def phase1(p0, p1, m1):
    """Phase 1 marks and deletes nothing: every pre-existing pack file survives, every marked pack exists."""
    if not m1:
        raise AssertionError("phase 1 marked no pack")
    if not p0 <= p1:
        raise AssertionError(f"phase 1 deleted pack files: {sorted(p0 - p1)}")
    if not m1 <= p1:
        raise AssertionError(f"marked packs missing after phase 1: {sorted(m1 - p1)}")
    return f"phase 1: {len(m1)} pack(s) marked, all {len(p0)} pack files kept ({len(p1)} now)"


def phase2(p1, p2, m1):
    """Phase 2 deletes exactly the packs marked in phase 1, and nothing else."""
    deleted = p1 - p2
    if deleted != m1:
        raise AssertionError(f"deleted {sorted(deleted)} != marked {sorted(m1)}")
    return f"phase 2: deleted exactly the {len(m1)} marked pack(s); {len(p2)} pack files remain"


def main(a):
    cmd = a[0]
    if cmd == "counters":
        print(" ".join(f"{k}={v}" for k, v in sorted(counters(a[1]).items())))
    elif cmd == "delta":  # delta <label> "<k=v ...>" "<k=v ...>"
        x = dict(i.split("=") for i in a[2].split()); y = dict(i.split("=") for i in a[3].split())
        if set(x) - set(y):
            raise ValueError(f"counter types vanished: {set(x) - set(y)}")
        print(a[1], " ".join(f"{k}={int(y[k]) - int(x.get(k, 0))}" for k in sorted(y)))
    elif cmd == "absent":  # absent <snapshots log> <gone id> <kept id>...
        ids = snapids(a[1])
        if a[2] in ids:
            raise AssertionError(f"{a[2]} still listed")
        missing = set(a[3:]) - ids
        if missing:
            raise AssertionError(f"kept snapshots missing: {sorted(missing)}")
        print(f"{a[2][:8]} absent; {len(a) - 3} kept IDs present")
    elif cmd == "packs":
        print("\n".join(sorted(packs(a[1]))))
    elif cmd == "marked":
        print("\n".join(sorted(index(a[1:])[1])))
    elif cmd == "phase1":
        print(phase1(readset(a[1]), readset(a[2]), readset(a[3])))
    elif cmd == "phase2":
        print(phase2(readset(a[1]), readset(a[2]), readset(a[3])))
    elif cmd == "selftest":
        selftest()
    else:
        raise SystemExit(f"unknown subcommand {cmd}")


def selftest():
    import os, tempfile
    d = tempfile.mkdtemp()
    def f(name, text):
        p = os.path.join(d, name); open(p, "w").write(text); return p
    def fails(fn, *x):
        try:
            fn(*x)
        except (ValueError, AssertionError, KeyError, TypeError):
            return
        raise SystemExit(f"selftest: {fn.__name__} accepted bad input {x}")
    A, B, C = "a" * 64, "b" * 64, "c" * 64
    snaps = f("s.log", f'+ rustic snapshots\n[{{"group_key":{{}},"snapshots":[{{"id":"{A}"}}]}}]rc=0\n')
    assert snapids(snaps) == {A}
    fails(snapids, f("bad.log", '+ rustic snapshots\n[{"group_key":{}, "snapsh\nrc=0\n'))    # malformed JSON
    fails(snapids, f("none.log", "+ rustic snapshots\nrc=0\n"))                                 # no JSON at all
    fails(lambda: main(["absent", snaps, A]))                                                     # ID still present
    fails(lambda: main(["absent", snaps, B, C]))                                                  # kept ID missing
    fails(counters, f("empty.txt", ""))                                                           # metrics endpoint down
    fails(counters, f("html.txt", "<html>502</html>"))                                            # not metrics
    assert counters(f("m0.txt", "# TYPE go_goroutines gauge\ngo_goroutines 5\n"))["PUT"] == 0     # valid, no S3 yet
    m = counters(f("m.txt", '# TYPE x counter\nSeaweedFS_s3_request_total{type="PUT",code="200"} 3\n'
                             'SeaweedFS_s3_request_total{type="PUT",code="500"} 1\n'))
    assert m["PUT"] == 4 and m["HEAD"] == 0
    fails(packs, f("p0.log", "+ rustic list packs\nrc=0\n"))                                      # empty list
    fails(packs, f("pj.log", "+ rustic list packs\nerror: boom\nrc=0\n"))                         # junk line
    assert packs(f("p.log", f"+ rustic list packs\nPackId({A})\nPackId({B})\nrc=0\n")) == {A, B}
    fails(phase1, {A, B}, {A, B}, set())                                                          # nothing marked
    fails(phase1, {A, B}, {A}, {A})                                                               # phase 1 deleted B
    fails(phase1, {A, B}, {A, B}, {C})                                                            # marked pack absent
    phase1({A, B}, {A, B, C}, {B})
    fails(phase2, {A, B}, {A, B}, {B})                                                            # index-only deletes
    fails(phase2, {A, B}, set(), {B})                                                             # deleted too much
    fails(phase2, {A, B, C}, {A}, {B})                                                            # deleted unmarked C
    phase2({A, B, C}, {A, C}, {B})
    print("selftest: 14 negative and 6 positive controls passed")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (ValueError, AssertionError, KeyError, TypeError, OSError, IndexError) as e:
        print(f"CHECK FAIL: {e}", file=sys.stderr)
        sys.exit(2)
