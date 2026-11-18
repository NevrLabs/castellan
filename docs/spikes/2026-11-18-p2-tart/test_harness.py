"""Local, non-destructive check of the harness ownership rules (no Tart, no S3): run `python3 test_harness.py`.

1. A disk path that already exists is refused and its bytes are untouched.
2. P2 and P4 refuse to adopt an existing VM; that refusal deletes nothing outside the run's own workspace
   (foreign node/stage/restore sentinels survive) and calls no `tart stop/delete`.
3. An abort after the coordinator started reaps its whole process group before cleanup.
4. Child roles (coordinator/reconcile) never run the parent cleanup.
"""
import os, subprocess, sys, tempfile

sys.argv = ["p2_tart.py", "linux"]
import p2_tart as h  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
base = tempfile.mkdtemp()
h.P = h.VMS = base
foreign = {}
for d in ("node", "stage", "restore-wake"):
    os.makedirs(f"{base}/{d}")
    foreign[f"{base}/{d}/sentinel"] = d
    open(f"{base}/{d}/sentinel", "w").write(d)
calls = []
h.run = lambda cmd, **kw: calls.append(cmd) or ""  # no external commands


def fresh_run():
    calls.clear()
    h.OWNED.clear()
    h.COORD = None
    return h.begin()


def finish_rc():
    try:
        h.finish(1)
    except SystemExit as e:
        return e.code


# 1. existing disk refused, bytes kept
w = fresh_run()
disk = f"{w}/d.raw"
open(disk, "wb").write(b"keep-these-bytes")
try:
    h.new_disk(disk, 1 << 20)
    raise AssertionError("existing disk path was not refused")
except FileExistsError:
    pass
assert open(disk, "rb").read() == b"keep-these-bytes"
assert finish_rc() == 1 and not os.path.exists(w)

# 2. VM-exists refusal in P2 main and P4 main
os.makedirs(f"{base}/castellan-p2-a")
w = fresh_run()
try:
    h.main()
    raise AssertionError("P2 adopted an existing VM")
except SystemExit as e:
    assert "refusing to adopt" in str(e), e
assert finish_rc() == 1 and not os.path.exists(w)
assert not [c for c in calls if c[1:2] in (["stop"], ["delete"])], calls
os.rmdir(f"{base}/castellan-p2-a")

sys.path.insert(0, os.path.join(HERE, "..", "2026-11-18-p4-tart"))
import p4_tart  # noqa: E402

os.makedirs(f"{base}/castellan-p4")
w = fresh_run()
try:
    p4_tart.main()
    raise AssertionError("P4 adopted an existing VM")
except SystemExit as e:
    assert "refusing to adopt" in str(e), e
assert finish_rc() == 1 and not os.path.exists(w)
assert not [c for c in calls if c[1:2] in (["stop"], ["delete"])], calls
os.rmdir(f"{base}/castellan-p4")

# 3. abort with a live coordinator group: finish() reaps it before removing the workspace
w = fresh_run()
h.COORD = subprocess.Popen(["sh", "-c", "sleep 60 & sleep 60"], start_new_session=True)
assert finish_rc() == 1 and not os.path.exists(w)
assert subprocess.run(["pgrep", "-g", str(h.COORD.pid)], capture_output=True).returncode == 1, "coordinator group survived"

# 4. child roles skip parent cleanup (the __main__ dispatch exits before begin/finish)
src = open(os.path.join(HERE, "p2_tart.py")).read()
child = src.index("if len(sys.argv) > 2:")
assert src.index("sys.exit(0)", child) < src.index("finish(rc)", child)

for p, d in foreign.items():
    assert open(p).read() == d, f"foreign {p} touched"
print("ok: existing disks kept, P2/P4 refusals delete nothing foreign, coordinator reaped, child roles skip cleanup")
