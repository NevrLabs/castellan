"""Local, non-destructive check of the harness ownership rules (no Tart, no S3): run `python3 test_harness.py`.

A sentinel left by an earlier run must survive a run that refuses or fails; a disk path that already exists
must be refused, not truncated; cleanup removes only the run's own workspace.
"""
import os, sys, tempfile

sys.argv = ["p2_tart.py", "linux"]
import p2_tart as h  # noqa: E402

base = tempfile.mkdtemp()
h.P = base
os.makedirs(f"{base}/node")
sentinel = f"{base}/node/earlier-run-data.raw"
open(sentinel, "w").write("keep")

w = h.begin()
assert w.startswith(f"{base}/run-") and os.path.isdir(w)
disk = f"{w}/d.raw"
h.new_disk(disk, 1 << 20)
try:
    h.new_disk(disk, 1 << 20)
    raise AssertionError("existing disk path was not refused")
except FileExistsError:
    pass
try:
    h.finish(1)
except SystemExit as e:
    assert e.code == 1
assert not os.path.exists(w), "run workspace not removed"
assert open(sentinel).read() == "keep", "earlier run's data was touched"
os.remove(sentinel); os.rmdir(f"{base}/node"); os.rmdir(base)
print("ok: refusal keeps foreign data, existing disks refused, only the run workspace removed")
