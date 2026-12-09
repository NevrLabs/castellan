#!/usr/bin/env python3
"""Read-only: sample the k3s apiserver /metrics twice, report etcd request latency over the window."""
import re, subprocess, time, sys

def scrape():
    out = subprocess.run(["sudo", "-n", "k3s", "kubectl", "get", "--raw", "/metrics"],
                         capture_output=True, text=True, timeout=60).stdout
    return out

def hist(text, name):
    # aggregate across all label sets; returns {le: count}, sum, count
    b = {}; s = 0.0; c = 0.0
    for line in text.splitlines():
        if not line.startswith(name):
            continue
        m = re.match(name + r'_bucket\{([^}]*)\}\s+([0-9.e+-]+)', line)
        if m:
            le = re.search(r'le="([^"]+)"', m.group(1)).group(1)
            b[le] = b.get(le, 0.0) + float(m.group(2))
            continue
        m = re.match(name + r'_sum(\{[^}]*\})?\s+([0-9.e+-]+)', line)
        if m: s += float(m.group(2)); continue
        m = re.match(name + r'_count(\{[^}]*\})?\s+([0-9.e+-]+)', line)
        if m: c += float(m.group(2))
    return b, s, c

def q(delta_b, total, p):
    items = sorted(((float('inf') if k == '+Inf' else float(k)), v) for k, v in delta_b.items())
    target = total * p
    for le, v in items:
        if v >= target:
            return le
    return float('inf')

N = "etcd_request_duration_seconds"
window = int(sys.argv[1]) if len(sys.argv) > 1 else 60
t0 = scrape(); a = hist(t0, N); time.sleep(window); t1 = scrape(); z = hist(t1, N)
if not a[0] or not z[0]:
    print("NO etcd_request_duration_seconds series found"); sys.exit(2)
db = {k: z[0].get(k, 0) - a[0].get(k, 0) for k in z[0]}
ds = z[1] - a[1]; dc = z[2] - a[2]
print(f"window={window}s requests={dc:.0f} mean_ms={(ds/dc*1000) if dc else float('nan'):.2f}")
for p in (0.5, 0.9, 0.99):
    print(f"p{int(p*100)}_upper_bound_s={q(db, dc, p)}")
# lifetime for context
print(f"lifetime requests={z[2]:.0f} mean_ms={z[1]/z[2]*1000:.2f}")
# etcd db / health
for line in t1.splitlines():
    if line.startswith(("etcd_db_total_size_in_bytes", "apiserver_storage_db_total_size_in_bytes")):
        print(line)
