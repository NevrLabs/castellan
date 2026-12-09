#!/bin/bash
# read-only host diagnosis: disk busy window + backup schedules + running tasks
export LC_ALL=C
H=$(hostname)
# 60s diskstats delta for every non-loopback, non-zram block device (host-level, VM disks live here)
read_line() { awk '$3!="loop0" && $3!="zram0" && $3!="ram0" {printf "%s ", $3}' /proc/diskstats; }
ds() { awk '$3!="loop0" && $3!="zram0" && $3!="ram0" {print $3, $4, $8, $11, $12}' /proc/diskstats; }
a=$(ds); sleep 60; z=$(ds)
python3 - "$a" "$z" <<'EOF'
import sys
def parse(t):
    d={}
    for line in t.split(';'):
        f=line.split()
        if len(f)==5: d[f[0]]=tuple(map(int,f[1:]))
    return d
a=parse(sys.argv[1].replace(' ',';')); z=parse(sys.argv[2].replace(' ',';'))
for k in sorted(z):
    if k not in a: continue
    ri=z[k][0]-a[k][0]; ios=z[k][2]-a[k][2]; tio=z[k][3]-a[k][3]
    if ios or ri:
        print(f"disk {k}: reads={ri} io/s={ios/60:.1f} busy={tio/10/60:.1f}% sectors_read={z[k][1]-a[k][1]}")
EOF
echo "== backups (cluster schedules)"
pvesh get /cluster/backup --output-format json 2>/dev/null | python3 -c 'import sys,json
for j in json.load(sys.stdin): print(j.get("id"), j.get("schedule"), j.get("enabled"), j.get("storage"), j.get("mode"))' 2>/dev/null | head -10
echo "== running tasks now"
pvesh get /cluster/tasks 2>/dev/null | grep -i running | head -5
echo "== node PSI io/cpu"
head -1 /proc/pressure/io; head -1 /proc/pressure/cpu
echo "== zfs (if any)"
command -v zpool >/dev/null && zpool iostat -v 5 2 2>/dev/null | tail -20 || echo "no zpool"
