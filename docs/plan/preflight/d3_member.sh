#!/bin/bash
# read-only. usage: bash d3_member.sh [window_s] [n_windows]
# per window: etcd WAL fsync mean (ms) from 127.0.0.1:2381 delta, plus run-queue (vmstat r) mean/max and loadavg
W=${1:-60}; N=${2:-3}; H=$(hostname)
snap() { curl -s -m 5 http://127.0.0.1:2381/metrics | awk '/^etcd_disk_wal_fsync_duration_seconds_sum /{s=$2} /^etcd_disk_wal_fsync_duration_seconds_count /{c=$2} END{print s, c}'; }
for i in $(seq 1 "$N"); do
  a=$(snap)
  vm=$(vmstat 1 "$W" | awk 'NR>2{r+=$1; n++; if($1>m)m=$1} END{printf "%.2f %d", r/n, m}')
  z=$(snap)
  echo "$H win=$i start=$(date -Is) $a $z rq_mean_max=$vm load=$(cut -d' ' -f1-3 /proc/loadavg)" | python3 -c '
import sys
t=sys.stdin.read().split()
h,w,st=t[0],t[1],t[2]; a=list(map(float,t[3:5])); z=list(map(float,t[5:7]))
n=z[1]-a[1]; mean=(z[0]-a[0])/n*1000 if n else float("nan")
print(f"{h} {w} {st} wal_fsync n={n:.0f} mean_ms={mean:.2f} {t[7]} {t[8]} {t[9]}")'
done
