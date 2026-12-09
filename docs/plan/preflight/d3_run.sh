#!/bin/bash
# read-only D3 etcd/CPU measurement on all three members in parallel (same windows), + tc01 memory/load.
cd "$(dirname "$0")"
W=${1:-60}; N=${2:-3}
OUT=$(mktemp -d)
for h in fxk3s-01 fxk3s-02 fxk3s-03; do
  ssh -o BatchMode=yes -o ConnectTimeout=10 $h "bash -s -- $W $N" < d3_member.sh > "$OUT/$h.txt" 2>&1 &
done
ssh -o BatchMode=yes pve-tc01 'date -Is; grep -E "^(MemTotal|MemAvailable|SwapFree|SwapTotal):" /proc/meminfo; head -1 /proc/pressure/cpu; head -1 /proc/pressure/io; cat /proc/loadavg; qm list | tail -n +2' > "$OUT/tc01.txt" 2>&1
wait
cat "$OUT"/fxk3s-0{1,2,3}.txt "$OUT/tc01.txt"
rm -rf "$OUT"
