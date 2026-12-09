#!/bin/bash
# read-only pre-flight for pve-tc01; no mutation
export LC_ALL=C
echo "== date"; date -Is; hostname
echo "== meminfo"; grep -E '^(MemTotal|MemFree|MemAvailable|SwapTotal|SwapFree|Cached):' /proc/meminfo
echo "== psi"; for f in cpu memory io; do echo -n "$f: "; head -1 /proc/pressure/$f; done
echo "== load"; cat /proc/loadavg; nproc
echo "== kvm"; ls -l /dev/kvm; grep -c -E 'vmx|svm' /proc/cpuinfo; cat /sys/module/kvm_intel/parameters/nested 2>/dev/null || cat /sys/module/kvm_amd/parameters/nested 2>/dev/null
echo "== qm list"; qm list
echo "== guest memory caps"
for id in $(qm list | awk 'NR>1{print $1}'); do echo "-- $id"; qm config $id | grep -E '^(name|memory|balloon|cores|sockets|cpu|cpulimit):'; done
echo "== storage"; pvesm status 2>&1 | head -20
echo "== lvs"; lvs --noheadings -o lv_name,data_percent,metadata_percent pve/data 2>&1
echo "== nextid"; pvesh get /cluster/nextid 2>&1
echo "== node status"; pvesh get /nodes/$(hostname)/status --output-format json 2>&1 | python3 -c 'import sys,json; d=json.load(sys.stdin); print({k:d[k] for k in ("memory","swap","loadavg","cpu")})'
echo "== iptables FORWARD policy (read only)"; iptables -S FORWARD 2>&1 | head -3
echo "== docker?"; systemctl is-active docker 2>&1
