#!/bin/bash
# Launch the proxmox-vm P2 spike on akasha, detached, logging to p2-pve.log (ends with exit=<rc>).
cd /root/castellan-p2 || exit 1
setsid nohup bash -c 'python3 -u p2_pve.py > p2-pve.log 2>&1; echo "exit=$?" >> p2-pve.log' </dev/null >/dev/null 2>&1 &
echo started
