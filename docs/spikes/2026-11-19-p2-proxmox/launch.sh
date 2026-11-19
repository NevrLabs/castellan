#!/bin/bash
# Launch a P2 Proxmox spike (P2_SCRIPT, default p2_pve.py) on akasha, detached, logging to $P2_LOG (default p2-pve.log) (ends with exit=<rc>).
cd /root/castellan-p2 || exit 1
setsid nohup bash -c 'python3 -u ${P2_SCRIPT:-p2_pve.py} > ${P2_LOG:-p2-pve.log} 2>&1; echo "exit=$?" >> ${P2_LOG:-p2-pve.log}' </dev/null >/dev/null 2>&1 &
echo started
