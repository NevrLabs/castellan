#!/bin/bash
# One-off probe: boot a scratch macOS clone (Softnet deny-all) with a 1 GiB data disk, run the P2 guest commands, delete it.
export PATH=/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin TART_NO_AUTO_PRUNE=1
N=castellan-p2-probe; IMG=ghcr.io/cirruslabs/macos-sequoia-base@sha256:8386ef670c04b38e57bd0e97fe2cde6bc0598e1bcfba0212ecba1814e659a6b1
D=~/castellan-p2/probe-data.raw
tart list | grep -q " $N " && { echo "$N exists"; exit 1; }
tart clone $IMG $N && tart set $N --cpu 2 --memory 4096 && rm -f $D && mkfile -n 1g $D
tart run --no-graphics --no-audio --no-clipboard --net-softnet-block 0.0.0.0/0 --net-softnet-allow "in proto tcp @host port 22" --disk=$D $N >/dev/null 2>&1 </dev/null &
for i in $(seq 1 60); do perl -e 'alarm 20; exec @ARGV' tart exec $N true 2>/dev/null && break; sleep 3; done
G() { tart exec $N sudo sh -c "PATH=/usr/bin:/bin:/usr/sbin:/sbin; $1"; echo "rc=$?"; }
echo "## macs"; G "networksetup -listallhardwareports | awk '/^Ethernet Address/{print \$3}' "
echo "## dev"; G "for d in \$(ls /dev/disk* | grep -E '^/dev/disk[0-9]+\$'); do diskutil info \$d | grep -qF '(1073741824 Bytes)' && echo /dev/r\${d#/dev/}; done; true"
echo "## ident"; G "ioreg -rd1 -c IOPlatformExpertDevice | awk -F'\"' '/IOPlatformSerialNumber|IOPlatformUUID/{print \$4}'"
echo "## write"; G 'set -e; dev=$(for d in $(ls /dev/disk* | grep -E "^/dev/disk[0-9]+$"); do diskutil info $d | grep -qF "(1073741824 Bytes)" && echo /dev/r${d#/dev/}; done; true); head -c 8388608 /dev/urandom | dd of=$dev bs=1m seek=100 2>/dev/null; dd if=$dev bs=1m skip=100 count=8 2>/dev/null | shasum -a 256 | cut -c1-64; echo $dev'
tart stop $N; tart delete $N; rm -f $D; tart list | grep -c " $N " 
