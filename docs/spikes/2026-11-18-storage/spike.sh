#!/bin/bash
# Castellan storage spike: rustic (rustic_core 0.14 engine) on SeaweedFS S3, Debian 13 raw disk.
# NOTE: all credentials here are throwaway values for a loopback-only SeaweedFS that was destroyed after the run.
set -u; S=~/castellan-storage-spike; cd $S; R="bin/rustic -P"; export RUSTIC_NO_PROGRESS=true
m(){ curl -s localhost:19324/metrics | awk '/^SeaweedFS_s3_request_total/{split($0,a,"type=\"");split(a[2],b,"\"");t[b[1]]+=$NF} END{for(k in t) printf "%s=%d ",k,t[k]; print ""}'; }
st(){ echo "stored_bytes $(du -sk sw | cut -f1) KiB (seaweed dir)"; }
step(){ echo; echo "=== $1  $(date +%T)"; }
step "0 baseline"; m; st
step "1 init t1 fixed_size 1MiB, datapack 32MiB"
$R rustic-t2 init --set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB 2>&1 | tail -1
m
step "2 gen1 = pristine Debian disk (3 GiB apparent, 1.2 GiB data)"
mkdir -p d; cp -c img/disk.raw d/disk.raw; shasum -a 256 d/disk.raw | tee gen1.sha
/usr/bin/time -p $R rustic-t1 backup d/disk.raw --tag gen1 --json 2>time1.txt | python3 -c "import json,sys;d=json.load(sys.stdin);s=d.get('summary',d);print({k:s.get(k) for k in ['data_blobs','data_added','data_added_packed','total_bytes_processed','total_duration']})"; grep real time1.txt; m; st
step "3 gen2 = gen1 + 200 MiB changed (random at 4 offsets inside root partition)"
python3 - <<'EOF'
import os
f=open('d/disk.raw','r+b')
for off in (500,900,1500,2500):
    f.seek(off<<20); f.write(os.urandom(50<<20))
f.close()
EOF
shasum -a 256 d/disk.raw | tee gen2.sha
/usr/bin/time -p $R rustic-t1 backup d/disk.raw --tag gen2 --json 2>time2.txt | python3 -c "import json,sys;d=json.load(sys.stdin);s=d.get('summary',d);print({k:s.get(k) for k in ['data_blobs','data_added','data_added_packed','total_duration']})"; grep real time2.txt; m; st
step "4 branch = gen1 + 100 MiB different change (separate machine)"
mkdir -p b; cp -c img/disk.raw b/disk.raw
python3 -c "
import os;f=open('b/disk.raw','r+b');f.seek(1200<<20);f.write(os.urandom(100<<20))"
shasum -a 256 b/disk.raw | tee branch.sha
$R rustic-t1 backup b/disk.raw --tag branch --host branch-machine --json 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);s=d.get('summary',d);print({k:s.get(k) for k in ['data_added','data_added_packed']})"; m; st
step "5 snapshots + repo stats"; $R rustic-t1 snapshots 2>&1 | tail -12; $R rustic-t1 repoinfo 2>&1 | tail -14
step "6 restore gen2 -> verify hash + sparseness"
rm -rf rs; mkdir rs; ID2=$($R rustic-t1 snapshots --json --filter-tags gen2 2>/dev/null | python3 -c "import json,sys,re;print(re.search(r'\"id\": ?\"([0-9a-f]{64})',sys.stdin.read()).group(1))")
echo "gen2 id: $ID2"
/usr/bin/time -p $R rustic-t1 restore "$ID2" rs 2>&1 | tail -3
f=$(find rs -name disk.raw); shasum -a 256 "$f"; cat gen2.sha; ls -ls "$f"; du -h "$f"; m
step "7 tenant isolation: t2 password cannot open t1"
bin/rustic -r opendal:s3 --password tenant-two-spike-pass -o bucket=castellan -o root=/t1 -o endpoint=http://127.0.0.1:18333 -o region=us-east-1 -o access_key_id=spikeaccess -o secret_access_key=spikesecret0123456789 -o enable_virtual_host_style=false snapshots 2>&1 | tail -2
step "8 forget gen1 + prune -> reclaim, gen2/branch still restorable"
st; $R rustic-t1 forget --filter-tags gen1 2>&1 | tail -3
/usr/bin/time -p $R rustic-t1 prune --max-unused 0 2>&1 | tail -8; m; st
$R rustic-t1 check --read-data 2>&1 | tail -3
step "9 concurrent backup + prune (lock behaviour)"
python3 -c "
import os;f=open('d/disk.raw','r+b');f.seek(2000<<20);f.write(os.urandom(300<<20))"
( $R rustic-t1 backup d/disk.raw --tag gen3 > b3.log 2>&1; echo "backup rc=$?" >> b3.log ) &
sleep 2; $R rustic-t1 prune --max-unused 0 > p3.log 2>&1; echo "prune rc=$?" >> p3.log; wait
tail -3 b3.log; tail -4 p3.log; $R rustic-t1 check 2>&1 | tail -2; $R rustic-t1 snapshots 2>&1 | tail -6
step "done"; m; st
