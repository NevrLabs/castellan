#!/bin/bash
# Castellan storage spike v2 (strict). Every step: command, rc, assertion. Fails on first broken assertion.
# Credentials are throwaway values for a loopback-only SeaweedFS destroyed after the run.
set -euo pipefail
S=~/castellan-storage-spike; cd "$S"; export RUSTIC_NO_PROGRESS=true
R(){ bin/rustic -P "$@"; }
ts(){ python3 -c 'import time;print(f"{time.time():.3f}")'; }
cnt(){ { curl -s localhost:19324/metrics || true; } | awk '/^SeaweedFS_s3_request_total/{split($0,a,"type=\"");split(a[2],b,"\"");t[b[1]]+=$NF} END{printf "PUT=%d GET=%d LIST=%d DELETE=%d HEAD=%d", t["PUT"],t["GET"],t["LIST"],t["DELETE"],t["HEAD"]}'; }
LAST=""; step(){ echo; echo "=== $1  $(date -u +%FT%TZ)"; LAST=$(cnt); echo "counters_before: $LAST"; }
delta(){ python3 - "$LAST" "$(cnt)" <<'EOF'
import sys
a=dict(x.split('=') for x in sys.argv[1].split()); b=dict(x.split('=') for x in sys.argv[2].split())
print("s3_delta:", " ".join(f"{k}={int(b[k])-int(a[k])}" for k in b))
EOF
}
ok(){ echo "ASSERT PASS: $*"; }
die(){ echo "ASSERT FAIL: $*"; exit 1; }
packed(){ R "$1" repoinfo 2>/dev/null | awk -F'|' '/^\| Data /{gsub(/ /,"",$5); print $5}'; }
sid(){ R "$1" snapshots --json --filter-tags "$2" 2>/dev/null | grep -oE '"id": ?"[0-9a-f]{64}' | head -1 | grep -oE '[0-9a-f]{64}'; }
alloc(){ du -k "$1" | cut -f1; }

echo "versions: $(bin/rustic --version) | $(bin/weed version | head -1)"
echo "rustic sha256: $(shasum -a 256 bin/rustic | cut -c1-64)"
echo "image: $(shasum -a 256 img/disk.raw | cut -c1-64) apparent=$(stat -f %z img/disk.raw) alloc_kib=$(alloc img/disk.raw)"

step "S0 fresh SeaweedFS + bucket"
pkill -f "$S/bin/weed" || true; sleep 2; rm -rf sw d b rs* "$HOME/Library/Caches/rustic"; mkdir sw
nohup bin/weed server -dir="$S/sw" -ip=127.0.0.1 -master.port=19333 -master.volumeSizeLimitMB=1024 -volume.port=18080 -volume.max=30 -filer.port=18888 -s3 -s3.port=18333 -s3.config="$S/s3.json" -metricsPort=19324 > weed.log 2>&1 &
echo $! > weed.pid
for i in $(seq 1 40); do curl -s -o /dev/null http://127.0.0.1:18333/ && break; sleep 1; done; sleep 4
echo "s3.bucket.create -name castellan" | bin/weed shell -master=127.0.0.1:19333 | tail -1
LAST=$(cnt); echo "baseline counters: $LAST"

step "S1 init t1 and t2 (fixed_size 1MiB, datapack base 32MiB, growfactor 0 = fixed size)"
R rustic-t1 init --set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB --set-datapack-growfactor 0 2>&1 | grep -E "successfully" ; delta
step "S1b init t2"
R rustic-t2 init --set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB --set-datapack-growfactor 0 2>&1 | grep -E "successfully" ; delta

bk(){ # repo path tag host -> prints summary, sets BK_PACKED
  local out; out=$(R "$1" backup "$2" --tag "$3" --host "$4" --json 2>/dev/null)
  python3 -c 'import json,sys;s=json.loads(sys.argv[1]);s=s.get("summary",s);print("summary:",{k:s.get(k) for k in ["data_blobs","data_added","data_added_packed","total_bytes_processed","total_duration"]})' "$out"
  BK_PACKED=$(python3 -c 'import json,sys;s=json.loads(sys.argv[1]);s=s.get("summary",s);print(s["data_added_packed"])' "$out")
}

step "S2 gen1 = pristine disk (machine A)"
mkdir -p d b; cp -c img/disk.raw d/disk.raw; G1H=$(shasum -a 256 d/disk.raw | cut -c1-64); echo "gen1 sha256 $G1H"
bk rustic-t1 d/disk.raw gen1 machine-a; delta
[ "$BK_PACKED" -lt 400000000 ] && ok "gen1 packed $BK_PACKED < 400 MB (disk 3 GiB, 1.2 GiB allocated)" || die "gen1 packed $BK_PACKED"

step "S3 gen2 = gen1 + 200 MiB urandom (4 x 50 MiB)"
python3 -c '
import os;f=open("d/disk.raw","r+b")
for off in (500,900,1500,2500): f.seek(off<<20); f.write(os.urandom(50<<20))'
G2H=$(shasum -a 256 d/disk.raw | cut -c1-64); echo "gen2 sha256 $G2H"
bk rustic-t1 d/disk.raw gen2 machine-a; delta
python3 -c "import sys;v=$BK_PACKED;sys.exit(0 if 200*2**20<=v<=215*2**20 else 1)" && ok "gen2 packed $BK_PACKED within [200,215] MiB" || die "gen2 packed $BK_PACKED"

step "S4 branch = gen1 + 100 MiB urandom (machine B)"
cp -c img/disk.raw b/disk.raw; python3 -c '
import os;f=open("b/disk.raw","r+b");f.seek(1200<<20);f.write(os.urandom(100<<20))'
BRH=$(shasum -a 256 b/disk.raw | cut -c1-64); echo "branch sha256 $BRH"
bk rustic-t1 b/disk.raw branch machine-b; delta
python3 -c "import sys;v=$BK_PACKED;sys.exit(0 if 100*2**20<=v<=108*2**20 else 1)" && ok "branch packed $BK_PACKED within [100,108] MiB (shares gen1)" || die "branch packed $BK_PACKED"
echo "repo data packed after 3 snapshots: $(packed rustic-t1)"; R rustic-t1 repoinfo 2>/dev/null | grep -E "^\| (Data|Total) |packs \|"

step "S5 cold sparse restore gen2 (no cache)"
rm -rf rs; mkdir rs; ID=$(sid rustic-t1 gen2)
t0=$(ts); R rustic-t1 --no-cache restore --sparse by-content "$ID" rs >/dev/null 2>&1; t1=$(ts); delta
H=$(shasum -a 256 rs/d/disk.raw | cut -c1-64); A=$(alloc rs/d/disk.raw)
echo "restore_s=$(python3 -c "print(round($t1-$t0,2))") sha256=$H alloc_kib=$A"
[ "$H" = "$G2H" ] && ok "gen2 restore byte-identical" || die "gen2 hash mismatch"
[ "$A" -lt 1700000 ] && ok "sparse restore allocates $A KiB < 1.7 GiB of 3 GiB apparent" || die "not sparse: $A KiB"

step "S6 tenant isolation"
sed 's#/t2#/t1#' rustic-t2.toml > rustic-x.toml
set +e; OUT=$(R rustic-x snapshots 2>&1); RC=$?; set -e
echo "$OUT" | grep -E "C002|No suitable key" | head -2; echo "rc=$RC"
[ $RC -ne 0 ] && echo "$OUT" | grep -q "C002" && ok "t2 key refused on t1 repo (C002)" || die "isolation"
R rustic-t1 snapshots >/dev/null 2>&1 && ok "positive control: t1 key opens t1 repo"
R rustic-t2 snapshots 2>&1 | grep -q "0 snapshot\|no snapshots\|total: 0" && ok "t2 repo empty, no t1 data" || echo "t2 snapshots: $(R rustic-t2 snapshots 2>&1 | tail -1)"

step "S7 forced overlap: throttled stdin backup (gen3) with safe prune running inside it"
python3 -c '
import os;f=open("d/disk.raw","r+b");f.seek(2000<<20);f.write(os.urandom(300<<20))'
G3H=$(shasum -a 256 d/disk.raw | cut -c1-64); echo "gen3 sha256 $G3H"
( B0=$(ts); python3 -c '
import sys,time
f=open("d/disk.raw","rb"); o=sys.stdout.buffer
while True:
    b=f.read(8<<20)
    if not b: break
    o.write(b); o.flush(); time.sleep(0.06)' | R rustic-t1 backup - --stdin-filename disk.raw --tag gen3 --host machine-a > b3.log 2>&1; echo "rc=$? start=$B0 end=$(ts)" >> b3.log ) &
BGPID=$!; sleep 6
P0=$(ts); set +e; R rustic-t1 prune > p3.log 2>&1; PRC=$?; set -e; P1=$(ts)
wait $BGPID; tail -1 b3.log; echo "prune rc=$PRC start=$P0 end=$P1"; grep -E "to delete|to repack|marked|remaining" p3.log || true
read BRC BS BE <<<"$(tail -1 b3.log | sed -E 's/rc=([0-9]+) start=([0-9.]+) end=([0-9.]+)/\1 \2 \3/')"
[ "$BRC" = 0 ] && [ "$PRC" = 0 ] && ok "backup rc=0 and prune rc=0" || die "rc backup=$BRC prune=$PRC"
python3 -c "import sys;sys.exit(0 if $BS < $P0 and $P1 < $BE else 1)" && ok "prune [$P0,$P1] fully inside backup [$BS,$BE]" || die "no full overlap"
delta

step "S8 integrity + cold restore of every snapshot"
R rustic-t1 check --read-data > chk.log 2>&1 && ok "check --read-data rc=0" || { tail -5 chk.log; die "check"; }
for t in gen1:$G1H gen2:$G2H branch:$BRH gen3:$G3H; do tag=${t%%:*}; want=${t#*:}; rm -rf rs; mkdir rs
  R rustic-t1 --no-cache restore --sparse by-content "$(sid rustic-t1 $tag)" rs >/dev/null 2>&1
  f=$(find rs -type f | head -1); h=$(shasum -a 256 "$f" | cut -c1-64)
  [ "$h" = "$want" ] && ok "$tag cold restore byte-identical" || die "$tag hash"; done
delta

step "S9 purge branch: forget exact ID, two-phase prune"
BEFORE=$(packed rustic-t1); echo "data packed before: $BEFORE"
R rustic-t1 forget "$(sid rustic-t1 branch)" 2>&1 | grep -E "remove" || true
R rustic-t1 prune 2>&1 | grep -E "to delete|to repack|marked|remaining|this removes" || true
echo "phase 1 (default keep-marked 23h): data packed $(packed rustic-t1)"
echo "-- phase 2 simulated: --keep-marked 0s (allowed only with no concurrent access) --"
R rustic-t1 prune --keep-marked 0s 2>&1 | grep -E "to delete|to repack|marked|remaining|this removes" || true
AFTER=$(packed rustic-t1); echo "data packed after: $AFTER"; delta
python3 - "$BEFORE" "$AFTER" <<'EOF'
import sys,re
def mib(s):
    n,u=re.match(r'([\d.]+)([KMG]i?B)',s).groups(); return float(n)*{'KiB':1/1024,'MiB':1,'GiB':1024}[u]
freed=mib(sys.argv[1])-mib(sys.argv[2]); print(f"freed {freed:.1f} MiB (branch unique packed ~100 MiB)")
sys.exit(0 if 95<=freed<=110 else 1)
EOF
ok "purge reclaimed the branch's unique data"
R rustic-t1 check --read-data > chk2.log 2>&1 && ok "post-purge check --read-data rc=0" || die "post-purge check"
for t in gen1:$G1H gen2:$G2H gen3:$G3H; do tag=${t%%:*}; want=${t#*:}; rm -rf rs; mkdir rs
  R rustic-t1 --no-cache restore --sparse by-content "$(sid rustic-t1 $tag)" rs >/dev/null 2>&1
  f=$(find rs -type f | head -1); h=$(shasum -a 256 "$f" | cut -c1-64)
  [ "$h" = "$want" ] && ok "$tag still restores byte-identical after purge" || die "$tag hash after purge"; done

step "S10 SeaweedFS physical reclaim (compaction)"
echo "seaweed dir before: $(du -sk sw | cut -f1) KiB"
printf 'lock\nvolume.vacuum -garbageThreshold 0.01\nunlock\n' | bin/weed shell -master=127.0.0.1:19333 2>&1 | tail -3
sleep 3; echo "seaweed dir after: $(du -sk sw | cut -f1) KiB"

echo; echo "=== DONE all assertions passed  $(date -u +%FT%TZ)  final counters: $(cnt)"
kill "$(cat weed.pid)"; rm -rf rs d b
