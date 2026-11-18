#!/bin/bash
# Castellan storage spike v4 (strict). Supersedes v3's harness (review r3 finding R3-01):
# - every parse and claim goes through spike4_check.py, which exits non-zero on malformed or missing input
#   (selftest with negative controls runs first);
# - S3 counters fail the run if the metrics endpoint is down or not Prometheus text;
# - forget: exact-ID absence AND presence of every kept ID, from validated JSON;
# - prune phases: exact pack-ID sets (`list packs`) and marked IDs (`cat index` packs_to_delete):
#   phase 1 keeps every pack file and marks >=1; phase 2 deletes exactly the marked set;
# - macOS ships bash 3.2 (no inherit_errexit): every $(...) whose failure matters is a plain assignment
#   whose last command is the check, or calls die/must, which exit explicitly.
# Credentials are throwaway values for a loopback-only SeaweedFS destroyed after the run.
set -euo pipefail
S=~/castellan-storage-spike; cd "$S"; export RUSTIC_NO_PROGRESS=true
CK="python3 $S/spike4_check.py"
rm -rf L; mkdir L; echo 0 > L/.n
trap 'kill "$(cat weed.pid 2>/dev/null)" 2>/dev/null || true' EXIT   # teardown only
# run <name> <rustic args...>: stdout+rc to L/NNN-name.log, stderr to L/NNN-name.err; returns rustic's rc
run(){ local n f; n=$(( $(cat L/.n) + 1 )); echo $n > L/.n; f=$(printf 'L/%03d-%s.log' "$n" "$1"); shift
  echo "+ rustic $*" > "$f"; set +e; bin/rustic "$@" >> "$f" 2> "${f%.log}.err"; local rc=$?; set -e; echo "rc=$rc" >> "$f"; LASTLOG=$f; return $rc; }
must(){ local name=$1; shift; run "$name" "$@" || { { echo "ASSERT FAIL: $name rc!=0 (see $LASTLOG)"; tail -5 "$LASTLOG" "${LASTLOG%.log}.err"; } >&2; exit 1; }; }
ok(){ echo "ASSERT PASS: $*"; }
die(){ echo "ASSERT FAIL: $*" >&2; exit 1; }
ts(){ python3 -c 'import time;print(f"{time.time():.3f}")'; }
# cnt: SeaweedFS server-side counter SeaweedFS_s3_request_total by type. Fails if the endpoint is down.
cnt(){ curl -sf localhost:19324/metrics > L/.metrics || die "metrics endpoint unreachable"; $CK counters L/.metrics; }
OP0=""; ST0=""
step(){ local c; c=$(cnt); if [ -n "$ST0" ]; then $CK delta "s3_step_total:" "$ST0" "$c"; fi
  echo; echo "=== $1  $(date -u +%FT%TZ)"; ST0=$c; OP0=$c; echo "counters_before: $c"; }
opstart(){ OP0=$(cnt); }
op(){ local c; c=$(cnt); $CK delta "s3_op[$1]:" "$OP0" "$c"; }
jx(){ python3 -c 'import json,sys;sys.path.insert(0,sys.argv[2]);import spike4_check as c;print(json.dumps(c.jsonof(sys.argv[1])))' "$1" "$S"; }
info(){ must "repoinfo-$1" -P "$1" repoinfo --json; local j; j=$(jx "$LASTLOG"); python3 - "$j" <<'EOF'
import json,sys
d=json.loads(sys.argv[1])
f={x["tpe"]:x for x in d["files"]["repo"]}; i=d["index"]
live=sum(b["size"] for b in i["blobs"]); pend=sum(b["size"] for b in i["blobs_delete"])
marked=sum(p["count"] for p in i["packs_delete"])
print(f'live_bytes={live} delete_pending_payload_bytes={pend} pack_files={f["pack"]["count"]} pack_file_bytes={f["pack"]["size"]} packs_marked={marked} snapshots={f.get("snapshot",{"count":0})["count"]}')
EOF
}
get(){ local v; v=$(sed -nE "s/.*(^| )$1=([0-9]+).*/\2/p" <<<"$2"); [ -n "$v" ] || die "no $1 in: $2"; echo "$v"; }
sid(){ must "snapshots-$1-$2" -P "$1" snapshots --json --filter-tags "$2"
  local j ids; j=$(jx "$LASTLOG"); ids=$(python3 -c 'import json,sys;print("\n".join(sorted({s["id"] for g in json.loads(sys.argv[1]) for s in g.get("snapshots",[g])})))' "$j")
  [ -n "$ids" ] && [ "$(wc -l <<<"$ids" | tr -d ' ')" = 1 ] || die "expected exactly one snapshot tagged $2, got: $ids"; echo "$ids"; }
packset(){ must "list-packs-$1" -P rustic-t1 list packs; $CK packs "$LASTLOG" > "L/packs-$1.txt"; echo "pack files ($1): $(wc -l < "L/packs-$1.txt" | tr -d ' ')"; }
markedset(){ must "list-index-$1" -P rustic-t1 list index; local ids logs=(); ids=$(grep -oE '[0-9a-f]{64}' "$LASTLOG"); [ -n "$ids" ] || die "no index files"
  for i in $ids; do must "cat-index-$1" -P rustic-t1 cat index "$i"; logs+=("$LASTLOG"); done
  $CK marked "${logs[@]}" > "L/marked-$1.txt"; echo "marked packs ($1): $(grep -c . "L/marked-$1.txt" || true)"; }
alloc(){ du -k "$1" | cut -f1; }

$CK selftest
echo "versions: $(bin/rustic --version) | $(bin/weed version | head -1)"
echo "sha256: rustic=$(shasum -a 256 bin/rustic | cut -c1-64) r.tgz=$(shasum -a 256 r.tgz | cut -c1-64) weed=$(shasum -a 256 bin/weed | cut -c1-64) script=$(shasum -a 256 "$0" | cut -c1-64) checker=$(shasum -a 256 spike4_check.py | cut -c1-64)"
echo "image: $(shasum -a 256 img/disk.raw | cut -c1-64) apparent=$(stat -f %z img/disk.raw) alloc_kib=$(alloc img/disk.raw)"
echo "profile t1 (secrets redacted):"; sed -E 's/^(password|access_key_id|secret_access_key|secret) = .*/\1 = "REDACTED"/' rustic-t1.toml | sed 's/^/  /'
diff <(sed 's#/t2#/t1#;/password/d' rustic-t2.toml) <(sed '/password/d' rustic-t1.toml) >/dev/null && ok "t2 profile differs from t1 only in root prefix and password" || die "t2 profile differs beyond root+password"

echo; echo "=== S0 fresh SeaweedFS + bucket  $(date -u +%FT%TZ)"
pkill -f "bin/weed server -dir=$S/sw" || true   # stale server from an earlier run; absence asserted below
for i in $(seq 1 30); do pgrep -f "bin/weed server -dir=$S/sw" >/dev/null || break; [ $i = 20 ] && pkill -9 -f "bin/weed server -dir=$S/sw"; sleep 1; done
pgrep -f "bin/weed server -dir=$S/sw" >/dev/null && die "old SeaweedFS still running"
curl -s -o /dev/null http://127.0.0.1:18333/ && die "port 18333 still answers after kill"
rm -rf sw d b rs* "$HOME/Library/Caches/rustic"; mkdir sw
nohup bin/weed server -dir="$S/sw" -ip=127.0.0.1 -master.port=19333 -master.volumeSizeLimitMB=1024 -volume.port=18080 -volume.max=30 -filer.port=18888 -s3 -s3.port=18333 -s3.config="$S/s3.json" -metricsPort=19324 > weed.log 2>&1 &
echo $! > weed.pid
for i in $(seq 1 40); do curl -s -o /dev/null http://127.0.0.1:18333/ && break; sleep 1; done; sleep 4
echo "s3.bucket.create -name castellan" | bin/weed shell -master=127.0.0.1:19333 > L/s0-bucket.log 2>&1
grep -q "created bucket castellan" L/s0-bucket.log && ok "bucket created on a fresh server" || die "bucket create: $(tail -2 L/s0-bucket.log)"
BASE=$(cnt); echo "baseline counters: $BASE"

step "S1 init t1 and t2 (fixed_size 1MiB, datapack 32MiB, growfactor 0)"
for t in t1 t2; do opstart; must "init-$t" -P rustic-$t init --set-chunker fixed_size --set-chunk-size 1MiB --set-datapack-size 32MiB --set-datapack-growfactor 0; op "init $t"; done

bk(){ # profile path tag host -> sets BK_PACKED
  must "backup-$3" -P "$1" backup "$2" --tag "$3" --host "$4" --json
  local j; j=$(jx "$LASTLOG")
  python3 -c 'import json,sys;s=json.loads(sys.argv[1]);s=s.get("summary",s);print("summary:",{k:s[k] for k in ["data_blobs","tree_blobs","data_added","data_added_packed","total_bytes_processed","total_duration"]})' "$j"
  BK_PACKED=$(python3 -c 'import json,sys;s=json.loads(sys.argv[1]);s=s.get("summary",s);print(s["data_added_packed"])' "$j"); }

step "S2 gen1 = pristine disk (machine A)"
mkdir -p d b; cp -c img/disk.raw d/disk.raw; G1H=$(shasum -a 256 d/disk.raw | cut -c1-64); echo "gen1 sha256 $G1H"
opstart; bk rustic-t1 d/disk.raw gen1 machine-a; op backup
[ "$BK_PACKED" -lt 400000000 ] && ok "gen1 packed $BK_PACKED B < 400,000,000 B" || die "gen1 packed $BK_PACKED"

step "S3 gen2 = gen1 + 200 MiB urandom (4 x 50 MiB)"
python3 -c '
import os;f=open("d/disk.raw","r+b")
for off in (500,900,1500,2500): f.seek(off<<20); f.write(os.urandom(50<<20))'
G2H=$(shasum -a 256 d/disk.raw | cut -c1-64); echo "gen2 sha256 $G2H"
opstart; bk rustic-t1 d/disk.raw gen2 machine-a; op backup
python3 -c "import sys;v=$BK_PACKED;sys.exit(0 if 200*2**20<=v<=215*2**20 else 1)" && ok "gen2 packed $BK_PACKED B within [200,215] MiB" || die "gen2 packed $BK_PACKED"

step "S4 branch = gen1 + 100 MiB urandom (machine B)"
cp -c img/disk.raw b/disk.raw; python3 -c '
import os;f=open("b/disk.raw","r+b");f.seek(1200<<20);f.write(os.urandom(100<<20))'
BRH=$(shasum -a 256 b/disk.raw | cut -c1-64); echo "branch sha256 $BRH"
opstart; bk rustic-t1 b/disk.raw branch machine-b; op backup; BR_PACKED=$BK_PACKED
python3 -c "import sys;v=$BK_PACKED;sys.exit(0 if 100*2**20<=v<=108*2**20 else 1)" && ok "branch packed $BK_PACKED B within [100,108] MiB" || die "branch packed $BK_PACKED"
I=$(info rustic-t1); echo "after 3 snapshots: $I"

step "S5 restore gen2 without rustic cache (SeaweedFS and OS caches not flushed), sparse"
ID=$(sid rustic-t1 gen2); rm -rf rs; mkdir rs
opstart; t0=$(ts); must restore-gen2 -P rustic-t1 --no-cache restore --sparse by-content "$ID" rs; t1=$(ts); op restore
echo "client retries logged: $(grep -c 'retrying' "${LASTLOG%.log}.err" || true)"
H=$(shasum -a 256 rs/d/disk.raw | cut -c1-64); A=$(alloc rs/d/disk.raw)
echo "restore_s=$(python3 -c "print(round($t1-$t0,2))") sha256=$H alloc_kib=$A"
[ "$H" = "$G2H" ] && ok "gen2 restore byte-identical" || die "gen2 hash mismatch"
[ "$A" -lt 1700000 ] && ok "sparse restore allocates $A KiB < 1,700,000 KiB (3,145,728 KiB apparent)" || die "not sparse: $A KiB"

step "S6 tenant isolation"
sed 's#/t2#/t1#' rustic-t2.toml > rustic-x.toml
if run wrongkey -P rustic-x snapshots; then die "t2 key opened t1 repo"; fi
grep -q C002 "${LASTLOG%.log}.err" && ok "t2 key refused on t1 repo with C002 ($LASTLOG)" || die "refusal without C002"
must rightkey -P rustic-t1 snapshots; ok "positive control: t1 key opens t1 repo"
must t2-list -P rustic-t2 snapshots --json
[ "$(jx "$LASTLOG")" = "[]" ] && ok "t2 repo has zero snapshots" || die "t2 repo not empty"

step "S7 forced overlap: throttled stdin backup (gen3) with a (non-destructive) prune inside it"
python3 -c '
import os;f=open("d/disk.raw","r+b");f.seek(2000<<20);f.write(os.urandom(300<<20))'
G3H=$(shasum -a 256 d/disk.raw | cut -c1-64); echo "gen3 sha256 $G3H"
opstart
# The backup reads stdin from a throttled pipe, so it runs outside run(); its rc and window go to L/s7-backup.log.
( B0=$(ts); set +e; python3 -c '
import sys,time
f=open("d/disk.raw","rb"); o=sys.stdout.buffer
while True:
    b=f.read(8<<20)
    if not b: break
    o.write(b); o.flush(); time.sleep(0.06)' | bin/rustic -P rustic-t1 backup - --stdin-filename disk.raw --tag gen3 --host machine-a > L/s7-backup.log 2> L/s7-backup.err
  echo "rc=$? start=$B0 end=$(ts)" >> L/s7-backup.log ) &
BGPID=$!; sleep 6
P0=$(ts); PRC=0; run s7-prune -P rustic-t1 prune || PRC=$?; P1=$(ts)   # run() re-enables -e, so capture rc with ||
wait $BGPID; tail -1 L/s7-backup.log; echo "prune rc=$PRC start=$P0 end=$P1 ($LASTLOG)"
grep -E "to delete|to repack|recover" "${LASTLOG%.log}.err" || die "prune printed no plan"
read BRC BS BE <<<"$(tail -1 L/s7-backup.log | sed -E 's/rc=([0-9]+) start=([0-9.]+) end=([0-9.]+)/\1 \2 \3/')"
[ "$BRC" = 0 ] && [ "$PRC" = 0 ] && ok "backup rc=0 and prune rc=0" || die "rc backup=$BRC prune=$PRC"
python3 -c "import sys;sys.exit(0 if $BS < $P0 and $P1 < $BE else 1)" && ok "prune [$P0,$P1] fully inside backup [$BS,$BE]" || die "no full overlap"
op "backup+prune"

step "S8 integrity + cold restore of every snapshot"
must check1 -P rustic-t1 check --read-data; ok "check --read-data rc=0 ($LASTLOG)"
for t in gen1:$G1H gen2:$G2H branch:$BRH gen3:$G3H; do tag=${t%%:*}; want=${t#*:}; rm -rf rs; mkdir rs
  id=$(sid rustic-t1 $tag); must "restore-$tag" -P rustic-t1 --no-cache restore --sparse by-content "$id" rs
  f=$(find rs -type f); [ "$(wc -l <<<"$f" | tr -d ' ')" = 1 ] || die "$tag restored more than one file"
  [ "$(shasum -a 256 "$f" | cut -c1-64)" = "$want" ] && ok "$tag cold restore byte-identical" || die "$tag hash"; done

step "S9 purge branch: forget exact ID, two-phase prune"
BRID=$(sid rustic-t1 branch); KEEP=""; for t in gen1 gen2 gen3; do KEEP="$KEEP $(sid rustic-t1 $t)"; done
I0=$(info rustic-t1); echo "before: $I0"; packset p0
opstart; must forget -P rustic-t1 forget "$BRID"; op forget
must snaps-after-forget -P rustic-t1 snapshots --json
R=$($CK absent "$LASTLOG" "$BRID" $KEEP); ok "$R"
opstart; must prune-phase1 -P rustic-t1 prune; op "prune phase 1"
I1=$(info rustic-t1); echo "after phase 1: $I1"; packset p1; markedset m1
R=$($CK phase1 L/packs-p0.txt L/packs-p1.txt L/marked-m1.txt); ok "$R"
echo "-- phase 2 simulated: --keep-marked 0s (allowed only with no concurrent access; none here) --"
opstart; must prune-phase2 -P rustic-t1 prune --keep-marked 0s; op "prune phase 2"
I2=$(info rustic-t1); echo "after phase 2: $I2"; packset p2; markedset m2
R=$($CK phase2 L/packs-p1.txt L/packs-p2.txt L/marked-m1.txt); ok "$R"
B0=$(get live_bytes "$I0"); B2=$(get live_bytes "$I2"); PB0=$(get pack_file_bytes "$I0"); PB2=$(get pack_file_bytes "$I2")
python3 - "$B0" "$B2" "$BR_PACKED" "$PB0" "$PB2" <<'EOF' || die "freed bytes out of bounds"
import sys
b,a,br,pb,pa=map(int,sys.argv[1:]); freed=b-a
print(f"live index payload {b} -> {a}: freed {freed} B ({freed/2**20:.2f} MiB); branch added {br} B ({br/2**20:.2f} MiB); pack objects {pb} -> {pa} B (-{(pb-pa)/2**20:.2f} MiB)")
sys.exit(0 if br-2**20 <= freed <= br+8*2**20 else 1)
EOF
ok "freed live payload within [branch_packed - 1 MiB, branch_packed + 8 MiB]"
must check2 -P rustic-t1 check --read-data; ok "post-purge check --read-data rc=0"
for t in gen1:$G1H gen2:$G2H gen3:$G3H; do tag=${t%%:*}; want=${t#*:}; rm -rf rs; mkdir rs
  id=$(sid rustic-t1 $tag); must "post-restore-$tag" -P rustic-t1 --no-cache restore --sparse by-content "$id" rs
  f=$(find rs -type f); [ "$(shasum -a 256 "$f" | cut -c1-64)" = "$want" ] && ok "$tag still byte-identical after purge" || die "$tag hash after purge"; done

step "S10 SeaweedFS physical reclaim (compaction)"
K0=$(du -sk sw | cut -f1); echo "seaweed dir before: $K0 KiB"
printf 'lock\nvolume.vacuum -garbageThreshold 0.01\nunlock\n' | bin/weed shell -master=127.0.0.1:19333 > L/s10-vacuum.log 2>&1; echo "vacuum shell rc=$?"
sleep 3; K1=$(du -sk sw | cut -f1); echo "seaweed dir after: $K1 KiB (-$(( (K0-K1)/1024 )) MiB)"
echo "volumes vacuumed: $(grep -c "Complete Committing vacuum" weed.log || true)"   # observation only

step "END"
FIN=$(cnt); $CK delta "run delta (final - baseline):" "$BASE" "$FIN"
echo; echo "=== DONE all assertions passed  $(date -u +%FT%TZ)  final counters: $FIN"
kill "$(cat weed.pid)"; rm -rf rs d b
