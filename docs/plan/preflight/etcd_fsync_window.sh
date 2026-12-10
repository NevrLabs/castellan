#!/bin/bash
# read-only: 60 s windowed etcd WAL fsync / backend commit delta
s() { curl -s -m 5 http://127.0.0.1:2381/metrics | awk '/^etcd_disk_wal_fsync_duration_seconds_(sum|count) /{w[$1]=$2} /^etcd_disk_backend_commit_duration_seconds_(sum|count) /{b[$1]=$2} END{print w["etcd_disk_wal_fsync_duration_seconds_sum"], w["etcd_disk_wal_fsync_duration_seconds_count"], b["etcd_disk_backend_commit_duration_seconds_sum"], b["etcd_disk_backend_commit_duration_seconds_count"]}'; }
a=($(s)); sleep 60; z=($(s))
python3 - "${a[@]}" "${z[@]}" <<'EOF'
import sys
a=list(map(float,sys.argv[1:5])); z=list(map(float,sys.argv[5:9]))
dw=z[1]-a[1]; db=z[3]-a[3]
print(f"window=60s wal_fsync n={dw:.0f} mean_ms={(z[0]-a[0])/dw*1000:.2f} | backend_commit n={db:.0f} mean_ms={(z[2]-a[2])/db*1000:.2f}")
print(f"lifetime wal_fsync mean_ms={z[0]/z[1]*1000:.2f} | backend_commit mean_ms={z[2]/z[3]*1000:.2f}")
EOF
