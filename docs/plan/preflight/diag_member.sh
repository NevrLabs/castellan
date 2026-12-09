#!/bin/bash
# read-only diagnosis: WAL fsync window + etcd write load on this member
export LC_ALL=C
snap() { curl -s -m 5 http://127.0.0.1:2381/metrics | awk '
/^etcd_disk_wal_fsync_duration_seconds_sum /{w=$2}
/^etcd_disk_wal_fsync_duration_seconds_count /{c=$2}
/^etcd_disk_backend_commit_duration_seconds_sum /{b=$2}
/^etcd_disk_backend_commit_duration_seconds_count /{n=$2}
/^etcd_server_client_requests_total/{cr+=$NF}
END{print w, c, b, n, cr}'; }
a=($(snap)); sleep 60; z=($(snap))
python3 - "${a[@]}" "${z[@]}" <<'EOF'
import sys
a=list(map(float,sys.argv[1:6])); z=list(map(float,sys.argv[6:11]))
n=z[1]-a[1]; m=z[3]-a[3]
fs=(z[0]-a[0])/n*1000 if n else float('nan'); bc=(z[2]-a[2])/m*1000 if m else float('nan')
print(f"wal_fsync n={n:.0f} mean_ms={fs:.2f} backend_commit n={m:.0f} mean_ms={bc:.2f} client_req_per_min={(z[4]-a[4]):.0f}")
EOF
echo "db_size: $(curl -s -m 5 http://127.0.0.1:2381/metrics | awk '/^etcd_mvcc_db_total_size_in_bytes /{print $2}')"
