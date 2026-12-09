#!/bin/bash
# read-only: etcd-native metrics if exposed, plus a second apiserver sample
for u in http://127.0.0.1:2381/metrics; do
  echo "== $u"; curl -s -m 5 "$u" | grep -E '^(etcd_disk_wal_fsync_duration_seconds_(sum|count)|etcd_disk_backend_commit_duration_seconds_(sum|count)|etcd_server_leader_changes_seen_total|etcd_server_slow_apply_total|etcd_network_peer_round_trip_time_seconds_(sum|count))' | head -12 || true
done
echo "== nodes"; sudo -n k3s kubectl get nodes --no-headers 2>&1
echo "== etcd members healthz"; sudo -n k3s kubectl get --raw '/readyz?verbose' 2>&1 | grep -E 'etcd|readyz check' | head -5
