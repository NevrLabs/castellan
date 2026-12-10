# D4 correlated diagnostics captures (2026-12-11 00:12-00:20 WIB, read-only)

d4e_fsync.win  — correlated 60 s WAL-fsync window on all three etcd members + tc01 memory/PSI
d4e_tc01.host3 — tc01 device deltas, swap churn, SMART attributes (nvme + sda)
d4e_tc02.host3 — tc02 device deltas, swap churn, SMART attributes (nvme + sda)
d4_fxk3s-01.guest / d4_fxk3s-02.guest — first guest window: virtio write counts/times (python-parsed, reliable)

Note: two earlier host capture attempts (d4_tc01.host, d4_tc02.host, d4b_*.guest) had parser
artefacts (line-pairing churn on volatile dm device lists; missing python3 on guests). Their
reliable parts (top writers, task history, first guest window) are quoted in BUILD-MAP.md; the
rest was superseded by the dict-keyed d4e captures.
