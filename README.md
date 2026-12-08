# Castellan

Branchable, snapshotable, image-based sandboxes and isolates for agents and people — ephemeral or persistent — with cheap, deduplicated filesystem snapshots in S3 and branching from any snapshot.

Castellan is a NevrLabs project. Stellarc and other clients use it as a compute provider through its CLI and HTTP API; later it also deploys Stellarc-managed apps.

**Status:** concept r0.6 and provider spikes. The first slice (microVM adapter) is not built. No live control plane or CLI yet.

The tenant object is an **isolate**: create from an image, exec, move files, snapshot, branch, destroy. The backend is hidden ([ADR 0007](docs/adr/0007-isolate-substrate.md)); the default is a Firecracker microVM.

Open the [operator console demo](docs/ui/index.html) as a local file. It shows sample machines, storage, disks, leases, and access. Token creation and revocation are simulated and reset on reload. No frontend build is needed. See the [UI baseline](docs/adr/0002-operator-ui.md) and [reviewed inventory and token design](docs/adr/0003-console-inventory-and-token-management.md); the live control plane is not implemented.

- [Concept r0.6](docs/concept.md)
- [Work map](docs/plan/MAP.md)
- [ADR 0001: storage engine](docs/adr/0001-storage-engine-rustic-core.md)
- [ADR 0007: isolate substrate](docs/adr/0007-isolate-substrate.md)
- [Storage spike 2026-11-18](docs/spikes/2026-11-18-storage/RESULTS.md)
