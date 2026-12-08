# Castellan

Branchable, snapshotable, image-based sandboxes and isolates for agents and people — ephemeral or persistent — with cheap, deduplicated filesystem snapshots in S3 and branching from any snapshot.

Castellan is a NevrLabs project. Stellarc and other clients use it through its CLI and HTTP API; later it also deploys Stellarc-managed apps.

**Status:** concept r0.6.4 and provider spikes. The first slice (guest agent and microVM adapter) is not built. No live control plane or CLI yet.

The tenant object is an **isolate**: create from an image, exec, move files, snapshot, branch, destroy. The backend is hidden. The **proposed** default is a Firecracker microVM ([ADR 0007](docs/adr/0007-isolate-substrate.md), status *proposed*; the owner answers concept §11 Q10 before live work).

The operator console demo at `docs/ui/index.html` is untracked work in progress and predates r0.6: it still shows the machine model. Open it as a local file; token creation and revocation are simulated and reset on reload. No frontend build is needed. See the UI baseline and inventory/token design (ADRs 0002 and 0003, also untracked in this branch).

- [Concept r0.6.4](docs/concept.md)
- [Work map](docs/plan/MAP.md)
- [ADR 0001: storage engine](docs/adr/0001-storage-engine-rustic-core.md)
- [ADR 0007: isolate substrate](docs/adr/0007-isolate-substrate.md)
- [Storage spike 2026-11-18](docs/spikes/2026-11-18-storage/RESULTS.md)
