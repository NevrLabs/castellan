# Castellan

Long-lived machines with cheap, deduplicated disk snapshots in S3. Branch from any snapshot onto Firecracker, Proxmox (VM or LXC) or Tart (Linux/macOS).

Castellan is a NevrLabs project. Stellarc and other clients use it as a compute provider through its CLI and HTTP API.

**Status:** concept. No implementation yet.

- [Initial concept](docs/concept.md)
- [ADR 0001: storage engine](docs/adr/0001-storage-engine-rustic-core.md)
- [Storage spike 2026-11-18](docs/spikes/2026-11-18-storage/RESULTS.md)
