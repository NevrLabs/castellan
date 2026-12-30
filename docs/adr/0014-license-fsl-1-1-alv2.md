# ADR 0014: License under FSL-1.1-ALv2

**Status: Accepted (owner decision 2026-12-31).**

## Decision

Castellan is published under the Functional Source License 1.1 with the Apache 2.0 future license (SPDX `FSL-1.1-ALv2`), and the repository stays public. `LICENSE` is the canonical fsl.software template with the notice filled in (2026, NevrLabs). Every crate manifest declares `license = "FSL-1.1-ALv2"`; this replaces the `Apache-2.0 OR MIT` that three crates (fence, guest, microvm) carried without a decision behind it.

## Why

The owner's decision, verbatim: "Castellan should be public, yes. FSL with Apache license."

Before this, the public repository had no license file, so a reader had no grant at all, and three crates named a permissive license nobody had chosen.

## Consequences

- Anyone may use, change and redistribute the Software for any purpose except a Competing Use, which `LICENSE` defines: a commercial product or service that substitutes for Castellan, substitutes for another product or service NevrLabs offers using the Software and that exists when that version is made available, or offers the same or substantially similar functionality. `LICENSE` governs over this summary.
- Each version is additionally licensed under Apache 2.0 two years after that version is made available. The date belongs to the version, not to the project.
- NevrLabs products built on Castellan, including Stellarc's use of its CLI and HTTP API, are the licensor's own use and are not restricted.
- Third-party dependencies keep their own licenses (ADR 0001: `rustic_core` and `rustic_backend` are Apache-2.0 OR MIT).
- The SPDX identifier is `FSL-1.1-ALv2`; `FSL-1.1-Apache-2.0` is not on the SPDX list and is rejected by cargo.
