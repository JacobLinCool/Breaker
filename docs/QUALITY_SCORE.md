# Quality Score

This is the quality ledger for documentation and implementation readiness.

## Current Grades

| Area | Grade | Evidence | Next Upgrade |
| --- | --- | --- | --- |
| Architecture docs | B | The workspace boundaries, dependency direction, invariants, CLI entrypoints, relay boundary, and CLI-hosted web interface are implemented and documented. | Add architecture-level tests around adapter artifacts and state recovery. |
| Planning hygiene | C+ | Plan locations and lifecycle are defined, and the prototype debt is explicit, but there is no committed execution plan yet. | Add a versioned V0 plan if the project continues beyond this prototype. |
| Reliability guidance | B- | SQLite persistence, atomic policy writes, fail-closed quota consumption, expiry, and replay checks are implemented and unit-tested. Crash-recovery behavior is not yet exercised. | Add interrupted-write and concurrent-process tests. |
| Security guidance | B | Ed25519 signatures, protected identity storage, fixed-field CBOR payloads, identity/policy matching, expiry, and replay checks are implemented and tested. Key rotation and published vectors remain open. | Specify key rotation and add external golden vectors. |
| Delivery | B | GitHub Actions checks Rust formatting, tests, Clippy, and relay type-checking; tagged releases build native CLI archives with checksums. | Add a clean-install smoke test against a published release. |

## Known Gaps

- The protocol is fixed for V0, but no independently published golden vectors or migration story exists.
- Adapter artifacts are generated and tested as scripts; installation into each agent's user configuration remains an explicit integration step.

Update this file after each major bootstrap or implementation milestone. Replace grades with evidence from code and tests rather than optimism.
