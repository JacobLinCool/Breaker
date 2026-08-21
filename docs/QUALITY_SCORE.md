# Quality Score

This is the quality ledger for documentation and implementation readiness.

## Current Grades

| Area | Grade | Evidence | Next Upgrade |
| --- | --- | --- | --- |
| Architecture docs | A- | `PRODUCT.md`, `DESIGN.md`, owning technical docs, and the v0.2/v0.3 execution plans describe the owner App, Companion PWA, local authorization, relay, pairing, push, and integration boundaries. | Add generated API schema documentation. |
| Planning hygiene | A | The v0.2 browser App and v0.3 Companion execution plans are versioned, include risks and release gates, and are archived under `completed/` with verification evidence. | Keep the same completion discipline for the next release. |
| Reliability guidance | B- | SQLite persistence, atomic owner-only writes for every state file, fail-closed quota consumption, expiry, and replay checks are implemented and unit-tested. Crash-recovery behavior is still not exercised. | Add interrupted-write and concurrent-process tests. |
| Security guidance | A- | Adds desktop-issued and phone-accepted signed pairing, persisted/verified denial proofs, one-use display receipts, loopback Host/Origin/session/content-type/no-CORS gates, stable API errors, and preview-hashed integration changes. | Bind relay read signatures to an audience; encrypt reasons to the partner. |
| Delivery | A- | GitHub Actions checks Rust formatting, tests, Clippy, TypeScript, relay/Companion tests, the PWA build, and a Cloudflare dry run; an opt-in production environment applies migrations before deployment. Tagged releases build native CLI archives with checksums. | Add a clean-install smoke test against a published release. |
| Cross-implementation agreement | B+ | `tests/vectors/protocol.json` pins request versions, grants, pairing field order, and every `BRRELAY1-*` literal; TypeScript independently verifies its authorization subset. | Extend vectors to Policy v2 ids. |

## Known Gaps

- Codex still requires the user to approve a non-managed user hook in `/hooks` after the atomic configuration merge.
- Reasons are cleartext to whoever operates the relay.
- Relay read signatures remain replayable inside the short clock-skew window and are not audience-bound.
- Hosted PWA code can invoke its non-exportable device key if the deployment
  origin is compromised; a native hardware-backed confirmation surface remains
  future work.

Update this file after each major bootstrap or implementation milestone. Replace grades with evidence from code and tests rather than optimism.
