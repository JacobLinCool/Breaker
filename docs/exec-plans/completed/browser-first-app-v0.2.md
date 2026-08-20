# Browser-first App v0.2

## Scope

Replace the partner-only web console with one loopback-only browser application that covers initial setup, policy status, pairing and authorization, owner requests, partner review, relay synchronization, guided offline exchange, and agent integration installation. Keep low-level request/grant/redeem commands for automation and diagnosis.

## Affected Boundaries

- CLI entry points and local HTTP server
- Embedded HTML, CSS, and ES modules
- Policy wire and persisted policy state
- Local preferences, contacts, integration health, requests, and grants
- Pairing tokens and protocol test vectors
- Relay denial persistence and verification
- Codex and Claude hook configuration
- Product, architecture, protocol, policy, security, reliability, and README documentation

## Execution Sequence

1. Establish `PRODUCT.md`, Policy v2, preferences, pairing, integration state, and denial-proof contracts.
2. Replace `breaker web` and fragment installation with `breaker app`, `breaker hook`, integration preview/apply, and `/api/v1`.
3. Build the bilingual task-first application shell and complete setup, owner, partner, relay, and manual journeys.
4. Update the relay implementation, protocol vectors, and all owning documents.
5. Run focused tests, browser journeys, accessibility and visual review, then all repository quality gates.

## Risks and Mitigations

- **Protocol divergence:** Any positional wire change is pinned in `tests/vectors/protocol.json` and tested in Rust and TypeScript.
- **Display-to-sign mismatch:** Signing actions use a short-lived server-side display receipt derived from the exact verified object shown to the user.
- **Local-server request forgery:** Every API route enforces loopback Host, same Origin, a per-process session header, JSON content type for writes, no CORS, CSP, and frame denial.
- **Configuration loss:** Integration changes are previewed with a content hash, backed up, atomically merged, reparsed, and verified while preserving unrelated hooks.
- **False readiness:** Protection remains inactive until policy, an authorized partner, installed hook configuration, and an actual hook ping are all present.
- **Time-zone errors:** Period calculation and previews use IANA zones with DST boundary tests.
- **Legacy ambiguity:** v0.2 rejects Policy v1 and removes deprecated command paths rather than guessing or silently migrating.

## Acceptance Checks

- Policy v2 validation and local-midnight/DST tests
- Pairing signature, tamper, expiry, import, and authorization-direction tests
- Relay grant, signed denial, reassignment, and concurrent redemption tests
- Host, Origin, session, content type, CSP, frame, no-CORS, QR size, relay-version, and display-receipt security tests
- Codex and Claude preview hash, backup, atomic merge, idempotence, preservation, version rejection, and hook-ping tests against temporary homes
- Two-home browser journeys for setup, pairing, quota exhaustion, grant and auto-redeem, denial and reassignment, and offline exchange
- Desktop and narrow-screen keyboard, focus, bilingual, long-content, loading, empty, offline, expired, and conflict states
- `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `pnpm typecheck`
- `pnpm test`

## Unresolved Decisions

None. Product and security boundaries are fixed by the approved v0.2 brief; implementation details may evolve without weakening those boundaries.

## Completion

Completed on 2026-08-21. The repository gates, two-home browser grant and denial journeys, relay failure recovery, desktop/mobile bilingual captures, Impeccable finish review, and design-system documentation all passed.
