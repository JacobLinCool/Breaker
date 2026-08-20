# Mobile Companion v0.3

## Scope

Add an installable Cloudflare-hosted Companion PWA for trusted partners. The
phone receives privacy-preserving Web Push notifications, verifies signed
requests locally, and signs grants or denials with a device-local key. Desktop
Breaker remains the authority for policy, agent hooks, quota consumption, and
grant redemption.

## Affected Boundaries

- Cloudflare Worker routing, D1 schema, and push delivery
- Browser-side Ed25519 identity, pairing, verification, and signing
- Relay read and push-subscription authentication messages
- PWA installation, offline shell, notification permission, and revocation
- GitHub Actions verification and Cloudflare deployment
- Product, protocol, architecture, security, reliability, and operator docs

## Execution Sequence

1. Extend the shared protocol implementation and vectors for browser-created
   pairing codes, grants, denials, and authenticated push subscriptions.
2. Add the Companion PWA, IndexedDB-backed non-exportable identity, service
   worker, bilingual mobile interface, and pairing QR flow.
3. Persist authenticated subscriptions in D1 and send minimal Web Push payloads
   after a request is stored, removing expired subscriptions deterministically.
4. Add build, CI, migration, secret, and production deployment workflows.
5. Run protocol, Worker, Rust, browser, accessibility, and deployment dry-run
   gates before release.

## Risks and Mitigations

- **Hosted-code signing risk:** The private key is non-exportable and stays in
  IndexedDB, but compromised same-origin JavaScript could still request a
  signature. The App states this accepted PWA risk; device revocation is
  explicit, and desktop secrets are never copied to the phone.
- **Notification privacy:** Push payloads contain only a generic event and
  request id. Names, reasons, quota, policy ids, and signed tokens are fetched
  only after the PWA opens and authenticates.
- **Subscription forgery:** Subscribe and unsubscribe operations require a
  fresh scope-separated Ed25519 signature by the device identity.
- **Push availability:** Request publication does not depend on push delivery.
  Dead endpoints are removed on 404/410; the signed inbox remains authoritative.
- **Protocol drift:** Every new `BRRELAY1-*` literal and browser-created token is
  pinned by shared TypeScript tests and the Rust-generated protocol vectors.
- **Cloud misconfiguration:** CI builds the exact deploy directory, validates
  Wrangler configuration, and performs deployment only after all gates pass.

## Acceptance Checks

- Pairing, grant, denial, read, subscribe, and unsubscribe signatures match Rust
  and TypeScript vectors.
- A device identity is non-exportable, survives reload, and can be reset only by
  an explicit destructive action after any relay subscription is removed.
- Inbox fields are rendered only from a locally verified request token.
- Grant controls enforce `1..max_turns`, lock while submitting, and display the
  exact signed decision before confirmation.
- Push subscription endpoints require signed ownership and reject malformed,
  oversized, stale, or cross-scope requests.
- Push payloads contain no requester name, reason, policy id, public key, quota,
  or signed token.
- iOS installation and permission instructions reflect the Home Screen and
  user-gesture requirements; unsupported browsers fail closed with recovery.
- Desktop and mobile browser captures cover English and Traditional Chinese,
  keyboard focus, offline, empty, pending, expired, granted, and denied states.
- The cached canonical App Shell reloads offline, does not cache API responses,
  and preserves a copyable signed pairing code when QR generation is unavailable.
- `cargo fmt --all -- --check`
- `cargo test --workspace`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `pnpm build`
- `pnpm typecheck`
- `pnpm test`
- `wrangler deploy --dry-run`

## Unresolved Decisions

None. The Companion is a partner approval surface, not a cloud replacement for
desktop Breaker. Native Secure Enclave/Keychain-backed signing remains outside
this PWA release.

## Completion Evidence

- Rust formatting, workspace tests, and warning-free Clippy pass with the lockfile.
- All three TypeScript programs type-check; 20 protocol, Worker, security, PWA,
  localization, cache-integrity, and atomic-decision tests pass.
- The content-addressed Companion build and Wrangler deployment dry run pass.
- Local D1 migrations through `0006_decision_invariants.sql` apply cleanly.
- Browser review covered 390 px mobile and 1440 px desktop surfaces, bilingual
  persistent chrome, route and replaced-DOM focus, draft preservation, cold
  offline recovery, and fail-closed device reset.
- An independent Impeccable finish review returned `ship` with no material fixes.
