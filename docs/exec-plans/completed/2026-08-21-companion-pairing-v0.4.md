# Companion Pairing v0.4

## Objective

Replace the symmetric pairing-code exchange with one owner-initiated handshake:
desktop Breaker displays one QR and one short code, the Companion phone accepts
the invitation, and desktop Breaker verifies the signed acceptance before the
owner separately authorizes that contact as a partner.

## Scope

- Replace the existing `BRPAIR1` identity-introduction payload with a signed
  owner invitation and add one signed Companion acceptance payload.
- Add short-lived D1 pairing sessions and relay endpoints for publish, resolve,
  accept, and authenticated owner polling.
- Replace the local App's camera/import UI with invite display, waiting,
  fingerprint confirmation, contact import, and separate authorization.
- Replace the Companion's own QR and mutual-import UI with deep-link/short-code
  acceptance. The phone never asks a desktop camera to scan anything.
- Update protocol vectors, living docs, migrations, localized copy, and CI gates.

## Canonical Contract

### Owner invitation

`BRPAIR1-` contains fixed-arity CBOR followed by the owner's Ed25519 signature:

`version, pairing_id, requester, requester_display_name, relay_origin, code_hash, issued_at, expires_at`

- Version is exactly `1`; the former six-field payload is rejected.
- `relay_origin` is the exact configured relay origin and is checked by the
  Worker against its request origin.
- `code_hash` is lowercase SHA-256 of the normalized 12-character Crockford
  short code. The plaintext short code is not inside the signed token.
- The invitation expires after at most ten minutes.

### Partner acceptance

`BRPAIRACCEPT1-` contains fixed-arity CBOR followed by the phone identity's
Ed25519 signature:

`version, pairing_id, requester, partner, partner_display_name, issued_at, expires_at`

- It is accepted only for the exact stored invitation, requester, and time
  window.
- Desktop Breaker decodes and verifies the acceptance locally. Relay JSON is
  never authority.
- Import creates a contact only. Adding the partner key to policy remains a
  separate, explicit owner confirmation.

### Relay read authentication

Owner polling signs:

`BRRELAY1-PAIRING:{pairing_id}:{timestamp}`

The Worker verifies that signature against the requester embedded in the stored
invitation. A pending response contains no partner fields; an accepted response
contains only the signed acceptance token.

## UX Contract

1. Owner opens **Partners** in `breaker app` and chooses **Invite a partner**.
2. Local Rust publishes the signed invitation and renders a QR deep link plus a
   grouped 12-character short code. No desktop camera control exists.
3. Partner scans with the phone's system camera or enters the short code in the
   Companion PWA.
4. The phone locally verifies the invitation, then shows the requester's name,
   short fingerprint, expiry, and one explicit **Become their partner** action.
5. The phone signs and publishes its acceptance, then shows that the computer
   still has to confirm.
6. The desktop polls, verifies, and shows the partner's name and fingerprint.
7. The owner imports the contact, then separately confirms policy authorization.

## Security and Reliability

- The QR token remains in the URL fragment and is not sent in an HTTP path or
  query string.
- Manual codes have 60 bits of randomness, are single-session, expire in ten
  minutes, and resolve only to a signed invitation.
- A relay cannot change either identity, name, relay audience, expiry, or
  pairing id without invalidating a signature.
- A second, different acceptance for an already accepted invitation receives a
  conflict. Repeating the exact acceptance is idempotent.
- Expired invitations and acceptances fail closed and restart from a new owner
  invitation. There is no compatibility parser or fallback to mutual exchange.

## Acceptance Checks

- Rust tests cover invitation and acceptance round trips, tampering, expiry,
  audience, requester binding, legacy six-field rejection, and contact-only
  import.
- TypeScript tests consume the Rust protocol vectors and cover browser-created
  acceptance bytes.
- Worker tests cover publish, short-code resolve, accept, authenticated polling,
  conflict, expiry, content type, no CORS, and the new migration.
- Browser verification covers desktop invite/wait/confirm and phone
  deep-link/code/accept at narrow and wide widths in English and Traditional
  Chinese, including keyboard focus and expired/offline recovery.
- Final gates: Rust format/test/Clippy, PWA build/typecheck/tests, Wrangler dry
  run, Impeccable detector, Jacob checkpoint, push, production CI, and live
  health verification.

## Risks

- Existing deployed Companion identities remain valid device keys, but old
  pairing tokens do not. Users with no authorized desktop contact must create a
  new invitation.
- The relay sees pairing display names and timing metadata. It still cannot
  authorize a partner or mint a valid acceptance.
- Pairing requires the configured relay; direct request/grant exchange remains
  available after setup but is not a hidden pairing fallback.

## Completion Evidence

Completed on 2026-08-21.

- `cargo fmt --all -- --check`, `cargo test --workspace` (56 tests), and
  `cargo clippy --workspace --all-targets -- -D warnings` passed.
- `pnpm typecheck`, `pnpm test` (23 tests), `pnpm build`, and
  `pnpm deploy:dry-run` passed.
- The protocol vector suite verified Rust-created `BRPAIR1`, browser-created
  `BRPAIRACCEPT1`, both fixed CBOR layouts, and the `BRRELAY1-PAIRING` literal.
- A local Wrangler/D1 plus two-device integration smoke completed desktop
  invitation, short-code resolution, phone signature, identical acceptance
  retry, authenticated desktop polling, local verification, contact import,
  and confirmed that policy authorization remained false.
- Playwright verified the same visible flow at 390×844 and desktop widths in
  Traditional Chinese and English. The phone and desktop displayed the same
  partner fingerprint before import, and the imported contact still presented
  a separate **Authorize** action.
- The Impeccable detector returned no findings after the final visual changes.
- Legacy search found no phone-issued pairing token, desktop camera decoder,
  symmetric six-field parser, QR-decoding dependency, or compatibility alias;
  only the explicit retired-endpoint and legacy-shape rejection tests remain.
