# Reliability

Reliability guidance for the authorization boundary and optional relay.
Authorization-critical state remains local. [Policy](POLICY.md) owns quota and
partner behavior; [Protocol](PROTOCOL.md) owns object lifecycle and transport
flows.

## Service Expectations

- Direct exchange must work after setup without a central server or network availability.
- Manual transport may lose or duplicate objects; malformed or unavailable input must not authorize a turn.
- SQLite preserves quota and redemption state across normal restarts.
- The serverless relay remains a delivery convenience, not an authorization dependency; the App keeps direct exchange explicit when it is unavailable.

## Critical Failure Modes

- Failed authorization checks must not add quota.
- Hook failure, unsupported agent versions, malformed configuration, permission errors, and explicitly disabled hooks must block rather than pass an undecidable prompt through.
- Interrupted writes must not corrupt usage or redemption state; recovery tests are required for storage changes.
- Integration apply must back up, atomically replace, and reparse the agent configuration. A changed preview hash must require a new review.
- The App must not claim protection until policy, partner, install receipt, and an actual hook ping all exist.

## Availability of the human

- A partner who does not answer must cost minutes, not a day. A request expires after `request_expiry_secs`, and a requester can free the slot immediately by cancelling their own request; neither consumes a grant round, so re-addressing to somebody else is as strong as the first ask.
- Configure several partners while things are calm. Consecutive additions compose into one pending future set, and the latest addition restarts the full relaxation delay, so adding somebody is not a remedy available at the moment of being blocked. Other policy edits still discard a pending relaxation and report that action explicitly.
- Removing a partner is immediate while at least one remains, which is the recovery path for a lost or compromised key.

## Browser and transport recovery

- A relay URL is saved only after exact health/version negotiation. No compatibility format is guessed.
- A relay denial without a valid partner proof leaves the local request unchanged and surfaces a recovery action.
- A relay polling failure stops automatic checks, remains visible in the live region, and offers explicit retry or cancel-and-use-direct-exchange actions. It never changes transport silently.
- Grant and denial controls lock while the operation runs. A stale display receipt requires refreshing the verified request.
- Relay decisions are mutually exclusive. Publishing a grant inserts the exact
  grant token and conditionally changes the request to `granted` in one D1
  batch; a denial conditionally writes its verified proof. After either write,
  the Worker reads back the exact proof and rejects any competing or partial
  state instead of reporting success.
- Pairing and request expiry are ordinary states with a restart path; they never authorize through a fallback. A phone persists its exact signed acceptance before publication, so an interrupted or offline submission retries the same bytes. The relay accepts that exact retry idempotently and rejects a competing phone.
- Local-day resets are calculated from the next calendar date in the IANA zone, including DST transitions.

## Companion and notification recovery

- Request creation commits to D1 before notification work begins. Push delivery
  is never an authorization or publication dependency; opening the signed Inbox
  remains the recovery when a notification is delayed or lost.
- Push endpoints returning 404 or 410 are deleted. Other delivery failures are
  logged without endpoint, key, identity, reason, or token content and do not
  mutate the request.
- The service worker caches only the canonical `/` application shell and static
  assets. API traffic is never cached, and an offline screen cannot grant or
  decline. An offline API attempt receives a synthetic non-cacheable `503`, and
  a cold Inbox shows a retryable unavailable state instead of an indefinite
  loading skeleton. Each build derives its cache name from the complete shell
  contents, so a deployment cannot keep old HTML beside new JavaScript. Pairing
  begins on the online desktop; if the phone cannot publish its signed
  acceptance, the verified invitation and exact acceptance stay available for
  an explicit retry. There is no offline or camera-based fallback.
- Notification permission is requested only from a named user action. iOS users
  receive Home Screen installation guidance before that action; unsupported or
  denied permission stays an explicit non-protected state.
- Desktop recovery from unsupported or malformed persisted state is an
  explicit, recoverable boundary. `breaker app --reset` atomically renames the
  complete dedicated state directory to an adjacent timestamped backup before
  opening a new store. It first proves every top-level entry belongs to Breaker
  and refuses mixed-use directories rather than risking partial cleanup.
- Reset removes the authenticated relay subscription before deleting the local
  non-exportable key. If that cleanup cannot complete, reset fails closed and
  preserves the key so the person can retry. Service-worker lookup is bounded,
  every reset control locks while cleanup runs, and storage failures surface a
  localized retry action. Desktop partner authorization must still be revoked
  separately.

## Validation

Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `pnpm build`, `pnpm typecheck`, `pnpm test`, and a Wrangler deployment dry run. Browser releases also cover desktop/narrow layouts, the phone Companion, keyboard focus, both locales, two local homes, relay grant/denial/reassignment, push opt-in states, and direct exchange. Storage changes need restart, interruption, and concurrency coverage, including a grant/denial race that leaves exactly one verified proof.

See the [Quality Ledger](QUALITY_SCORE.md) and [Planning System](PLANS.md) for current readiness and follow-up work.
