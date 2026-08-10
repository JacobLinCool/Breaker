# Reliability

Reliability guidance for the authorization boundary and optional relay.
Authorization-critical state remains local. [Policy](POLICY.md) owns quota and
partner behavior; [Protocol](PROTOCOL.md) owns object lifecycle and transport
flows.

## Service Expectations

- V0 must work after setup without a central server or network availability.
- Manual transport may lose or duplicate objects; malformed or unavailable input must not authorize a turn.
- SQLite preserves quota and redemption state across normal restarts.
- The V1 serverless relay remains a delivery convenience, not an authorization dependency; the V2 CLI can continue signing locally when the relay is unavailable.

## Critical Failure Modes

- Failed authorization checks must not add quota.
- Adapter failure must block an undecidable quota check rather than pass an exhausted prompt through.
- Interrupted writes must not corrupt usage or redemption state; recovery tests are required for storage changes.

## Availability of the human

- A partner who does not answer must cost minutes, not a day. A request expires after `request_expiry_secs`, and a requester can free the slot immediately by cancelling their own request; neither consumes a grant round, so re-addressing to somebody else is as strong as the first ask.
- Configure several partners while things are calm. Consecutive additions compose into one pending future set, and the latest addition restarts the full relaxation delay, so adding somebody is not a remedy available at the moment of being blocked. Other policy edits still discard a pending relaxation and report that action explicitly.
- Removing a partner is immediate while at least one remains, which is the recovery path for a lost or compromised key.

## Validation

Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `pnpm typecheck`, and `pnpm test`. Storage changes also need restart, interruption, and concurrency coverage.

See the [Quality Ledger](QUALITY_SCORE.md) and [Planning System](PLANS.md) for current readiness and follow-up work.
