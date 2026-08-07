# Reliability

Reliability guidance for the V0 authorization boundary and optional V1 relay. Authorization-critical state remains local.

## Service Expectations

- V0 must work after setup without a central server or network availability.
- Manual transport may lose or duplicate objects; malformed or unavailable input must not authorize a turn.
- SQLite preserves quota and redemption state across normal restarts.
- The V1 serverless relay remains a delivery convenience, not an authorization dependency; the V2 CLI can continue signing locally when the relay is unavailable.

## Critical Failure Modes

- Failed authorization checks must not add quota.
- Adapter failure must block an undecidable quota check rather than pass an exhausted prompt through.
- Interrupted writes must not corrupt usage or redemption state; recovery tests are required for storage changes.

## Validation

Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`. Storage changes also need restart, interruption, and concurrency coverage.

See the [Quality Ledger](QUALITY_SCORE.md) and [Planning System](PLANS.md) for current readiness and follow-up work.
