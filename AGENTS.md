# AGENTS.md

This is the agent entrypoint for Breaker. Use the reading path below to find the single source of truth for product behavior, code structure, and engineering constraints.

## Reading Order

1. [README](README.md) — product overview, user workflows, CLI quickstart, and release scope
2. [Policy](docs/POLICY.md) — quota, grant schedule, partner, and policy-change behavior
3. [Protocol](docs/PROTOCOL.md) — signed objects, lifecycle, and transport flows
4. [Architecture Overview](ARCHITECTURE.md) — implemented code boundaries
5. [Security Requirements](docs/SECURITY.md) — trust and secret-handling rules
6. [Reliability Requirements](docs/RELIABILITY.md) — operational guarantees and checks
7. [Planning System](docs/PLANS.md) — execution-plan conventions
8. [Quality Ledger](docs/QUALITY_SCORE.md) — documentation and implementation gaps
9. [Documentation Debt Tracker](docs/exec-plans/tech-debt-tracker.md)
10. [Reference Catalog](docs/references/index.md)

## Working Rules

- Keep each fact in its owning document; link to it instead of copying it.
- The Rust V0 surface is in `crates/`; use `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` before handoff. The relay has its own gates: `pnpm typecheck` and `pnpm test`.
- Keep the serverless relay limited to data exchange; keep V2 web signing inside the CLI and separate from the offline authorization flow.
- Treat everything the relay says as untrusted. Decode and verify tokens locally, render only verified fields, and sign only bytes that were displayed.
- The wire format is implemented twice. Anything touching payload arity, field order, version gates, or a `BRRELAY1-*` literal must go through `tests/vectors/protocol.json`, which is the only thing holding the two implementations in agreement.
- Update the owning document when behavior, boundaries, or engineering constraints change.
