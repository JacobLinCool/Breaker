# AGENTS.md

This is the agent entrypoint for Breaker. Use the reading path below to find the single source of truth for product behavior, code structure, and engineering constraints.

## Reading Order

1. [README](README.md) — product, protocol, CLI, and release scopes
2. [Architecture Overview](ARCHITECTURE.md) — implemented code boundaries
3. [Security Requirements](docs/SECURITY.md) — trust and secret-handling rules
4. [Reliability Requirements](docs/RELIABILITY.md) — operational guarantees and checks
5. [Planning System](docs/PLANS.md) — execution-plan conventions
6. [Quality Ledger](docs/QUALITY_SCORE.md) — documentation and implementation gaps
7. [Documentation Debt Tracker](docs/exec-plans/tech-debt-tracker.md)
8. [Reference Catalog](docs/references/index.md)

## Working Rules

- Keep each fact in its owning document; link to it instead of copying it.
- The Rust V0 surface is in `crates/`; use `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` before handoff.
- Keep the serverless relay limited to data exchange; keep V2 web signing inside the CLI and separate from the offline authorization flow.
- Update the owning document when behavior, boundaries, or engineering constraints change.
