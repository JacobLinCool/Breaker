# Architecture Overview

This is the code map for the implemented Rust workspace. The [README](README.md)
is the user guide, [Policy](docs/POLICY.md) owns quota and policy-change behavior,
and [Protocol](docs/PROTOCOL.md) owns signed objects and transport flows. The
serverless relay is a data-exchange surface, while the partner web interface is
hosted by the CLI.

## Components

- `breaker-core` owns crypto, protocol encoding, policy, quota, local contacts, and SQLite state.
- `breaker` owns CLI parsing, user-facing output, and adapter artifact generation.
- Generated adapter artifacts call the CLI's atomic `consume` operation before a prompt is forwarded.

## Layers and Dependency Direction

The implemented dependency direction is:

```text
Agent adapters / CLI
        ↓
Local orchestration and state
        ↓
Policy + quota + authorization protocol
        ↓
Cryptographic encoding and signature verification
```

## Flow and Boundaries

```text
Agent hook / CLI
      ↓
breaker-core orchestration
      ↓
policy + quota + signed protocol
      ↓
local TOML and SQLite state
```

Transport is outside authorization: manual exchange is the V0 transport, and the V1 stateless Cloudflare Worker delivers signed objects through D1 but cannot mint grants or use Durable Objects. V2 keeps private-key operations in the local CLI web server.

Because the Worker is stateless by mandate, it has no nonce store, so replay of a
read credential inside its clock-skew window is structural rather than an
oversight. That is why the window is kept tight and why the credential travels in
headers, out of request logs.

The CLI never renders or acts on relay-supplied fields; it decodes and verifies
tokens itself and signs only bytes it has displayed. `crates/breaker-cli/src/web.rs`
owns that boundary.

Cross-cutting security and failure rules are owned by [Security Requirements](docs/SECURITY.md) and [Reliability Requirements](docs/RELIABILITY.md).

## Entry Points

The `breaker` binary implements the CLI introduced in [README.md](README.md),
including local `web` hosting and the relay `request --send` / `inbox` /
`grant <n>` / `sync` commands. Core behavior is covered by library tests and the
CLI flow tests in `crates/breaker-cli/tests/`.

The Rust and TypeScript implementations of the wire format are independent and are
held in agreement by `tests/vectors/protocol.json`: `breaker-core` generates and
asserts it, `src/protocol.test.ts` consumes it. Nothing else in the build binds
them, so an arity or literal change that skips the vectors will pass CI and fail
at runtime.
