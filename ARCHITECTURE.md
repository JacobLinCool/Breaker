# Architecture Overview

This is the code map for the implemented Rust workspace. Product behavior and wire-format details live in [README.md](README.md); the serverless relay is a data-exchange surface, while the partner web interface is hosted by the CLI.

## Components

- `breaker-core` owns crypto, protocol encoding, policy, quota, and SQLite state.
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

Cross-cutting security and failure rules are owned by [Security Requirements](docs/SECURITY.md) and [Reliability Requirements](docs/RELIABILITY.md).

## Entry Points

The `breaker` binary implements the CLI listed in [README.md](README.md), including local `web` hosting and relay `request --send`/`sync` commands. Core behavior is covered by library tests and the CLI flow tests in `crates/breaker-cli/tests/`.
