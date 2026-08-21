# Architecture Overview

This is the code map for the implemented Rust workspace. The [README](README.md)
is the user guide, [Policy](docs/POLICY.md) owns quota and policy-change behavior,
and [Protocol](docs/PROTOCOL.md) owns signed objects and transport flows. The
serverless relay is an untrusted data-exchange surface that also serves an
optional partner Companion PWA, while the complete owner App is embedded in the
Rust binary and hosted on loopback.

## Components

- `breaker-core` owns crypto, Policy v2 local-day calculation, pairing, request/grant encoding, preferences, contacts, quota, and SQLite state.
- `breaker` owns CLI parsing, the loopback App server, embedded HTML/CSS/ES modules, relay client, desktop invitation QR generation, and integration planning/apply.
- The TypeScript Worker owns D1 delivery, authenticated push subscriptions,
  privacy-minimal Web Push, and static Companion assets. The Companion reuses
  the same TypeScript token implementation to verify requests and create grants.
- Installed Codex and Claude hooks call `hook ping` at session start and the atomic `hook consume` before a prompt is forwarded.

## Layers and Dependency Direction

The implemented dependency direction is:

```text
Embedded browser App / hooks / low-level CLI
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

Transport is outside authorization: direct exchange and the Cloudflare Worker
deliver signed objects, but neither can mint or redeem grants. Desktop
private-key operations, verified rendering receipts, quota writes, invitation
creation, QR generation, and integration changes remain in the loopback Rust process. A
Companion device owns a separate non-exportable browser key and may sign only as
the partner identity that desktop Breaker explicitly authorized.

Direct denials use the same partner signature as relay denials, wrapped in a
Rust-owned `BRDENY1` token for one-copy offline exchange. The relay never
interprets that envelope.

Because the Worker has no nonce store, replay of a
read credential inside its clock-skew window is structural rather than an
oversight. That is why the window is kept tight and why the credential travels in
headers, out of request logs.

D1 stores request delivery, one-use pairing handshakes, signed denial proofs,
and authenticated Web Push subscriptions. A pairing row contains a signed
desktop invitation and, at most once, a signed phone acceptance; the desktop
polls and verifies that acceptance before importing a contact. Push is
availability-only: a failed notification does not alter request state, and dead
404/410 endpoints are removed. The payload contains only a generic event and
request id; the PWA fetches the signed request after opening.

The App never renders or acts on relay-supplied payload copies. It decodes signed
tokens locally and signs only a token associated with a server-side display
receipt. `crates/breaker-cli/src/relay.rs` owns untrusted transport;
`crates/breaker-cli/src/app.rs` owns the loopback request boundary;
`crates/breaker-cli/src/integration.rs` owns previewed configuration changes.
The Companion follows the same human-before-hash rule in `companion-src/app.ts`:
it ignores envelopes whose signed token fails verification or addresses another
partner, then signs the exact verified request shown in the confirmation band.

Cross-cutting security and failure rules are owned by [Security Requirements](docs/SECURITY.md) and [Reliability Requirements](docs/RELIABILITY.md).

## Entry Points

The primary entry point is `breaker app`. `breaker web` and fragment-based
`breaker install` are removed. Low-level `request`, `inbox`, `grant`, `deny`,
`redeem`, and `sync` remain for automation and diagnosis. Agent configurations
are backed up and atomically merged only after their preview hash is confirmed.
Unsupported or malformed persisted state never enters a compatibility parser.
The explicit `breaker app --reset` boundary atomically renames the dedicated
state directory to a timestamped sibling before constructing a fresh store.

The Rust and TypeScript implementations of the wire format are independent and are
held in agreement by `tests/vectors/protocol.json`: `breaker-core` generates and
asserts it, `src/protocol.test.ts` consumes it. Nothing else in the build binds
them, so an arity or literal change that skips the vectors will pass CI and fail
at runtime.
