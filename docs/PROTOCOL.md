# Protocol

This document owns Breaker's signed request and grant objects, their lifecycle,
and the manual, relay, and web flows that carry them. Policy behavior lives in
[Policy](POLICY.md); threat analysis and accepted risks live in
[Security](SECURITY.md).

## Authorization model

Each identity is an Ed25519 key pair represented publicly as `brpk_...`.

```text
requester signs request → partner verifies and decides
partner signs grant     → requester verifies and redeems
```

Transport never authorizes a turn. Manual messages, the relay, and the local web
console carry signed objects; only a configured partner signature can add quota.

## Token encoding

Requests begin with `BRREQ1-` and grants with `BRGRANT1-`. The suffix is
unpadded URL-safe base64 containing:

```text
fixed-arity CBOR payload || 64-byte Ed25519 signature
```

The signature covers the exact CBOR payload bytes. Text fields are UTF-8 and
bounded to 4096 bytes. A reason may be empty, but it rejects C0/C1 control
characters other than tab and newline, plus Unicode bidi overrides that could
make displayed text differ from what was signed.

## Request

New requests use payload version 2. The decoder also accepts version 1 requests,
which have the same first eleven fields but no `reason`.

| Position | Field | Meaning |
| --- | --- | --- |
| 0 | `version` | `2` for a request carrying a reason. |
| 1 | `request_id` | Random `req_...` identifier. |
| 2 | `requester` | Public key that signs the request. |
| 3 | `partner` | Configured public key being asked. |
| 4 | `policy_id` | Exact policy under which the request was opened. |
| 5 | `period_start` | Quota period shared by the request and any grant. |
| 6 | `grant_index` | Zero-based grant round. |
| 7 | `max_turns` | Maximum turns the partner may grant. |
| 8 | `grant_expiry_secs` | Lifetime to use when the partner creates a grant. |
| 9 | `issued_at` | Request issue time. |
| 10 | `expires_at` | Request expiry time. |
| 11 | `reason` | Optional human-readable explanation, signed with every other field. |

The requester may open a request only after exhausting quota, while the grant
schedule has another round, while the per-period request budget remains, and
while no other local request is pending in that period.

## Grant

Grants use payload version 1:

| Position | Field | Meaning |
| --- | --- | --- |
| 0 | `version` | `1`. |
| 1 | `grant_id` | Random `gr_...` identifier. |
| 2 | `request_id` | Request being authorized. |
| 3 | `requester` | Identity that may redeem the grant. |
| 4 | `issuer` | Partner public key that signs the grant. |
| 5 | `policy_id` | Policy copied from the request. |
| 6 | `period_start` | Period copied from the request. |
| 7 | `grant_index` | Round copied from the request. |
| 8 | `turns` | Positive number no greater than the request maximum. |
| 9 | `issued_at` | Grant issue time. |
| 10 | `expires_at` | Grant expiry time. |

Denial is a separate action; a zero-turn grant is invalid. A valid grant must be
signed by the request's designated partner before the request expires.

Redemption re-verifies the grant signature and checks the local identity,
currently configured partner, current policy id, current period, open grant
round, schedule maximum, expiry, locally stored request, and request status. The
SQLite transaction rejects concurrent or replayed redemption of the same round.

## V0: manual exchange

Manual exchange needs no server:

```text
requester ── BRREQ1 token ──▶ partner
requester ◀─ BRGRANT1 token ─ partner
```

The tokens can travel through any channel. Both sides decode and verify locally;
loss, duplication, or modification can only cause the operation to fail.

## V1: relay exchange

The Cloudflare Worker stores request and grant tokens in D1 and exposes delivery
operations used by these commands:

```console
breaker request --to alice --reason "..." --send
breaker inbox
breaker grant 1 --turns 5
breaker sync
```

The relay independently verifies token signatures before storing them, but the
CLI never trusts relay-supplied copies of signed fields. It decodes the token
again and renders only verified fields.

`breaker inbox` stores the displayed position, request id, and exact token in a
local snapshot. `breaker grant 1` resolves position 1 from that snapshot rather
than refetching the inbox, then re-verifies the token and signs the exact request
bytes that were displayed. A newly arriving request therefore cannot shift the
number onto another decision.

Relay reads require the identity owner's signature over a timestamped,
scope-separated message sent in headers:

```text
BRRELAY1-INBOX:{partner}:{timestamp}
BRRELAY1-SYNC:{requester}:{timestamp}
BRRELAY1-REQUEST:{request_id}:{timestamp}
```

A partner denial signs `BRRELAY1-DENY:{request_id}`. The stateless Worker checks
read timestamps within a tight clock-skew window but has no nonce store. See
[Security](SECURITY.md) for replay and metadata risks.

## V2: local web approval

`breaker web` hosts the partner console from the CLI, on
`127.0.0.1:8788` by default. The browser contains no private key. It asks the
local CLI server to fetch, verify, display, and sign.

The console renders fields decoded from each signed request token. A grant signs
the exact request bytes the partner was shown, and the CLI publishes the result
to the relay. Host, Origin, session-token, content-type, CSP, and frame checks
protect the loopback surface; their requirements are owned by
[Security](SECURITY.md).

## Cross-implementation agreement

Rust creates and consumes authorization objects. TypeScript independently
decodes and verifies them at the relay. Their only executable agreement is
[`tests/vectors/protocol.json`](../tests/vectors/protocol.json), which covers
request versions 1 and 2, grants, and every `BRRELAY1-*` literal.

Any change to payload arity, field order, version gates, prefixes, signed read
messages, or denial messages must update the vectors and both implementations in
one change. Run:

```console
cargo test --workspace
pnpm test
```
