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

Transport never authorizes a turn. Manual messages, the relay, and the local App
carry signed objects; only a configured partner signature can add quota.

## Pairing

Pairing is a two-signature handshake initiated by the protected desktop. The
desktop never needs a camera, and the public Companion never creates an owner
invitation.

The desktop signs a ten-minute `BRPAIR1-` invitation:

| Position | Field | Meaning |
| --- | --- | --- |
| 0 | `version` | `1`. |
| 1 | `pairing_id` | Random `pair_...` identifier. |
| 2 | `requester` | Desktop identity and invitation signature verifier. |
| 3 | `requester_display_name` | Requester name verified and shown on the phone. |
| 4 | `relay_origin` | Exact HTTPS or loopback HTTP origin for this handshake. |
| 5 | `code_hash` | SHA-256 of the normalized 12-character short code. |
| 6 | `issued_at` | Issue time. |
| 7 | `expires_at` | At most ten minutes after issue. |

The full token appears only in a QR deep link fragment. As an alternative, a
60-bit Crockford Base32 code resolves the same invitation through its signed
hash. The Worker verifies the invitation, its relay audience, code preimage,
and expiry before storing it.

After locally verifying the desktop signature, origin, time window, display
name, and short fingerprint, the phone signs a `BRPAIRACCEPT1-` acceptance:

| Position | Field | Meaning |
| --- | --- | --- |
| 0 | `version` | `1`. |
| 1 | `pairing_id` | Exact invitation identifier. |
| 2 | `requester` | Exact inviting desktop identity. |
| 3 | `partner` | Phone public key and acceptance signature verifier. |
| 4 | `partner_display_name` | Partner name shown for desktop confirmation. |
| 5 | `issued_at` | Acceptance time within the invitation window. |
| 6 | `expires_at` | Exact invitation expiry. |

The phone persists the exact signed acceptance before posting it. The relay
stores only the first acceptance and permits an idempotent retry of those same
bytes. Desktop polling signs
`BRRELAY1-PAIRING:{pairing_id}:{timestamp}`; the desktop then independently
verifies both objects and every binding. Import creates a local contact only.
Adding that key to `Policy.partners` is a later, explicit authorization action.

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

Requests use payload version 2. Version 1 requests are rejected at the v0.2
clean boundary because they have no signed `reason` slot.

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

## Direct exchange

Manual exchange needs no server:

```text
requester ── BRREQ1 token ──▶ partner
requester ◀─ BRGRANT1 token ─ partner
```

The tokens can travel through any channel. Both sides decode and verify locally;
loss, duplication, or modification can only cause the operation to fail.

## Relay exchange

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

Companion push subscription writes are separately scope-bound to the partner,
the lowercase SHA-256 hash of the HTTPS capability endpoint, and a fresh
timestamp:

```text
BRRELAY1-PUSH-SUBSCRIBE:{partner}:{endpoint_hash}:{timestamp}
BRRELAY1-PUSH-UNSUBSCRIBE:{partner}:{endpoint_hash}:{timestamp}
```

The endpoint hash prevents a signature collected for one Push API capability
URL from registering or deleting another. Subscribe and unsubscribe signatures
do not cross scopes. Subscription endpoint and encryption keys remain relay
delivery data and never enter a Breaker token.

A partner denial signs `BRRELAY1-DENY:{request_id}`. The relay persists and
returns both the partner key and denial signature. A requester changes local
request status only after checking the token's designated partner and verifying
that signature locally. A bare relay `status: denied` is rejected.

Grant and denial are mutually exclusive terminal decisions at the relay. A
grant token and its `granted` request status are committed in one D1 batch; a
denial may change only a still-pending request and must persist the matching
partner and signature. The Worker reads the decision back after either write
and returns success only when the exact submitted proof owns the terminal
state. A competing decision receives a conflict or expiry response, never a
successful mixed envelope.

Direct exchange carries that same attestation in a `BRDENY1-` token whose fixed
CBOR payload is `version, request_id, partner`, followed by the partner's
`BRRELAY1-DENY` signature. The requester resolves the exact locally stored
request, verifies its designated partner and the signature, and only then marks
it denied. A manual grant and a manual denial therefore each require one copied
response and neither asks the user to handle an unsigned status.

The stateless Worker checks read timestamps within a tight clock-skew window but
has no nonce store. See [Security](SECURITY.md) for replay and metadata risks.

## Browser-first local App

`breaker app` binds a random loopback port and hosts one browser experience for
setup, owner status and requests, pairing invitations, direct exchange,
relay settings, and integration management. The browser contains no private
key. It asks the Rust process to create signed invitations and QR images, fetch,
verify, display, sign, redeem, and mutate quota.

Every displayed request receives a short-lived server-side receipt bound to the
exact verified token. Grant and denial endpoints accept that receipt, not a
relay id or client-supplied token. Host, Origin, session, JSON content type,
no-CORS, CSP, and frame checks protect the loopback surface; their requirements
are owned by [Security](SECURITY.md).

API failures have the stable shape:

```json
{ "code": "...", "params": {}, "recoveryActions": ["..."] }
```

The UI never renders raw TOML, SQLite, or cryptographic library errors.

## Partner Companion PWA

The optional Companion is served from the relay's own origin, so it needs no
CORS permission. Its browser generates an Ed25519 pair with a non-exportable
private `CryptoKey`, stores that key through IndexedDB structured clone, and
exports only the public key. It receives a desktop `BRPAIR1` from a system-camera
deep link or resolves it from the short code, verifies it locally, and creates a
bound `BRPAIRACCEPT1`. An interrupted acceptance is retried from IndexedDB with
identical signed bytes. Desktop import and policy authorization remain separate
actions.

For an Inbox read, the Companion signs `BRRELAY1-INBOX` with its device key. It
verifies each returned `BRREQ1` token locally, checks that the embedded partner
is its own public key, and hides any envelope that fails. Relay status is also
advisory: the Companion renders a final grant only after verifying the returned
`BRGRANT1` signature and its request, partner, policy, period, round, amount,
and timing bindings; it renders a final denial only after verifying the returned
partner and `BRRELAY1-DENY` signature. Missing, mismatched, or conflicting proof
never becomes a completed decision. A confirmed grant is a normal `BRGRANT1`
token signed locally on the phone. A confirmed decline signs the existing
`BRRELAY1-DENY` message. The Worker validates both before storing them, and
desktop Breaker independently validates them before changing quota or request
status.

Web Push is only a wake-up hint. Its JSON contains a generic event, neutral
notification metadata, and request id. Local service-worker code chooses
generic Traditional Chinese or English notification copy from the device
preference. Neither form implies that an unconfirmed requester is trusted. The
payload does not contain a request token, name, reason, quota, policy id, public
key, grant amount, or requester-derived human content.

## Cross-implementation agreement

Rust creates and consumes authorization objects. TypeScript independently
decodes and verifies them at the relay. Their only executable agreement is
[`tests/vectors/protocol.json`](../tests/vectors/protocol.json), which covers
request version 2, grants, both pairing layouts, and every
`BRRELAY1-*` literal.

Any change to payload arity, field order, version gates, prefixes, signed read,
push-subscription, or denial messages must update the vectors and both implementations in
one change. Run:

```console
cargo test --workspace
pnpm test
```
