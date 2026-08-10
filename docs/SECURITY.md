# Security

Security rules for the V0 authorization boundary and the V1/V2 surfaces built on
it. The [README](../README.md) is the user guide, while signed object shapes and
transport lifecycle live in [Protocol](PROTOCOL.md).

## Sensitive Data

- Protect the private signing key in `identity.toml` (`0600` on Unix); never put it in tokens or logs.
- Treat all received tokens and local persisted tokens as untrusted until validated.
- Contact nicknames are local only. They never enter `Policy::id` — renaming somebody must not invalidate a request already in flight — and are never sent to a relay.
- A request `reason` is free text written by a human and is **not** confidential: it travels in cleartext inside the signed token and is readable by whoever operates the relay. Say so in the README rather than implying otherwise.
- Avoid logging unnecessary identity or prompt content.

## Trust Boundaries

- The requester trusts only its protected local key and its configured partner public keys.
- The partner signs only after verifying the request.
- Transport, relays, browsers, and adapters are untrusted delivery surfaces; only a partner signature authorizes a grant.

### The relay is untrusted, and the code must show it

- Every field shown to a human or acted upon is decoded from the signed token. The relay's JSON copy of a payload is never parsed — `RelayEnvelope` deliberately has no `payload` field, so trusting it is not merely discouraged but structurally impossible.
- The request id comes from inside the signed token, never from the relay's envelope.
- Granting signs the exact token bytes the console last displayed. Without this, a relay could list request A under request B's id and have the partner authorize something they never read; signature verification alone does not close that gap.
- Relay reads (`/api/inbox`, `/api/sync`, `GET /api/requests/:id`) require an Ed25519 signature over a timestamped, scope-separated message, sent in headers so it stays out of request logs. Knowing a public key must not be enough to watch somebody's usage.
- The relay carries **no** `Access-Control-*` header. No browser talks to it directly, and permissive CORS would turn a published public key into drive-by enumeration of that person's behaviour.

### The local partner console

The console runs on loopback and holds a per-process session token. Four checks
gate it, and each covers something the others do not:

| Check | Scope | Covers |
| --- | --- | --- |
| `Host` allowlist | every route, static assets included | DNS rebinding. Once an attacker's name resolves to 127.0.0.1 it is same-origin, so the token must never be served in the first place |
| `Origin` allowlist | `/api/*` | cross-origin writes from a page the partner visits |
| `X-Breaker-Session` | `/api/*`, GET included | forces a preflight cross-origin, which fails because no CORS header is ever returned. GET is included because it makes the CLI sign a relay read |
| `Content-Type: application/json` | POST | `text/plain` is CORS-safelisted and JSON is not, so this alone blocks the simple-request CSRF and every HTML form |

- **This server must never return an `Access-Control-*` header.** One such line would delete the session-token defence entirely.
- Responses carry `Content-Security-Policy` with `script-src 'self'` and `frame-ancestors 'none'`, plus `X-Frame-Options: DENY`. The CSP is the backstop for the console's own rendering; the frame rules close the clickjack route to the same outcome a CSRF token guards.
- The console builds its DOM with `createElement`/`textContent`. Interpolating relay-derived data into markup would let a hostile relay execute script in the origin that holds the session token, which is exactly as bad as handing over the key.
- Binding `--listen` to a non-loopback address publishes the session token to the network and warns loudly.

### Text that a human decides on

A `reason` is rendered to a partner who acts on it, so the protocol rejects C0/C1
control characters and Unicode bidi overrides (U+202A–U+202E, U+2066–U+2069) in
both implementations. A right-to-left override can make displayed text read as
the opposite of what was signed, and a bare carriage return can overwrite the
"Maximum grant" line above it in a terminal. Both are attacks on the decision,
not formatting quirks. Limits are counted in UTF-8 bytes on both sides.

## Accepted Risk

These are not solved, and should not be described as if they were:

- Any local process running as the same user can read `~/.breaker/identity.toml`. Loopback has no process authentication.
- The relay operator sees all metadata and every reason in cleartext.
- A stateless Worker cannot prevent replay inside the clock-skew window.
- Signatures are not bound to a relay audience, so one captured for relay A replays against relay B.
- `POST /api/requests` is unauthenticated by design — the token's own signature is the check — so anyone with a fresh keypair can fill an inbox.
- `deny` signatures carry no timestamp and are replayable indefinitely.

## Review Rules

Changes to signature coverage, token fields, key handling, quota enforcement,
console request gating, relay authentication, or adapter blocking require focused
security review and regression tests. Cross-implementation behaviour is pinned by
`tests/vectors/protocol.json`; regenerate it deliberately, never incidentally.

Backup, rotation, and secure deletion remain unspecified.

See [Policy](POLICY.md) for commitment behavior and
[ARCHITECTURE.md](../ARCHITECTURE.md) for code boundaries.
