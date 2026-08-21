# Security

Security rules for the V0 authorization boundary and the V1/V2 surfaces built on
it. The [README](../README.md) is the user guide, while signed object shapes and
transport lifecycle live in [Protocol](PROTOCOL.md).

## Sensitive Data

- Protect the private signing key in `identity.toml` (`0600` on Unix); never put it in tokens or logs.
- Treat all received tokens and local persisted tokens as untrusted until validated.
- Contact nicknames and local preferences are local only. They never enter `Policy::id` or a relay payload.
- A request `reason` is free text written by a human and is **not** confidential: it travels in cleartext inside the signed token and is readable by whoever operates the relay. Say so in the README rather than implying otherwise.
- Avoid logging unnecessary identity or prompt content.
- Treat Web Push endpoints and their `p256dh`/`auth` values as capability data.
  Store them only in D1, never in source, logs, notification payloads, or URLs.

## Trust Boundaries

- The requester trusts only its protected local key and its configured partner public keys.
- The partner signs only after verifying the request.
- Transport, relays, and adapters are untrusted delivery surfaces; only a partner signature authorizes a grant. The loopback browser owns no private key. A Companion browser owns only its separate partner device key and is trusted to request signatures after locally verifying what it displays.

### The relay is untrusted, and the code must show it

- Every field shown to a human or acted upon is decoded from the signed token. The relay's JSON copy of a payload is never parsed — `RelayEnvelope` deliberately has no `payload` field, so trusting it is not merely discouraged but structurally impossible.
- The request id comes from inside the signed token, never from the relay's envelope.
- Granting signs the exact token bytes the console last displayed. Without this, a relay could list request A under request B's id and have the partner authorize something they never read; signature verification alone does not close that gap.
- Relay reads (`/api/inbox`, `/api/sync`, `GET /api/requests/:id`) require an Ed25519 signature over a timestamped, scope-separated message, sent in headers so it stays out of request logs. Knowing a public key must not be enough to watch somebody's usage.
- The relay carries **no** `Access-Control-*` header. The Companion is served
  from the exact same origin; other origins receive no browser permission.
  Authenticated reads still require a fresh signature, so knowing a public key
  does not enumerate that person's behaviour.
- A denial changes requester state only with the persisted partner key and a locally verified `BRRELAY1-DENY` signature. Relay status text is not proof.
- A direct `BRDENY1` envelope carries that same denial signature plus the request id and partner key. The requester binds it to the exact local request before changing state.

### The local App

The App binds `127.0.0.1` on a random port and holds a per-process session token. Four checks
gate it, and each covers something the others do not:

| Check | Scope | Covers |
| --- | --- | --- |
| `Host` allowlist | every route, static assets included | DNS rebinding. Once an attacker's name resolves to 127.0.0.1 it is same-origin, so the token must never be served in the first place |
| `Origin` allowlist | modifying `/api/v1/*` requests | cross-origin writes from a page the user visits |
| `X-Breaker-Session` | `/api/*`, GET included | forces a preflight cross-origin, which fails because no CORS header is ever returned. GET is included because it makes the CLI sign a relay read |
| `Content-Type: application/json` | POST | `text/plain` is CORS-safelisted and JSON is not, so this alone blocks the simple-request CSRF and every HTML form |

- **This server must never return an `Access-Control-*` header.** One such line would delete the session-token defence entirely.
- Responses carry a no-default CSP, self-only script/style/connect, blob-only generated invitation QR images, `frame-ancestors 'none'`, and `X-Frame-Options: DENY`.
- The App builds its DOM with `createElement` and `textContent`. The Rust-generated QR SVG is loaded as a blob image, never inserted as markup.
- A grant or denial accepts only a one-use server-side display receipt bound to the exact verified token shown. This closes display-to-sign substitution and double-submit races.
- All user-facing API errors are stable codes and recovery actions. Storage and cryptographic library messages remain in local diagnostics, not the browser.
- Desktop clean-boundary reset requires the explicit `breaker app --reset`
  flag and renames the entire dedicated state directory to a timestamped
  sibling. It refuses filesystem roots, symlinks, directories without an
  identity or policy, and directories containing any non-Breaker entry; it
  never recursively deletes or partially rewrites an unsupported identity,
  policy, or quota ledger.

### Pairing and integration

- A desktop `BRPAIR1` invitation is signed by its embedded requester, bound to one exact relay origin and a 60-bit short-code hash, and expires within ten minutes. The full token is carried in a URL fragment, so it does not enter the relay's request path or query log.
- A phone `BRPAIRACCEPT1` is signed by its embedded partner and binds the exact pairing id, requester, and expiry. D1 accepts only one phone; identical retry is idempotent and a competing acceptance conflicts.
- Desktop polling requires a fresh requester signature in the separate `PAIRING` read scope. The desktop re-verifies both signatures and bindings before import.
- Fingerprint confirmation precedes the phone acceptance and the desktop import. Import never authorizes; partner authorization is a separate confirmed policy change.
- Integration previews hash the complete proposed JSON. Apply recomputes the preview, backs up the current file, atomically merges while preserving unrelated hooks, reparses, and records install state.
- Unsupported agent versions, malformed JSON, disabled hooks, permission failures, and changed preview hashes fail closed. Codex user approval in `/hooks` is not bypassed.

### The Companion PWA and Web Push

- `crypto.subtle.generateKey({name: "Ed25519"}, false, ...)` creates a
  non-exportable private key. IndexedDB persists the `CryptoKey` by structured
  clone; no raw private bytes, desktop key, recovery key, or cloud key exists.
- The Companion never generates an owner invitation. It verifies the desktop
  `BRPAIR1` locally, signs only a matching `BRPAIRACCEPT1`, and saves those exact
  bytes before relay publication. Names shown during pairing come only from
  verified signed objects; relay JSON never supplies them. The phone stores the
  requester contact only after the acceptance is acknowledged, while desktop
  policy authorization remains separate.
- Inbox response fields are advisory. The PWA decodes the signed token, verifies
  the requester signature, and checks the embedded partner before rendering
  human decision fields or enabling actions. A returned `granted` or `denied`
  status is equally advisory until the PWA verifies the corresponding grant or
  denial proof and binds it to the displayed request.
- Push subscribe and unsubscribe operations sign distinct
  `BRRELAY1-PUSH-*` messages bound to the partner, endpoint hash, and timestamp.
  HTTPS endpoints, base64url key lengths, body size, JSON content type, timestamp
  window, subscription count, and existing endpoint ownership are enforced.
- Push messages are deliberately generic. Lock Screen payloads exclude names,
  reasons, quota, policy ids, keys, grant amounts, and signed tokens. A service
  worker always reduces malformed payloads to the same generic visible notice.
- VAPID private material is a Cloudflare secret. It is never committed or
  returned by an API; only the public application-server key is exposed.
- Device reset removes any authenticated relay subscription before deleting the
  only key capable of authorizing that removal. Network or relay failure keeps
  the local key and fails the reset closed. Missing service-worker registration,
  lookup timeout, unsubscribe failure, or IndexedDB failure follows the same
  preserve-and-retry rule.
- Static assets carry a no-default CSP, self-only script/connect/worker rules,
  no framing, no referrer, and restrictive Permissions Policy.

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
- A hosted PWA's same-origin JavaScript can invoke a non-exportable key even
  though it cannot extract it. A compromised Worker deployment could therefore
  request an unintended partner signature. Device reset and desktop partner
  removal are the recovery; native Secure Enclave/Keychain confirmation is
  outside this release.
- Web Push delivery is handled by the browser vendor's push service. Even with a
  generic payload, the service observes delivery metadata and the subscription
  endpoint.

## Review Rules

Changes to signature coverage, token fields, key handling, quota enforcement,
console request gating, relay authentication, or adapter blocking require focused
security review and regression tests. Cross-implementation behaviour is pinned by
`tests/vectors/protocol.json`; regenerate it deliberately, never incidentally.

Backup, rotation, and secure deletion remain unspecified.

See [Policy](POLICY.md) for commitment behavior and
[ARCHITECTURE.md](../ARCHITECTURE.md) for code boundaries.
