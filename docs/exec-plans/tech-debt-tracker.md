# Tech Debt Tracker

Track concrete follow-up work that improves agent legibility, implementation quality, and the safety of the Breaker protocol.

## Open Items

1. **Specify key lifecycle** — Identity creation and Unix permissions are implemented, but backup, rotation, and secure deletion are not defined. Done means a documented lifecycle and tests for rotation/revocation semantics exist.
2. **Exercise crash and concurrency recovery** — SQLite and atomic policy writes are implemented, but interrupted writes and simultaneous `consume` processes are not tested. Done means deterministic recovery and no lost or double-counted turns are demonstrated.
3. **Arbitrary policy edits and pending relaxations do not compose** — Consecutive partner additions are handled specially: they merge into the pending future set and restart the full relaxation delay. Any other immediate policy change still clears a scheduled relaxation. The App previews that clearing, but a general rebase needs its own design because naively rebasing resurrects stale field values from the policy that was replaced.
4. **`deny` signatures never expire** — `BRRELAY1-DENY:{request_id}` carries no timestamp, so a captured denial is replayable forever. Impact is low (denial is idempotent and requests expire), but adding a timestamp is a breaking change needing a lockstep deploy.
5. **A reason is cleartext to the relay operator** — It is inside the signature, so nobody can alter it, but anybody running the relay can read it. Encrypting to the partner's key would need X25519 key agreement or an Ed25519→X25519 conversion, plus a story for multi-partner requests. Documented as accepted risk until then.
6. **No relay audience binding** — A read signature captured by relay A replays against relay B. Including the origin in the signed message fixes it but requires the CLI to reproduce the exact origin the Worker observes (custom domain vs `workers.dev`, scheme, trailing slash), which is its own footgun.
7. **`POST /api/requests` is unauthenticated and unthrottled** — By design the token's own signature is the check, so anyone with a fresh keypair can fill a partner's inbox. Wants a local allowlist of known requesters plus relay-side rate limiting.
8. **Companion signing trusts hosted same-origin code** — The private CryptoKey
   is non-exportable, but a compromised PWA deployment can still invoke it. Done
   means a native, hardware-backed confirmation path or an equivalently isolated
   transaction-confirmation mechanism exists and has a revocation design.

## Closed

- **Publish protocol golden vectors** — `tests/vectors/protocol.json` is generated and asserted by `breaker-core` and independently consumed by `src/protocol.test.ts`, covering request v2, explicit v1 rejection, grants, and the `BRRELAY1-*` message literals.
- **Automate agent installation** — The App detects versions, previews a content hash, backs up and atomically merges user hooks, preserves unrelated hooks, reparses, and records actual ping state. Codex's `/hooks` approval remains intentionally user-owned.
- **Use the human's local day** — Policy v2 stores an IANA zone and derives reset boundaries from local calendar dates with DST tests.
- **Remove `grant_step`** — Policy v2 removes the behaviorless field; grants remain any integer from 1 through the signed round maximum.
- **Support out-of-home partner decisions** — The Companion PWA uses a separate
  non-exportable device key, verifies requests locally, signs grants/denials,
  and receives privacy-minimal Web Push without moving desktop quota authority.
