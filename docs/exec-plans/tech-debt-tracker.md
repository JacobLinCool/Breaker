# Tech Debt Tracker

Track concrete follow-up work that improves agent legibility, implementation quality, and the safety of the Breaker protocol.

## Open Items

1. **Specify key lifecycle** — Identity creation and Unix permissions are implemented, but backup, rotation, and secure deletion are not defined. Done means a documented lifecycle and tests for rotation/revocation semantics exist.
2. **Exercise crash and concurrency recovery** — SQLite and atomic policy writes are implemented, but interrupted writes and simultaneous `consume` processes are not tested. Done means deterministic recovery and no lost or double-counted turns are demonstrated.
3. **Automate agent installation** — The CLI generates Claude settings fragments and Codex hook commands, but users still merge/trust them manually. Done means supported agent versions can be detected and installation is verified without overwriting existing config.
4. **Arbitrary policy edits and pending relaxations do not compose** — Consecutive partner additions are handled specially: they merge into the pending future set and restart the full relaxation delay. Any other immediate policy change still clears a scheduled relaxation. The CLI reports what it discarded, but a general rebase needs its own design because naively rebasing resurrects stale field values from the policy that was replaced.
5. **`deny` signatures never expire** — `BRRELAY1-DENY:{request_id}` carries no timestamp, so a captured denial is replayable forever. Impact is low (denial is idempotent and requests expire), but adding a timestamp is a breaking change needing a lockstep deploy.
6. **A reason is cleartext to the relay operator** — It is inside the signature, so nobody can alter it, but anybody running the relay can read it. Encrypting to the partner's key would need X25519 key agreement or an Ed25519→X25519 conversion, plus a story for multi-partner requests. Documented as accepted risk until then.
7. **No relay audience binding** — A read signature captured by relay A replays against relay B. Including the origin in the signed message fixes it but requires the CLI to reproduce the exact origin the Worker observes (custom domain vs `workers.dev`, scheme, trailing slash), which is its own footgun.
8. **Quota periods are UTC days** — `period_start` is `now / 86_400 * 86_400`, so a user in UTC+8 sees their quota reset at 08:00 local. A daily limit on human behaviour should follow the human's day.
9. **`POST /api/requests` is unauthenticated and unthrottled** — By design the token's own signature is the check, so anyone with a fresh keypair can fill a partner's inbox. Wants a local allowlist of known requesters plus relay-side rate limiting.
10. **`grant_step` has no behavioral consumer** — The field is validated, persisted, hashed into the policy id, and treated as a relaxation boundary, but CLI and web grants accept any positive integer up to the round maximum. Done means either enforcing the step in every grant surface and both protocol implementations, or removing the field and migrating policy identity deliberately.

## Closed

- **Publish protocol golden vectors** — `tests/vectors/protocol.json` is generated and asserted by `breaker-core` and independently consumed by `src/protocol.test.ts`, covering request v1/v2, grants, and the `BRRELAY1-*` message literals.
