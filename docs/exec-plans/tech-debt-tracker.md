# Tech Debt Tracker

Track concrete follow-up work that improves agent legibility, implementation quality, and the safety of the Breaker protocol.

## Open Items

1. **Publish protocol golden vectors** — V0 fixes fixed-order CBOR tuples and token prefixes, but external interoperability vectors do not exist. Done means request/grant payload bytes, signatures, and tokens are checked independently of Rust.
2. **Specify key lifecycle** — Identity creation and Unix permissions are implemented, but backup, rotation, and secure deletion are not defined. Done means a documented lifecycle and tests for rotation/revocation semantics exist.
3. **Exercise crash and concurrency recovery** — SQLite and atomic policy writes are implemented, but interrupted writes and simultaneous `consume` processes are not tested. Done means deterministic recovery and no lost or double-counted turns are demonstrated.
4. **Automate agent installation** — The CLI generates Claude settings fragments and Codex hook commands, but users still merge/trust them manually. Done means supported agent versions can be detected and installation is verified without overwriting existing config.
