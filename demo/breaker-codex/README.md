# Breaker × Codex CLI demo

This VHS recording demonstrates the two-person Breaker flow with a real Codex
`UserPromptSubmit` hook:

1. Alice runs out of turns and Codex is blocked.
2. Alice signs a request for Bob.
3. Bob verifies the request and signs a two-turn grant.
4. Alice redeems the grant and Codex continues.

The committed MP4 uses the Nord theme and Maple Mono NF. To recreate it, install
`breaker`, `codex`, `vhs`, and Maple Mono NF, then run from the repository root:

```sh
./demo/breaker-codex/render.sh
```

The render script refuses to overwrite an existing `breaker-demo` Codex profile.
It creates isolated Alice and Bob identities, installs a temporary read-only
Codex profile, and removes both the profile and private demo state on exit. The
tape uses Codex's one-off hook trust bypass only for this controlled recording.
