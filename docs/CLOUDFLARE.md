# Cloudflare deployment

This document owns production setup for the Breaker relay and Companion PWA.
The Worker transports untrusted signed objects, stores push subscriptions in D1,
serves static PWA assets, and sends privacy-minimal Web Push. Desktop Breaker
remains the quota and hook authority.

## One-time Cloudflare setup

Authenticate Wrangler and create the production database:

```console
pnpm exec wrangler login
pnpm exec wrangler d1 create breaker-relay
```

Copy the returned database UUID into a local environment variable or your CI
secret named `CLOUDFLARE_D1_DATABASE_ID`. Do not edit the placeholder in
`wrangler.jsonc`; `scripts/write-deploy-config.mjs` creates an owner-only ignored
configuration for the exact deployment.

Generate one VAPID pair and store all three values as Worker secrets:

```console
pnpm exec web-push generate-vapid-keys
pnpm exec wrangler secret put VAPID_PUBLIC_KEY
pnpm exec wrangler secret put VAPID_PRIVATE_KEY
pnpm exec wrangler secret put VAPID_SUBJECT
```

`VAPID_SUBJECT` is an operator contact such as `mailto:operator@example.com`.
Only the public key is returned to Companion clients. The private key and
subject are never written to this repository.

Cloudflare documents the same VAPID secret flow and requires `nodejs_compat` for
the `web-push` package:
[Push notifications](https://developers.cloudflare.com/agents/communication-channels/webhooks/push-notifications/).

## Deploy from this checkout

Set the account and database identifiers without printing them:

```console
export CLOUDFLARE_ACCOUNT_ID="..."
export CLOUDFLARE_D1_DATABASE_ID="..."
pnpm deploy
```

Wrangler uses the authenticated session or `CLOUDFLARE_API_TOKEN`. The command:

1. builds the Companion assets and generated PNG icons;
2. writes `.wrangler/deploy.jsonc` with the production D1 binding;
3. applies all remote D1 migrations;
4. deploys the Worker and static assets.

The static asset routing sends `/api/*` through the Worker and serves the PWA
from the edge. This follows Cloudflare's selective Worker-first configuration:
[Static assets binding](https://developers.cloudflare.com/workers/static-assets/binding/).

Migration `0005_remove_request_v1.sql` removes relay rows created with the
reason-less request v1 format. This is intentional at the v0.2 clean boundary;
complete or cancel any legacy pending exchange before deploying it.

Migration `0006_decision_invariants.sql` repairs decision rows written by older
relay builds: a grant is retained only when the request is granted, an
unproved denial is reopened or expired, and non-denied requests lose stale
denial fields. The current Worker then commits each grant and its request status
in one D1 batch, so production must apply this migration before serving the new
code.

## Continuous deployment

The `CI` workflow always runs Rust formatting, tests, Clippy, TypeScript checks,
relay tests, the Companion build, and a Wrangler dry run. Production deployment
starts only on `main` after those jobs pass and only when the repository variable
`CLOUDFLARE_DEPLOY_ENABLED` equals `true`.

Create the GitHub `production` environment, then add these environment secrets:

- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`
- `CLOUDFLARE_D1_DATABASE_ID`

Use a least-privilege Cloudflare API token that can deploy this Worker and edit
its D1 database. Add the repository variable only after the secrets and Worker
VAPID secrets exist. VAPID values remain Cloudflare secrets and do not need to be
copied into GitHub.

## Dashboard verification

After deployment, Cloudflare Dashboard should show:

- Workers & Pages → `breaker-relay` → Deployments: the current commit;
- Bindings: `BREAKER_DB` and static `ASSETS`;
- Variables and Secrets: all three `VAPID_*` names, with values hidden;
- D1 → `breaker-relay`: migrations through `0007_pairing_invitations.sql`.

Verify the public surface without exposing credentials:

```console
curl -fsS https://YOUR_HOST/api/health
```

The response must identify `breaker-relay`, protocol `1`, relay API `3`,
Companion API `2`, and `pushConfigured: true`. Open the local desktop App to
create a disposable invitation, scan it with the installed phone PWA, confirm
the phone acceptance back on desktop, opt into notifications from the explicit
button, and complete one grant plus one denial before treating production as
ready.
