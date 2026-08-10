# Policy

This document owns Breaker's quota, grant-schedule, partner, and policy-change
behavior. The [README](../README.md) is the user guide; wire objects are owned by
the [Protocol](PROTOCOL.md).

## On-disk state

`~/.breaker/policy.toml` contains an active policy and, when a relaxation is
waiting, a pending future policy:

```toml
[active]
version = 1
base_turns = 30
period = "daily"
grant_step = 5
max_schedule = [20, 10, 5]
partners = ["brpk_..."]
request_expiry_secs = 600
grant_expiry_secs = 600
policy_relaxation_delay_secs = 86400
max_requests_per_period = 10
```

When present, `[pending.policy]` has the same fields and
`pending.effective_at` is a Unix timestamp. Breaker activates a due pending
policy before reading or changing policy-dependent state.

Contact nicknames live in `contacts.toml`, not in the policy. The policy and its
identifier contain public keys, so renaming a contact does not invalidate an
in-flight request.

## Fields

| Field | Rule |
| --- | --- |
| `version` | Must be `1`. |
| `base_turns` | Positive number of turns available in each quota period. |
| `period` | Currently `daily` only. A day begins at 00:00 UTC. |
| `grant_step` | Positive value included in policy identity and relaxation checks. It is not currently enforced as grant quantization; grants may be any integer from 1 through the round maximum. |
| `max_schedule` | Non-empty positive maxima for successive redeemed grant rounds. |
| `partners` | Up to eight unique valid Breaker public keys. Any listed partner may authorize a request addressed to them. |
| `request_expiry_secs` | Positive lifetime of a signed request. |
| `grant_expiry_secs` | Positive lifetime of a grant, copied into the request so the partner signs against the same rule. |
| `policy_relaxation_delay_secs` | Positive delay applied to a change that weakens the commitment. |
| `max_requests_per_period` | Counts every opened request, including denied and expired requests. It must cover at least every grant round and every configured partner. |

The policy id is `brpol_` plus a SHA-256 digest of the canonical CBOR policy.
Partners are sorted and deduplicated before hashing, so order and duplicates do
not change the identifier.

## Quota and grant rounds

Before an integrated agent forwards a prompt, Breaker atomically consumes one
turn. Consumption succeeds while:

```text
consumed turns < base turns + redeemed grant turns
```

The grant round is the number of grants already redeemed in the current period.
`max_schedule[0]` limits the first grant, `max_schedule[1]` the second, and so
on. Opening, cancelling, denying, or letting a request expire does not advance
the round; redeeming a valid grant does.

Only one request may be pending locally in a period. An expired request is
retired automatically, and the requester can cancel their own unexpired request
with `breaker deny`. A replacement request stays in the same grant round but
still counts against `max_requests_per_period`.

Daily periods are calculated as `unix_timestamp / 86400 * 86400`. This means the
reset follows UTC rather than the user's local midnight.

## Tightening and relaxation

A stricter policy takes effect immediately. A relaxation becomes pending until
`policy_relaxation_delay_secs` from the active policy has elapsed.

| Change | Classification |
| --- | --- |
| Decrease `base_turns` | Immediate tightening |
| Increase `base_turns` | Delayed relaxation |
| Reduce a schedule maximum or remove later rounds | Immediate tightening |
| Increase a schedule maximum or add rounds | Delayed relaxation |
| Shorten request or grant expiry | Immediate tightening |
| Lengthen request or grant expiry | Delayed relaxation |
| Reduce the request budget | Immediate tightening |
| Increase the request budget | Delayed relaxation |
| Lengthen the relaxation delay | Immediate tightening |
| Shorten the relaxation delay | Delayed relaxation |

The first partner bootstraps an empty policy immediately. Adding any later
partner is a relaxation. Consecutive additions compose into the same future
partner set, and every new addition restarts the full delay so all newly added
partners wait from the latest change.

Removing one partner takes effect immediately while at least one partner
remains. Removing the last partner is delayed; otherwise removing everyone and
then bootstrapping a new key would create an instant partner swap.

An immediate non-addition edit discards any pending relaxation. The CLI prints
the discarded policy's activation time so a scheduled change never disappears
silently. General rebasing of arbitrary edits onto a pending policy is not
implemented.

## CLI surface

Inspect the active and pending state:

```console
breaker policy show
```

Update supported numeric fields:

```console
breaker policy set \
  --base-turns 30 \
  --max-schedule 20,10,5 \
  --grant-step 5 \
  --request-expiry-secs 600 \
  --grant-expiry-secs 600 \
  --policy-relaxation-delay-secs 86400 \
  --max-requests-per-period 10
```

Manage partners separately so public keys and local nicknames are validated:

```console
breaker partner add <public-key> --name alice
breaker partner remove alice
breaker partner list
```

Every policy write is owner-only and atomic. Authorization-critical quota,
request, and redemption state is persisted in `state.sqlite`.
