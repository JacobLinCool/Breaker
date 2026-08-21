# Policy

This document owns Breaker's quota, grant-schedule, partner, local-time, and policy-change behavior. The [README](../README.md) is the user guide; signed objects are owned by the [Protocol](PROTOCOL.md).

## On-disk state

`~/.breaker/policy.toml` contains one active Policy v2 and, when a relaxation is waiting, a pending future policy:

```toml
[active]
version = 2
base_turns = 30
period = "daily"
time_zone = "Asia/Taipei"
max_schedule = [20, 10, 5]
partners = ["brpk_..."]
request_expiry_secs = 600
grant_expiry_secs = 600
policy_relaxation_delay_secs = 86400
max_requests_per_period = 10
```

When present, `[pending.policy]` has the same fields and `pending.effective_at` is a Unix timestamp. The App renders that instant in the policy's IANA time zone before confirmation. A due pending policy activates before policy-dependent state is read or changed.

Policy v1 and the unused `grant_step` field are not supported in v0.2. An old or
malformed file fails closed with the recovery command `breaker app --reset`.
After explicit invocation, Breaker atomically moves the complete local state
directory to an adjacent timestamped backup and opens first-run setup. It does
not parse, edit, guess, or silently migrate the old state.

Display name, locale, relay URL, preferred transport, integration receipts, and whether first-run policy configuration is complete live in owner-only `preferences.toml`. Contact names live in `contacts.toml`. Neither display names nor contact names enter a policy id.

## Fields

| Field | Rule |
| --- | --- |
| `version` | Exactly `2`. Unknown fields are rejected. |
| `base_turns` | Positive turns available per local day. |
| `period` | `daily`. |
| `time_zone` | Valid IANA time-zone identifier. |
| `max_schedule` | Non-empty positive maxima for successive redeemed grant rounds. A grant may be any integer from 1 through that round's maximum. |
| `partners` | Up to eight unique Breaker public keys. A contact is not authorized until its key is added here. |
| `request_expiry_secs` | Positive signed-request lifetime. |
| `grant_expiry_secs` | Positive grant lifetime copied into each request. |
| `policy_relaxation_delay_secs` | Positive delay applied to a weaker commitment. |
| `max_requests_per_period` | Counts every request, including denied and expired ones; it must cover every grant round and configured partner. |

The policy id is `brpol_` plus SHA-256 over canonical CBOR. The wire contains `version, base_turns, period, time_zone, max_schedule, sorted partners, request expiry, grant expiry, relaxation delay, request budget` in that order.

## Local daily periods

A daily period starts at the first real instant belonging to local midnight in `time_zone`. The next reset is calculated from the next local calendar date, never by adding 86,400 seconds. A DST transition may therefore produce a 23- or 25-hour period. If a zone transition skips or repeats midnight, Breaker selects the earliest real instant on that local date.

Usage, requests, grants, and the App's reset display all use this same period boundary.

## Quota and grant rounds

Before an integrated agent forwards a prompt, `breaker hook consume` atomically checks and consumes one turn:

```text
consumed < base turns + redeemed grant turns
```

`breaker hook ping` records actual hook execution but does not consume quota.

The open grant round equals the number of grants already redeemed in the local period. Opening, cancelling, denying, or expiring a request does not advance the round; successful redemption does. SQLite's immediate transaction ensures two concurrent same-round grants cannot both add quota.

Only one request may be pending locally. A verified denial or explicit cancellation frees the slot immediately. A replacement remains in the same grant round and still counts against the request budget.

## Tightening and relaxation

A stricter policy applies immediately. A relaxation waits for the active policy's delay. The App shows every changed value as active → proposed, the local effective date and time, and a bound preview receipt before it accepts confirmation.

| Change | Classification |
| --- | --- |
| Decrease base turns, schedule maxima, round count, expiry, or request budget | Immediate tightening |
| Increase base turns, schedule maxima, round count, expiry, or request budget | Delayed relaxation |
| Lengthen the relaxation delay | Immediate tightening |
| Shorten the relaxation delay | Delayed relaxation |
| Change period or time zone | Delayed relaxation |

The first partner bootstraps an empty partner set immediately. Every later addition is delayed; consecutive additions compose and restart the full delay. Removing a partner is immediate while at least one remains. Removing the last is delayed, preventing an instant remove-and-replace bypass.

An immediate edit clears an existing pending policy only after the App preview says it will. Arbitrary edits are not silently rebased onto pending policy.

## Relay and preference validation

A relay URL is either HTTPS or explicit loopback HTTP (`localhost`, `127.0.0.1`, or `::1`). Credentials, non-root paths, query strings, and fragments are rejected. Before saving, the App requires `/api/health` to identify `breaker-relay`, protocol `1`, and relay API `3` exactly.

All preference and policy writes are owner-only and atomic.
