# Breaker

**A social circuit breaker for human-agent loops.**

Coding agents make it possible to stay in an extremely fast loop:

```text
idea
  ↓
prompt
  ↓
agent output
  ↓
progress
  ↓
another prompt
  ↓
...
```

That loop is powerful. It can also become difficult to leave.

**Breaker introduces deliberate human checkpoints into coding-agent use.** When your self-defined usage budget runs out, you cannot simply press Continue. Another person—one of the partners you chose in advance—decides whether the loop should continue, and by how much.

> **Break the loop, not the tool.**

---

## Demo

[![Breaker and Codex CLI two-person checkpoint demo](demo/breaker-codex/breaker-codex-demo.gif)](demo/breaker-codex/breaker-codex-demo.mp4)

Watch Alice reach her limit, ask Bob for a signed grant, redeem it, and continue
in Codex. Click the recording for the full-resolution MP4, or see the
[reproducible VHS setup](demo/breaker-codex/README.md).

---

## Why Breaker?

Coding agents dramatically shorten the distance between an idea and visible progress.

That changes how we work, but it may also create two related failure modes.

### The reward loop

Coding agents provide constant feedback:

> prompt → output → progress → prompt → output → progress

Even when stepping away, thinking independently, or talking to someone else would be more useful, it is easy to send one more prompt.

Breaker creates a boundary where continuing is no longer automatic.

### The closed loop

There is another problem that has less to do with screen time.

A person and an agent can repeatedly reinforce the same assumptions:

```text
Human → Agent
  ↑       ↓
  └───────┘
```

The implementation gets larger. The reasoning gets more polished. The agent keeps finding ways to advance the current direction.

But more iteration does not necessarily introduce a genuinely independent perspective.

A human-agent pair can move very quickly toward a **local optimum**.

Breaker periodically opens that loop to another human.

---

## How it works

You decide your own policy in advance.

For example:

```text
Base quota: 30 turns / day
Partners: Alice, Bob

1st extension: 0-20 turns
2nd extension: 0-10 turns
3rd extension: 0-5 turns
```

You name more than one partner for the same reason you would give a spare key to
more than one neighbour: the person you trust most is not always awake.

You use Codex or Claude Code normally.

When the quota is reached:

```text
        You ↔ Agent
             │
        quota reached
             │
             X
          BREAKER
             │
             ▼
        You → Partner
                  │
          talk / review
                  │
           grant 0-N turns
                  │
                  ▼
             You ↔ Agent
```

Your partner can grant the maximum amount, grant only a few turns, or grant nothing.

The useful part may be what happens **before** that decision.

They might ask:

* What are you actually trying to build?
* Why are you taking this approach?
* What assumption are you relying on?
* Why do you need another 20 turns?
* Have you considered doing this differently?

Maybe the idea survives the conversation.

Maybe explaining it exposes a hole immediately.

Maybe your partner says:

> “The idea seems fine. Take another 20.”

Or:

> “I think you're rebuilding everything around a bad assumption. I'll give you 5 turns—test that first.”

Or simply:

> “No. Think about it without the agent for a while.”

Breaker does not assume that the partner always knows better.

It creates a moment where **independent human judgment can re-enter an otherwise closed system**.

---

## A quick example

You have used your daily quota:

```console
$ codex

> continue implementing this architecture

Breaker: quota exhausted (30 / 30)
```

Create a request, saying what it is for:

```console
$ breaker request --to alice --reason "rewriting the storage layer to use a WAL"

BRREQ1-7F92...
```

Your partner can inspect it from their own CLI:

```console
$ breaker inspect BRREQ1-7F92...

Request: req_LX7pCDZ-nIcToFtr
Requester: jacob (brpk_tWg8…SObc)
Partner: alice (brpk_KpF0…hEBk)
Policy: brpol_49IV_qDlSuPzT_wu6...
Grant round: 1
Maximum grant: 20 turns
Expires in: 8m 32s
Reason: rewriting the storage layer to use a WAL
```

The reason is covered by the request signature, so nothing between you and your
partner can alter the sentence they are deciding on.

After whatever conversation you want to have:

```console
$ breaker grant BRREQ1-7F92... --turns 5

BRGRANT1-82KD...
```

Redeem the grant:

```console
$ breaker redeem BRGRANT1-82KD...

Grant verified.
+5 turns available.
```

The agent loop can continue.

---

## Your commitment, your rules

Breaker does not define the correct amount of AI usage.

You do.

A policy can control things such as:

* base turn quota
* reset period
* partners
* grant increments
* maximum grant per round
* number of extension rounds
* how many times you may ask per period
* request and grant expiry
* delay before a restriction can be relaxed

A progressively stricter policy looks like this on disk, in `~/.breaker/policy.toml`:

```toml
[active]
version = 1
base_turns = 30
period = "daily"
grant_step = 5
max_schedule = [20, 10, 5]
partners = ["brpk_...", "brpk_..."]
request_expiry_secs = 600
grant_expiry_secs = 600
policy_relaxation_delay_secs = 86400
max_requests_per_period = 10
```

Here, the first grant can be worth up to 20 additional turns, the second up to 10, and the third up to 5.

After that, the loop stays broken until the quota resets.

A round is spent when a grant is *redeemed*, not when you ask. A partner who
never answers, or who says no, costs you nothing — that is what makes turning to
somebody else cheap. `max_requests_per_period` is what keeps "ask again" from
being unlimited.

### Commitment should survive the moment of temptation

If the quota is exhausted, this would defeat the point:

```text
30 turns → 10,000 turns
```

So Breaker distinguishes between tightening and relaxing a policy.

For example:

```text
30 → 20 turns       immediate
30 → 100 turns      delayed
add a partner       delayed
remove a partner    immediate, while at least one remains
remove the last     delayed
```

Removing a partner is immediate on purpose: it is the escape hatch for somebody
who has lost their key or fallen out with you. Emptying the list is not, because
otherwise "remove everyone, then add a stranger" would be an instant partner swap
and the delay would protect nothing.

Consecutive partner additions compose into the same pending future policy. Each
new addition restarts the full relaxation delay, so every pending partner waits
until the most recent addition has completed that delay. Other policy edits still
discard a pending relaxation, and the CLI reports that discard explicitly.

You still control the policy. You just cannot necessarily discard your previous decision at the exact moment it becomes inconvenient.

---

## Human judgment, not an unlock password

Breaker is not simply a blocker where somebody else knows the password.

The partner has **discretion**.

A request might permit:

```text
0-20 turns
```

and the partner decides the actual grant.

That difference matters.

The partner is not acting as an administrator. They are participating in a checkpoint.

Breaker therefore turns a hard usage boundary into something more interesting:

```text
interrupt
   ↓
explain
   ↓
get another perspective
   ↓
continue / redirect / stop
```

---

## Authorization without central authority

Breaker uses public-key cryptography.

Each Breaker identity has a public/private key pair.

When A chooses B as a partner:

* A stores B's public key.
* A signs requests with A's private key.
* B verifies the request and signs grants with B's private key.
* A can verify B's grant.
* A cannot forge B's approval.

A request is bound to a specific requester, partner, policy, round, amount,
expiration time, and **reason**. A grant is bound to a specific:

* requester
* partner
* request
* policy
* round
* amount
* expiration time

Because the reason is inside the request signature, the text a partner reads is
the text the requester wrote. No transport in between can edit it.

Expired, modified, mismatched, oversized, or replayed grants are rejected.

The important architectural property is:

> **The authority to continue comes from the partner, not from a Breaker server.**

---

## V0 — Manual exchange

Breaker began with the simplest possible transport:

```text
A ── signed request ──▶ B
A ◀── signed grant ──── B
```

The request and grant are portable strings such as:

```text
BRREQ1-...
BRGRANT1-...
```

They can be sent over anything:

* Signal
* LINE
* Discord
* Slack
* email
* AirDrop
* in person

No Breaker server is required.

This is not merely a fallback mode. It captures an important property of Breaker: **authorization remains independent of transport**.

And sometimes the manual interaction is the point—you actually have to go talk to somebody.

---

## V1 — Relay

V1 removes the copy-and-paste friction with a lightweight relay.

Point `BREAKER_RELAY` at your deployment once, and the whole exchange is four
commands. A requester sends directly:

```console
$ breaker request --to alice --reason "want to finish the migration shim" --send

BRREQ1-...
Request published to https://relay.example.
```

The partner sees what is waiting:

```console
$ breaker inbox

#1  jacob (brpk_tWg8…SObc)  round 1  up to 20 turns  expires in 8m 32s
    want to finish the migration shim
```

and grants one by its position in that listing:

```console
$ breaker grant 1 --turns 10

BRGRANT1-...
Grant published to https://relay.example.
```

The requester collects it:

```console
$ breaker sync

Redeemed 10 turns for req_wuurTlXFk9c8Njfz.
```

A position always means whatever `breaker inbox` last showed you, never whatever
the relay happens to be serving now. A request arriving between listing and
granting cannot shift the numbering under your hand.

The relay makes communication easier, but does not change the trust model.

> **The relay transports authorization. It does not possess authorization.**

A compromised relay cannot create a valid partner signature, cannot alter a
reason, and cannot make you approve a request you were not shown: the CLI decodes
and verifies every field itself and signs only the bytes it displayed.

Reads are authenticated too. Listing an inbox requires a signature from the key
whose inbox it is, so knowing somebody's public key is not enough to watch how
often they run out of turns.

**What the relay operator can still see.** Requests reach the relay as signed
tokens, and a reason travels in the clear inside one. Whoever runs the relay can
read it. Run your own, or keep sensitive context out of the reason and say it in
the conversation instead — or use the V0 manual exchange, which involves no
server at all.

---

## V2 — Web approval

V2 adds a web interface for reviewing and approving requests, hosted by the
partner's own CLI on loopback:

```console
$ breaker web
```

![The Breaker partner console, listing two pending requests with their reasons](docs/assets/partner-inbox.png)

Every field on that page is decoded from the request's own signature by the local
CLI. The relay's copy of the data is never rendered and never acted on, and the
private key never reaches the browser.

The underlying flow remains the same:

```text
signed request
      ↓
human review
      ↓
0-N turn decision
      ↓
partner authorization
      ↓
signed grant
```

The web interface does not replace the protocol.

CLI, relay, and web are different interfaces over the same Breaker model.

---

## Architecture

```text
             Codex / Claude Code
                     │
                     ▼
               Breaker Adapter
                     │
                     ▼
                Breaker Core
          ┌──────────┼──────────┐
          │          │          │
       Policy      Quota     Protocol
                               │
                         Cryptographic
                          authorization
                               │
                 ┌─────────────┼─────────────┐
                 │             │             │
              Manual         Relay          Web
                 │             │             │
                 └────── transport only ─────┘
```

The separation is deliberate:

**Breaker Core decides what is valid. Transport only moves information.**

---

## Supported workflows

Breaker currently supports the full progression from local enforcement to remote approval:

* CLI-based identities and pairing
* several partners, any of whom can unblock you
* local nicknames for public keys
* configurable turn quotas
* signed, human-readable reasons on every request
* variable `0-N` partner grants
* progressive grant schedules
* signed requests and grants
* expiration and replay protection
* delayed policy relaxation
* Codex CLI integration
* Claude Code integration
* manual offline exchange
* relay-based request delivery
* web-based approval

Breaker is a voluntary commitment system, not anti-tamper software.

If you control your own machine, you can remove Breaker, delete its state, or disable its agent integration. Preventing a determined user from circumventing their own policy is not the goal.

---

## Getting started

Install the latest released CLI on macOS or Linux:

```console
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/JacobLinCool/Breaker/main/install.sh | sh
```

The installer verifies the release checksum and installs to `$HOME/.local/bin`. Set `BREAKER_VERSION=0.1.0` to install a specific release, or `BREAKER_INSTALL_DIR` to choose another destination. Windows users can download the `.zip` asset from [GitHub Releases](https://github.com/JacobLinCool/Breaker/releases).

Create your Breaker identity:

```console
breaker init
breaker identity
```

Pair with two or three people you trust, and name them:

```console
breaker partner add <public-key> --name alice
breaker partner add <public-key> --name bob
breaker partner list
```

The first partner takes effect immediately. Every later addition is a relaxation
and waits out `policy_relaxation_delay_secs`, so add everyone while things are
calm rather than at the moment you are blocked. Nicknames stay on your machine
and are never sent anywhere. If another addition is already pending, the new
partner is merged into that pending set and the full delay restarts from the
latest addition.

Configure your policy:

```console
breaker policy show
breaker policy set ...
```

If you use the relay, set it once:

```console
export BREAKER_RELAY=https://your-relay.example
```

Enable Breaker for your coding agent:

```console
breaker install codex
breaker install claude
```

Check where you stand:

```console
breaker status
```

When Breaker trips:

```console
breaker request --to alice --reason "what I am actually trying to do"
```

Your partner reviews the request and decides whether—and how much—to grant.

Then you continue, redirect, or stop.

### If you get stuck

Nobody answering is meant to cost you minutes, not a day. A request expires after
`request_expiry_secs`, and you can free the slot immediately by cancelling your
own:

```console
breaker deny <your own BRREQ1- token>
breaker request --to bob --reason "..."
```

That costs no grant round, so the second ask is as strong as the first.

Every file under `~/.breaker` except `state.sqlite` is plain TOML you can read
and edit, and `--home <dir>` runs against a scratch directory. Breaker is a
commitment device, not a cage; it should never be the reason you cannot work.

---

## What Breaker is exploring

Breaker starts from a simple observation:

**Coding agents make local iteration dramatically faster.**

That is one of their greatest strengths.

But fast iteration can also make it easier to remain inside the same cognitive trajectory for a very long time—receiving constant reinforcement without introducing another person's independent judgment.

Breaker asks whether deliberately reopening that loop can help.

It is motivated by questions around:

* compulsive agent interaction
* declining human-to-human discussion
* human-agent echo chambers
* reinforcement of flawed assumptions
* premature convergence
* long isolated agent sessions

These are motivations, not established outcomes.

Breaker does not claim to have proven that social checkpoints prevent addiction, improve software quality, or eliminate local optima.

It provides a mechanism for exploring a different way of working with agents:

> **Do not keep the human-agent loop closed indefinitely.**

Sometimes, break it.

Talk to someone.

Then decide whether it should continue.
