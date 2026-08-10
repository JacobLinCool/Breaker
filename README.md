# Breaker

**A social circuit breaker for human-agent loops.**

Coding agents make it easy to move from prompt to output to visible progress,
then immediately send one more prompt. Breaker returns a trusted person to the
moment when a closed human-agent loop would otherwise continue automatically.

You choose a turn budget and trusted partners in advance. When the budget runs
out, Breaker blocks the next agent turn, and continuing requires a signed grant
from the partner you ask. The request can carry a signed reason, giving that
person a concrete starting point to question the direction, contribute an idea,
deny the request, or grant a limited number of additional turns.

The quota creates the pause. The human checkpoint makes it social.

> **Break the loop. Bring someone in.**

---

## Demo

[![Breaker and Codex CLI two-person checkpoint demo](demo/breaker-codex/breaker-codex-demo.gif)](demo/breaker-codex/breaker-codex-demo.mp4)

Alice reaches her quota and explains why she wants another architecture pass.
Bob reviews the signed request and grants two turns; Alice redeems them and
continues in Codex. Click the recording for the full-resolution MP4, or use the
[reproducible VHS setup](demo/breaker-codex/README.md).

---

## Who Breaker helps

Breaker is for developers, students, solo builders, and anyone else who finds an
intense Codex or Claude Code session hard to step away from, or who wants a human
perspective before the current direction grows further.

Friends, family members, partners, mentors, and teammates can serve as trusted
collaborators at the checkpoint. They can ask what you are building, surface an
assumption, contribute an idea, and decide whether more agent turns are the best
next step. Their participation turns a solitary continuation decision into a
small act of human exchange.

---

## Why break the loop?

Coding agents compress the distance between an idea and visible progress:

```text
prompt → output → progress → another prompt → ...
```

That speed is useful. It can also create an addiction-like reward loop in which
the next action is cheap, immediate, and reinforcing. A human and an agent can
then repeatedly strengthen the same assumptions without introducing an
independent perspective.

A social-media feed is built around other people's posts, events, and responses.
Its pull can include fear of missing out: the desire to stay connected to what
others are doing. A coding-agent session can be sticky for a different reason:
immediate output, visible progress, and the low cost of one more prompt. It can
also remain socially closed, producing hours of progress without contact with
another person. Breaker treats the displacement of human conversation in these
sessions as a design risk to investigate.

The quota triggers a human checkpoint. Once it is reached, the desire for one
more prompt becomes a request addressed to someone the user trusts. That person
can ask for an explanation, challenge the direction, add an idea, and then deny
the request or authorize a bounded continuation. Breaker explores whether this
socially mediated pause can interrupt compulsive continuation while bringing
human judgment back into creative work.

Related HCI research supports parts of this design. Lock n' LoL let groups limit
smartphone use together and required permission from another member after a
temporary-use allowance ran out. Its 25-day field deployment registered 976
users; participants associated group limiting with attention, connectedness, and
social interaction. NUGU compared a social version of a smartphone intervention
with a non-social version in a three-week quasi-experiment with 62 participants;
the social group's usage time and app executions fell more, although existing
friend groups made random assignment infeasible.

- Minsam Ko et al.,
  [“Lock n' LoL: Group-based Limiting Assistance App to Mitigate Smartphone Distractions in Group Activities”](https://doi.org/10.1145/2858036.2858568),
  *CHI*, 2016.
- Minsam Ko et al.,
  [“NUGU: A Group-based Intervention App for Improving Self-Regulation of Limiting Smartphone Use”](https://doi.org/10.1145/2675133.2675244),
  *CSCW*, 2015.

Together, these studies motivate socially mediated restriction as a design
mechanism. Whether that mechanism transfers to coding-agent sessions is the
empirical question Breaker opens.

---

## How Breaker works

```text
choose policy and partners
            ↓
      use your agent
            ↓
       quota reached
            ↓
 signed request → human checkpoint
            ↓
     deny / grant 1-N turns
            ↓
      stop or continue
```

1. You choose a base quota, reset period, grant schedule, and trusted partners.
2. A Breaker hook consumes one turn immediately before Codex or Claude Code
   forwards each prompt.
3. When no turns remain, the hook blocks the prompt.
4. You sign a request that identifies the partner, policy, grant round, maximum
   grant, expiry, and, when provided, your reason for asking.
5. The partner verifies what you signed and either denies the request or grants
   any whole number of turns from 1 to the signed maximum. You can continue only
   after redeeming their signed grant.

Later grant rounds can be progressively smaller. For example, a policy can allow
30 base turns, followed by grants of at most 20, 10, and 5 turns. Policy changes
that make the commitment easier wait out a delay; stricter changes take effect
immediately. See [Policy](docs/POLICY.md) for the complete rules.

---

## Quickstart

Install the latest released CLI on macOS or Linux:

```console
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/JacobLinCool/Breaker/main/install.sh | sh
```

The installer verifies the release checksum and installs to `$HOME/.local/bin`.
Windows users can download the `.zip` asset from
[GitHub Releases](https://github.com/JacobLinCool/Breaker/releases).

Create an identity and show its public key:

```console
breaker init
breaker identity
```

Set a concrete daily policy before scheduling any partner additions:

```console
breaker policy set \
  --base-turns 30 \
  --max-schedule 20,10,5 \
  --grant-step 5
```

Exchange public keys with two or three people you trust, then add them locally:

```console
breaker partner add <alice-public-key> --name alice
breaker partner add <bob-public-key> --name bob
breaker partner list
```

The first partner takes effect immediately. Later additions wait out the policy
relaxation delay, so configure partners before you need them. Make other policy
edits before adding a later partner; an immediate edit discards a pending
relaxation and reports that action.

Generate the integration artifacts for your agent:

```console
breaker install codex
# or: breaker install claude
```

The command prints the path to generated instructions. For Codex, merge the
generated hook and config fragments, enable hooks, and trust the hook from the
`/hooks` menu. Breaker does not overwrite your existing agent configuration.

Check your quota at any time:

```console
breaker status
```

---

## Using a checkpoint

### Manual exchange

After the quota is exhausted, create a signed request:

```console
breaker request --to alice --reason "one more architecture pass"
# BRREQ1-...
```

Send the `BRREQ1-...` token over Signal, LINE, Slack, email, AirDrop, or any other
channel. The partner verifies it and decides:

```console
breaker inspect BRREQ1-...
breaker grant BRREQ1-... --turns 5
# BRGRANT1-...
```

To refuse a manual request, the partner sends no grant and tells the requester,
who cancels the local request with `breaker deny BRREQ1-...`. To continue, send
the grant token back to the requester:

```console
breaker redeem BRGRANT1-...
# Grant verified.
# +5 turns available.
```

### Choose a transport

| Workflow | Best for | Commands |
| --- | --- | --- |
| Manual | Offline use and direct conversation | `request`, `inspect`, `grant`, `redeem` |
| Relay | Removing copy-and-paste friction | `request --send`, `inbox`, `grant`, `sync` |
| Web | Reviewing requests in a local partner UI | `breaker web` |

For relay use, point `BREAKER_RELAY` at a deployment. A requester publishes with
`request --send`; the partner runs `inbox` and grants a numbered entry; the
requester runs `sync`. Numbered entries always refer to the last locally stored
inbox listing.

If a request is unanswered, it expires without consuming a grant round. The
requester can cancel it immediately and ask another configured partner:

```console
breaker deny <your-own-BRREQ1-token>
breaker request --to bob --reason "..."
```

See [Protocol](docs/PROTOCOL.md) for the full request, grant, relay, and web
flows.

---

## Trust and privacy

- Each identity has an Ed25519 key pair. Private keys stay in local Breaker
  state; only public keys and signed tokens are exchanged.
- Only a configured partner's valid signature can authorize additional turns.
  Expired, modified, mismatched, oversized, and replayed grants are rejected.
- The relay transports signed objects. The CLI decodes and verifies token fields
  locally and signs only the request bytes shown to the partner.
- A request reason is signed but not encrypted. A relay operator can read it, so
  keep sensitive context in the human conversation or use manual exchange.

Breaker is a voluntary local commitment system. The person who owns the machine
also controls its policy, state, and agent integration.

Read the complete [Security](docs/SECURITY.md),
[Protocol](docs/PROTOCOL.md), and [Architecture](ARCHITECTURE.md) documents before
changing an authorization boundary.

---

## Built with Codex

Codex was a development collaborator throughout Breaker. It helped turn the
initial idea into explicit product and trust boundaries, design the Rust core and
CLI architecture, implement the TypeScript relay, expand tests, and examine
security and reliability edge cases.

Codex also helped build the cross-language protocol vectors that keep the Rust
and TypeScript implementations aligned, organize the project documentation, and
produce the reproducible two-person demo.

Breaker is therefore both built with Codex and built to work with Codex. The
runtime integration uses Codex's `UserPromptSubmit` hook to call Breaker's atomic
quota check before a prompt is forwarded.

---

## Run from source

The CLI workspace requires Rust 1.85 or newer:

```console
git clone https://github.com/JacobLinCool/Breaker.git
cd Breaker
cargo run -p breaker -- --help
# Or install the local checkout:
cargo install --path crates/breaker-cli
```

The optional Cloudflare relay uses pnpm 11 and Wrangler:

```console
pnpm install
pnpm d1:migrate:local
pnpm dev
```

Run the project gates before submitting changes:

```console
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
pnpm typecheck
pnpm test
```

To recreate the recorded Codex flow, install `breaker`, `codex`, `vhs`, and
Maple Mono NF, then follow the [demo instructions](demo/breaker-codex/README.md).

---

## Further documentation

- [Policy](docs/POLICY.md) — quotas, grant schedules, partners, and delayed
  relaxation
- [Protocol](docs/PROTOCOL.md) — signed request/grant objects and transport flows
- [Architecture](ARCHITECTURE.md) — implemented components and dependency
  boundaries
- [Security](docs/SECURITY.md) — trust boundaries, secret handling, and accepted
  risks
- [Reliability](docs/RELIABILITY.md) — persistence, availability, and failure
  behavior
- [Research references](docs/references/socially-mediated-self-regulation.md) —
  evidence and open questions behind the social-checkpoint mechanism
