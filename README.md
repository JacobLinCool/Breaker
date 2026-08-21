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

Start the complete local application:

```console
breaker app
```

Breaker binds a random loopback port and opens the browser. Use
`breaker app --no-open` only when you want to copy the local URL yourself.

Policy v2 is a clean boundary. If an older or malformed local policy cannot be
opened, Breaker fails closed and points to `breaker app --reset`. That explicit
command moves the complete state directory to an adjacent timestamped backup
before opening first-run setup; it never edits, guesses, or silently migrates
the old policy.

The first-run guide asks for:

1. your display name and language;
2. a daily allowance, IANA time zone, and checkpoint schedule;
3. at least one trusted partner, invited from the desktop with a ten-minute QR or short code;
4. a Codex or Claude integration, previewed before it is backed up and merged.

The application says **Protection active** only after the policy exists, a
partner is authorized, the hook is installed, and that hook has actually sent a
ping. Codex requires one final approval from `/hooks` for an unmanaged user
hook; Breaker never bypasses that trust step. See the
[OpenAI Hooks documentation](https://learn.chatgpt.com/docs/hooks).

The ordinary workflow stays in the browser. The home screen shows remaining
turns, the reset in the policy's local time zone, the current checkpoint,
integration health, and one recommended next action.

### When the allowance is gone

Open **Ask**, choose an authorized partner, and either write a reason or choose
“I’ll explain privately.” In relay mode the reason is readable by the relay
operator; the UI says so before sending. Breaker publishes, polls, verifies, and
redeems a grant locally. A signed denial is also verified locally, after which
you may immediately ask someone else.

Direct exchange is a first-class offline mode:

```text
requester copies BRREQ1 once → partner reviews in Inbox
partner copies BRGRANT1 once → requester verifies in Ask
or partner copies BRDENY1 once → requester verifies the decline in Ask
```

There is no silent fallback between relay and direct exchange.

### Decide from a phone

The optional **Breaker Companion** is an installable PWA served from the same
Cloudflare origin as the relay. A trusted partner pairs the phone in advance,
then can receive a generic notification, open the verified request, and grant or
decline without using a computer.

Pairing starts on the protected computer, never on the phone:

1. In `breaker app`, open **Partners** and choose **Invite a partner**.
2. Breaker shows a QR code and a 12-character code. The desktop needs no camera.
3. The partner scans the QR with the phone's Camera app, or enters the short
   code in Companion.
4. The phone verifies the signed desktop invitation and shows the requester's
   name and short fingerprint before **Become their partner** is enabled.
5. The phone signs its acceptance. Desktop Breaker verifies it, imports the
   contact, and asks the owner separately whether that partner may approve
   requests.

The public Cloudflare page is therefore a partner/approver surface. It does not
replace the local `breaker app` that protects Codex or Claude.

The phone has its own non-exportable device key; it never receives the desktop
private key and cannot change desktop policy, consume quota, install hooks, or
redeem a grant. Notification payloads contain no names, reasons, quota, policy
ids, public keys, grant amounts, or signed tokens. Those fields are fetched only
after the App opens and are verified locally before display.

On iPhone and iPad, add the Companion to the Home Screen, open it from there,
then tap **Enable notifications**. Notification permission is never requested on
page load.

### Advanced CLI

Low-level commands remain available for automation and diagnosis:

```console
breaker status
breaker request --to alice --reason "one more architecture pass"
breaker inspect BRREQ1-...
breaker grant BRREQ1-... --turns 5
breaker redeem BRGRANT1-...
breaker sync --relay https://relay.example/
breaker hook ping --agent codex
breaker hook consume --agent codex
```

`hook ping` records that an installed integration actually ran. Only
`hook consume` atomically subtracts quota. The App's Integration Manager writes
the user-level hook configuration directly; fragment-based `breaker install`
and `breaker web` no longer exist in v0.2.

See [Policy](docs/POLICY.md) and [Protocol](docs/PROTOCOL.md) for the full rules.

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

This starts the relay API and Companion PWA together. `pnpm build` produces the
static deployment assets, while `pnpm deploy:dry-run` validates the complete
Worker bundle without changing Cloudflare.

For a production deployment, create the D1 database and VAPID keys once, save
the values as Cloudflare and GitHub secrets, then run `pnpm deploy`. The command
applies remote migrations before publishing the Worker. Follow the complete
[Cloudflare deployment guide](docs/CLOUDFLARE.md); no private value belongs in
`wrangler.jsonc` or source control.

Run the project gates before submitting changes:

```console
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
pnpm build
pnpm typecheck
pnpm test
pnpm deploy:dry-run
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
- [Cloudflare deployment](docs/CLOUDFLARE.md) — D1, VAPID, CI secrets, dashboard,
  migrations, and production verification
- [Research references](docs/references/socially-mediated-self-regulation.md) —
  evidence and open questions behind the social-checkpoint mechanism
