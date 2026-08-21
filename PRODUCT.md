# Product
<!-- impeccable:product-schema 1 -->

## Platform

Breaker is a browser-operated local application backed by a loopback-only Rust process, plus an optional Cloudflare-hosted Companion PWA for trusted partners. Desktop cryptographic keys, quota mutation, hooks, and authoritative durable state remain local to Rust. A Companion phone has its own non-exportable device key and may sign only partner grants, denials, relay reads, and its own push subscription operations.

## Users

- A primary user who wants a calm, understandable boundary around agent usage without learning Breaker's protocol or editing configuration files.
- A trusted partner who reviews requests and chooses whether to grant a bounded number of additional turns.
- A trusted partner using only an installed phone PWA while away from a computer.
- An advanced user or operator who may use the low-level CLI, self-host a relay, or complete an offline exchange.

## Product Purpose

Breaker makes an intentional usage boundary practical in the moment it matters. It should help someone see what remains, understand the single next action, ask a trusted person for help when needed, and recover without handling raw protocol data in the normal flow.

## Positioning

Breaker is a local-first coordination tool, not a punishment mechanism and not a remote account-control service. The relay transports untrusted data; the local application verifies every signed object before displaying or acting on it.

## Operating Context

- The product starts with one `breaker app` command and opens on a random loopback port.
- The ordinary journey takes place in a desktop or narrow-screen browser.
- An optional self-hosted relay enables asynchronous requests. A guided offline exchange remains a first-class transport.
- The same relay origin may serve the installable Companion PWA and generic Web Push notifications. iOS notification setup is completed from a Home Screen installation and an explicit permission action.
- Codex and Claude integrations are installed from a local preview. Codex still requires the user to approve an unmanaged hook from `/hooks`.
- All policy dates and resets are presented in the policy's IANA time zone.

## Capabilities and Constraints

- Setup covers identity, local preferences, policy, at least one partner, and an agent integration.
- The home screen explains quota, reset time, checkpoint, integration health, and one recommended next action.
- Requests support relay and offline transports. Relay-visible reasons require explicit consent; a user may instead choose to explain privately.
- Partners can inspect verified requests, grant within the signed limit, or sign a denial.
- Pairing is initiated only by the protected desktop. The local App displays a short-lived signed invitation as QR plus a 12-character code; the partner scans or enters it on the phone, verifies the requester, and signs a bound acceptance. Desktop contact import and partner authorization remain separate actions.
- The server accepts loopback traffic only and enforces Host, Origin, session, JSON content type, CSP, frame, and no-CORS boundaries.
- The embedded interface has no CDN or Node runtime dependency.
- Companion notifications never contain names, reasons, quota, policy identifiers, public keys, or signed tokens. Those fields are fetched after opening and verified locally before display.
- The Companion is a partner decision surface. It does not manage desktop policy, consume quota, install hooks, or receive a copy of the desktop private key.
- Version 0.2 is a clean boundary: Policy v1, `breaker web`, and fragment-based installation are not supported execution paths.
- Recovering from unsupported or malformed desktop state requires the explicit
  `breaker app --reset` action. The previous dedicated state directory is
  archived intact before first-run setup; Breaker does not migrate it.

## Brand Commitments

- Warm, calm, and non-punitive.
- Task-first language; implementation details stay behind a clearly labelled security disclosure.
- Honest states and explicit recovery actions. No silent transport fallback and no optimistic “protected” status.
- The interface should feel like a quiet operating console, not a marketing page or a developer dashboard.

## Evidence

- The v0.2 product brief and acceptance plan supplied for this implementation.
- Existing policy, protocol, security, reliability, and architecture documents in this repository.
- Existing Breaker visual language: warm neutral surfaces, restrained contrast, and supportive copy.

## Product Principles

1. Start from the person's task, not the protocol primitive.
2. Keep secrets and consequential mutations local.
3. Show verified human meaning before technical evidence.
4. Make each irreversible or security-sensitive action explicit.
5. Fail closed with a concrete recovery path.
6. Treat offline operation as a deliberate mode, never as a hidden fallback.

## Accessibility & Inclusion

- Traditional Chinese and English are first-class locales and may be changed at any time.
- Keyboard operation, visible focus, semantic status updates, reduced motion, and WCAG 2.2 AA contrast are release requirements.
- Long names, long reasons, empty, loading, offline, expired, and conflict states must remain understandable without relying on color alone.
