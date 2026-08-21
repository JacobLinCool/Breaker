---
name: Breaker
description: A quiet local-first operating system for deliberate boundaries and verified partner decisions.
colors:
  canvas: "#f3efe6"
  surface: "#fffaf1"
  surface-raised: "#fffdf8"
  ink: "#20312c"
  ink-soft: "#596861"
  line: "#d8d1c3"
  line-strong: "#b8b0a2"
  accent: "#2f6757"
  accent-hover: "#245346"
  accent-soft: "#dfece5"
  caution: "#8a5c32"
  caution-soft: "#f2e5d5"
  danger: "#9a4338"
  danger-soft: "#f6e1dc"
  focus: "#176c91"
  white: "#ffffff"
  sidebar: "#ede8dd"
  quota-track: "#e7e0d4"
  secondary-action: "#e8e1d6"
  field-hover: "#8f978f"
  caution-ink: "#67411f"
  caution-tag-ink: "#704820"
  neutral-status: "#ebe6dc"
  code-ink: "#5e452d"
  manual-token-ink: "#4d3d2b"
  success-ink: "#245243"
  error-ink: "#762f28"
  reason-surface: "#f1ece2"
  reason-ink: "#394a44"
  code-surface: "#252f2c"
  code-text: "#edf3ef"
  token-surface: "#eee8dd"
  skeleton-highlight: "#f8f3ea"
  inverse-text: "#edf2ee"
  inverse-text-soft: "#cdd8d3"
  inverse-line: "#82948c"
typography:
  display:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "clamp(2.6rem, 6vw, 4.7rem)"
    fontWeight: 400
    lineHeight: 0.95
    letterSpacing: "-0.035em"
  headline:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "clamp(2.05rem, 4vw, 3.35rem)"
    fontWeight: 700
    lineHeight: 1.02
    letterSpacing: "-0.025em"
  title:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "clamp(1.42rem, 2vw, 1.75rem)"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.025em"
  body:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.58
  label:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.88rem"
    fontWeight: 720
    lineHeight: 1.45
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "0.76rem"
    fontWeight: 400
    lineHeight: 1.5
  brand:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "1.38rem"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.02em"
  compact-brand:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "1.08rem"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.02em"
  subheading:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "1.12rem"
    fontWeight: 700
    lineHeight: 1.25
    letterSpacing: "-0.025em"
  supporting:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.82rem"
    fontWeight: 400
    lineHeight: 1.45
  micro:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.72rem"
    fontWeight: 700
    lineHeight: 1.15
  mobile-nav:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.68rem"
    fontWeight: 650
    lineHeight: 1.15
  headline-mobile:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "2.2rem"
    fontWeight: 700
    lineHeight: 1.02
    letterSpacing: "-0.025em"
  protection-detail:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.78rem"
    fontWeight: 400
    lineHeight: 1.35
  protection-title:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.86rem"
    fontWeight: 700
    lineHeight: 1.35
  choice-copy:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.79rem"
    fontWeight: 400
    lineHeight: 1.4
  companion-headline:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "clamp(2.25rem, 12vw, 3.55rem)"
    fontWeight: 700
    lineHeight: 0.98
    letterSpacing: "-0.025em"
  companion-title:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "clamp(1.38rem, 5vw, 1.72rem)"
    fontWeight: 700
    lineHeight: 1.15
    letterSpacing: "-0.025em"
  companion-body:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.55
  companion-brand:
    fontFamily: "Iowan Old Style, Charter, Bitstream Charter, Georgia, serif"
    fontSize: "1.16rem"
    fontWeight: 700
    lineHeight: 1.1
    letterSpacing: "-0.02em"
  companion-nav:
    fontFamily: "Inter, ui-sans-serif, -apple-system, BlinkMacSystemFont, Segoe UI, sans-serif"
    fontSize: "0.69rem"
    fontWeight: 700
rounded:
  code: "6px"
  compact: "8px"
  field: "9px"
  control: "10px"
  notice: "11px"
  status: "12px"
  surface: "14px"
  floating-nav: "15px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "10px"
  md: "18px"
  lg: "24px"
  xl: "34px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.white}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "10px 16px"
    height: "44px"
  button-primary-hover:
    backgroundColor: "{colors.accent-hover}"
    textColor: "{colors.white}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "10px 16px"
    height: "44px"
  button-secondary:
    backgroundColor: "{colors.secondary-action}"
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "10px 16px"
    height: "44px"
  button-quiet:
    backgroundColor: "transparent"
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "10px 16px"
    height: "44px"
  button-danger:
    backgroundColor: "{colors.danger-soft}"
    textColor: "{colors.danger}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "10px 16px"
    height: "44px"
  field:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.ink}"
    typography: "{typography.body}"
    rounded: "{rounded.field}"
    padding: "10px 12px"
    height: "44px"
  panel:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.ink}"
    rounded: "{rounded.surface}"
    padding: "clamp(20px, 3vw, 30px)"
  status-tag:
    backgroundColor: "{colors.caution-soft}"
    textColor: "{colors.caution}"
    typography: "{typography.label}"
    rounded: "{rounded.pill}"
    padding: "4px 9px"
    height: "26px"
  next-action:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.surface}"
    rounded: "{rounded.surface}"
    padding: "22px 24px"
  navigation-active:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.ink}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "9px 11px"
    height: "44px"
  companion-button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.white}"
    typography: "{typography.label}"
    rounded: "{rounded.control}"
    padding: "10px 16px"
    height: "46px"
  companion-field:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.ink}"
    typography: "{typography.companion-body}"
    rounded: "{rounded.field}"
    padding: "11px 12px"
    height: "48px"
  companion-panel:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.ink}"
    rounded: "{rounded.surface}"
    padding: "clamp(20px, 5vw, 28px)"
  companion-status:
    backgroundColor: "{colors.caution-soft}"
    textColor: "{colors.caution-tag-ink}"
    rounded: "{rounded.pill}"
    padding: "4px 9px"
    height: "27px"
  companion-navigation-active:
    backgroundColor: "{colors.accent-soft}"
    textColor: "{colors.ink}"
    typography: "{typography.companion-nav}"
    rounded: "{rounded.control}"
    padding: "4px"
    height: "56px"
  companion-decision-review:
    backgroundColor: "{colors.ink}"
    textColor: "{colors.inverse-text}"
    rounded: "{rounded.status}"
    padding: "18px"
  companion-pairing-step:
    backgroundColor: "{colors.accent-soft}"
    textColor: "{colors.ink}"
    rounded: "{rounded.status}"
    padding: "17px"
  companion-short-code-field:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.field}"
    padding: "11px 12px"
---

# Design System: Breaker

## Overview

**Creative North Star: "The Quiet Boundary Console"**

Breaker is a warm, low-glare Operate interface for completing a small number of consequential tasks without feeling judged. Its confidence comes from an explicit hierarchy, verified state, and calm recovery language—not from decorative density or developer-facing ceremony.

The shipped shell is task-first. The home view puts one consolidated quota surface and one recommended next action in the first viewport; secondary health and request context follow. Human meaning is shown before technical evidence, while signed identifiers and receipts remain available under the native disclosure labelled “Verified security details.”

The system treats Traditional Chinese and English as equal layouts. Long names and reasons may reflow, but navigation, confirmation, recovery, and security meaning must remain intact.

The Companion PWA extends the same quiet console into a phone-first approval surface. Its first view is the verified Inbox, not a dashboard. Pairing accepts a desktop invitation through the phone's system camera or a short code; it never displays a QR for a desktop to scan. Pairing and notification setup live in their own bottom-navigation destinations, while grant and decline confirmation remain inline so the exact decision never disappears behind a modal.

**Key Characteristics:**

- Warm neutral canvas with restrained evergreen action color.
- Old-style serif orientation paired with system-sans operational copy.
- One primary task per view, explicit confirmations, and persistent recovery.
- Task-first desktop and phone shells with persistent, localized navigation chrome.
- Local-first trust cues with verified technical evidence kept subordinate.
- Proof-derived decision states, privacy-neutral push, and fail-closed recovery.

## Colors

The palette feels like paper, evergreen ink, and quiet sand: supportive and legible, with state colors used as reinforcement rather than the only signal.

### Primary

- **Calm Evergreen:** The sole routine action color for primary buttons, links, progress, selected transport choices, completion, and active protection.
- **Deep Evergreen:** The hover state for routine primary actions.
- **Mist Green:** A low-intensity selected or successful surface; it never substitutes for state text.

### Secondary

- **Warm Caution Brown:** Marks waiting and attention states without implying failure.
- **Soft Sand:** Carries caution notices and pending status tags.

### Tertiary

- **Muted Consequence Red:** Reserved for decline, cancel, and error actions.
- **Pale Consequence Red:** Provides the destructive/error surface behind explicit language.
- **Verification Blue:** Reserved for the visible three-pixel keyboard focus outline and focused-field treatment.

### Neutral

- **Warm Canvas:** The application background.
- **Paper Surface:** Navigation selections, controls on dark bands, and translucent shell surfaces.
- **Raised Paper:** Panels, fields, and other working surfaces.
- **Green-Black Ink:** Primary text, the brand mark, and the dark next-action band.
- **Soft Sage Ink:** Supporting copy and inactive navigation.
- **Hairline Sand / Strong Sand:** Default dividers and control boundaries.

### Named Rules

**The State Has Words Rule.** Success, waiting, decline, expiry, and errors always include explicit text; hue is supplemental.

**The One Routine Accent Rule.** Calm Evergreen is the only routine action accent. Caution, consequence, and focus colors keep their narrow semantic jobs.

## Typography

**Display Font:** Iowan Old Style, with Charter, Bitstream Charter, and Georgia fallbacks

**Body Font:** Inter, with operating-system sans-serif fallbacks
**Label/Mono Font:** The system sans stack for labels; ui-monospace, SFMono-Regular, Menlo, and Consolas for signed data

**Character:** Old-style serif type gives the boundary a humane, reflective voice. The sans stack keeps controls, instructions, and changing state plain; monospace appears only where exact byte-oriented evidence matters.

### Hierarchy

- **Display** (regular, fluid 2.6–4.7rem, 0.95 line-height): the large quota numeral; enable tabular numerals.
- **Headline** (bold, fluid 2.05–3.35rem, 1.02 line-height): one page title per route.
- **Title** (bold, fluid 1.42–1.75rem, 1.15 line-height): panels, decisions, and the next action.
- **Body** (regular, 1rem, 1.58 line-height): instructions and state explanations; primary prose stays within 68ch.
- **Label** (heavy, 0.88rem, 1.45 line-height): controls and compact metadata without forced uppercase.
- **Mono** (regular, 0.76rem, 1.5 line-height): BRPAIR1, BRREQ1, BRGRANT1, and BRDENY1 data, fingerprints, hashes, receipts, and public keys only.
- **Companion Headline** (bold, fluid 2.25–3.55rem, 0.98 line-height): phone-first Inbox, Pairing, and Settings route titles.
- **Companion Navigation** (bold, 0.69rem): three persistent destinations on narrow screens; it becomes 0.8rem in the wide right rail.

### Named Rules

**The Human Before Hash Rule.** Names, reasons, amounts, effective times, and recovery copy precede monospace identifiers and receipts.

## Layout

The wide shell uses a sticky 248px side navigation and a centered content region capped at 1060px. Main padding is 48px vertically and fluid from 28px to 72px horizontally; panels and task groups follow 10px, 18px, 24px, and 34px rhythms. Peer fields may share two columns, but consequence summaries and non-peer tasks stay linear.

At 880px and below, the sidebar becomes a 60px sticky brand bar plus five-item fixed bottom navigation. The content gains 112px of bottom clearance, two-column regions collapse, and setup progress changes from a sticky vertical list into a four-column horizontal list. At 620px and below, headers, quota metadata, confirmation rows, choice grids, and action groups stack; primary route actions fill the available width.

The Companion is phone-first: a safe-area-aware sticky top bar, a centered 760px task column, and a fixed three-item bottom navigation with safe-area clearance. At 580px, decision controls, pairing grids, and page-header actions become single-column. At 1180px, the same three destinations move to a 176px right rail while the Inbox remains the primary reading column; the shell never becomes a dashboard.

Every route change immediately scrolls the viewport to the top with explicit `behavior: "auto"`, then focuses the main region with `preventScroll` so focus cannot cause a second scroll. Global smooth scrolling is intentionally absent. This preserves place for pointer users and supplies immediate route context to keyboard and assistive-technology users.

**The First Viewport Rule.** On Home, consolidated remaining quota, reset/checkpoint context, and exactly one recommended next action precede integration health and request history.

On the Companion, the first viewport is the verified Inbox, its empty state, or its concrete cold-offline recovery. Pairing and Settings remain persistent destinations but never precede the decision task.

**The Rebuild Without Disorientation Rule.** DOM replacement must flow through the centralized render path: preserve form values, checkbox state, selection, and stable focus identity; then send focus to an explicit replacement target when an action changes the task.

## Elevation & Depth

Breaker is flat by default. Tonal separation and one-pixel borders create most grouping. The broad ambient shadow belongs to the raised quota/setup-complete surface; the selected desktop navigation item receives a smaller local shadow, and the floating narrow-screen navigation receives a stronger structural shadow.

### Shadow Vocabulary

- **Ambient Raised:** `0 18px 40px rgba(49, 40, 28, 0.09)` for the primary quota surface and completed setup surface.
- **Selected Navigation:** `0 5px 16px rgba(57, 46, 31, 0.07)` for the current wide-screen route.
- **Floating Navigation:** `0 14px 34px rgba(49, 40, 28, 0.16)` for the narrow-screen bottom navigation only.

**The Flat-by-Default Rule.** A surface uses a border or a shadow according to its hierarchy; ordinary panels do not accumulate both kinds of emphasis beyond the raised signature surface.

## Shapes

The form language is softly rectilinear: 14px working surfaces, 9–10px fields and controls, and 11–12px notices and compact state containers. Full pills are reserved for status tags, progress tracks, scrollbar thumbs, and small circular setup markers. Borders remain one pixel and neutral; geometry never tries to dramatize a consequential decision.

**The Pill Is Status Rule.** Do not turn primary buttons, cards, or navigation into pills; the silhouette is reserved for compact state and progress.

## Components

### Buttons

- **Shape:** Compact rounded controls with a 44px minimum in the local app and 46px minimum in the Companion (10px radius).
- **Primary:** Calm Evergreen with white text and 10px × 16px padding; hover deepens to Deep Evergreen.
- **Hover / Focus:** Hover changes tone without lift. All variants use the global three-pixel Verification Blue focus outline with a three-pixel offset.
- **Secondary / Quiet / Danger:** Secondary uses a filled neutral sand; Quiet is transparent with a strong hairline border; Danger uses Pale Consequence Red with Muted Consequence Red text. Busy state disables only the active control and replaces its label visually with a spinner while retaining layout.

### Chips

- **Style:** Compact status tags use a 26px minimum in the local app and 27px in the Companion, a 999px radius, heavy 0.75rem text, and 4px × 9px padding.
- **State:** Waiting uses Soft Sand, positive uses Mist Green, and neutral uses subdued paper. Every tag contains a localized state word.

### Cards / Containers

- **Corner Style:** Gently curved working surfaces (14px radius).
- **Background:** Raised Paper on Warm Canvas, separated by a Hairline Sand border.
- **Shadow Strategy:** Ordinary panels are flat. The quota surface alone carries Ambient Raised depth in the home hierarchy.
- **Internal Padding:** The local app uses fluid 20–30px padding; the Companion uses fluid 20–28px padding. Dense nested task groups use 10px or 18px gaps.

### Inputs / Fields

- **Style:** Raised Paper, Strong Sand one-pixel border, 9px radius, a visible label above every field, and a 44px local / 48px Companion minimum height.
- **Focus:** The border becomes Verification Blue with a translucent three-pixel focus halo.
- **Error / Disabled:** Errors appear as localized alert notices near the affected task. Disabled fields retain their label and layout at 58% opacity.

### Navigation

The local app uses labelled 44px side-rail rows, then a five-item bottom bar with 54px targets below 880px. The Companion uses three labelled 56px bottom destinations, then 62px right-rail rows at 1180px. Both use line icons, a Mist Green active cell, and `aria-current="page"`. Route navigation immediately resets to the top before moving focus to the main region; never reintroduce global smooth scrolling for route changes.

### Quota and Next Action

The quota surface consolidates remaining turns, native progress, local reset, checkpoint, base allowance, partner additions, and use. It is immediately followed by a Green-Black next-action band containing one recommendation and one contrasting action. Neither surface fragments into independent metric cards.

### Verified Decisions and Manual Exchange

Request cards lead with requester, reason, maximum, expiry, and exact grant/deny summaries. Technical identifiers remain under “Verified security details.” Direct exchange exposes selectable BRREQ1, BRGRANT1, or BRDENY1 output with an explicit Copy action; it never copies automatically. A signed denial is a formal response that can be verified and applied, not a transient message.

### Policy and Integration Previews

Consequential writes use review-before-apply. Policy preview lists every changed value as exact old → new data, states effective time and relaxation consequences, and binds apply to the preview receipt. Integration preview shows path, version, and preview hash before backup/apply; raw configuration stays under verified details.

### Relay Recovery and Setup Progress

Relay and direct exchange remain explicit choices. If relay polling stops, the pending request and recovery notice stay visible, with separate actions to retry relay or cancel and deliberately enter direct exchange; there is no silent fallback. Setup progress is a semantic list with current and complete labels, `aria-current="step"`, numbered incomplete markers, and visible completed marks in both vertical and horizontal layouts.

### Companion Shell and Persistent Chrome

The Companion uses the same canvas, serif orientation, evergreen action color, 14px panels, 10px controls, three-pixel focus ring, and status vocabulary. Its verified Inbox—not setup or aggregate metrics—is the default route. The safe-area-aware brand bar, skip link, document title, language action, navigation label, destination labels, and `aria-current` state stay outside the route body and are localized on every render. The verified person, signed reason, remaining time, round, and maximum precede any action.

### Companion Render, Forms, and Focus

All stateful replacement flows through one render coordinator. Before the route body is rebuilt, it captures every identified input, select, and textarea value plus checkbox state and text selection; after replacement it restores that state. Focus resolution is deterministic: an explicit semantic target wins, then a stable focus key, then an element id. Route changes target main; grant/deny review targets the inline confirmation band; back and completed decisions target the request; pairing targets the short-code field, verified invitation review, or completion state; notices, errors, and reset target their replacement region. The asynchronously populated notification panel restores deferred focus when its controls arrive. Every programmatic focus uses `preventScroll`.

### Companion Proof-Derived Decisions and Push

Grant and decline each lead to an inline Green-Black confirmation band with the exact human-readable consequence. Controls lock during signing and submission. “Granted” is rendered only after the returned BRGRANT1 verifies against the exact request; “Declined” is rendered only after the denial signer and signature verify against that request. Conflicting proofs, claimed terminal states without proof, wrong partners, and malformed envelopes are hidden as unverified relay data. Local expiry may render a verified pending request as expired, but a relay status string alone never creates authority.

Notification permission is requested only from a named action after platform guidance. Push copy always stays privacy-neutral—even for a locally confirmed contact—and uses the saved Traditional Chinese or English locale when available. Valid, incomplete, malformed, and storage-unavailable pushes all produce the same generic visible Breaker request notice; only an opaque request id may select the Inbox item after opening. Names, reasons, quota, policy ids, keys, amounts, and signed tokens never enter notification copy.

### Companion Reset and Cold-Offline Recovery

Device reset is fail-closed. When a push subscription exists, the Companion keeps the signing identity and verified contacts until the signed server subscription removal and browser unsubscribe both succeed; offline or partial failure retains all device data and focuses a localized recovery error. Only then may IndexedDB identity deletion return the app to onboarding.

The service worker uses a content-addressed cache name derived from the built index, app bundle, stylesheet, manifest, and icon; activation removes older shell caches. Navigation falls back to the cached canonical `/` shell, never a second `/index.html` key. API traffic is never cached and becomes an explicit 503 `no-store` response offline; other GET assets are network-first with cache recovery. A cold-offline Inbox ends in a named unavailable state with Retry rather than a permanent skeleton, and decisions stay disabled. Pairing requires the online relay; a signed phone acceptance is persisted before publication and remains an explicit retry state after interruption.

## Do's and Don'ts

### Do:

- **Do** keep one localized primary action obvious on every route and one recommended next action on Home.
- **Do** render verified human meaning before receipts, hashes, public keys, request IDs, or signed tokens.
- **Do** preserve explicit relay/direct transport choice and persistent, actionable recovery when relay polling pauses.
- **Do** show exact policy diffs and bind consequential applies to the preview receipt or hash the person reviewed.
- **Do** announce completion politely, errors assertively, and preserve visible keyboard focus and reduced-motion behavior.
- **Do** verify both English and Traditional Chinese with long names, reasons, dates, and action labels at wide and narrow widths.
- **Do** route Companion DOM replacement through centralized render state, preserving forms and targeting the semantic replacement region explicitly.
- **Do** derive Companion granted and declined labels from locally verified decision proofs, never from relay status alone.
- **Do** keep push text generic in the saved locale and keep cold-offline, notification, and reset recovery actions visible.
- **Do** keep the Companion shell cache content-addressed, canonical at `/`, and strictly separate from uncached API traffic.
- **Do** start pairing on the protected desktop, scan with the phone's system camera, and keep desktop import separate from policy authorization.

### Don't:

- **Don't** turn Breaker into a marketing hero, punitive blocker, metric dashboard, or protocol console.
- **Don't** split quota, grants, usage, reset, and checkpoint into competing cards above the next action.
- **Don't** expose BRREQ1, BRGRANT1, BRDENY1, hashes, receipts, or keys outside direct-exchange steps or “Verified security details.”
- **Don't** silently switch from relay to direct exchange, dismiss a polling failure, or imply protection before the hook actually pings.
- **Don't** apply policy or integration changes from editable inputs without a fresh exact preview.
- **Don't** ask a desktop browser to scan a phone QR or let the public Companion present itself as the protected owner App.
- **Don't** rely on color, animation, placeholder text, or icon-only controls to communicate state or action.
- **Don't** clear a Companion identity while an existing push subscription cannot be removed completely.
- **Don't** place requester identity, reason, quota, policy data, keys, decision amount, or signed material in push copy.
- **Don't** cache API responses, create a competing `/index.html` shell entry, or leave a cold-offline load on a skeleton.
