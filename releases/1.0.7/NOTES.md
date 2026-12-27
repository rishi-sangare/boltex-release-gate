
Boltex by Sparcle 1.0.7 and the Boltex browser extension (`1.0.89`) introduce our zero-CDP Sovereign Browser Agent, an offline MacAdmins Inspector and Santa rule-pack generator, a unified offline Inspectors workbench, compliance evaluation against the [Cardinal Agent Review Profile 0.1](https://aisec-advisory.com/cardinal/), payment card autofill, inline file editor safety with local reverse-delta history, and broad reliability and security hardening across macOS, Windows, and Linux.

## Zero-CDP Sovereign Browser Agent

Most automated browser tools rely on remote debugging ports, raw page dumps, or screenshot loops that expose active browser sessions locally, consume large prompt budgets, and risk sending sensitive page contents to model providers.

- **Zero open debugging ports.** Runs automated browsing inside isolated, offscreen ephemeral sessions with no remote debugging port anywhere on the device, keeping local sessions safe from hijacking and letting MacAdmins keep anti-debugging Santa rules enabled fleet-wide.
- **Substantial token and cost savings.** Emits a compact, indexed semantic outline of the page instead of raw markup or repeated full-page screenshots, cutting prompt size and step latency sharply.
- **Assume-prompt-leak privacy shielding.** Masks sensitive details and sensitive address parameters locally on device before content leaves the computer, uses unlinkable per-session placeholders, and clears ephemeral session state on close.
- **Strict origin and action guardrails.** Enforces encrypted origin allowlists, blocks internal and private network targets, guards against outbound data exfiltration, supports blind Vault filling without exposing secrets to models, and gates sensitive actions behind single-use human approvals.
- **Live human oversight.** Displays a clear Pause, Take over, and Stop banner whenever an automated session is running, even while you work in another tab, and keeps automated pages offscreen so they never steal focus.

## MacAdmins Toolkit & Santa Readiness

- **Offline app, installer, and disk image inspector.** Drop a macOS app bundle, installer package, or disk image onto the launcher or open **Packages & Santa** inside **Settings > Inspectors** to review code signing, notarization, Gatekeeper assessment, entitlements, and embedded binaries completely offline.
- **Ready-to-deploy Santa rule packs.** Generates signing, team, hash, and binary rule packs locally without false invalid verdicts from extended-attribute metadata, with an instant pending preview while deeper checks finish in the background.
- **Offline configuration profile verifier and comparison.** Inspect and compare mobile configuration and property list profiles entirely offline.
- **Santa Lockdown cold-start hygiene.** Switched initial command-line availability checks to passive file checks so clean installs avoid unexpected lockdown prompts.
- **Santa v2026.11 readiness.** Aligned with updated Santa log permissions and fail-closed rule evaluation behavior.

## Unified Offline Inspectors Workbench

- **One clean home across platforms.** Consolidated developer, profile, audit proof, and package inspectors under **Settings > Inspectors**, with older links redirecting seamlessly.
- **HAR Waterfall Inspector.** Inspect network captures offline with deep redaction of secrets, tokens, and hashes.
- **Schema-less Protobuf Wire Decoder.** Inspect raw wire payloads locally without requiring schema files.
- **API collection importer.** Import Postman, Open API, and curl requests offline with automatic Vault secret migration.
- **GraphQL formatter and smarter paste cleanup.** Format queries cleanly alongside a widened plain and rich editor and improved email copying.
- **Profile Diff and Audit Proof Verifier.** Compare configuration profiles and verify signed evidence packs offline from the same workbench, with **Packages & Santa** shown on macOS.

## Compliance, Cardinal 0.1 & Offline Proof Verifier

- **Free offline proof verifier.** Cryptographically verify signed Boltex evidence bundles locally with zero network dependency.
- **Cardinal Agent Review Profile 0.1 evaluation.** Adds fail-closed evaluation and multi-framework evidence packs aligned with [Cardinal Agent Review Profile 0.1](https://aisec-advisory.com/cardinal/) from AISec Advisory.
- **Privacy-preserving diagnostic codes.** Replaces raw internal error text across the interface with concise structured reference codes.

## Payment Card Autofill

- **New right-click card fill.** Added **Fill card from Boltex** under the browser extension context menu for both standard checkout pages and embedded payment frames.
- **Broader checkout detection.** Recognizes name, expiration month/year, and security code fields across common real-world layouts, wrapper labels, dropdown date selectors, and checkout forms that include an optional account password box.
- **Embedded browser parity.** Brings matching expiration date formatting, wrapper-label lookup, and dropdown date filling directly into Boltex Browser.
- **Cleaner container switcher.** Collapses the duplicate active container badge whenever the expanded container strip is visible.

## AI Reliability, Agents, Browser Persistence & File History

- **More reliable AI turns.** Updated default context sizing for remote custom models, eliminated unnecessary tool-list padding, preserved date and time context across multi-step replies, improved structured tool-call recovery, and expanded suggestion headroom for reasoning models.
- **Durable coding-agent sessions.** Keeps local coding-agent sessions intact across server metadata checks, improves permission prompting with clear allow-once, session, and deny choices, and keeps resolved approvals and step details collapsed by default until expanded.
- **Persistent personal browser logins.** Uses the native default browser data store for the personal container so logins stay signed in cleanly and avoid duplicate linked devices.
- **Local reverse-delta file history.** Tracks up to 20 lossless edits per file (within a 10 MB local budget and zero backup clutter in your folders) for files edited from Boltex, with a History comparison and restore drawer, one-click undo save, in-editor undo and redo controls, native Rust syntax highlighting, non-destructive jump-line highlighting, and cleaner exact-file autocomplete.
- **Everyday polish and recovery.** Bounded the extension checking spinner to 45 seconds with a Cancel button, cleared stale engine-stopped banners automatically once health recovers, added a Restart anyway override to the update prompt, stopped stale tab-scope chips from reappearing on cold restart, synced Whisper with your theme and accent color, and added 8 new capability guides inside Help.

## Security & Performance Hardening

- **Faster, lighter interface.** Lazy-loaded barcode decoding, syntax highlighting languages, and layout overlays while trimming unused legacy font assets.
- **Stronger isolation and redaction.** Tightened policy enforcement, sandbox restrictions, outbound exfiltration checks, archive safety checks, and sensitive-data redaction across inspectors, drop previews, and autofill flows.

## Build With Boltex & Security Bounty

- **Boltex Apps.** Build fast, local-first utilities and workflows with [Boltex Apps](https://sparcle.app/docs/extend/apps/).
- **Builders Challenge.** Showcase what you build and compete in the [Builders Challenge](https://sparcle.app/challenge/).
- **Security Bounty & Responsible Disclosure.** We welcome security researchers to test Boltex's local-first protections and report findings through [Sparcle's security bounty and responsible disclosure program](https://sparcle.app/trust/vulnerability-disclosure/).

## Upgrading

- Update in place from `1.0.6` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.
- The bundled browser extension updates to `1.0.89` automatically.
- **Coming next.** Native iCloud Keychain and Touch ID passkey access with cross-device QR login on macOS awaits platform approval from Apple; companion apps for iOS and Android are planned next.

