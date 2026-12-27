
Boltex by Sparcle 1.0.6 and the Boltex browser extension (`1.0.88`) make local-first work faster and calmer: answering and rendering right when you copy, safely previewing local files inside Boltex Browser, strengthening Vault and passkeys, bringing seamless continuity across AI models and agents, and enforcing consistent enterprise governance across macOS, Windows, and Linux.

## Ambient Assistance & Whisper 2.0

- **Compact, steady pill with smooth expansion.** A refined single-line pill keeps layout steady with click-to-expand details, clean icon-only controls with hover states, and reliable auto-fade.
- **No focus stealing on macOS.** Appears and dismisses without pulling focus from the app you are using, with smoother first-click and hover responsiveness and improved reliability when closing or quitting.
- **On-device visual previews.** Copy Mermaid diagrams, Graphviz graphs, database schemas, code snippets, LaTeX math, or CLI tables and view them locally inside PasteBlock without pasting sensitive work into third-party sites.
- **Instant math, timezones, timestamps & emoji.** Evaluates math and trig expressions (including degree inputs like `sin(30deg)`), converts ISO timestamps and city timezones, expands emoji shortcodes, and supports inline snippet creation locally.
- **Smarter privacy masking.** Clearly displays the kinds of sensitive information detected with selective masking controls, and dramatically reduces false alerts on math, shortcuts, types, and everyday commands.
- **Timely context without the noise.** Adds adaptive backoff, 2-minute meeting reminders, paste-target hints, alerts when opening unapproved AI apps, and a quiet recent strip in Zen so faded whispers remain easy to revisit.

## Boltex Browser

- **Safe local file browsing.** Open local HTML, SVG, images, PDFs, Markdown, JSON, CSV, and text files directly inside Boltex Browser. Local pages open safely offline by default inside a single clean status bar, with an optional one-click offline interactive mode that keeps network access blocked. PDFs open safely with interactivity restricted.
- **Named Browser Containers & 1-click import.** Separate work, personal, and client sessions cleanly and bring bookmarks and history over from Brave or Chrome in one click.
- **Split View, Bookmarks bar & Shields counter.** Work side by side with more reliable tab switching and wake behavior, keep favorite destinations pinned, and see blocked trackers at a glance.
- **Instant open-tab search.** Find text across your open tabs locally with highlight-on-jump and cleaner tab results.
- **Smoother sign-in popups.** Autofill and passkeys now work reliably inside OAuth sign-in popups.
- **Visual polish.** Cleaned up narrow-window button clipping and removed duplicate preview banners.

## Sovereign Vault & Passkeys

- **Encrypted passkey sync & wider compatibility.** Sync passkeys safely across your trusted devices, handle embedded sign-in and payment flows smoothly, and manage everything from Vault or the browser extension (`1.0.88`).
- **Broader passkey algorithm support.** Adds Ed25519 passkey support alongside standard elliptic-curve keys and respects each site's preferred order.
- **Improved Bitwarden & FIDO imports.** Accurately imports passkey identifiers (fixing matching issues on sites like Google), brings over passkey-only logins, lists added passkeys separately in import summaries, and clarifies import instructions.
- **Fewer sign-in dead ends.** Adds Google Messages one-time-code support, clearer Apple Passwords labels, smarter two-factor fallback prompts, and eliminates unauthenticated "Add passkey" redirect loops on Google, GitHub, Microsoft, and LinkedIn.

## Private AI & Multi-Agent Continuity

- **Reversible on-device PII shielding.** Protects sensitive details locally before prompts reach cloud AI services and restores readable text naturally on your screen.
- **Cross-Model Handoff Capsules.** Carry structured context from one AI model to another without starting over or wasting tokens.
- **Shared context across agents.** Preserve decisions, history, and working context when switching between coding agents and connected tools.
- **Clearer AI context & local fallback.** Preview active context before sending, fall back smoothly to local Ollama models, and view sharper rendered equations.

## Faster Start, Launcher, Files & Memory

- **30-second onboarding & Zen Quick Start.** Experience local value immediately with a clear privacy summary, effortless setup discovery, instant demo chips, a live dock, and a 60-second Quick Start card in Zen.
- **Interactive On-Device Impact Ledger.** Track local answers, masked items, and heavy apps skipped right inside Zen, with an improved downward-opening popover that stays fully visible.
- **Unified app results with inline info.** Searching an app path now shows one rich app card with window controls and an inline Info drawer covering status, size, install date, last opened, and location.
- **Unified Saved memory & encrypted Personal Atoms.** Browse saved items in one place, keep encrypted personal notes with optional recurring sync, and recall them reliably across scopes.
- **Upgraded Code Viewer & Files.** Adds default line numbers, line and column jump highlighting, quick-find in Files, and cleaner path results.
- **Quieter, sharper recall.** Filters out noisy background activity, temporary files, and build artifacts so results stay relevant.

## Connected Tools & Built-In CLIs

- **1-click & batch tool setup.** Broad compatibility with modern connected-tool transports, smoother automatic session refreshes, more resilient reconnection, safer limits, and clear recovery tips.
- **Credential-free config sharing & diagnostics.** Share tool setups safely without exposing secrets, review governance posture at a glance, and verify connections with live probes.
- **Built-in cloud CLI presets.** Ready-to-use `gcloud` and `az` shortcuts with smoother support for corporate developer tools and paths.

## Enterprise Governance, Security & Compliance

- **Consistent policy enforcement across every AI path.** Corporate-managed deployments enforce organization-wide model and capability policies (default-deny) uniformly across chat, quick answers, agents, and automatic failover.
- **External tool governance & screening.** Applies organizational policies and sensitive-data checks to connected tools before actions run or confirmations appear.
- **Zero-Content CISO Impact Ledger.** Provides daily rollups and admin summaries showing privacy wins, local answers, and skipped cloud calls without ever collecting user content.
- **Admin access controls & posture clarity.** Streamlined role-based access management and clearer egress posture visibility.
- **Security & reliability hardening.** Broad strengthening across isolation, credential protection, consent checks, sync durability, sleep/wake recovery, and macOS, Windows, and Linux policy enforcement.

## Build With Boltex & Security Bounty

- **Boltex Apps.** Build fast, local-first utilities and workflows with [Boltex Apps](https://sparcle.app/docs/extend/apps/).
- **Builders Challenge.** Showcase what you build and compete in the [Builders Challenge](https://sparcle.app/challenge/).
- **Security Bounty & Responsible Disclosure.** We welcome security researchers to test Boltex's local-first protections and report findings through [Sparcle's security bounty and responsible disclosure program](https://sparcle.app/trust/vulnerability-disclosure/).

## Upgrading

- Update in place from `1.0.5` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.
- The bundled browser extension updates to `1.0.88` automatically.
- **Bitwarden JSON imports.** If you imported a Bitwarden JSON export on an earlier version, re-import once on `1.0.6` (optionally using **Undo import** first to replace older entries cleanly), then select **Delete the file** to remove the plaintext export.
- **Coming next.** Native iCloud Keychain and Touch ID passkey access with cross-device QR login on macOS awaits platform approval from Apple; companion apps for iOS and Android are planned next.

