
Boltex by Sparcle 1.0.8 brings a unified `=inspect` workbench on the shared launcher shell, expanded MacAdmins and Intune readiness tooling, persona and AI-security file inspectors, Sovereign Browser Automation v2, browser notification forwarding, declarative local settings with trusted capability elevation, an Auditor Compliance Portal with GRC push connectors, a self-hosted SMB Control Plane with live fleet policy delivery, always-on Home Node approvals, and E2E Sync serverless key rotation GA across macOS, Windows, and Linux.

## Unified `=inspect` Workbench & Dev Tools

- **Shared launcher shell with live dual-pane layout.** `=inspect` now runs directly inside the shared Scope View shell with five switchable modes (API / HTTP, HAR, Protobuf, Security, and Audit Proof), keyboard-first arrow navigation across modes and items, an icon-only local-processing shield before **+ New**, and starter samples across all modes and tabs.
- **Live HTTP and GraphQL runner.** Execute requests locally with `vault://` secret injection resolved at send time, redacted previews and echoes, and cloud-metadata SSRF blocking, alongside aligned request-bar controls.
- **Schema-aware Protobuf viewer and re-encoder.** Load optional `.proto` schemas to decode wire payloads cleanly with round-trip verification.
- **Cross-platform device posture receipts.** Collect SOC 2 and ISO 27001 endpoint posture checks locally with Ed25519-signed, zero-content posture receipts.

## MacAdmins, Jamf & Intune Readiness

- **Designated code requirement extraction.** The macOS package and app inspector reads `codesign -dr -` designated requirements directly for accurate rule generation.
- **PPPC and Background Item `.mobileconfig` generator.** Export ready-to-deploy TCC privacy (including `ScreenCapture` and `ListenEvent` standard-user allowance) and Service Management login/background item configuration profiles directly from the inspector.
- **Jamf Pro and Intune script exports.** Generate static macOS bash Extension Attributes for Jamf Smart Groups and Windows PowerShell detection scripts for Intune Proactive Remediations from the setup wizard.

## Persona & AI-Security Inspectors

- **Identity, mail, and supply-chain forensics.** Inspect SAML assertions and IdP metadata, X.509 certificates, `.eml` SPF/DKIM/DMARC records, Sarif 2.1.0 findings, and CycloneDX/SPDX SBOMs entirely offline.
- **Hardened MCP and agent skill auditing.** Audit MCP and agent configurations offline, now including detection for obfuscated agent skill loaders, PowerShell/WSL crossover paths, hidden instructions, and zero-width characters.
- **AI model, cloud IAM, and prompt-injection pre-flight.** Review `.safetensors` and `.gguf` headers safely (with opcode warnings for `.pkl`, `.pt`, and `.ckpt`), flag risky AWS IAM JSON, Terraform plan JSON, Kubernetes RBAC/PodSecurity YAML, and Cedar policies, and scan documents locally for bidi/zero-width/tag-block steganography, prompt-injection patterns, and sensitive data counts before sending content to a model.

## Sovereign Browser Automation v2 & Web Notifications

- **Full browser action parity with zero open debug ports.** Adds key presses, element waits, hover, back/forward navigation, PII-redacted screenshots, a kill switch, policy-gated file uploads with live page injection and single-use ticket verification, and `ephemeral`, `named`, and `attach` session modes with human-in-the-loop Pause, Take over, Hand back, and Stop controls.
- **One-command MCP client config export.** Run `bolt-mcp --print-client-config` for Claude, Cursor, Codex, or Windsurf without exposing remote debugging ports.
- **Browser tab notifications in the OS notification center.** Forwards web notifications from browser tabs through a non-modal Allow / Block toolbar prompt with per-origin permission storage, payload sanitization, and rate limiting.

## Configuration, Capability Elevation & Calendar

- **Declarative settings and trusted elevation.** Migrates legacy configuration files atomically and enforces strict MDM and policy precedence over local files and UI choices, paired with policy-clamped Settings MCP tools (read, diff, and patch proposal) and an interactive capability elevation card in chat.
- **Calendar coordination with incremental consent.** Adds RFC 5545 `.ics` generation, Google and Outlook compose deep links, MCP calendar helpers, and a consent card for scoped calendar write access.

## Auditor Compliance Portal & Self-Hosted SMB Control Plane

- **Auditor Portal and GRC push connectors.** Adds `/settings/compliance` covering 10 compliance frameworks, a T5 10-entry random evidence sampler, C12 separation-of-duties checks, and admin-only push connectors for Vanta, Drata, Comp-AI, and ServiceNow (defaulting to dry-run preview mode).
- **Boltex SMB Control Plane and Multi-IdP OIDC Federation.** Introduces a lightweight 4-container self-hosted stack with PostgreSQL Row-Level Security, Caddy TLS (including raw-IP LAN TLS defaults), hardened installer scripting, one-click cloud deployment templates, and a first-run OIDC setup wizard. Supports simultaneous multi-IdP / multi-OIDC federation (multi-provider JSON configuration) across Microsoft Entra ID, Okta, Google Workspace (with `hd` hosted-domain pinning), Zoho, and CI OIDC issuers, with per-provider JWKS verification, strict issuer routing, mandatory tenant pinning, fail-closed verified-email role mapping (requiring verified email claims), and tightened endpoint-agent RBAC. Verified end to end with live monotonic policy rollovers, signed fleet announcements, live Entra and Google JWKS discovery, and role-gated access for endpoint agents and read-only auditors.

## 3-Way Diff, File History, Home Node & Sync Key Rotation

- **Unified 3-way `=diff` and encrypted Local File History.** Adds Base / Left / Right comparison mode in `=diff` and moves reverse-delta Local File History into the native write path with AES-256-GCM encryption and LRU bounds while skipping sensitive credential locations.
- **Always-on Home Node mode and approval mesh.** Enables refcounted sleep-assertion management and a 3-tier approval mesh (local, encrypted mailbox, and zero-PII notification ping), alongside the `private-concierge` Boltex App.
- **E2E Sync serverless key rotation GA.** Key rotation is now enabled by default with retired-key refusal, deterministic concurrent-rotation tie-breaking, and organization escrow safeguards.

## Everyday Fixes & Hardening

- **Generic OAuth21 and DCR MCP persistence and Integrations visibility.** Persists Dynamic Client Registration metadata across restarts, recovers cleanly from repeated upstream authorization refusals without endless backoff loops, and guarantees every configured integration remains visible in Settings with an actionable reconnect state.
- **Unified sidebar toggle and full-width browser mode.** Replaces the protruding left-rail collapse tab with an inline top-of-rail button aligned to the compact 33px browser tab strip, hides the sidebar cleanly to full width in Browser view with an accented toolbar toggle and `Cmd/Ctrl+B` shortcut (zero gutter next to web content), hides duplicate toggles when expanded, double-clicks browser chrome bars to toggle Full and Zen mode, keeps a continuous subtle rail border, fixes detached border highlighting on the right rail, sharpens `Zen`/`Prev`/`Next` contrast with soft rounded hover states, and scopes macOS traffic-light hover reveal strictly to the top-left corner.
- **Compact browser chrome, rounded viewport, `/tabs` shortcuts, and 1-click tab organization.** Tightens the browser tab strip and toolbar to 69px total with a uniform 4px framed rim and concentric 8px rounded viewport corners on macOS, adds `Cmd/Ctrl+Shift+A` tab search defaulting to Boltex tabs when launched from the browser with cached site favicons, closes the transient Zen launcher automatically when switching to a Boltex tab, fixes the `/tabs` Settings destination, boosts already-open canonical URLs in address-bar autocomplete, nudges with **Switch & close duplicate** when opening a duplicate tab, and adds 1-click **Group by domain**, **Group & collapse inactive**, **Group by subdomain**, **Sort A-Z**, and **Close duplicates** actions with **Undo**.
- **Built-in browser privacy wins.** Strips common outbound URL tracking parameters (such as UTM, Facebook, Google Ads, Mailchimp, Instagram, Yandex, and HubSpot click trackers) on navigation, warns with an amber indicator for offline IDN/Punycode (`xn--`) homograph hostnames, and displays a compact **Live Privacy Receipt** in the Shields panel covering stripped parameters, native ad/tracker protection, session isolation, zero-CDP status, and origin checks.
- **Refreshed `/help`, cleaner Admin organization, and bundled official agent guide.** Adds `Cmd/Ctrl+Shift+A` (tab search), `Cmd/Ctrl+B` (sidebar toggle), and `Cmd/Ctrl+K` (settings search) plus 6 new capability cards to `/help`, bundles a zero-secret official agent guide with **Copy** and **Export** actions, moves **Compliance** and **Organization First-Run Setup** under **Admin** (tree-shaken out of Free builds with watermarked previews), shows a calm entitlement card when enterprise entitlements are not active, and tightens macOS traffic-light reveal to the top bezel so hovering **Zen** never overlaps window buttons.
- **Higher-contrast light splash screen.** Uses a softer slate light-theme boot background (`#e8eef5`) paired with WCAG AA emerald, blue, and text contrast so the progress bar and status messages stay crisp in Light mode.
- Fixed clipboard password false positives on ISO-8601 timestamps, dark/light boot background flashes, Windows startup `Run` key scoping, stuck Secure Sync spinner labels, overlapping boundary checks in the pre-LLM PII preflight scanner, calendar write upgrade provider reporting, live declarative policy precedence and tunnel reload, follower sync key-rotation adoption, and coding-agent handoff UI status pills.
- Added Azure subscription ID benign environment passthrough parity and narrowed endpoint-agent RBAC strictly to runtime bundle and command stream endpoints.
- Hardened dependency and UI quality checks across supplychain advisories, keyboard escape handling, tabular numeric counters, and accessibility controls.

## Upgrading

- Update in place from `1.0.7` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.
- The bundled browser extension remains on `1.0.89`.
- **Coming next.** Native iCloud Keychain and Touch ID passkey access with cross-device QR login on macOS awaits platform approval from Apple. Windows installer inspection (`.exe`, `.msi`, `.intunewin`), Apple Intelligence posture checks, DDM Software Update Blueprint inspection, and local CBOM summaries are planned for `1.0.9`.

