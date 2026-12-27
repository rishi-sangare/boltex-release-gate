
Boltex by Sparcle 1.0.4 and the Boltex browser extension 1.0.72 bring full browser tab management, a redesigned split-width Zen Tray with universal 1-click launches, the in-app Boltex Apps Gallery with bundled Expense Tracker (`=expenses`), guided enterprise control-plane onboarding, low-disk database resilience, and Pass 13–14 security hardening alongside Windows, Linux, Settings, and Search fixes.

## New features

- **Browser tab management overhaul.** Pinned tabs now anchor cleanly to the front of a two-zone strip (`Pinned | Regular`) with accurate per-tab pinning, pointer-drag tab reordering, inline non-occluding right-click tab actions, middle-click close, next-to-opener placement, horizontal overflow auto-scroll, and keyboard tab shortcuts (`Cmd/Ctrl+1..9`, `Ctrl+Tab`, `Cmd+Ctrl+Shift+T`).
- **Zen Bottom Tray overhaul & universal 1-click launch.** Dynamically allocates remaining tray width to inline Note chips on the left of the `|` divider while keeping pinned shortcuts right-aligned next to the compact `^` customize toggle, eliminates edge/corner hover oscillation, reveals `×` unpin controls strictly in edit mode, and launches **any** pinned scope, utility, Boltex app, saved query, or `=web` browser directly in one click.
- **In-app Boltex Apps Gallery & bundled Expense Tracker (`=expenses`).** Discover and install SHA-256-pinned curated apps directly inside Boltex with permission badges and actionable YAML validation banners, plus the audited offline-first Expense Tracker (`=expenses`).
- **Guided enterprise setup, live PII probe & storage health.** Adds a 5-step onboarding checklist in Enterprise Admin, inline "Verify Live PII Masking" and Coding Agent Connect health cards, a low-disk database circuit breaker with bounded retention compaction, and a Settings Storage & Health view.

## Security and compliance

- **Windows installer reparse-point & legacy purge hardening.** Hardened Windows preinstall checks against directory junctions/reparse points with fail-closed attribute verification and safe recursive cleanup of orphaned legacy folders.
- **Endpoint command acknowledgment binding & anti-replay.** Enforced target device and user binding, command expiry and clock-skew validation, and deduplicated acknowledgments alongside Agent Gateway DLP and token-binding hardening.
- **Masked OTP & 6–8 digit code protection (`1.0.72`).** Excluded one-time-code fields (including masked password inputs) from login password capture and rejected 6–8 digit verification codes across both browser extension (`1.0.72`) and native login capture.
- **Browser tab session & fallback URL scheme guard.** Enforced strict `http:`/`https:` scheme validation across persisted tab sessions, recent history, and web fallback opens.
- **Dependency security updates.** Cleared 36 Dependabot advisories across TypeScript and Rust workspaces (including critical Vite dev-server RCE and OpenTelemetry baggage allocation), leaving zero Critical or High vulnerabilities.

## Fixes

- **Autofill & Search reliability.** Synced modern frontend framework value state on browser fill, disambiguated same-site vault accounts in the extension panel with bounded scrolling, prevented slow searches from clearing already-rendered launcher results on timeout, and kept Zen Utilities visible after collapsing panels.
- **Windows & Linux desktop fixes.** Preserved Windows install scope across updates, isolated multi-user uninstall cleanup to the active install location, cleaned up legacy shortcuts/startup entries, fixed Windows taskbar icon identity and in-app browser camera/microphone permissions, and routed Linux single-instance launches cleanly onto the main UI thread.
- **Settings, Workspace & Sync UX.** Fixed Settings Sync loopback TLS and Google Drive reconnect flows, Settings Search deep-linking and narrow-pane command alignment, Trigger Templates empty states, Pilot Report share button layout, Terminal panel close control and double search focus rings, focus stability across scope chips, sign-out reload flicker, false-positive `"Connection Degraded"` toasts, and Windows `Ctrl` shortcut hints.

## Upgrading

- Update in place from `1.0.3` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.
- The bundled browser extension updates to `1.0.72` automatically.

