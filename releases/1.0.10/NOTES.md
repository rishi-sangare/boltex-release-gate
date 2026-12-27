
Boltex by Sparcle 1.0.10 is a major security, performance, and polish release across macOS, Windows, and Linux. It introduces sovereign offline threat and phishing protection powered by the Boltex Signed Security & Filter Pack (checked 100% locally on your device with zero URL or browsing history egress), dramatically reduces idle RAM, idle CPU, and local database disk usage, trims installer download size, polishes Zen and Quiet View ergonomics, keeps mid-turn AI messages visibly queued, resolves Command Mode layering with the Notes Editor, adds inert Enterprise-only EDR and SIEM posture packs, and closes a comprehensive suite of security and cross-platform packaging fixes.

## Sovereign Threat & Phishing Protection (Zero URL Egress)

- **Boltex Signed Security & Filter Pack.** Bundled with a curated 35,000-domain phishing, malware, and malvertising snapshot and designed for cryptographically verified runtime updates. Boltex fetches signed static security lists to your device and checks every link locally in memory. Your URLs and browsing history never leave your machine.
- **Live warnings while typing and before navigation.** Detects look-alike IDN homographs, Punycode spoofs, mixed-script attacks, userinfo `@` authority spoofing, brand deception, typosquats, dangerous executable schemes, raw public IP login links, and risky open redirects across both the Boltex Browser address bar and Launcher. Shows an inline warning banner while typing, blocks navigation with a clear confirmation dialog defaulting to the safe option (with an explicit override if you still wish to continue), and offers a one-click escape to the real site from the in-tab banner.
- **Clear homograph breakdown in Launcher.** Fixes preview masking on look-alike detections so you can immediately see the spoofed characters, the actual destination host, and clear actions to open the real site or copy the clean plain URL.
- **Default-on controls in Settings.** Adds an **Offline threat & phishing shield** toggle (default on) and a **Boltex Signed Security & Filter Pack** status row with an **Update lists now** button under Desktop App > Boltex browser > Ad & tracker blocker. Air-gapped deployments automatically skip background refreshes and continue protecting locally.

## Dramatically Lighter on Disk, Memory & Battery

- **Major local database disk savings.** Drops a redundant background index, bounds per-session growth caps, and adds safe automatic bloat reclamation for desktop storage to prevent runaway disk growth over long-running usage.
- **Lower idle memory and zero background leaks.** Defers heavy vision and text search models until first use, unloads them automatically after 2 minutes of idle time, removes eager boot warmup, and fixes macOS background object autorelease draining.
- **Lower idle CPU.** Buckets non-urgent relative timestamps to a 60-second cadence instead of repainting every second and skips redundant JSON serialization during idle heartbeats.
- **Quieter, cleaner logs.** Downgrades routine per-frame debug messages and strips sensitive payload fields from structured diagnostics.
- **Smaller macOS downloads and leaner release builds.** Moves macOS installers to native Apple LZMA compression and removes unused runtime weight from default Apple Silicon builds while optimizing compression for bundled web assets.

## Faster, Smoother Desktop, Zen & Browser Experience

- **60fps Zen and mode transitions.** Eliminates geometry jitter when switching between Zen and Full modes, scopes GPU compositor hints cleanly to active transitions, and polishes the concentric rounded Zen framed rim with dark-backdrop contrast on pinned notes strips.
- **Refined Quiet View and Center Search Bar.** Adds a taller, bolder center search bar above the Zen Tab, centers Zen vertically across transitions, replaces static weather clutter with shared Quiet View toggles for clock, quick actions, and local answers, and adds helpful hover tooltips plus consistent Enter and Tab behavior on launcher queries.
- **Inline tab folders with zero shift.** Groups related tabs inside compact borderless-when-inactive folder capsules with subtle active top accents, inset focus outlines, and zero horizontal shift on adjacent tab titles when switching tabs. Standalone and Personal tabs remain unchanged.
- **Responsive toolbar labels and unique profile colors.** Adds an intermediate icon-plus-label toolbar stage on standard laptop widths, compacts the shields pill to icon plus count (full breakdown on hover), converts bookmarks bar density controls into an icon-only segmented pill, and fixes profile/container color resolution so Work, Staging, and custom profiles each wear a distinct top accent bar.
- **Always-wide address bar.** Keeps the address bar spacious while right-side browser actions gracefully step down to compact icons at narrower widths.
- **Page zoom vs. app zoom.** Pressing `Cmd`/`Ctrl` `+`, `-`, or `0` while viewing a webpage in Boltex Browser now zooms only the active page (tracked per tab) instead of resizing the Boltex app frame, while zooming outside a webpage continues to scale Boltex.
- **One-click ethical browser switch and address bar history.** Wires imported browser history directly into Boltex's address bar autocomplete and upgrades the Switch Wizard so bookmarks, history, and paired browser open tabs can be brought over in one click with checkboxes. Open tabs are saved cleanly as metadata (a dated bookmark folder plus address bar search entries) without opening live tabs or touching cookies, sessions, or browser password databases.

## AI Chat, Command Mode & Home Node Reliability

- **Visible mid-turn message queueing.** Sending a message while an agent is busy now queues visibly in the thread with options to wait for automatic turn handoff or cancel and dispatch immediately, preserving sticky agent mode and preventing duplicate user bubbles on reload or session-delete leaks.
- **Command Mode and Notes Editor fixes.** Raises Command Mode outlines and hint badges above the Notes Editor overlay, keeps the click-to-exit Off pill visible during Find and Go-To, and cleanly handles modal dialogs so top-layer controls never turn inert.
- **Always-On Home Node and remote server resilience.** Persists Home Node configuration under strict device-only locking before mutating runtime state, isolates watcher loop generations so overlapping restarts never drop active sleep assertions, improves Linux systemd idle-inhibit teardown to stop orphan child processes, treats SSO auth challenges on remote health probes as reachable, and adds automatic background reconnection retries on transient startup failures.

## Enterprise EDR & SIEM Readiness (Enterprise Only)

- **Strictly Enterprise-only posture integrations.** Ships read-only trust pack builders for CrowdStrike, SentinelOne, Microsoft Defender, Santa, and Apple Endpoint Security, offline Santa attestation verification, and zero-PII OCSF v1.3.0 posture event builders. Unmanaged and free desktop installations remain a pure inert no-op with zero network or traffic impact.

## Security & Cross-Platform Hardening

- **Policy, redirect, and local-link hardening.** Refuses narrowing or header edits on non-floor Cedar forbid rules, checks percent-decoded URL components on cross-origin redirect secret checks, loops percent-decoding to fixpoint when validating local deep links, rejects duplicate forwarded mutual TLS verification headers, and fixes a UTF-8 char-boundary edge case in SMS verification code matching.
- **Packaging and release-guard fixes.** Fixes macOS bash 3.2 unbound array expansions and top-level scope issues in DMG packaging and notarization finalization scripts, and includes the release profile inside strict background service validation.
- **Additional security hardening.** Hardens settings file write locking during enterprise server URL updates, firewall diff-apply protections, LAN coordinator fingerprint checks, WebRTC farbling, and admin MCP catalog authorization guards.

## Upgrading

- Update in place from `1.0.9` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.

