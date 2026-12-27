
Boltex by Sparcle 1.0.3 and the Boltex browser extension 1.0.70 deliver deep cross-boundary security hardening across the desktop app, local bridge, browser DLP guards, enterprise multi-tenancy, Boltex Apps sandboxes, and document ingestion, alongside safe rich chat renderers and Windows/startup reliability fixes.

## Security and compliance

- **Cross-boundary desktop, extension, and local bridge isolation (`1.0.70`).** Restricted desktop launcher, terminal, agent protocol, channel, and sync routes to authorized first-party callers with explicit user gesture verification, routed desktop launcher vault fill over native desktop IPC, tightened browser-extension origin boundaries across Chrome, Firefox, and Safari, and disabled debug-only binary and database path environment overrides in release builds.
- **Hardened browser DLP, popup, and subframe screening.** Extended in-browser egress screening across web requests, background beacons, real-time sockets, form submissions, peer data channels, and streaming transports, enforced direct DLP and Shadow-IT screening on macOS popup windows, and prevented cross-origin top frames from downgrading subframe protection tiers.
- **Tightened enterprise multi-tenant, MCP, and session revocation controls.** Isolated personal and consumer-domain accounts to per-user tenant boundaries, enforced user-tier MCP ownership checks, immediately disconnected active tunnel sessions and revoked device tokens on logout, deactivation, or device removal, hardened MCP OAuth CSRF/replay protection and Agent Gateway model budget checks, and added prompt and memory boundary fencing across agent resumption, triggers, live steering, and activity memory.
- **Hardened Boltex Apps sandboxes, command policy, and document ingestion.** Tightened macOS Seatbelt, Linux, and Windows sandbox isolation for Boltex Apps and `.boltpack` installs, closed command-policy interpreter and redirect bypasses, hardened PDF, ZIP, and Office ingestion preflight guards, and removed vulnerable archive and bundler dependencies.

## New features and improvements

- **Safe rich renderers in AI chat.** Added safe client-side rendering (including KaTeX math and structured formatting) for AI chat responses.
- **Windows installer, taskbar, and splash polish.** Fixed Windows taskbar icon and app identity, restored Start Menu and Desktop shortcuts during upgrades, aligned Boltex branding on the startup splash screen, and hardened Windows installer hooks.
- **Startup database recovery and UI fixes.** Verified reused embedded PostgreSQL credentials and improved database auth error classification on startup, fixed Google Drive sync UI and lazy-collapsed settings card expansion on deep-link retry, kept the Full mode pill visible while searching in Zen mode, and tinted the middle pane consistently when changing accent color.

## Upgrading

- Update in place from `1.0.2` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.
- The bundled browser extension updates to `1.0.70` automatically.

