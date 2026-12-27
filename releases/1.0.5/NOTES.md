
Boltex by Sparcle 1.0.5 and the Boltex browser extension 1.0.75 introduce cert-free cryptographically pinned browser pairing with zero-profile corporate MDM Root CA suppression, Browser Tab Groups, per-browser `/tabs` filtering, automatic extension re-authentication, Enterprise Governance controls, and Windows reliability fixes.

## New features

- **Cert-free cryptographically pinned browser extension (`1.0.75`).** Connects Chrome, Brave, Edge, and other desktop browsers to Boltex desktop using a cryptographic P-256 identity key pinned during pairing, enabling live tabs, autofill, and AI paste protection across corporate and personal browser profiles on macOS, Windows, and Linux without requiring a local Root CA installation.
- **Browser Tab Groups & AI Chat polish.** Organize in-app browser tabs into color-coded collapsible workspaces with inline right-click group actions, session persistence, and pinned-safe batch close, alongside hardened SVG, KaTeX, table, and Mermaid rendering in AI Chat.
- **Per-browser `/tabs` filters & automatic extension re-auth (`1.0.75`).** Filter `/tabs` by Boltex or individual connected browsers (`Brave`, `Chrome`, `Edge`, `Arc`, `Opera`, `Safari`, `Firefox`), with automatic local re-authentication and immediate tab sync after desktop restarts.
- **Enterprise Governance Lane 1.** Adds live governance configuration with cross-replica epoch reload, atomic bundle apply and policy-version activation with lockout guards, strict caller-identity enforcement with actor provenance, and a read-only enforcement status route.

## Security and compliance

- **Automatic Root CA suppression on corporate MDM devices.** Enterprise-managed and OS-MDM-enrolled workstations now automatically suppress the local Root CA install prompt and run cleanly over local connections without touching OS trust stores unless an administrator explicitly opts in, while unmanaged personal machines keep the existing certificate option unchanged.
- **Hardened allowlist pack & embedded PostgreSQL guard.** Allowlist packs now accurately document Unix-socket-only PostgreSQL (zero listening ports, local peer authentication) on macOS and Linux and explicit localhost binding on Windows, remove false-positive tool detections, disable runtime database downloads by default, and include VirusTotal lookup links for all inner macOS executables.
- **Pass 14 defense-in-depth hardening.** Hardened git isolation, OS sandboxes, API rate limits, quota reservations, DPoP replay protection, gateway egress budgets, PDF DLP guards, markdown sanitization, and pairing keypair recovery.

## Fixes

- **Windows desktop reliability.** Fixed embedded PostgreSQL prewarm empty password file handling (`#255`), suppressed transient console window flashes during device checks and MCP tool launches (`#286`, `#288`), and tightened Windows MDM enrollment detection so personal Windows 11 devices do not false-trigger managed policies (`#285`).
- **Launcher, Messages & Settings UI.** Added actionable enterprise policy error banners (`#285`), fixed Settings heading glyph clipping (`#284`), wrapped Messages filter pills cleanly (`#287`), and enabled single-click picker selection in the Tool catalog (`#289`).

## Upgrading

- Update in place from `1.0.4` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.
- The bundled browser extension updates to `1.0.75` automatically.

