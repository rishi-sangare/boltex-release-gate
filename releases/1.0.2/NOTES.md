
Boltex by Sparcle 1.0.2 and the Boltex browser extension 1.0.66 deliver a comprehensive security hardening update across browser egress guards, desktop execution controls, local PII masking, document ingestion, and enterprise governance.

## Security and compliance

- **Browser extension and desktop browser protection (`1.0.66`).** Hardened upload, paste, input, and network egress screening across isolated frames (`about:`, `blob:`), streaming channels, and URL query inspection to ensure policies are consistently enforced before content leaves the browser.
- **Expanded PII and secret masking.** Updated shared local and server-side detection patterns for modern API credentials, escape sequences, and structured JSON payloads so sensitive values are masked cleanly without corrupting valid requests.
- **Tightened desktop execution and OS sandboxes.** Strengthened command classification, environment variable restrictions, path traversal and link resolution checks, secret store boundaries, and per-platform sandbox restrictions across macOS, Linux, and Windows.
- **Hardened enterprise governance and admin boundaries.** Enforced strict outbound destination validation across model catalogs, external connectors, webhooks, and custom object storage endpoints, alongside tighter tenant and administrative role isolation.
- **Bounded document and archive extraction.** Added stricter streaming decompression limits and structural validation across PDF and Office archive extraction to prevent resource exhaustion on malformed files.

## Improvements

- **Unified extension and server rule coverage.** Synchronized the built-in pattern catalog between the Boltex browser extension (`1.0.66`) and Boltex services so offline and connected protections stay aligned.
- **Windows MSI upgrade cleanup for legacy Bolt installs.** Automatically uninstalls earlier pre-rebrand Windows MSI installations (`Bolt <= 1.0.0`) when upgrading to Boltex `1.0.2` via `.msi`, preventing side-by-side installations.
- **Windows/Linux application menu and installer polish.** Added a **Quit Boltex** menu item to the Windows/Linux application menu and updated the Windows PowerShell CLI installer for broader Windows PowerShell 5.1 compatibility.
- **Clearer disk-encryption banner guidance.** Named each platform's native encryption setting (`BitLocker` / `Device encryption` on Windows, `FileVault` on macOS, `LUKS` on Linux) when disk encryption status cannot be automatically verified.
- **Graph filtering accuracy and installer parity.** Fixed entity-kind graph filtering when filtering out root node types and synchronized CLI installer download verification with the primary desktop installer.

## Upgrading

- Update in place from `1.0.1` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.
- The bundled browser extension updates to `1.0.66` automatically.

## Security acknowledgements

Thank you to the security researchers credited in `1.0.2` and `1.0.66` for responsible coordinated disclosure: Dirga Busri, skypots, 0xD3aTh, Zec, Atharia, jeffmarket12, Yumiko Ken, Ghost404, Claude Martino, Indrajuni, Surya Zieska, Ahmad Arifin (Madhouse), Jimmy Sullivan (jimmysulivan707), and kokoron. Full details are listed on the [Sparcle Security Hall of Fame](https://sparcle.app/trust/vulnerability-disclosure/#hall-of-fame).

