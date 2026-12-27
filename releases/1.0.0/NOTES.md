
Bolt is now **Boltex by Sparcle**. Version 1.0.0 introduces the Boltex public identity alongside cross-platform User Apps OS sandboxing, our first Apple Developer ID signed and notarized macOS builds, Shadow-IT upload and drop protection in the browser extension (`1.0.62`), zero-touch MDM deployment across macOS, Windows, and Linux, on-demand encrypted cross-device handoff, end-to-end encrypted Google Drive sharing, visual-first local file previews, Zen Mode dock and home widgets, platform-native Windows Fluent and Linux Adwaita styling, and focus-only identity form fill.

## New features

- **Welcome to Boltex by Sparcle.** Public product naming across the workspace, installer pages, admin interface, and browser extension now uses Boltex by Sparcle, while keeping `Bolt.app` and `app.sparcle.bolt` app identifiers stable so existing installs update seamlessly in place.
- **Cross-platform User Apps OS sandboxing.** Declared permissions for `runtime: bridge` User Apps are now confined by the OS across macOS (Seatbelt), Linux (Landlock + seccomp BPF + rlimits), and Windows (AppContainer + Job Object UI limits), blocking access to user profile directories and undeclared network hosts by default.
- **Shadow-IT upload and drop protection in the browser extension (`1.0.62`).** Now published as **Boltex by Sparcle**, the extension intercepts file uploads and drag-and-drop actions on supported online converters and formatters and routes them cleanly into local Boltex tools, with live appearance sync with the desktop app.
- **Role Starter Packs, 27 Standard Role Agents, and Trigger Templates Gallery.** Install curated role starter packs (Universal, Founder & Exec, Software Engineer, Product Manager, Sales & CS, Finance & Ops, Legal & Security, Recruiting & HR, Research & Study) or pick from 27 mention-only standard role agents and safe starter trigger templates in one click, with inline customization and guides.
- **Zero-touch MDM enrollment across macOS, Windows, and Linux.** Enterprise IT teams can pre-configure Boltex using macOS MDM profiles, Windows Group Policy, or Linux system configuration, with a new Security and Egress Posture view and IT Approval Kit export in Settings.
- **On-demand cross-OS device handoff.** Send clips and active work directly between your macOS, Windows, and Linux Boltex devices using end-to-end encrypted handoff cards.
- **End-to-end encrypted Google Drive sharing.** Share encrypted bundles through your own Google Drive without middleman storage, with scoped permissions and one-click revocation.
- **Visual-first local file previews and universal drop-to-import.** Preview local files visually with offline password unlock support, and drag and drop files or snippets anywhere in Boltex to route them to the right local workspace tool.
- **Zen Mode bottom dock, pinned home widgets, and smart discovery tips.** Adds progressive bottom dock controls, pinned notes and widgets on the Zen Quiet Home screen, and contextual coaching tips for local workflows.
- **Platform-native Windows Fluent and Linux Adwaita styling.** Applies native visual styling on Windows 11 and Linux desktops, alongside cleaner single-column layouts on narrow and mobile viewports.

## Improvements

- **Focus-only identity form fill.** Embedded browser and extension identity form detection now activates only when you focus or click into an empty form field (matching login and card autofill), ignores hidden modals (`display: none`, `opacity: 0`, `aria-hidden`, `inert`, closed `<dialog>`), and retracts stale form banners automatically on navigation or blur.
- **Unified enterprise readiness without changing Personal Local setups.** Desktop clients support signed enterprise runtime bundles and cross-OS hardware key custody contracts while keeping Personal Local deployments isolated with zero enterprise banners.
- **Reliable theme persistence and appearance sync.** Appearance settings default cleanly, persist across restarts, and stay synchronized between the desktop app and the browser extension.

## Security and compliance

- **Apple Developer ID signed and notarized macOS builds.** Version 1.0.0 ships with full Apple Developer ID code signing and notarization on macOS for both Apple Silicon and Intel Macs.
- **OS-enforced User Apps sandboxing across macOS, Linux, and Windows.** User Apps run with OS-level filesystem and socket restrictions matching their declared manifest permissions.
- **Cleaner desktop session teardown on logout.** Signing out clears stale desktop owner claims and browser-only sessions cleanly to prevent leftover session state.
- **Hardened local file preview fallbacks and egress visibility.** Strengthened local preview refusal safeguards and surfaced clear security and egress posture details in Settings.
- **Updated cryptography dependencies.** Replaced deprecated transitive cryptography packages with maintained releases.

## Fixes

- Fixed false-positive "Fill this form" banners on unfocused pages with hidden contact modals, and cleared stale banners on document/SPA navigation and field blur.
- Fixed a Windows startup issue where inherited directory permissions could prevent clean local database initialization, and hid internal system files from user-facing Windows directory listings.
- Fixed Zen Mode launch triggers and exit behavior, restored the Zen notch indicator, and removed duplicate tooltips on note dock chips.
- Fixed embedded text input focus handling on Windows and Linux desktops.
- Fixed Vault button layout and math preview rendering, right-pane empty preview edge cases, toolbar button heights, and device handoff dialog sizing.
- Fixed share flow icon scaling, Google Drive reconnection prompts, encrypted Google Drive envelope fetching, and shared note preview and save handling.

## Changes you will notice

- Public product branding is now **Boltex by Sparcle** across the workspace, web pages, and browser extension (`1.0.62`).
- Existing macOS users upgrading from earlier self-signed builds to this Apple Developer ID signed and notarized 1.0.0 release will see a one-time macOS privacy permission prompt.
- Windows and Linux desktops automatically use native Fluent and Adwaita styling.
- Personal Local installations continue running locally with no enterprise banners or setup changes; managed enterprise devices pick up MDM configuration automatically on launch.

## Upgrading

Update in place; existing sync, vault items, settings, and Keychain entries carry over unchanged. On macOS, approve the one-time system privacy prompt after upgrading to the Apple-notarized build.

