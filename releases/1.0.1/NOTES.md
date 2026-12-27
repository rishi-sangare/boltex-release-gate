
Boltex by Sparcle 1.0.1 completes the transition to native **Boltex** app bundles, OS installers, Homebrew cask (`boltex`), and `boltex://` links while migrating existing installations in place with zero data or account loss.

## New features

- **Native Boltex bundles and OS installers.** macOS builds now ship as `Boltex.app` (with `Boltex` Finder/DMG icon labels and volume titles), Windows installs use the `Boltex` application folder and Start Menu entry, and Linux desktops show `Boltex` in app search and menus.
- **Dual custom URL schemes (`boltex://` and `bolt://`).** Registered `boltex://` and `bolt://` deep-link schemes alongside existing `app.sparcle.bolt*` links for opening Boltex and handling shared links.
- **Renamed Homebrew tap cask (`sparclehq/tap/boltex`).** Renamed the tap cask from `bolt` to `boltex` with automatic `brew upgrade` migration and Trash cleanup for legacy `Bolt.app` and `Bolt Enterprise.app` bundles.

## Improvements

- **Updated macOS system permission prompts and Services menu.** Updated macOS privacy usage descriptions (`Boltex reads your calendar...`, etc.) and right-click Services menu items (`Search in Boltex`, `Chat with Boltex about this`, `Open in Boltex`, `Send to Boltex`, `Note it in Boltex`) to match Boltex.
- **Full Boltex desktop, agent, and extension copy.** Updated remaining in-app views, tray tooltip, About dialog, menu bar, AI assistant personas, browser extension (`1.0.63`), and personal advisory instructions (automatically carrying over existing instructions files) to Boltex.
- **Boltex naming across public release feeds.** Updated GitHub release titles, installer scripts, and package metadata to consistently use **Boltex**.

## Security and compliance

- **Consistent bundle identity and CASA continuity.** The internal bundle identifier (`app.sparcle.bolt.enterprise`), embedded database storage, Vault encryption keys, Keychain items, and OAuth/CASA identity stay unchanged across the rename.

## Upgrading

- Update in place from `1.0.0` or earlier `0.1.x` builds. On macOS, existing `Bolt.app` installations atomically relocate to `/Applications/Boltex.app` on first launch; macOS will ask once to confirm system privacy permissions for the renamed `.app` path while all data, Vault secrets, and sync settings carry over unchanged.

