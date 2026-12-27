# Findings

Real issues the gate found in published Boltex releases, each reproduced and checked by a
second, independent method before it was written here. Security-relevant results are not in
this file or anywhere in this repo; they are handled by private, coordinated disclosure.

Severity is from a user's point of view: **low** (cosmetic, wording, or a workaround is
obvious), **medium** (a user or admin script is misled, or an update does not arrive).

Checked on 27 Dec 2026 against releases 1.0.0 to 1.0.12 from
github.com/SparcleHQ/sparcle.app. Run ids refer to this repo's GitHub Actions.

| # | Finding | Releases | Severity | Status |
|---|---|---|---|---|
| 1 | Firefox users on the self-hosted update channel were not offered the new extension | 1.0.6, 1.0.11 | medium | fixed in 1.0.12 |
| 2 | macOS `.pkg` uninstall says "Bolt has been removed." and exits 0, but the app stays | 1.0.12 | low (medium for scripted uninstalls) | open |
| 3 | `uninstall.sh` reports nothing installed after an AppImage install made by `install.sh` | 1.0.12 | low to medium | open |
| 4 | Uninstall leaves login items, autostart entries and URL handlers on all three OSes | 1.0.12 | low | open |
| 5 | `bolt-cli` 1.0.12 reports version 0.1.0 | 1.0.12 | low | open |
| 6 | The 1.0.2 SBOM lists artifact hashes that match none of the shipped files | 1.0.2 | low | later releases differ |
| 7 | The 1.0.10 release notes intro says installer downloads were trimmed; Windows, Linux and one macOS package grew | 1.0.10 | low (wording) | n/a |

Observations that are not bugs are at the end.

---

## 1. Firefox self-hosted update channel served the previous extension

**Releases:** 1.0.11 (and the same pattern in 1.0.6). Fixed in 1.0.12.

**Steps**
1. Download `bolt-firefox-updates.json`, `bolt-firefox.xpi` and `bolt-firefox-1.0.91.xpi` from
   the v1.0.11 release.
2. `jq -r '.addons[].updates[].version' bolt-firefox-updates.json | sort -V | tail -1`
3. `shasum -a 256 bolt-firefox.xpi bolt-firefox-1.0.91.xpi`
4. `unzip -p bolt-firefox.xpi manifest.json | jq -r .version` (and the same for the 1.0.91 file).
5. `jq . bolt-extension-compat.json` from the same release.

**Expected:** the update manifest's newest entry and the unversioned `bolt-firefox.xpi` are the
extension this release ships, 1.0.91, as `bolt-extension-compat.json` says (`"extVersion": "1.0.91"`).

**Actual:** the newest manifest entry is 1.0.89, pointing at `bolt-firefox-1.0.89.xpi` with hash
`sha256:c16a1ac5...`. `bolt-firefox.xpi` has sha256 `c16a1ac5d0eafb1a...` and its manifest
says `1.0.89`. `bolt-firefox-1.0.91.xpi` (`19b5b243658f8087...`) is published in the same
release but nothing points at it. A Firefox user updating from this manifest stays on 1.0.89,
so they do not get what the 1.0.11 notes describe for the extension.

1.0.6 shows the same pattern: newest manifest entry 1.0.76, `bolt-firefox.xpi` is 1.0.76
(`a8e44a2f...`), while `bolt-firefox-1.0.88.xpi` is the versioned file. 1.0.7 to 1.0.10 and
1.0.12 are consistent (1.0.12: newest entry 1.0.95, `bolt-firefox.xpi` is 1.0.95).

**Evidence:** `results/1.0.11/integrity.json` and `results/1.0.6/integrity.json`, check
`integrity.firefox-updates`; `results/1.0.11/claims.json`; asset digests in
`releases/1.0.11/release.json`. Second method: raw `shasum` and `unzip -p` on the downloaded files.

**Not checked:** each xpi's `update_url` points at a copy on sparcle.app
(`/releases/latest/bolt-firefox-updates.json`). That live copy was not queried; this finding is
about the copy published in the GitHub release.

**Suggestion:** a release step that fails when the newest `bolt-firefox-updates.json` entry,
`bolt-firefox.xpi`'s manifest version and `bolt-extension-compat.json`'s `extVersion` disagree.

---

## 2. macOS `.pkg` uninstall reports success while the app stays installed

**Release:** 1.0.12 (the same `uninstall.sh` ships in 1.0.11).

**Steps** (on a clean macOS 15 machine; GitHub `macos-15` runner in run 52144186712)
1. Install with `sudo installer -pkg <file>.pkg -target /`. The gate installs the 1.0.11 `.pkg`,
   launches it, then upgrades in place with the 1.0.12 `.pkg` the same way.
2. Launch Boltex 1.0.12 once, quit it.
3. As the same (non-root) user: `sh uninstall.sh --yes` (the script from the release); `echo $?`
4. `ls -ld /Applications/Boltex.app`; `pkgutil --pkgs | grep sparcle`

**Expected:** either the app is removed, or the script says it could not finish and exits
non-zero (for example asking for `sudo`).

**Actual:** the script prints "could not remove /Applications/Boltex.app ... (it may need
administrator rights)", then "Bolt has been removed." and exits 0. `/Applications/Boltex.app`
(owned by root) and the pkg receipt `app.sparcle.bolt.enterprise` are still there. The script's
usage text does not mention that pkg installs need `sudo`.

**Why it matters:** anything that trusts the exit code (an MDM script, a support runbook)
records a successful uninstall. Because the bundle is still there, a login item the app
registered can still start it.

**Evidence:** `results/1.0.12/matrix.darwin-aarch64.json`, checks `matrix.uninstall.pkg`
(`rc: 0`, `bundle_still_present`, `bundle_owner: root`) and `matrix.uninstall.leftovers.pkg`.
Second method: reading the published `uninstall.sh`, where the final success message is
printed unconditionally.

---

## 3. `uninstall.sh` does not find an AppImage install

**Release:** 1.0.12.

**Steps** (Ubuntu 24.04)
1. Install the AppImage the way `install.sh` does: it places `~/.local/bin/Boltex.AppImage`
   and `~/.local/share/applications/Boltex.desktop`.
2. Run it once, quit.
3. `sh uninstall.sh --dry-run`

**Expected:** the script finds the install. Its header says it is the uninstaller for macOS and
Linux, and its binary lookup mentions "the Linux AppImage / CLI shim".

**Actual:** "No Bolt installation found for this account. Nothing to do." The lookup checks
only `~/.local/bin/bolt`, `/usr/local/bin/bolt` and `/usr/bin/bolt`; `install.sh` creates no
`bolt` shim on Linux, and the cleanup loop removes only `Bolt`/`bolt` names, never `Boltex.*`.
The app, its desktop entry and its data stay.

**Evidence:** `results/1.0.12/matrix.linux-x86_64.json`, check `matrix.uninstall.appimage`
(`uninstall_sh_dry_run.found_install: false`). Second method: reading `install.sh` (AppImage
branch) and `uninstall.sh` side by side.

---

## 4. Uninstall leaves login items, autostart entries and URL handlers

**Release:** 1.0.12, run 52144186712 (and the same in run 52121256098). Each runner was snapshot
before the first install; every item below appeared during the install and was still there
after the official uninstall route.

| OS / route | Left behind (not counting user data) |
|---|---|
| Linux, `.deb` + `apt-get remove` | `~/.config/autostart/Boltex.desktop`, `~/.local/share/applications/bolt-handler.desktop` (URL scheme `app.sparcle.bolt.enterprise`) |
| Linux, AppImage | the same two, plus `bolt-appimage.desktop` and its icon |
| macOS, `.dmg` + `uninstall.sh --yes` | `~/Library/LaunchAgents/Boltex.plist`, one Background Task Management login item, LaunchServices URL handler records |
| Windows, `.msi` + `msiexec /x` | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Boltex`, `HKCU\Software\Classes\app.sparcle.bolt.enterprise` |
| Windows, NSIS `.exe` + its uninstaller | an empty `%LOCALAPPDATA%\Boltex`, `HKCU\Software\Sparcle Inc.` |

**Expected:** after uninstall, nothing that starts at login or handles a URL scheme remains.

**Actual:** the entries above remain. In each case the binary they point to was removed, so
they are dead entries: a login item that fails at each login, and a URL scheme that opens
nothing. (After the macOS `.pkg` route, finding 2, the binary is still there.) `uninstall.sh`
says of `~/Library/LaunchAgents` that "no product code writes there"; on the runner,
`Boltex.plist` appeared there while the app was installed.

User data left in place (for example `~/.local/share/app.sparcle.bolt.enterprise` after
`apt-get remove`) is normal behaviour and not counted as a bug.

**Evidence:** `matrix.uninstall.leftovers.<format>` in `results/1.0.12/matrix.*.json`.
Second method: the "added while installed" snapshot in the same check, and the gate never
writes to any of these locations itself.

**Gate limitation:** between the two package formats on one runner, the gate resets files and
autostart entries only. Launch agents, login items, LaunchServices records and Windows registry
keys carry over, so the second format's leftover list (`.pkg`, NSIS `.exe`) can miss them. The
first format's list is complete.

---

## 5. `bolt-cli` 1.0.12 reports version 0.1.0

**Release:** 1.0.12, all three platforms.

**Steps:** download `bolt-cli-1.0.12-<triple>` from the release, verify its sha256 against
`SHA256SUMS`, run it with `--version`.

**Expected:** `1.0.12`, matching the release (the desktop app reports 1.0.12).

**Actual:** exit code 0, version `0.1.0`, on Linux, macOS and Windows. The 1.0.12 SBOM agrees:
it lists the `bolt-cli` component at version `0.1.0`, while `bolt` and `bolt-api` are `1.0.12`.
A user or support engineer cannot tell which CLI release they have.

**Evidence:** `results/1.0.12/matrix.*.json`, check `matrix.cli.version`. Second method: the
`bolt-cli` component in `bolt-1.0.12.cdx.json`. From the next run the gate also stores the
exact `--version` line.

---

## 6. The 1.0.2 SBOM lists artifact hashes that match nothing shipped

**Release:** 1.0.2.

**Steps**
1. Download `bolt-1.0.2.cdx.json` and `SHA256SUMS` from the v1.0.2 release.
2. `jq -r '.metadata.properties[] | select(.name=="bolt:artifact-sha256") | .value' bolt-1.0.2.cdx.json`
   gives 12 `<asset>=<sha256>` lines.
3. Compare each with the asset's line in `SHA256SUMS` and with GitHub's digest for the asset.

**Expected:** the SBOM's artifact hashes match the files in the release (they do in 1.0.0,
1.0.3, 1.0.8 and 1.0.12: 12 of 12).

**Actual:** 0 of 12 match. None of the 12 values appears in any other release's assets either.
The SBOM was uploaded at 20:57:20 UTC, 34 minutes before the first artifact (21:31:19 UTC),
which suggests it came from a different build than the one shipped.

Related: 8 of 13 releases (1.0.1, 1.0.4, 1.0.5, 1.0.6, 1.0.7, 1.0.9, 1.0.10, 1.0.11) carry no
artifact hashes in the SBOM at all, so the link between SBOM and shipped files exists only in
1.0.0, 1.0.3, 1.0.8 and 1.0.12.

**Evidence:** `results/1.0.2/integrity.json`, check `integrity.sbom.metadata`; upload times in
`releases/1.0.2/release.json`. Second method: `jq` and `grep` on the raw SBOM against the raw
`SHA256SUMS`.

---

## 7. 1.0.10 notes: "trims installer download size"

**Release:** 1.0.10 vs 1.0.9.

The intro of the 1.0.10 notes says the release "trims installer download size". The detailed
bullet ("Smaller macOS downloads and leaner release builds") is about macOS only, and it holds:
the arm64 `.dmg` shrank 24.96% and the x86_64 `.dmg` 17.27%. The general intro sentence does
not: Windows `.exe` +0.78%, `.msi` +1.49%, Linux `.AppImage` +0.14%, `.deb` +0.28%, macOS
x86_64 `.pkg` +0.27%. A small wording issue, listed because release notes are what users and
admins plan upgrades from.

**Evidence:** sizes in `releases/1.0.9/release.json` and `releases/1.0.10/release.json`;
`results/1.0.10/claims.json`.

---

## Observations (not bugs)

- **Headless mode (1.0.9 feature):** on Linux, `bolt --headless` and `bolt --daemon` start with
  no display, stay up and stop cleanly on SIGTERM. In 60 s they started no API sidecar and
  listened on no TCP port. The notes do not say what a headless node should expose before LAN
  pairing, so this is recorded, not failed (`matrix.daemon.*`).
- **Extension New Tab without the desktop app:** with the desktop app not running, the 1.0.11
  Chrome extension's New Tab showed only Chrome's error icon for its embedded frame (no
  contentful paint in 5 of 5 cold opens). 1.0.12 shows a clock, the date and "Reconnecting to
  Boltex...", first contentful paint 1776 ms (median of 5, headless Chromium on a Mac). This
  matches the 1.0.12 claim of an instant New Tab.
- **Windows first launch:** the first launch after a fresh install (`.msi`) took 40,984 ms,
  20,406 ms and 39,155 ms in three runs on the same runner type. Only repeated runs should be
  compared.
