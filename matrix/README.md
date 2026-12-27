# matrix: install, upgrade and uninstall on three OS runners

For one Boltex release N (and the release before it, N-1), each runner installs N-1 from
the native package, starts it, upgrades it in place to N, measures it, uninstalls it the
official way and lists what was left behind. Then it does the same with the second
package format of that OS.

| runner | platform | primary format | secondary format |
|---|---|---|---|
| ubuntu-24.04 | linux-x86_64 | `.deb` | `.AppImage` |
| macos-15 (arm64; macos-14 is no longer offered) | darwin-aarch64 | `.dmg` | `.pkg` |
| windows-2022 | windows-x86_64 | `.msi` | NSIS `.exe` |

Workflow: `.github/workflows/matrix.yml` (`workflow_dispatch` and `workflow_call`, input
`version`, default `uv run gate latest`; N-1 is that release's `previous`). Each OS job
writes `results/<v>/matrix.<platform>.json` and uploads it as `results-matrix-<platform>`;
installer logs go to `logs-matrix-<platform>` (kept 7 days).

## Where the facts come from

Everything the suite assumes about Boltex is read from what Sparcle publishes, and is
listed with its source in `matrix/config.py`. In short, from the release's own
`install.sh`, `install.ps1`, `uninstall.sh` and `install-cli.*` (byte-identical in 1.0.11
and 1.0.12):

- bundle id and data folder name `app.sparcle.bolt.enterprise`; product name `Boltex`
- data folder: macOS `~/Library/Application Support/<id>`, Linux
  `${XDG_DATA_HOME:-~/.local/share}/<id>`, Windows `%APPDATA%\<id>`
- local API health: `127.0.0.1` ports 13018 to 13027, `/health` and `/api/health`, plain
  http first, then https with the sidecar's self-signed certificate. `install.ps1` notes
  that bolt-api routes `/health` and that `/api/health` answers 404.
- binaries: `bolt` (GUI) and `bolt-api` (sidecar); `.deb` puts them in `/usr/bin`; Windows
  installs `bolt.exe` under `%LOCALAPPDATA%\Boltex` (NSIS, per user) or
  `%ProgramFiles%\Boltex` (MSI, per machine)
- according to `uninstall.sh`'s own header, `uninstall.sh --yes` (macOS and Linux) calls the
  app's `bolt uninstall --yes` to remove the app's data and what it registered with the OS,
  then removes the bundle. The suite tests this; it does not assume it.
- `--headless` / `--daemon` mode: 1.0.9 release notes

## Steps

Each step stores a record in a state file; `python -m matrix report` turns the records
into checks. A step that crashes records a gate error and the run carries on.

1. **Download and verify.** N-1 and N installers for the format, from GitHub, into the
   runner's cache. The sha256 must match the asset's line in the release's `SHA256SUMS`
   (or GitHub's digest when it is not listed) before anything is installed. A mismatch is
   a sensitive failure and nothing is installed.
2. **Snapshot "before".** See step 8.
3. **Install N-1** (`matrix.install.<f>`), with exit code and time:
   `.deb`: `sudo apt-get install -y ./x.deb`. `.AppImage`: copy to
   `~/.local/bin/Boltex.AppImage`, `chmod 755`, `.sig` next to it (what `install.sh`
   does). `.dmg`: `hdiutil attach`, `ditto` the `.app` into `/Applications`, detach.
   `.pkg`: `sudo installer -pkg x.pkg -target /`. `.msi`:
   `msiexec /i x.msi /qn /norestart /l*v log ALLUSERS=1`. `.exe`: `x.exe /S`.
4. **First launch of N-1** (`matrix.cold-start.first-run.<f>`, so this number is the
   previous release's, not N's): Linux under `xvfb-run -a dbus-run-session`, macOS
   `open <bundle>`, Windows a detached process. Ready = first 2xx from the health probe. `cold_start_ms` is launch call to first
   healthy answer. This first run includes the app's own first-run setup (embedded
   postgres) because native packages, unlike `install.sh`, do not run `prewarm-postgres`.
   Then **version** (`matrix.version.previous.<f>`), from at least two of: dpkg version,
   `Info.plist` `CFBundleShortVersionString`, `pkgutil --pkg-info`, Windows Add/Remove
   Programs `DisplayVersion`, `bolt.exe` ProductVersion, the AppImage's own desktop entry
   (`X-AppImage-Version`, read with the runtime's `--appimage-extract '*.desktop'`), the
   health response if it carries a version, `<app> --version`. pass needs two sources
   agreeing and none disagreeing; warn when fewer than two could be read.
5. **Upgrade in place to N** with the same package type (`matrix.upgrade.install.<f>`),
   after stopping the app (their installers do the same). Relaunch
   (`matrix.cold-start.<f>`), version must be N (`matrix.version.<f>`).
6. **Data survival** (`matrix.upgrade.data-survives.<f>`): the data folder N-1 created
   is still there under N, with at least 90% of its non-volatile files (logs, locks, WAL
   and caches excluded) and no top-level entry lost. This is a file inventory only. No
   release note or published script documents a CLI command or local API call that
   creates user content, and the gate does not send writes to undocumented endpoints, so
   real content survival is `matrix.upgrade.user-content` = manual.
7. **Primary format only, on N:**
   - **Idle** (`matrix.idle.ram`, `matrix.idle.cpu`): settle 20 s after healthy, then
     every 5 s for `IDLE_SECONDS` (default 300) sum RSS and CPU% of the whole process
     tree with psutil. The tree is every process named like the app's binaries or running
     from the install location, all their descendants (postgres, WebKitGTK, WebView2), and
     any postgres whose command line points into the app's data folder. On macOS, WebKit
     content processes are launchd XPC services, not children; they are counted when they
     started after the launch and labelled "attributed by start time". Metrics:
     `idle_rss_mb_mean`, `idle_rss_mb_p95` (nearest rank), `idle_cpu_pct_mean` (100 = one
     core). Every sample and a per-process breakdown are in `actual`. Summed RSS counts
     shared memory once per process, so it can overstate real use substantially: in run
     52147518665 the tree held 26 to 29 embedded postgres processes, each counting the
     shared memory it has touched.
   - **Disk** (`matrix.disk`, `disk_mb`): install size (the `.deb`'s file list, the
     `.app` bundle, the AppImage file, the Windows install folder) plus data folders.
   - **CLI** (`matrix.cli.*`): the standalone `bolt-cli-<v>-<triple>` asset, verified,
     run from a temp folder (not installed, so it does not pollute the leftover scan):
     `--version`, `--help`, and any of `status`, `doctor`, `version`, `whoami`, `info`
     that `--help` lists. Also the app binary's own `uninstall --dry-run` (documented in
     `uninstall.sh`) and `bolt-mcp --print-client-config` (1.0.8 notes) when that binary
     ships. Only exit codes, timing and line counts are stored, never the output.
   - **Daemon, Linux** (`matrix.daemon.health`, `matrix.daemon.stops`): with the GUI
     stopped and no `DISPLAY`, start `bolt --headless` (then `--daemon` if that does not
     come up), wait for health, send SIGTERM, and require the whole tree to exit and the
     ports to be free within 30 s.
8. **Uninstall the official way** (`matrix.uninstall.<f>`): `.deb`: `apt-get remove`, then
   `apt-get purge`. `.AppImage`: `Boltex.AppImage uninstall --yes`, then delete the file
   (the steps `uninstall.sh` takes); `uninstall.sh --dry-run` is also asked whether it
   sees the AppImage install at all. macOS (both formats): the release's
   `uninstall.sh --yes`. `.msi`: `msiexec /x x.msi /qn`. `.exe`: the registered
   `UninstallString /S`, then wait for its entry to disappear.
   **Leftovers** (`matrix.uninstall.leftovers.<f>`, `matrix.uninstall.trust-store.<f>`,
   `matrix.uninstall.processes.<f>`; the trust-store and self-report checks are always kept
   private, pass or fail, so they never appear in the public results): snapshots before the first install, while N is
   installed, and after uninstall; leftovers are what is in "after" and not in "before".
   Scanned: files and folders named for the app in the usual app, data, cache, log, bin
   and desktop-entry folders; macOS LaunchAgents/LaunchDaemons, `launchctl list`,
   `sfltool dumpbtm`, system extensions, pkg receipts, `lsregister` URL schemes; Linux
   systemd units, autostart entries, `.desktop` URL handlers, `mimeapps.list`, dpkg
   status; Windows services, scheduled tasks, Run keys, Add/Remove Programs entries,
   URL protocol keys, registry keys, firewall rules, processes. Each OS's certificate
   trust stores are listed in full, not by name (macOS through `security`, Linux
   `/usr/local/share/ca-certificates`, `trust list` and the NSS db, Windows the
   `Root` and `AuthRoot` stores).
   `matrix.uninstall.self-report.<f>` (AppImage and macOS): flags read from what the
   app's own `bolt uninstall --yes` prints about what it removed; the text itself is not
   kept.
   Between the two formats of one OS, files and autostart entries the first cycle left
   under the home folder are deleted (after its leftovers are recorded), so the second
   format starts with an empty data folder. Nothing else is reset: system-level state the
   first cycle left (registry keys, login items, Launch Services records and similar)
   carries over into the second format's "before" snapshot, so the second format's
   leftover checks cannot see whether it would leave the same things.
   Security-relevant results are marked `sensitive`: their details go to `private/` only
   and they are left out of the public result file. File leftovers are ordinary findings
   (status warn) and are listed with paths.

## Logs and what is public

Artifacts and logs of this repository can become public. The suite prints one summary
line per step and never prints snapshot contents or app output. Uploaded:
`results/<v>/matrix.<platform>.json` and the installer logs (apt, hdiutil, installer,
msiexec, NSIS). Not uploaded in the clear: the state file, snapshots, app stdout,
`private/`. On a runner, the private folder is sealed to the gate's public key
(`gate/seal.py`) and uploaded only as ciphertext (`sealed-matrix-<platform>`, kept 1 day).
To reproduce a finding, use a throwaway VM, not a personal machine.

## Run it

```sh
# unit tests (no installs; fakes plus a local fake app on port 18588)
uv run pytest -q tests/matrix

# on a runner (or a throwaway VM you own): the whole cycle, then the result file
IDLE_SECONDS=30 uv run python -m matrix run --version 1.0.12 --previous 1.0.11
uv run python -m matrix report --version 1.0.12
```

Never run `python -m matrix run` on a machine you care about: it installs and uninstalls
Boltex and changes system settings. Environment knobs: `IDLE_SECONDS`,
`IDLE_INTERVAL`, `IDLE_SETTLE_SECONDS`, `MATRIX_FIRST_RUN_TIMEOUT` (300),
`MATRIX_HEALTH_TIMEOUT` (180), `MATRIX_DAEMON_TIMEOUT` (120), `MATRIX_WORK`,
`BOLTEX_CACHE`, `BOLTEX_PRIVATE`.

## Manual, and not covered

- **User content across an upgrade** (`matrix.upgrade.user-content`): in N-1, create a
  note and a clip and change one setting from the UI; upgrade with the same package;
  check all three are there in N. Needs a person at the UI.
- **`bolt-cli connect --token`** (`matrix.cli.connect`): needs a pairing token from a
  signed-in account.
- **Prompts on the runner**: if the app asks for an admin password or any other OS
  decision, nobody answers on a CI runner. The run records what happened (health,
  leftovers) but not what a user would see.
- **macOS Intel** (darwin-x86_64) is not run; only the arm64 runner.
- Linux runs inside one D-Bus session with a throwaway unlocked gnome-keyring
  (`matrix/scripts/linux-run.sh`), so the app has a Secret Service. The leftover scan does
  not list Secret Service items; the app's own uninstall report (the private self-report check)
  is the only signal there.
- The Linux GUI runs under Xvfb with no window manager.
- Updater-driven upgrades (Tauri `.app.tar.gz` / in-app update) are not covered; this
  suite upgrades by installing the next package.
