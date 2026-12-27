# 90 second demo script

Screen recording, voice over. Have these open before recording: the dashboard (local build or
Pages), a terminal in the repo, the GitHub Actions page for the last `release-gate` run, and
`docs/FINDINGS.md`.

| time | on screen | say |
|---|---|---|
| 0:00 to 0:10 | Dashboard, top of the releases table | "Boltex shipped 13 releases in 14 days on three OSes. This is an outside release gate I built for it. It only uses what you ship: no decompiling, everything black-box." |
| 0:10 to 0:25 | Terminal: `uv run gate watch --force`, then `uv run python -m checks.integrity --version 1.0.12` scrolling | "A watcher picks up each new release from GitHub, at most every 30 minutes. Then it checks every asset: the minisign signature on SHA256SUMS with my own verifier, our own SHA-256 of every installer against your list and GitHub's digest, the Tauri updater signatures, the Sigstore bundle, the updater manifests." |
| 0:25 to 0:40 | GitHub Actions: the release-gate run graph, three green matrix jobs | "Then it installs the previous release on fresh Linux, macOS and Windows runners, upgrades in place to the new one, checks the version, measures cold start, idle RAM and CPU for five minutes, and uninstalls with your own uninstaller, diffing the machine before and after." |
| 0:40 to 0:55 | Dashboard row for 1.0.12, hover the cold start and idle RAM cells, then a trend chart | "Every number has its method written down next to it. Here is 1.0.12 on each OS. The trend charts fill in as each new release goes through." |
| 0:55 to 1:15 | `docs/FINDINGS.md`, scroll through two findings | "It found real things. In 1.0.11 Firefox users were never offered the new extension because the update manifest and the plain xpi still pointed at 1.0.89. The 1.0.12 CLI reports version 0.1.0. Uninstall leaves autostart entries and URL handlers on all three OSes. Each one has steps, expected and actual, and evidence." |
| 1:15 to 1:30 | `claims/README.md` coverage table, then the dashboard claims cell | "It also turns your release notes into checks: 79 claims across 1.0.10 to 1.0.12, each verified, failed, or marked manual with the exact steps. That is the part I would like to do for Boltex every week." |

Notes:
- Say only numbers that are on screen and in the repo. Re-read `docs/FINDINGS.md` right before
  recording in case a newer release changed anything.
- Do not show `private/` or anything security-related in the recording.
