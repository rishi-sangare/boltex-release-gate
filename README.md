# boltex-release-gate

An independent, black-box release gate for [Boltex](https://sparcle.app), Sparcle's desktop AI
workspace. Boltex shipped 13 releases (1.0.0 to 1.0.12) between 13 and 26 December 2026, each
with installers for macOS, Windows and Linux, a CLI, and Chrome and Firefox extensions. This
repo checks every new release the way an outside QA engineer would: it verifies what was
published, installs it on fresh machines, upgrades it, measures it, uninstalls it, and checks
the release notes against what actually shipped.

Independent project, not affiliated with Sparcle. Built with Claude Code.

- Findings: [`docs/FINDINGS.md`](docs/FINDINGS.md) (7 issues, each with steps, expected vs actual, evidence)
- How every number is measured: [`docs/METHOD.md`](docs/METHOD.md)
- The concepts behind it in plain English: [`docs/LEARN.md`](docs/LEARN.md)
- Results dashboard: built by `uv run python -m dashboard.build` (GitHub Pages once the repo is public)

## What it found on 1.0.12 (and earlier)

| # | Finding | Severity |
|---|---|---|
| 1 | Firefox users on the self-hosted update channel were not offered the new extension in 1.0.6 and 1.0.11 (fixed in 1.0.12) | medium |
| 2 | macOS `.pkg` uninstall prints "Bolt has been removed." and exits 0 while the app stays | low |
| 3 | `uninstall.sh` reports nothing installed after an AppImage install made by `install.sh` | low to medium |
| 4 | Uninstall leaves login items, autostart entries and URL handlers on all three OSes | low |
| 5 | `bolt-cli` 1.0.12 reports version 0.1.0 | low |
| 6 | The 1.0.2 SBOM lists artifact hashes that match none of the shipped files | low |
| 7 | The 1.0.10 notes intro says installer downloads were trimmed; only macOS shrank | low |

Every finding was reproduced by a second, independent method (raw `shasum`, `jq`, `unzip`, or
reading Sparcle's own published scripts) before it went in. Security-relevant results are not
published here at all; see "Security results" below.

## 1.0.12 results

All numbers below come from recorded runs; the result files are in `results/1.0.12/`.

**Integrity** (every release 1.0.0 to 1.0.12; full set on 1.0.11 and 1.0.12)

| | 1.0.12 |
|---|---|
| Release checks (signatures, hashes, manifests, SBOM, extensions, installer tamper test) | 84 pass, 2 warn |
| macOS signing, notarization and Gatekeeper on every binary in the arm64 app | 13 of 13 pass |
| Windows `install.ps1` refuses a tampered download | pass |

Checked for all 13 releases: the minisign signature on `SHA256SUMS` (with a verifier written for
this repo, cross-checked with the official `minisign` tool), GitHub's digest of every asset
against its `SHA256SUMS` line (588 comparisons, 0 mismatches), the Sigstore bundle, the four
updater manifests, the published public keys, the CycloneDX SBOM diffed against the previous
release, and extension manifests diffed against the previous release. For 1.0.11 and 1.0.12
also: our own SHA-256 of all 12 listed files streamed from GitHub, and every Tauri updater
signature verified over the downloaded bytes.

**Install, upgrade, uninstall** (release-gate run
[52147518665](https://github.com/rishi-sangare/boltex-release-gate/actions/runs/52147518665);
each runner installs 1.0.11, upgrades in place to 1.0.12, measures, then uninstalls)

| | Linux (ubuntu-24.04, `.deb`) | macOS (macos-15, arm64, `.dmg`) | Windows (windows-2022, `.msi`) |
|---|---|---|---|
| Install, upgrade, version check (both package formats per OS) | pass | pass | pass |
| Data folder survives the upgrade | pass | pass | pass |
| Launch of 1.0.12 after upgrade, to first healthy local API answer | 3,400 ms | 3,149 ms | 20,937 ms |
| Idle memory, whole process tree, mean of 60 samples over 300 s | 1,702.9 MB | 1,457.0 MB | 1,003.5 MB |
| Idle CPU, mean (100% = one core) | 0.62% | 1.78% | 0.22% |
| Disk after first start (install + data) | 443.2 MB | 472.4 MB | 604.6 MB |
| Uninstall leaves nothing that starts at login | no (finding 4) | no (finding 4) | no (finding 4) |

The second formats (AppImage, `.pkg`, NSIS `.exe`) were installed and upgraded on the same
runners; their numbers are in the same result files. Memory is the sum of resident memory over
the whole process tree: the app, its API sidecar, the webview processes and 26 to 29 embedded
PostgreSQL processes. Summing counts shared memory more than once, so treat it as a number to
compare between releases measured the same way, not as real memory use. These are
single runs on shared GitHub runners: the Windows first launch after a fresh `.msi` install took
39,155 ms in this run and 20,406 ms in the run before. Windows idle memory fell steadily from
1,407.9 MB to 521.4 MB over the 300 s window, so its mean depends on when sampling starts.

**Browser extension** (Chrome 1.0.95 and Firefox 1.0.95, both unpaired: no desktop app, no sign-in)

| Check | Result |
|---|---|
| Loads, service worker registers, no uncaught errors | Chrome pass; Firefox loads (background console cannot be attached in Firefox 146, so warn) |
| New Tab, first contentful paint, median of 5 (CI runner) | Chrome 1,888 ms; Firefox 1,573 ms |
| Paste of secret-shaped text, default warn mode | warned on 27 of 27 probes (9 probes on 3 hosts), 0 of 12 benign |
| Same with managed policy `dlpMode: block` | Send blocked 9 of 9 on chatgpt.com and 9 of 9 on claude.ai (both served locally), 0 of 9 on 127.0.0.1, which is not an AI host |
| 319-item fake-secret corpus, default warn mode (Mac, headless Chromium) | warned on 166 of 193 secret items (86.0%), 4 of 102 benign items warned, 0 benign items altered or blocked; nothing is masked in warn mode, by design |

**Release-notes claims** (79 claims from 1.0.10, 1.0.11 and 1.0.12, each written as a check
with a pass rule, or as a manual step, or marked not testable from outside)

| Release | verified | partly | failed | not run yet | manual | not testable |
|---|---|---|---|---|---|---|
| 1.0.10 | 1 | 1 | 0 | 7 | 13 | 2 |
| 1.0.11 | 0 | 4 | 1 | 1 | 24 | 2 |
| 1.0.12 | 0 | 4 | 0 | 4 | 15 | 0 |

The one failed claim is finding 1. Most claims are manual because they are about UI behaviour
(no flash on Zen summon, keyboard reachability) or need a paired, signed-in app.

## What is automatic, what is manual, what is not covered

**Automatic, on every new release** (the watcher polls GitHub at most every 30 minutes and
starts `release-gate.yml`): integrity for all assets, the install/upgrade/uninstall matrix on
Linux, macOS and Windows runners, the Chrome and Firefox extension suite (unpaired), and claim
evaluation. Results are committed to `results/<version>/`.

**Manual, by a person on a real machine** (runbooks in the repo):
- A paired desktop app and extension: masking recall on the real product, the Hard Air-Gap
  switch and Local Egress Ledger (1.0.12), Launcher features. The harness for this is built and
  tested (`masking/`, `masking/RUNBOOK.md`), but the paired run has not been done yet, so there
  are no paired masking numbers in this repo.
- User content surviving an upgrade (a note or setting created in the UI). The gate checks the
  data folder survives; it does not write to undocumented internal endpoints to create content.
- 52 release-note claims marked manual, with steps in `claims/README.md`.

**Not covered:**
- Sign-in, SSO, SCIM, OIDC providers, and anything that needs an account.
- MCP features, and the CLI's `connect`.
- macOS Intel (x86_64) installs; signing checks on macOS cover arm64 only.
- Upgrades through the in-app updater (the matrix upgrades by installing the new package).
- Safari, Edge, and extension behaviour when paired.
- Performance on real hardware; all numbers are from shared CI runners or one Mac.

## Security results

Anything security-relevant is kept out of this repo entirely: no placeholder, no count, nothing in
commit messages or CI logs. On CI runners those details are encrypted to a public key and
uploaded as short-lived ciphertext (`gate/seal.py`). They are reproduced by me personally and
reported privately to Sparcle's security contact, following their vulnerability disclosure
policy.

## How it works

```
releases/<v>/release.json   recorded release: every asset, size, SHA256SUMS line, GitHub digest
results/<v>/*.json          one file per suite and platform, schema in schemas/result.schema.json
gate/                       shared model, polite HTTP client, results writer, watcher, sealing
checks/integrity/           signatures (own minisign verifier), hashes, manifests, SBOM, codesign
matrix/                     install / upgrade / measure / uninstall on 3 OS runners
extension/                  Playwright suite for the shipped Chrome and Firefox extensions
masking/                    fake-secret corpus, Mock Chat page, egress capture, scoring
claims/                     release-notes claim tracker
dashboard/                  static results site
```

`docs/ARCHITECTURE.md` describes the contracts between them.

## Run it

```bash
uv sync
uv run pytest -q
```

```bash
uv run gate watch
```

```bash
uv run --group sigstore python -m checks.integrity --version 1.0.12
```

```bash
uv run python -m claims.evaluate --version 1.0.12
```

```bash
uv run python -m dashboard.build
```

The install matrix and extension suite run on GitHub Actions (`matrix.yml`, `extension.yml`,
or all suites together with `release-gate.yml`). They do not install anything on the machine
you run the repo on.

## Ground rules

- **Black-box only.** The gate downloads, installs and runs what Sparcle ships, and reads what
  they publish (release assets, manifests, SBOMs, their installer scripts, code-signing
  metadata). It never decompiles, disassembles or patches their software. Benchmarks are
  published with their method (`docs/METHOD.md`), as Sparcle's terms require.
- **Polite.** At most 5 requests a second to any Sparcle host, each with the header
  `X-Security-Researcher: rishi-sangare`. GitHub release polling at most every 30 minutes.
- **No real secrets.** The masking corpus is generated at run time from a fixed seed; card
  numbers are published test numbers; nothing secret-shaped is committed.

Rishi Sangare, December 2026.
