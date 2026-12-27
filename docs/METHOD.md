# Method

This is how boltex-release-gate tests Boltex releases and how every number on the results
site is produced. Sparcle's terms allow publishing benchmarks only with the method disclosed,
so this page is part of the results, not an appendix to them. If a number on the site cannot
be traced back to a step described here, treat that as a bug in the gate.

Every suite below has committed results. Each suite's README says exactly what has run, where,
and what is still manual.

## Scope: black-box only

The gate only does what any user or administrator could do with what Sparcle publishes:
download it, verify it, install it, run it, and read the files and metadata that come with it.

What it reads:

- GitHub release metadata for SparcleHQ/sparcle.app (asset names, sizes, upload times and
  GitHub's own sha256 digest of each asset) and the release notes.
- Published release assets: installers, updater bundles, CLI binaries, signatures
  (`.minisig`, `.sig`, `.sigstore.json`), `SHA256SUMS`, updater manifests, the CycloneDX SBOM,
  extension packages and their `manifest.json` and file listings, and the published
  `install.sh` / `install.ps1` scripts.
- Code-signing information through the operating system's own tools (`codesign`, `spctl`,
  `xcrun stapler`, `pkgutil`), plus `file`, hashing and `lipo -info`.
- The running app's behaviour from the outside: process tree, memory and CPU use, files it
  creates, network traffic it makes, and its local API responses.

What it never does:

- No decompiling, disassembling or patching of Boltex binaries. No `strings`, `otool -tv`,
  Ghidra or similar tools on them.
- No reading or analysis of the extension's JavaScript code. Only the extension's
  `manifest.json`, its published policy schema (`managed_schema.json`) and its file listing
  are read.
- No attempt to bypass licensing, sign-in, pairing or any other protection.
- No automated installs outside CI. The install matrix runs only on fresh GitHub-hosted
  runners that are thrown away after each job. The runs made on a local Mac (integrity results
  for releases up to 1.0.11, the 1.0.11 Chrome extension run and the masking corpus run) install
  nothing: integrity reads the dmg mounted read-only, and the extension runs load the shipped
  extension into a throwaway Playwright browser. The manual runs that need the real desktop app
  (the paired masking run in `masking/RUNBOOK.md`, the manual claim checks) have not been done
  yet, and their checks stay `manual` until they are.
- No real secrets anywhere. Every secret-looking value is fake and generated at run time.

## Politeness: rate limits and identification

All HTTP goes through one client (`gate/http.py`):

- Requests to any Sparcle-operated host (`sparcle.app` and its subdomains) are spaced at
  least 200 ms apart (at most 5 requests a second) and always carry the header
  `X-Security-Researcher: rishi-sangare`. The gate only contacts these hosts when a suite needs
  to, for example when the installed app itself does.
- Every request carries the User-Agent
  `boltex-release-gate/0.1 (+https://github.com/rishi-sangare/boltex-release-gate)`.
- The GitHub releases list is polled at most once every 30 minutes, with a conditional
  (ETag) request. The 30 minute floor is enforced in code, not only by the CI schedule.
  Suites never call the GitHub API; they read the recorded `releases/<version>/release.json`.
- Release assets are downloaded from GitHub's release download URLs. Where only hashes are
  needed, the bytes are hashed while streaming (sha256 and blake2b-512 in one pass) and not
  kept. Kept bytes live in a cache outside the repository and are never committed.

## Data sources

| What | Where it comes from |
|---|---|
| Release list, assets, sizes, GitHub sha256 digests | GitHub release metadata, recorded once per release in `releases/<version>/release.json` |
| Published checksums | the release's own `SHA256SUMS` asset |
| Release notes | the GitHub release body, saved as `releases/<version>/NOTES.md`; its sha256 is recorded so later edits are visible |
| Public signing keys | Sparcle's published `install.sh` (`BOLT_MINISIGN_KEY_LADDER`, `BOLT_RELEASE_SUMS_PUBKEY`) |
| Everything else | the release assets themselves, or a run on a CI runner or a local Mac; each result file says which |

Keys are read from the installer shipped with each release. The gate also pins the values it
first saw, so a key that changes between releases is reported as its own check
(`integrity.keys.pinned`) instead of silently becoming the new reference.

The watcher also compares each recorded release with what GitHub serves later. An asset that
is added, removed or replaced after publishing (different size or digest) is reported as drift.

## Results and statuses

Every suite writes one JSON file per release and platform,
`results/<version>/<suite>[.<platform>].json`, in the format defined by
`schemas/result.schema.json`. Each file records the gate commit, the runner (OS, OS release,
architecture, runner name, whether it ran on CI, and the CI run link) and start and finish
times. Check ids are stable across releases so a check can be followed over time.

| Status | Meaning |
|---|---|
| pass | the check ran and the release met the expectation |
| fail | the check ran and the release did not meet it |
| warn | the check ran; the result is worth a human look but is not a clear failure |
| manual | a person has to do it (pairing, an admin password, a sign-in); the result says which runbook |
| skip | not applicable to this release or platform; the notes say why |
| error | the gate itself broke; this says nothing about the release |

On the results site, "not run" means no result exists for that cell. Nothing is estimated,
interpolated or carried over from another release. A cell's summary status is the worst status
among its checks, ranked fail, error, warn, manual, pass, skip (so one skipped check does not
hide a pass, and a single fail is never hidden).

## Suites

### Integrity

Three CI jobs per release: the main checks on `ubuntu-24.04` (`integrity.json`), the macOS
signing checks on `macos-15` (`integrity.darwin-aarch64.json`) and the `install.ps1` tamper
test on `windows-2022` (`integrity.windows-x86_64.json`). The committed 1.0.12 files come from
release-gate run 52147518665. The files for 1.0.0 to 1.0.11 were made on a local Mac with the
same code; their `runner` block says so.

- **SHA256SUMS signatures.** `SHA256SUMS.minisig` is verified with minisign against the release
  key published in `install.sh`. `SHA256SUMS.sigstore.json` is verified as a Sigstore bundle.
  Either failing is a fail.
- **sha256 of each asset.** Each asset is streamed from GitHub and hashed. The computed sha256
  must equal both the asset's line in `SHA256SUMS` and GitHub's own recorded digest. An asset
  that is not listed in `SHA256SUMS` is reported, with the signature that covers it instead, if any.
- **Tauri updater signatures.** Each `.sig` is base64-decoded once to a minisign signature and
  verified against the updater bundle it signs (minisign's prehashed mode signs the blake2b-512
  of the file, which is computed during the same download).
- **Updater manifests.** Each `latest-enterprise-<platform>.json` must name this release's
  version, point at an asset of this release, and carry the same signature as the matching `.sig`.
- **SBOM diff.** The CycloneDX SBOM is parsed and its components compared with the previous
  release's SBOM, keyed by package URL (or name when there is none). The check reports the
  component count (the `count` metric, plotted on the site as "SBOM components") and the
  components added, removed and changed in version.
- **Extension manifests.** The Chrome and Firefox packages' `manifest.json` permissions and host
  permissions are compared with the previous release. `bolt-extension-compat.json` and
  `bolt-firefox-updates.json` must reference this release's extension version.
- **Installer scripts.** The published install scripts are run unmodified against a local
  mirror that serves either the genuine download or a tampered one, to see whether they refuse
  the tampered one (`checks/integrity/README.md` has the cases).
- **Code signing.** On macOS (arm64 build only): `codesign --verify --deep --strict`, `spctl` and
  `xcrun stapler validate` on the app inside the dmg, which is mounted read-only;
  `pkgutil --check-signature` and notarization of the pkg; and the same codesign checks on the
  updater bundle, which is extracted into the cache, verified and deleted. Nothing is installed
  or launched. Windows Authenticode signatures are not checked yet.

### Install matrix

Each release is installed on a fresh GitHub-hosted runner per platform:

| Platform id | Runner label |
|---|---|
| linux-x86_64 | `ubuntu-24.04` |
| darwin-aarch64 | `macos-15` (arm64; `macos-14` is no longer offered) |
| windows-x86_64 | `windows-2022` |

The repository is private for now, so the Linux and Windows jobs ran on GitHub's standard
runners for private repositories. This page does not repeat hardware specs. Each matrix result
records the runner label, image and image version in its `matrix.runner.image` check, and the
OS, OS release and architecture in its `runner` block, so any change of runner is visible. The
committed 1.0.12 matrix files come from release-gate run 52147518665.

- **Install.** Every desktop installer format for the platform (deb and AppImage on Linux, dmg
  and pkg on macOS, msi and NSIS exe on Windows) is installed silently with the platform's
  standard tool. The installed app must report the release's version.
- **Cold start.** Time from the launch call to the first 2xx answer from the app's local API
  health endpoint on 127.0.0.1 (ports 13018 to 13027, polled every 250 ms), in milliseconds
  (`cold_start_ms`). It measures the local API being ready, not a window being painted. There
  are two numbers per format. `matrix.cold-start.first-run.<f>` is the first launch after a
  fresh install, which is of the previous release (N-1) and includes its first-run setup.
  `matrix.cold-start.<f>` is the launch of this release (N) after the in-place upgrade.
- **Idle memory and CPU.** Measured on this release after the upgrade, primary format only.
  After the app is healthy, the gate waits 20 seconds, then samples the app's process tree every
  5 seconds for 300 seconds. The tree is the app's own processes, all their descendants, any
  postgres whose command line points into the app's data folder, and on macOS the WebKit helper
  processes that started after the launch (attributed by start time, because they are not
  children). Memory is the sum of resident set size across the tree: the mean
  (`idle_rss_mb_mean`) and 95th percentile (`idle_rss_mb_p95`) of those samples, in MB. Summed RSS
  counts shared memory once per process, so it overstates real use, by a lot here: in run
  52147518665 the tree held 26 to 29 embedded postgres processes, each counting the shared memory
  it has touched. Use it for the trend between releases on the same runner, not as a footprint.
  CPU is the tree's CPU time over each interval divided by wall time, averaged over the window
  (`idle_cpu_pct_mean`), where 100% is one fully used core.
- **Disk footprint.** The install location plus the app's data folders, in MB (`disk_mb`),
  measured once while N runs after the upgrade, so the data folders hold what both N-1's first
  launch and N's launch wrote.
- **Upgrade.** The previous release is installed and launched once, then upgraded in place to
  this release with the same package type and launched again. The installed app must report the
  new version. `matrix.upgrade.data-survives.<f>` checks that the data folder N-1 created is still
  there under N (a file inventory). No user data or settings are seeded: no release note or
  published script documents a way to create them without the UI, so whether real content
  survives an upgrade is a manual check (`matrix.upgrade.user-content`).
- **Uninstall leftovers.** After the vendor's uninstall path (the published uninstall script,
  package manager removal, or the Windows uninstaller), any file, directory, launch agent,
  service, registry entry or trust-store entry that appeared during the run and still exists is
  a leftover.
- **CLI and daemon.** The published CLI is run for its basic commands (`matrix.cli.<cmd>`), and
  the background service's observable behaviour is checked from outside (`matrix.daemon.<thing>`,
  Linux only).

Each number is one run on one runner. It is not an average over several runners.

### Masking

- A corpus of fake secrets (cloud keys, tokens, private keys, passwords and similar, one type
  per id `masking.recall.<secret-type>`) and benign look-alikes is generated at run time from
  fixed seeds. No real secret is used or stored.
- The secrets are pasted into a local mock AI chat page and sent, while the gate captures what
  actually reaches the page's server.
- **Recall** for a secret type is the share of its samples that were masked or blocked before
  leaving the machine. **FPR** (false positive rate) is the share of benign look-alikes that were
  masked or blocked anyway.
- The site's main table shows the weakest secret type's recall, not an average, so one weak type
  is not hidden by many strong ones. The release page lists every type.
- What has run: the 319-item corpus through the unpaired Chrome extension in its default warn
  mode (1.0.12, local Mac, headless Chromium). The paired run with the desktop app
  (`masking/RUNBOOK.md`) is manual and has not been done. The air-gap and egress-ledger checks
  (`masking.airgap.*`, `masking.ledger.*`) need that paired run, so they have no results yet.
- In a paired run, a leak of a type the release notes promise to protect is security-relevant
  (see below). An unpaired run is never marked sensitive: in warn mode the extension masks
  nothing by design, so those leaks are expected there.

### Extension

The shipped Chrome `.zip` and Firefox `.xpi` are loaded into Playwright-driven headless
Chromium and Firefox. The checks cover loading, the New Tab page, the options, side panel and
popup pages, and paste and upload probes on a local chat page, in the default warn mode and,
on Chrome, again with block mode set by a managed policy. The committed 1.0.12 results (Chrome,
Firefox, block mode) come from release-gate run 52147518665 on `ubuntu-24.04`. For 1.0.11, the
Chrome result comes from a local Mac and the Firefox result from CI run 52139464812. These runs
are unpaired: the extension is not connected to a desktop app or an account, so anything that
needs pairing or sign-in is reported as manual rather than guessed.

### Release-note claims

Each testable statement in a release's notes becomes a claim (`claims.<version>.<claim-slug>`)
with a written test. The site names claim statuses as follows:

| Gate status | Shown as |
|---|---|
| pass | verified |
| fail | failed |
| skip or manual | untestable (on CI, or without a person) |
| warn | unclear |
| error | gate error |

skip also covers claims whose check has not produced a result yet ("untested-yet" in
`claims/README.md`).

A claim marked untestable is not a claim that failed. It means the gate could not check it.

## Known limitations and sources of noise

- **Shared CI runners.** GitHub-hosted runners are virtual machines on shared hardware. Cold
  start, memory and CPU numbers vary between runs and between runner images, and can move when
  GitHub updates an image. Small differences between releases are within this noise; look at the
  trend, not one point.
- **VM, not bare metal.** Numbers on a runner are not what a user sees on their own laptop. All
  three runners are virtual machines.
- **Cold cache.** Every run starts on a fresh runner. The first launch after install (of N-1)
  includes first-run setup and a cold file cache; the launch of N after the upgrade does not
  include first-run setup. Both are reported, as separate checks.
- **One run per release and platform.** There are no repeated runs or confidence intervals yet.
- **Network.** CI runners have fast, uncontrolled network access. Anything network-bound reflects
  the runner's network, not a typical user's.
- **Coverage.** macOS x86_64 installers are published but not installed; the matrix covers
  darwin-aarch64 only. Anything that needs pairing, an account, an admin password at a prompt,
  or a person looking at the screen is reported as manual, not tested.
- **Runner labels.** When GitHub retires a runner label (as it did with `macos-14`), the matrix
  moves to the nearest supported label with the same architecture (`macos-15`), and each result
  records the label and image it ran on.

## Security-relevant findings

Anything security-relevant (for example a signature that does not verify, a tampered download
an installer accepts, or a secret that leaks past a protection the release notes promise) is
kept out of the public repository entirely and handled by coordinated disclosure:

- The check is marked sensitive. Its details are written only to a private, git-ignored folder
  that is never published or committed. Public result files leave sensitive checks out
  completely (`Suite.document` in `gate/results.py`), and `gate/scrub.py` drops any that remain
  before CI commits results.
- Some checks are private whatever their result: the trust-store and self-report uninstall
  checks and the upload-guard checks. Because they never appear publicly, a missing check says
  nothing about how it came out. Other checks, such as signature verification, are public when
  they pass and private when they fail in a security-relevant way; for those a missing check can
  mean a failure that is being reported privately.
- On CI runners, the private folder is sealed to the gate's public key (`gate/seal.py`, a
  libsodium sealed box) and uploaded only as ciphertext, kept for 1 day. Only the matching private
  key, kept in the git-ignored `private/seal.key`, can open it. Every job uploads exactly one
  blob of the same name, padded to a multiple of 256 KiB, whether or not it found anything, and
  logs print only the public view, so neither the logs nor the artifact list show which jobs had
  private details.
- Details are reported privately to Sparcle's security contact only. They are not put in commit
  messages, issues, public docs or the results site. A finding is published, if at all, only
  after Sparcle has had the chance to fix it.

## How to reproduce

Requirements: [uv](https://docs.astral.sh/uv/) and Python 3.12.

```sh
git clone https://github.com/rishi-sangare/boltex-release-gate
cd boltex-release-gate
uv sync
uv run pytest -q                 # unit tests, including the dashboard's fixture tests
uv run gate latest               # newest recorded release
uv run gate assets 1.0.12        # its assets, from the recorded release.json
uv run gate validate             # validate every release record and result file
uv run gate summary              # one line per result file
uv run python -m dashboard.build # build the results site into dashboard/dist/
```

`gate watch` records new releases from GitHub and refuses to poll more often than every
30 minutes. Each suite's README gives its own run command; the install matrix only runs on CI
runners because it installs software and changes system settings.

## The results site

`dashboard/build.py` reads `releases/*/release.json` and `results/*/*.json` and writes plain
HTML, CSS and inline SVG charts to `dashboard/dist/`. The main table and charts work without
JavaScript; a few lines of script add chart tooltips and a filter. Asset counts and sizes come
from the recorded release metadata; every other number comes from a result file. A real build
refuses to read anything under `tests/` or the private folder, refuses any result file marked as
test data, and stops if a result file still holds a sensitive check with its details.
`.github/workflows/pages.yml` builds the site on every push to `main`. It deploys to GitHub Pages
only once the repository is public; while it is private, the built site is kept as a workflow
artifact. The site's footer shows the gate commit and the time it was generated.
