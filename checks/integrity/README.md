# Integrity suite

Checks that what Sparcle publishes for a Boltex release is what it says it is. It reads
release metadata, signatures, manifests, SBOMs, the published installer scripts and the
extensions' `manifest.json`, hashes every downloadable file, and runs the published
installers against a tampered download. It never decompiles or disassembles anything.

## Run it

```sh
# one release, everything except macOS signing (streams about 1.4 GB, keeps none of it)
uv run --group sigstore python -m checks.integrity --version 1.0.12 --installer
# every recorded release: cheap checks for all, full checks for the newest two
uv run --group sigstore python -m checks.integrity --all
# macOS signing, on an Apple-silicon Mac
uv run python -m checks.integrity --version 1.0.12 --platform darwin-aarch64
```

Set `BOLTEX_PRIVATE` to the main checkout's `private/` so sensitive results land there.
Security-relevant observations are separate checks marked sensitive: they are left out of the
public result file entirely and their details go to `private/` only. The suite prints only
counts. CI: `.github/workflows/integrity.yml`, three jobs: `ubuntu-24.04` (`integrity.json`),
`macos-15` (`integrity.darwin-aarch64.json`) and `windows-2022` (the `install.ps1` tamper test,
`integrity.windows-x86_64.json`). On CI the private folder is uploaded only sealed to the gate's
public key (`gate/seal.py`). The committed 1.0.12 files come from release-gate run 52147518665;
the files for 1.0.0 to 1.0.11 were made on a local Mac.

## What each family checks

| family | ids | how |
|---|---|---|
| keys | `integrity.keys.agree`, `integrity.keys.pinned` | reads `BOLT_MINISIGN_PUBKEY`, `BOLT_MINISIGN_KEY_LADDER`, `BOLT_RELEASE_SUMS_PUBKEY` from `install.sh` and `install-cli.sh`, and the same from `install.ps1` and `install-cli.ps1`. All four must agree, and match `pinned_keys.json` (first seen in 1.0.0) and the previous release. |
| sums | `integrity.sums.minisig`, `integrity.sha256.<asset>`, `integrity.github-digest.<asset>`, `integrity.sums.coverage`, `integrity.virustotal.hashes` | `SHA256SUMS.minisig` verified with the release-sums key; every listed file stream-hashed; GitHub's own digest compared with both; which kinds of asset nothing signs. |
| signatures | `integrity.tauri-sig.<asset>`, `integrity.extension.minisig.<asset>` | each Tauri `.sig` (minisign, base64-wrapped) verified over the streamed BLAKE2b-512 of its file, against the key-ladder row whose window covers the version; extension `.minisig` signer identified by key id. |
| sigstore | `integrity.sums.sigstore` | `sigstore-python` verifies `SHA256SUMS.sigstore.json` (Fulcio chain, Rekor inclusion, timestamps) against the values pinned in `pinned_sigstore.json`. |
| updater | `integrity.updater-manifest.<platform>` | version, URL points at this release's asset, the signature equals the published `.sig` and verifies, `pub_date` is after the previous release and not in the future. |
| sbom | `integrity.sbom.metadata`, `integrity.sbom.diff` | CycloneDX parse, artifact hashes inside the SBOM vs `SHA256SUMS`, diff against the previous release saved as `results/<v>/sbom-diff.json`. |
| extensions | `integrity.extension.permissions.<browser>`, `integrity.extension.compat`, `integrity.extension.firefox-alias`, `integrity.firefox-updates` | `manifest.json` and the zip listing only: permissions, host permissions, content-script matches, CSP, externally_connectable diffed between releases; compat file; the Firefox update manifest's links fetched and hashed. |
| installer | `integrity.installer.tamper.install.sh`, `.install-cli.sh`, `.install.ps1`, `integrity.crosscheck.minisign-official` | see below. |
| macOS | `integrity.codesign.darwin-aarch64.*`, `integrity.gatekeeper.*`, `integrity.notarization.*`, `integrity.virustotal.inner.darwin-aarch64` | `.dmg` mounted read-only with no Finder window; `codesign --verify --deep --strict`, `codesign -dvvv` and entitlements of every Mach-O, `spctl`, `xcrun stapler validate`, `pkgutil --check-signature`, inner-binary hashes vs `VIRUSTOTAL.md`. The updater bundle (`.app.tar.gz`) is extracted into a temp folder in the cache, verified, then deleted. Nothing is installed or launched. |

## Minisign, in brief (`minisign.py`)

A public key is `"Ed" + key id (8 bytes) + Ed25519 key (32 bytes)`, base64. A signature
file has four lines: an untrusted comment (not signed), base64 of
`algorithm (2) + key id (8) + signature (64)`, a trusted comment, and a global signature.
Algorithm `ED` signs the BLAKE2b-512 of the file, `Ed` the file itself. The global
signature covers `signature + trusted comment`, which is what stops anyone editing the
trusted comment (it carries the file name and timestamp). A signature is accepted only
if the key id matches and both Ed25519 signatures verify. Tests in
`tests/integrity/test_integrity_minisign.py` sign with a throwaway key and check the
tamper cases: a flipped byte in the file, an edited trusted comment, a wrong key id.

## Installer tamper test

The published script runs unmodified, with `BOLT_VERSION` pinned, against a local HTTPS
mirror that serves the genuine `SHA256SUMS`, `SHA256SUMS.minisig` and `.sig` and either
the genuine installer or one with a single bit flipped. Cases: control, tampered file,
tampered file plus a rewritten `SHA256SUMS` (what someone controlling the mirror would
do), and a withheld `SHA256SUMS.minisig`.

- Linux (`docker/harness.sh`): a `linux/amd64` Debian container with `--network none`.
  `~/.curlrc` sends `github.com` to the mirror on 127.0.0.1:18560 and trusts only a CA
  made for that run. `sudo` is a shim that refuses everything, so the control run gets
  as far as `dpkg -i` and nothing is installed.
- Windows (`windows/tamper.ps1`, GitHub Actions only): the hosts file and the machine
  root store point `github.com` at the mirror, and are restored afterwards.
  `Start-Process` is shadowed so the control run stops at the installer launch.

## Not covered

- macOS signing is checked for the arm64 build only, on the `macos-15` CI runner or an
  Apple-silicon Mac (the committed 1.0.11 macOS file is from a local Mac, the 1.0.12 one from CI).
- Windows Authenticode signatures of the msi and exe are not checked.
- `install.ps1` tamper test runs only on GitHub Actions.
- The installers' later steps (embedded Postgres, app launch) are the matrix suite's job.
