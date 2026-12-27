# Architecture and contracts

Every suite reads the same release record and writes the same results format. That is
what lets six suites, three OS runners and one dashboard agree on what "1.0.12 passed"
means.

## Layout

```
gate/                 shared Python package (uv, Python 3.12)
  config.py           fixed settings: upstream repo, rate limits, researcher header, paths
  http.py             the only HTTP client: 5 req/s cap + header for Sparcle hosts, GitHub token,
                      streaming hash (sha256 + blake2b-512) without keeping bytes, shared cache
  release.py          release model: classify assets, build/load releases/<v>/release.json
  results.py          Suite/Check writer for results/<v>/<suite>[.<platform>].json
  watcher.py          30 minute release poller, drift detection
  cli.py              `uv run gate ...`
schemas/              JSON Schemas: release, result, masking corpus item
releases/<v>/         release.json + NOTES.md (the release notes as published)
results/<v>/          one JSON file per suite and platform
checks/integrity/     signatures, updater manifests, SBOM diff, extension manifests, installers, codesign
matrix/               install / upgrade / uninstall / resources (GitHub Actions on 3 OSes)
masking/              fake-secret corpus generator, mock AI chat page, egress capture, scoring
extension/            Playwright suite that loads the shipped Chrome and Firefox extensions
claims/               release-notes claim tracker
dashboard/            static GitHub Pages results site
private/              git-ignored. Security-relevant results and notes. Never published.
```

## The release record

`releases/<version>/release.json` (schema `schemas/release.schema.json`). Built by the
watcher from public GitHub release metadata and the small `SHA256SUMS` asset. Each asset has:

| field | meaning |
|---|---|
| `kind` | desktop-installer, updater-bundle, cli, extension, tauri-sig, minisig, sigstore-bundle, checksums, sbom, updater-manifest, extension-compat, firefox-update-manifest, script, doc, allowlist, other |
| `platform` | darwin-aarch64, darwin-x86_64, windows-x86_64, linux-x86_64, chrome, firefox, any |
| `format` | dmg, pkg, msi, exe, deb, AppImage, app.tar.gz, bin, zip, xpi, ... |
| `signature_asset` | name of the `.sig` / `.minisig` that signs this asset, if one was published |
| `sha256_published` | the line for this asset in the release's `SHA256SUMS`, or null if it is not listed |
| `sha256_github` | GitHub's own digest of the uploaded asset |

Load it with `gate.release.load("1.0.12")`. Never call the GitHub API from a suite.

## The results format

`results/<version>/<suite>[.<platform>].json`, schema `schemas/result.schema.json`. Write it with:

```python
from gate.results import Suite, Check
with Suite("integrity", "1.0.12") as s:              # platform defaults to "any"
    s.add(Check(id="integrity.sums.minisig", title="SHA256SUMS.minisig verifies",
                status="pass", asset="SHA256SUMS", evidence=["..."]))
```

Statuses: `pass`, `fail`, `warn`, `skip`, `manual`, `error`. `error` means the gate broke,
not the release. `manual` means a person has to do it (pairing, admin password, sign-in).

Check ids are stable across releases (`<suite>.<area>.<thing>[.<asset-or-platform>]`) so the
dashboard can draw a trend per id. Put numbers in `metrics` (`{"cold_start_ms": 4120}`).

**Sensitive checks:** set `sensitive=True` on anything security-relevant. The writer then puts
the real details only in `private/results/...` and leaves the check out of the public file
entirely (no placeholder, not counted in the summary). When unsure, mark it sensitive.

## What a Boltex release contains (1.0.12, 46 assets, 1.42 GB)

- Desktop installers per platform: `.dmg` + `.pkg` (macOS arm64 and x86_64), `.msi` + NSIS `.exe`
  (Windows x86_64), `.deb` + `.AppImage` (Linux x86_64).
- Tauri updater bundles `.app.tar.gz` (macOS); Windows and Linux update from the installers.
- `.sig` next to each updater artifact: a Tauri updater signature, which is a minisign signature
  file, base64-encoded once more.
- `SHA256SUMS` (12 lines in 1.0.12), signed twice: `SHA256SUMS.minisig` (release key) and
  `SHA256SUMS.sigstore.json` (Sigstore bundle, v0.3).
- `latest-enterprise-<platform>.json`: Tauri updater manifests (version, pub_date, url, signature).
- CLI binaries per platform; Chrome `.zip` and Firefox `.xpi` extensions with `.minisig`;
  `bolt-extension-compat.json`; `bolt-firefox-updates.json` (self-hosted Firefox update manifest).
- CycloneDX SBOM `bolt-<v>.cdx.json` (about 4.7 MB).
- `install.sh`, `install.ps1`, `install-cli.*`, `uninstall.sh`, helper scripts, `VIRUSTOTAL.md`.

Public keys are pinned in Sparcle's own published `install.sh` (`BOLT_MINISIGN_KEY_LADDER`,
`BOLT_RELEASE_SUMS_PUBKEY`). The gate reads them from the shipped installer of each release
and also pins the values it first saw, so a key change between releases is itself reported.

## Ground rules every suite follows

1. Black-box only: download, install, run. No decompiling, disassembling or patching.
2. All HTTP through `gate.http`. Sparcle hosts: at most 5 requests a second, with
   `X-Security-Researcher: rishi-sangare`. GitHub polling at most every 30 minutes.
3. Release bytes live in the shared cache (`$BOLTEX_CACHE`, default `~/Work/boltex-cache`),
   never in the repo. Prefer `http.stream_digests` when only hashes are needed.
4. No real secrets anywhere. The masking corpus is generated at run time from fixed seeds.
5. Security-relevant details only in `private/`.
