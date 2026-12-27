"""Integrity suite entry point.

  uv run --group sigstore python -m checks.integrity --version 1.0.12
        full run for one release (streams and hashes every big asset): results/<v>/integrity.json
  uv run --group sigstore python -m checks.integrity --all
        metadata run for every recorded release (oldest first, so keys are pinned from 1.0.0),
        then a full run for the newest two
  uv run python -m checks.integrity --version 1.0.12 --platform darwin-aarch64
        macOS signing checks on this Mac: results/<v>/integrity.darwin-aarch64.json
  --installer       also run the installer tamper test (needs Docker with linux/amd64)
  --platform windows-x86_64 --cases <cases.jsonl>
        turn the Windows install.ps1 tamper run (checks/integrity/windows/tamper.ps1)
        into results/<v>/integrity.windows-x86_64.json
  --metadata        no big downloads (small assets only)

Only counts are printed. Sensitive details go to private/ and are never printed.
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from gate import config, release
from gate.results import Check, Suite

from . import fam_ext, fam_keys, fam_sbom, fam_sigs, fam_sigstore, fam_sums, fam_updater
from .context import Context

FAMILIES = [
    ("keys", fam_keys.run),
    ("sums", fam_sums.run),
    ("signatures", fam_sigs.run),
    ("sigstore", fam_sigstore.run),
    ("updater", fam_updater.run),
    ("sbom", fam_sbom.run),
    ("extensions", fam_ext.run),
]


def _guard(name: str, fn, ctx) -> list[Check]:
    try:
        return fn(ctx)
    except Exception as e:  # one broken family must not hide the others
        return [Check(id=f"integrity.gate.{name}", title=f"{name} checks crashed", status="error",
                      notes=f"{type(e).__name__}: {e}"[:500])]


def _private_notes(suite: Suite) -> None:
    sens = [c for c in suite.checks if c.sensitive and c.status in ("fail", "warn", "error")]
    if not sens:
        return
    p = config.PRIVATE_DIR / "integrity" / "NOTES.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(p, "a") as f:
        for c in sens:
            f.write(f"- {stamp} {suite.version} {suite.platform} `{c.id}` {c.status}: {c.title}. "
                    f"{(c.notes or '')[:400]} Full record: private/results/{suite.version}/{suite.filename()}\n")


def _report(suite: Suite) -> None:
    by = {}
    for c in suite.checks:
        if c.sensitive:  # public view only, so the log matches the public result file
            continue
        fam = c.id.split(".")[1] if c.id.count(".") >= 1 else c.id
        by.setdefault(fam, {}).setdefault(c.status, 0)
        by[fam][c.status] += 1
    line = " | ".join(f"{fam}: " + " ".join(f"{k}={v}" for k, v in sorted(s.items())) for fam, s in sorted(by.items()))
    print(f"{suite.version} {suite.platform}: {line}")
    # No count: in a public log, how many checks went private would hint at results.
    print("  Private details, if any, are in private/ (never printed or uploaded unsealed).")


def run_any(version: str, full: bool, installer: bool) -> Suite:
    ctx = Context(version, full=full)
    with Suite("integrity", version) as s:
        for name, fn in FAMILIES:
            for c in _guard(name, fn, ctx):
                s.add(c)
        if installer:
            from . import fam_installer

            for c in _guard("installer", fam_installer.run, ctx):
                s.add(c)
        if not full:
            s.add(Check(id="integrity.gate.mode", title="Metadata-only run", status="skip",
                        notes="Big assets were not downloaded: no sha256 of installers, no Tauri file signatures, "
                              "no installer tamper test. Full runs cover the newest two releases."))
    _private_notes(s)
    _report(s)
    return s


def run_darwin(version: str) -> Suite:
    from . import fam_macos

    ctx = Context(version, full=False)
    with Suite("integrity", version, platform=fam_macos.PLATFORM) as s:
        for c in _guard("macos", fam_macos.run, ctx):
            s.add(c)
    _private_notes(s)
    _report(s)
    return s


def run_windows(version: str, cases: str) -> Suite:
    import json
    from pathlib import Path

    from . import fam_installer

    rows = [json.loads(x) for x in Path(cases).read_text(encoding="utf-8-sig").splitlines() if x.strip()]
    asset = f"Bolt-Enterprise-{version}-x86_64-pc-windows-msvc.exe"
    with Suite("integrity", version, platform="windows-x86_64") as s:
        s.add(fam_installer.tamper_check(version, "install.ps1", asset, rows, [
            "GitHub Actions Windows runner; github.com pointed at a local HTTPS mirror (hosts file, test CA in "
            "the machine root store, both removed afterwards)",
            "harness: checks/integrity/windows/tamper.ps1; install.ps1 run unmodified with BOLT_VERSION pinned; "
            "Start-Process shadowed so nothing is installed"]))
    _private_notes(s)
    _report(s)
    return s


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m checks.integrity")
    p.add_argument("--version", default=None, help="release version (default: newest recorded)")
    p.add_argument("--platform", default="any", choices=["any", "darwin-aarch64", "windows-x86_64"])
    p.add_argument("--cases", help="cases.jsonl from the Windows tamper run")
    p.add_argument("--all", action="store_true", help="metadata run for every release, full for the newest two")
    p.add_argument("--metadata", action="store_true", help="no big downloads")
    p.add_argument("--installer", action="store_true", help="also run the installer tamper test (Docker)")
    a = p.parse_args(argv)
    version = (a.version or release.latest() or "").lstrip("v")
    if not version:
        print("no recorded releases", file=sys.stderr)
        return 2
    if a.platform == "windows-x86_64":
        if not a.cases:
            print("--platform windows-x86_64 needs --cases", file=sys.stderr)
            return 2
        run_windows(version, a.cases)
        return 0
    if a.platform == "darwin-aarch64":
        if sys.platform != "darwin":
            print("darwin-aarch64 checks need macOS", file=sys.stderr)
            return 2
        run_darwin(version)
        return 0
    if a.all:
        vs = release.known_versions()
        newest = set(vs[-2:])
        for v in vs:
            run_any(v, full=(v in newest) and not a.metadata, installer=a.installer and v in newest)
        return 0
    run_any(version, full=not a.metadata, installer=a.installer)
    return 0


if __name__ == "__main__":
    sys.exit(main())
