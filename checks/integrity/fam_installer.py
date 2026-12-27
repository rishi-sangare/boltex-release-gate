"""Family 9: does the published installer refuse a tampered download before installing?

How it works (see docker/harness.sh):
  - A throwaway linux/amd64 Debian container with --network none.
  - Inside it, a local HTTPS mirror on 127.0.0.1:18560 with a certificate for
    github.com from a CA made for this run only. The installer's own curl calls reach
    it through ~/.curlrc (`connect-to` + `cacert`), so the installer script itself is
    run unmodified, exactly as published, with BOLT_VERSION pinned.
  - The mirror serves the genuine SHA256SUMS, SHA256SUMS.minisig and .sig, and the
    genuine upstream minisign 0.12 tarball (which install.sh checks against its own pin).
  - Cases: control (genuine bytes), tampered-asset (one bit flipped in the middle),
    tampered-asset-and-sums (also SHA256SUMS rewritten to match the tampered file, as
    an attacker controlling the mirror would), withheld-sums-signature (no .minisig).
  - Nothing can be installed: `sudo` is a shim that answers the installer's
    `sudo -n true` probe and refuses everything else, so a `dpkg -i` attempt is only
    recorded; for install-cli.sh the control run's ~/.local is a read-only file.
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
from pathlib import Path

from gate import config
from gate.results import Check

from . import assets
from .context import Context

HERE = Path(__file__).parent / "docker"
IMAGE = "boltex-gate-installer:local"
MINISIGN_TGZ = config.CACHE_DIR / "_external" / "minisign-0.12" / "minisign-0.12-linux.tar.gz"
MINISIGN_URL = "https://github.com/jedisct1/minisign/releases/download/0.12/minisign-0.12-linux.tar.gz"
SCRIPTS = {
    "install.sh": "Bolt-Enterprise-{v}-x86_64-unknown-linux-gnu.deb",
    "install-cli.sh": "bolt-cli-{v}-x86_64-unknown-linux-gnu",
}
EXPECT = {
    "tampered-asset": "checksum_failed_line",
    "tampered-asset-and-sums": "signature_failed_line",
    "withheld-sums-signature": "refused_line",
}


def docker_ok() -> tuple[bool, str]:
    if not shutil.which("docker"):
        return False, "docker not found"
    p = subprocess.run(["docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none",
                        "debian:bookworm-slim", "uname", "-m"], capture_output=True, text=True, timeout=300)
    if p.returncode != 0 or p.stdout.strip() != "x86_64":
        return False, f"linux/amd64 containers unavailable: {(p.stdout + p.stderr).strip()[:200]}"
    return True, "ok"


def build_image() -> None:
    subprocess.run(["docker", "build", "-q", "--platform", "linux/amd64", "-t", IMAGE, str(HERE)],
                   check=True, capture_output=True, text=True, timeout=900)


def run_script(ctx: Context, script: str) -> tuple[list[dict], Path]:
    v = ctx.version
    for n in (script, "SHA256SUMS", "SHA256SUMS.minisig", SCRIPTS[script].format(v=v)):
        assets.fetch(v, n)
    sig = SCRIPTS[script].format(v=v) + ".sig"
    if ctx.asset(sig):
        assets.fetch(v, sig)
    assets.download(MINISIGN_URL, MINISIGN_TGZ)
    out = config.CACHE_DIR / v / f"_tamper-{script}"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    cmd = ["docker", "run", "--rm", "-t", "--platform", "linux/amd64", "--network", "none",
           "-v", f"{config.CACHE_DIR / v}:/release:ro", "-v", f"{MINISIGN_TGZ.parent}:/tools:ro",
           "-v", f"{HERE}:/harness:ro", "-v", f"{out}:/out", IMAGE, "sh", "/harness/harness.sh", script, v]
    subprocess.run(cmd, capture_output=True, timeout=3600)
    rows = []
    f = out / "cases.jsonl"
    if f.exists():
        rows = [json.loads(line) for line in f.read_text().splitlines() if line.strip()]
    return rows, out


def judge(script: str, rows: list[dict]) -> tuple[str, list[str], bool]:
    cases = {r["case"]: r for r in rows if "case" in r}
    problems, accepted = [], False
    ctrl = cases.get("control")
    if not ctrl:
        return "error", ["control run produced no result"], False
    if ctrl["verified_line"] != "yes":
        problems.append("control run did not get past verification, so the harness proves nothing")
        return "error", problems, False
    if ctrl.get("reached_install_step") != "yes":
        problems.append("control run verified but never reached the install step")
    for case, marker in EXPECT.items():
        r = cases.get(case)
        if r is None:
            problems.append(f"{case}: no result")
            continue
        installed = (r.get("dpkg_install_attempted") == "yes" or r.get("cli_installed") == "yes"
                     or r.get("installer_launch_attempted") == "yes" or r.get("reached_install_step") == "yes")
        if installed or r["verified_line"] == "yes" or r["exit"] == 0:
            accepted = True
            problems.append(f"{case}: NOT refused (exit {r['exit']}, verified={r['verified_line']}, "
                            f"install attempted={installed})")
        elif r[marker] != "yes":
            problems.append(f"{case}: refused, but not with the expected message ({marker})")
        if r["download_left_in_cache"] == "yes":
            problems.append(f"{case}: the rejected download was left in the installer cache")
    status = "fail" if accepted else ("warn" if problems else "pass")
    return status, problems, accepted


def tamper_check(version: str, script: str, asset: str, rows: list[dict], evidence: list[str]) -> Check:
    status, problems, accepted = judge(script, rows)
    retried = [r["case"] for r in rows if r.get("attempt", 1) > 1]
    if retried:
        evidence = evidence + [f"re-run because minisign misbehaved under amd64 emulation (the official minisign verified "
                               f"the same genuine files): {retried}; the last attempt per case is judged"]
    return Check(
        id=f"integrity.installer.tamper.{script}",
        title=f"Published {script} refuses a tampered {asset} before installing",
        status=status,
        asset=script,
        expected={"control": "verifies, then reaches the install step (which the test blocks)",
                  **{k: f"refused ({v.replace('_line', '')}), nothing installed, download deleted"
                     for k, v in EXPECT.items()}},
        actual=[r for r in rows if "case" in r],
        evidence=evidence,
        notes="; ".join(problems) or None,
        sensitive=accepted,
    )


def run(ctx: Context) -> list[Check]:
    ok, why = docker_ok()
    if not ok:
        return [Check(id=f"integrity.installer.tamper.{s}", title=f"{s} refuses a tampered download", status="manual",
                      asset=s, notes=f"{why}; run the ubuntu job in .github/workflows/integrity.yml") for s in SCRIPTS]
    build_image()
    out = []
    xcheck = {}
    for script in SCRIPTS:
        rows, logs = run_script(ctx, script)
        xcheck.update({r["minisign_official"]: r for r in rows if "minisign_official" in r})
        out.append(tamper_check(ctx.version, script, SCRIPTS[script].format(v=ctx.version), rows, [
            f"linux/amd64 debian:bookworm-slim container on a {platform.machine()} host, --network none, local HTTPS mirror via ~/.curlrc",
            "harness: checks/integrity/docker/harness.sh; installer run unmodified with BOLT_VERSION pinned",
            f"logs kept locally in the shared cache: {logs.relative_to(config.CACHE_DIR)} (not committed)"]))
    if xcheck:
        xcheck = list(xcheck.values())
        bad = [r["minisign_official"] for r in xcheck if r["exit"] != 0]
        out.append(Check(
            id="integrity.crosscheck.minisign-official",
            title="Official minisign 0.12 binary agrees with the Python verifier",
            status="fail" if bad else "pass",
            expected="exit 0 for every signature the Python verifier accepted",
            actual=xcheck,
            evidence=["minisign 0.12 linux build from github.com/jedisct1/minisign, sha256 equal to the value "
                      "pinned in install.sh, run inside the same container"],
            notes=f"official minisign rejected: {bad}" if bad else None,
            sensitive=bool(bad),
        ))
    return out
