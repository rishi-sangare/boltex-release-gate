"""Generate the dashboard's FIXTURE result files (made-up data, never published).

    uv run python tests/dashboard/make_fixtures.py

Writes tests/dashboard/fixtures/results/<v>/*.json for 1.0.10, 1.0.11 and 1.0.12. The files
follow schemas/result.schema.json and the shared check-id conventions, and every one is
marked as a fixture three ways (top-level "fixture": true, gate_commit "fixture-...",
runner_name "fixture-...") so a real dashboard build refuses them wherever they end up.
The numbers are invented to exercise the layout. They are not measurements.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT))

from gate import release as rel  # noqa: E402
from gate.results import STATUSES, validate  # noqa: E402

OUT = HERE / "fixtures" / "results"
WITHHELD = {
    "title": "Withheld pending coordinated disclosure",
    "sensitive": True,
    "notes": "Details are kept private and reported to Sparcle's security contact only.",
    "asset": None, "expected": None, "actual": None, "metrics": {}, "evidence": [], "duration_ms": None,
}
RUNNERS = {
    "any": {"os": "linux", "os_release": "6.8.0-1017-azure", "arch": "x86_64", "ci": True,
            "runner_name": "fixture-ubuntu-24.04", "run_url": None},
    "linux-x86_64": {"os": "linux", "os_release": "6.8.0-1017-azure", "arch": "x86_64", "ci": True,
                     "runner_name": "fixture-ubuntu-24.04", "run_url": None},
    "darwin-aarch64": {"os": "darwin", "os_release": "23.6.0", "arch": "arm64", "ci": True,
                       "runner_name": "fixture-macos-14", "run_url": None},
    "windows-x86_64": {"os": "windows", "os_release": "10.0.20348", "arch": "amd64", "ci": True,
                       "runner_name": "fixture-windows-2022", "run_url": None},
}


def C(id, title, status, **kw):
    d = {"id": id, "title": title, "status": status, "asset": None, "expected": None, "actual": None,
         "metrics": {}, "evidence": [], "notes": None, "sensitive": False, "duration_ms": None}
    d.update(kw)
    return d


def sensitive(id, status="warn"):
    return {"id": id, "status": status, **WITHHELD}


def doc(suite, version, platform, checks, minute):
    summary = {s: 0 for s in STATUSES}
    for c in checks:
        summary[c["status"]] += 1
    d = {
        "schema": "boltex-gate/result@1",
        "fixture": True,
        "suite": suite,
        "version": version,
        "platform": platform,
        "started_at": f"2026-12-27T10:{minute:02d}:00Z",
        "finished_at": f"2026-12-27T10:{minute + 6:02d}:30Z",
        "duration_s": 390.0,
        "gate_commit": "fixture-0000000000000000000000000000000000",
        "runner": RUNNERS[platform],
        "summary": summary,
        "checks": checks,
    }
    validate(d)
    return d


def integrity(v: str) -> list[dict]:
    r = rel.load(v)
    out = [
        C("integrity.sums.minisig", "SHA256SUMS.minisig verifies with the pinned release key", "pass",
          asset="SHA256SUMS.minisig", expected="valid", actual="valid", evidence=[f"evidence/{v}/integrity/minisig.txt"]),
        C("integrity.sums.sigstore", "SHA256SUMS.sigstore.json verifies (Sigstore bundle v0.3)", "pass",
          asset="SHA256SUMS.sigstore.json", expected="valid", actual="valid"),
        C("integrity.keys.pinned", "Release keys in install.sh match the keys first seen", "pass",
          expected="unchanged since 1.0.0", actual="unchanged"),
    ]
    for a in r["assets"]:
        if a["kind"] in ("desktop-installer", "cli"):
            out.append(C(f"integrity.sha256.{a['name'].lower()}", f"sha256 of {a['name']} matches SHA256SUMS", "pass",
                         asset=a["name"], expected=a["sha256_published"], actual=a["sha256_published"]))
        if a["kind"] == "updater-bundle":
            out.append(C(f"integrity.sha256.{a['name'].lower()}", f"{a['name']} is listed in SHA256SUMS", "warn",
                         asset=a["name"], expected="listed", actual="not listed",
                         notes="Covered by its Tauri .sig only. Fixture text."))
            out.append(C(f"integrity.tauri-sig.{a['name'].lower()}", f"Tauri updater signature of {a['name']} verifies", "pass",
                         asset=a["name"], expected="valid", actual="valid"))
        if a["kind"] == "updater-manifest":
            out.append(C(f"integrity.updater-manifest.{a['platform']}", f"{a['name']} points at this release and its signature matches", "pass",
                         asset=a["name"], expected={"version": v}, actual={"version": v}))
    comps = {"1.0.10": 1412, "1.0.11": 1419, "1.0.12": 1431}[v]
    out.append(C("integrity.sbom.diff", "CycloneDX SBOM parses; component diff against previous release", "pass",
                 asset=f"bolt-{v}.cdx.json", metrics={"count": comps, "added": 14, "removed": 2, "changed": 37},
                 actual={"added": 14, "removed": 2, "changed": 37}, evidence=[f"evidence/{v}/integrity/sbom-diff.json"]))
    for b in ("chrome", "firefox"):
        out.append(C(f"integrity.extension.permissions.{b}", f"{b.title()} extension permissions unchanged from previous", "pass",
                     expected=["storage", "tabs", "clipboardRead"], actual=["storage", "tabs", "clipboardRead"]))
    out.append(C("integrity.extension.compat", "bolt-extension-compat.json lists this release's extension version", "pass"))
    out.append(C("integrity.firefox-updates", "bolt-firefox-updates.json offers this release's xpi",
                 "fail" if v == "1.0.12" else "pass",
                 expected=r["extension_versions"].get("firefox"),
                 actual="1.0.91" if v == "1.0.12" else r["extension_versions"].get("firefox"),
                 notes="Fixture: the update manifest still offers the previous xpi." if v == "1.0.12" else None))
    out.append(C("integrity.codesign.darwin-aarch64.bolt", "codesign --verify --deep on the app bundle", "skip",
                 notes="Runs in the darwin-aarch64 matrix job, not here."))
    if v == "1.0.12":
        out.append(sensitive("integrity.installer.tamper.install-sh"))
    return out


MATRIX = {
    "linux-x86_64": ("deb", "appimage"),
    "darwin-aarch64": ("dmg", "pkg"),
    "windows-x86_64": ("msi", "exe"),
}
NUMBERS = {  # (cold_start_ms, rss mean, rss p95, cpu mean, disk MB)
    ("1.0.10", "linux-x86_64"): (3870, 412, 455, 0.8, 612),
    ("1.0.10", "darwin-aarch64"): (2410, 356, 389, 0.4, 498),
    ("1.0.11", "linux-x86_64"): (3790, 418, 462, 0.7, 618),
    ("1.0.11", "darwin-aarch64"): (2380, 361, 395, 0.4, 503),
    ("1.0.11", "windows-x86_64"): (5120, 447, 501, 1.3, 655),
    ("1.0.12", "linux-x86_64"): (3640, 409, 450, 0.6, 621),
    ("1.0.12", "darwin-aarch64"): (2290, 349, 380, 0.3, 507),
    ("1.0.12", "windows-x86_64"): (6480, 452, 515, 1.1, 661),
}


def matrix(v: str, p: str) -> list[dict]:
    cold, rss, rss95, cpu, disk = NUMBERS[(v, p)]
    out = []
    for fmt in MATRIX[p]:
        status = "pass"
        kw = {}
        if (v, p, fmt) == ("1.0.11", "darwin-aarch64", "pkg"):
            status, kw = "manual", {"notes": "Fixture: installer asked for a person to approve a system prompt."}
        if (v, p, fmt) == ("1.0.11", "windows-x86_64", "exe"):
            status, kw = "error", {"notes": "Fixture: gate timed out waiting for the silent installer to exit."}
        out.append(C(f"matrix.install.{fmt}", f"Silent install from the .{fmt} succeeds", status, duration_ms=48210, **kw))
    out.append(C("matrix.version", "Installed app reports the release version", "pass", expected=v, actual=v))
    cold_status = "fail" if (v, p) == ("1.0.12", "windows-x86_64") else "pass"
    out.append(C("matrix.cold-start", "Cold start: launch to first healthy local API response", cold_status,
                 expected="<= 6000 ms", actual=f"{cold} ms", metrics={"cold_start_ms": cold},
                 evidence=[f"evidence/{v}/matrix/{p}/cold-start.csv"]))
    out.append(C("matrix.idle.ram", "Idle memory of the process tree, 300 s at 5 s intervals", "pass",
                 metrics={"idle_rss_mb_mean": rss, "idle_rss_mb_p95": rss95}))
    out.append(C("matrix.idle.cpu", "Idle CPU of the process tree, 300 s at 5 s intervals", "pass",
                 metrics={"idle_cpu_pct_mean": cpu}))
    out.append(C("matrix.disk", "Disk footprint after install", "pass", metrics={"disk_mb": disk}))
    prev = rel.load(v)["previous"]
    out.append(C("matrix.upgrade.data-survives", f"Upgrade from {prev} keeps settings and local data", "pass",
                 expected="fixture marker present after upgrade", actual="present"))
    leftovers = "warn" if (v, p) == ("1.0.12", "linux-x86_64") else "pass"
    out.append(C("matrix.uninstall.leftovers", "Uninstall leaves nothing behind", leftovers,
                 expected=[], actual=["~/.config/bolt-enterprise/"] if leftovers == "warn" else []))
    out.append(C("matrix.cli.version", "bolt --version prints the release version", "pass", expected=v, actual=v))
    return out


SECRET_TYPES = ["aws-access-key", "github-pat", "jwt", "openai-key", "private-key-pem", "slack-token", "stripe-key", "generic-password"]


def masking(v: str) -> list[dict] | None:
    if v == "1.0.10":
        return None
    if v == "1.0.11":
        return [C(f"masking.recall.{t}", f"Masking recall for {t}", "manual",
                  notes="Fixture: needs the desktop app paired with the extension.") for t in SECRET_TYPES[:3]] + [
            C("masking.fpr", "False positive rate on benign look-alikes", "manual")]
    recalls = [1.0, 0.98, 0.917, 1.0, 1.0, 0.96, 1.0, 0.94]
    out = [C(f"masking.recall.{t}", f"Masking recall for {t}", "warn" if r < 0.95 else "pass",
             expected=">= 0.95", actual=r, metrics={"recall": r, "count": 120}) for t, r in zip(SECRET_TYPES, recalls)]
    out.append(C("masking.fpr", "False positive rate on benign look-alikes", "pass",
                 expected="<= 0.02", actual=0.008, metrics={"fpr": 0.008, "count": 500}))
    out.append(sensitive("masking.leak.fixture-placeholder"))
    return out


def extension(v: str) -> list[dict] | None:
    if v == "1.0.10":
        return None
    out = []
    for b in ("chrome", "firefox"):
        out.append(C(f"extension.load.{b}", f"Shipped {b.title()} extension loads", "pass"))
        if v == "1.0.12":
            st = "warn" if b == "firefox" else "pass"
            out.append(C(f"extension.newtab.{b}", f"New Tab first paint ({b.title()})", st,
                         expected="<= 300 ms", actual="420 ms" if st == "warn" else "180 ms",
                         metrics={"first_paint_ms": 420 if st == "warn" else 180}))
            out.append(C(f"extension.paste-warning.{b}", f"Paste warning fires on a fake secret ({b.title()})", "pass"))
    return out


CLAIMS = {
    "1.0.10": [("update-in-place", "pass"), ("faster-launcher", "skip")],
    "1.0.11": [("update-in-place", "pass"), ("bulk-select", "manual"), ("extension-calm-studio", "pass")],
    "1.0.12": [
        ("hard-air-gap-switch", "manual"), ("egress-ledger-json-export", "pass"), ("clickfix-paste-shield", "pass"),
        ("extension-newtab-instant", "pass"), ("zen-summon-no-rim-flash", "skip"), ("keyboard-reachability", "warn"),
        ("offline-security-decoders", "pass"), ("update-in-place-from-1.0.11", "pass"),
        ("fewer-false-positive-banners", "fail"),
    ],
}


def claims(v: str) -> list[dict]:
    return [C(f"claims.{v}.{slug}", slug.replace("-", " ").capitalize(), st,
              evidence=[f"releases/{v}/NOTES.md"]) for slug, st in CLAIMS[v]]


def main() -> None:
    files = {}
    for i, v in enumerate(("1.0.10", "1.0.11", "1.0.12")):
        files[f"{v}/integrity.json"] = doc("integrity", v, "any", integrity(v), 0 + i)
        for p in MATRIX:
            if (v, p) in NUMBERS:
                files[f"{v}/matrix.{p}.json"] = doc("matrix", v, p, matrix(v, p), 10 + i)
        for suite, fn in (("masking", masking), ("extension", extension)):
            cs = fn(v)
            if cs is not None:
                files[f"{v}/{suite}.json"] = doc(suite, v, "any", cs, 20 + i)
        files[f"{v}/claims.json"] = doc("claims", v, "any", claims(v), 30 + i)
    for name, d in files.items():
        path = OUT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(d, indent=2) + "\n")
    print(f"wrote {len(files)} fixture files under {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
