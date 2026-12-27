"""Load releases and results for the dashboard, refuse unsafe sources, and summarise.

Everything here is pure data work. Rendering lives in render.py and charts.py.

Safety rules enforced here (tests in tests/dashboard/):
  * A real build never reads anything under tests/ (fixtures) or private/.
  * A results document marked as a fixture is refused by a real build, wherever it sits.
  * A sensitive check that still carries details (an unredacted private file copied into
    results/) stops the build. Sensitive placeholders are reduced to a bare "withheld"
    marker before anything else sees them: no id, no title, no status.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from gate import config, versions
from gate.results import STATUSES, is_other_document, validate

PLATFORMS = [
    ("linux-x86_64", "Linux", "lin"),
    ("darwin-aarch64", "macOS", "mac"),
    ("windows-x86_64", "Windows", "win"),
]
PLATFORM_IDS = [p[0] for p in PLATFORMS]
BROWSERS = [("chrome", "Chrome"), ("firefox", "Firefox")]
KNOWN_SUITES = ["integrity", "matrix", "masking", "extension", "claims"]

# Higher is worse. skip ranks lowest so "everything passed, one check skipped" reads as pass.
SEVERITY = {"skip": 0, "pass": 1, "manual": 2, "warn": 3, "error": 4, "fail": 5}
WITHHELD_TEXT = "Withheld pending coordinated disclosure"
FIXTURE_MARK = "fixture"

# Fields a public sensitive placeholder may carry (see gate.results.Suite.document).
_PLACEHOLDER_EMPTY = ("asset", "expected", "actual", "duration_ms")


class UnsafeSource(Exception):
    """The build was pointed at data that must never be published."""


def _under(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def forbidden_roots() -> dict[str, Path]:
    return {
        "tests": config.REPO_ROOT / "tests",
        "private": config.REPO_ROOT / "private",
        "BOLTEX_PRIVATE": config.PRIVATE_DIR,
    }


def check_source(path: Path, allow_fixtures: bool) -> None:
    """Raise UnsafeSource if `path` must not feed this build."""
    roots = forbidden_roots()
    for name in ("private", "BOLTEX_PRIVATE"):
        if _under(path, roots[name]):
            raise UnsafeSource(f"{path} is inside the private folder; private results are never published")
    if _under(path, roots["tests"]) and not allow_fixtures:
        raise UnsafeSource(
            f"{path} is inside tests/; fixture data is never published. "
            "Use --fixtures (with --out outside dashboard/dist) for a fixture preview."
        )


def is_fixture(doc: dict) -> bool:
    runner = doc.get("runner") or {}
    return (
        doc.get(FIXTURE_MARK) is True
        or str(doc.get("gate_commit") or "").startswith(FIXTURE_MARK)
        or str(runner.get("runner_name") or "").startswith(FIXTURE_MARK)
    )


def _is_sensitive(check: dict) -> bool:
    return bool(check.get("sensitive")) or check.get("title") == WITHHELD_TEXT


def _has_details(check: dict) -> bool:
    if check.get("title") not in (WITHHELD_TEXT, None):
        return True
    if any(check.get(k) not in (None, "", [], {}) for k in _PLACEHOLDER_EMPTY):
        return True
    return bool(check.get("metrics")) or bool(check.get("evidence"))


@dataclass
class ResultFile:
    suite: str
    platform: str
    version: str
    path: str  # repo-relative where possible
    doc: dict
    checks: list[dict]  # non-sensitive checks only
    withheld: int = 0
    entries: list[dict] = field(default_factory=list)  # checks in file order; withheld ones as {"withheld": True}

    @property
    def runner(self) -> dict:
        return self.doc.get("runner") or {}


@dataclass
class ReleaseView:
    version: str
    release: dict
    files: list[ResultFile] = field(default_factory=list)

    def suite_files(self, suite: str) -> list[ResultFile]:
        return [f for f in self.files if f.suite == suite]

    def platform_file(self, suite: str, platform: str) -> ResultFile | None:
        return next((f for f in self.files if f.suite == suite and f.platform == platform), None)

    def checks(self, suite: str | None = None, prefix: str | None = None, platform: str | None = None) -> list[dict]:
        out = []
        for f in self.files:
            if suite and f.suite != suite:
                continue
            if platform and f.platform != platform:
                continue
            for c in f.checks:
                if prefix is None or c["id"] == prefix or c["id"].startswith(prefix + "."):
                    out.append(c)
        return out

    def withheld(self, suite: str | None = None) -> int:
        return sum(f.withheld for f in self.files if suite is None or f.suite == suite)

    @property
    def suites(self) -> list[str]:
        seen = {f.suite for f in self.files}
        return [s for s in KNOWN_SUITES if s in seen] + sorted(seen - set(KNOWN_SUITES))


# ---------------------------------------------------------------- loading


def load_releases(releases_dir: Path) -> list[dict]:
    docs = []
    for p in releases_dir.glob("*/release.json"):
        docs.append(json.loads(p.read_text()))
    docs.sort(key=lambda d: versions.key(d["version"]), reverse=True)  # newest first
    return docs


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(config.REPO_ROOT.resolve()))
    except ValueError:
        return path.name


def load_results(results_dir: Path, allow_fixtures: bool) -> tuple[list[ResultFile], list[str]]:
    """Read results/<v>/*.json. Returns (files, warnings). Raises UnsafeSource on anything unpublishable."""
    check_source(results_dir, allow_fixtures)
    warnings: list[str] = []
    files: list[ResultFile] = []
    if not results_dir.exists():
        warnings.append(f"{results_dir} does not exist; every result cell will say 'not run'")
        return files, warnings
    for path in sorted(results_dir.glob("*/*.json")):
        check_source(path, allow_fixtures)  # catches symlinks into tests/ or private/
        try:
            doc = json.loads(path.read_text())
            if is_other_document(doc):  # e.g. sbom-diff.json: data beside the results, not a result
                continue
            validate(doc)
        except Exception as e:  # noqa: BLE001 - report and skip, never guess
            warnings.append(f"skipped {_rel(path)}: not a valid result file ({str(e).splitlines()[0][:160]})")
            continue
        if is_fixture(doc) and not allow_fixtures:
            raise UnsafeSource(f"{path} is fixture data; a real build refuses it")
        if doc["version"] != path.parent.name:
            warnings.append(f"skipped {_rel(path)}: version {doc['version']} does not match folder {path.parent.name}")
            continue
        public, entries, withheld = [], [], 0
        for c in doc["checks"]:
            if _is_sensitive(c):
                if _has_details(c):
                    raise UnsafeSource(
                        f"{path} has a sensitive check with its details still present; "
                        "that looks like a private result file. Refusing to build."
                    )
                withheld += 1
                entries.append({"withheld": True})
            else:
                public.append(c)
                entries.append(c)
        files.append(
            ResultFile(
                suite=doc["suite"],
                platform=doc["platform"],
                version=doc["version"],
                path=_rel(path),
                doc=doc,
                checks=public,
                withheld=withheld,
                entries=entries,
            )
        )
    return files, warnings


def assemble(releases: list[dict], files: list[ResultFile]) -> tuple[list[ReleaseView], list[str]]:
    by_v = {r["version"]: ReleaseView(r["version"], r) for r in releases}
    warnings = []
    for f in files:
        if f.version not in by_v:
            warnings.append(f"skipped {f.path}: no releases/{f.version}/release.json")
            continue
        by_v[f.version].files.append(f)
    views = list(by_v.values())
    for v in views:
        v.files.sort(key=lambda f: (_suite_rank(f.suite), _platform_rank(f.platform)))
    return views, warnings


def _suite_rank(s: str) -> tuple[int, str]:
    return (KNOWN_SUITES.index(s) if s in KNOWN_SUITES else len(KNOWN_SUITES), s)


def _platform_rank(p: str) -> tuple[int, str]:
    order = ["any"] + PLATFORM_IDS
    return (order.index(p) if p in order else len(order), p)


# ---------------------------------------------------------------- summaries


def worst(statuses) -> str | None:
    statuses = [s for s in statuses if s]
    return max(statuses, key=lambda s: SEVERITY[s]) if statuses else None


def counts(checks: list[dict]) -> dict[str, int]:
    out = {s: 0 for s in STATUSES}
    for c in checks:
        out[c["status"]] += 1
    return out


def suite_summary(rv: ReleaseView, suite: str) -> dict | None:
    """None when the suite never ran for this release."""
    if not rv.suite_files(suite):
        return None
    cs = rv.checks(suite=suite)
    return {"counts": counts(cs), "worst": worst(c["status"] for c in cs), "total": len(cs), "withheld": rv.withheld(suite)}


def per_os_status(rv: ReleaseView, prefix: str) -> dict[str, dict | None]:
    """{platform: None (no matrix file, or no such check) | {worst, items: [(id, status)]}}"""
    out: dict[str, dict | None] = {}
    for p in PLATFORM_IDS:
        f = rv.platform_file("matrix", p)
        cs = [c for c in (f.checks if f else []) if c["id"] == prefix or c["id"].startswith(prefix + ".")]
        out[p] = {"worst": worst(c["status"] for c in cs), "items": [(c["id"], c["status"]) for c in cs]} if cs else None
    return out


def metric_of(checks: list[dict], check_id: str, metric: str) -> tuple[float | None, str | None]:
    """(value, status) of one metric on one check, or (None, None) if the check is absent."""
    c = next((c for c in checks if c["id"] == check_id), None)
    if c is None:
        return None, None
    v = (c.get("metrics") or {}).get(metric)
    return (float(v) if isinstance(v, (int, float)) else None), c["status"]


def per_os_metric(rv: ReleaseView, check_id: str, metric: str) -> dict[str, dict | None]:
    out: dict[str, dict | None] = {}
    for p in PLATFORM_IDS:
        f = rv.platform_file("matrix", p)
        if f is None:
            out[p] = None
            continue
        value, status = metric_of(f.checks, check_id, metric)
        if status is None and check_id in PER_FORMAT_IDS:
            # The matrix writes some checks per package format; the table shows the primary one.
            value, status = metric_of(f.checks, f"{check_id}.{PRIMARY_FORMAT[p]}", metric)
        out[p] = None if status is None else {"value": value, "status": status}
    return out


# matrix.cold-start.<fmt> is "launch of N after upgrading from N-1"; the first-run variant
# measures N-1 right after a fresh install, so it is not this release's number.
PER_FORMAT_IDS = {"matrix.cold-start"}
PRIMARY_FORMAT = {"linux-x86_64": "deb", "darwin-aarch64": "dmg", "windows-x86_64": "msi"}


def has_matrix(rv: ReleaseView) -> bool:
    return any(rv.platform_file("matrix", p) for p in PLATFORM_IDS)


def masking_summary(rv: ReleaseView) -> dict | None:
    """None = not run. Otherwise recall is the weakest secret type (worst case), not an average."""
    if not rv.suite_files("masking"):
        return None
    recall_checks = rv.checks(suite="masking", prefix="masking.recall")
    recalls = []
    for c in recall_checks:
        r = (c.get("metrics") or {}).get("recall")
        if isinstance(r, (int, float)):
            recalls.append((float(r), c["id"].split("masking.recall.", 1)[-1], c["status"]))
    fpr_val, fpr_status = metric_of(rv.checks(suite="masking"), "masking.fpr", "fpr")
    all_checks = rv.checks(suite="masking")
    statuses = [c["status"] for c in all_checks]
    out = {
        "recall_min": min(recalls)[0] if recalls else None,
        "recall_min_type": min(recalls)[1] if recalls else None,
        "recall_types": len(recalls),
        "fpr": fpr_val,
        "fpr_status": fpr_status,
        "worst": worst(statuses),
        "manual": bool(statuses) and all(s == "manual" for s in statuses),
        "withheld": rv.withheld("masking"),
        "total": len(all_checks),
        "setups": sorted({f.platform for f in rv.suite_files("masking")}),
        "detect_rate": _weighted(recall_checks, "detect_rate"),
    }
    return out


def _weighted(checks: list[dict], metric: str) -> float | None:
    num = den = 0.0
    for c in checks:
        m = c.get("metrics") or {}
        if isinstance(m.get(metric), (int, float)) and isinstance(m.get("count"), (int, float)):
            num += m[metric] * m["count"]
            den += m["count"]
    return num / den if den else None


def extension_summary(rv: ReleaseView) -> dict | None:
    if not rv.suite_files("extension"):
        return None
    out = {}
    cs = rv.checks(suite="extension")
    for b, _ in BROWSERS:
        mine = [c for c in cs if c["id"].endswith("." + b)]
        out[b] = {"worst": worst(c["status"] for c in mine), "counts": counts(mine), "total": len(mine)} if mine else None
    return {"browsers": out, "withheld": rv.withheld("extension"), "total": len(cs)}


# Claim tracker status words. The tracker writes gate statuses; the dashboard names them.
CLAIM_WORDS = {"pass": "verified", "fail": "failed", "skip": "untestable", "manual": "untestable", "warn": "unclear", "error": "gate error"}


def claims_summary(rv: ReleaseView) -> dict | None:
    if not rv.suite_files("claims"):
        return None
    out = {"verified": 0, "failed": 0, "untestable": 0, "unclear": 0, "gate error": 0}
    for c in rv.checks(suite="claims"):
        out[CLAIM_WORDS[c["status"]]] += 1
    out["withheld"] = rv.withheld("claims")
    return out


def sbom_components(rv: ReleaseView) -> float | None:
    cs = rv.checks(suite="integrity")
    for metric in ("count", "components"):
        v, _ = metric_of(cs, "integrity.sbom.diff", metric)
        if v is not None:
            return v
    return None


def overall(rv: ReleaseView) -> dict:
    cs = rv.checks()
    return {"counts": counts(cs), "total": len(cs), "withheld": rv.withheld(), "worst": worst(c["status"] for c in cs)}


# Trend definitions: (key, title, unit, check id, metric, y format)
OS_TRENDS = [
    ("cold_start", "Cold start", "ms", "matrix.cold-start", "cold_start_ms", "int"),
    ("idle_ram", "Idle memory (RSS, mean)", "MB", "matrix.idle.ram", "idle_rss_mb_mean", "int"),
    ("idle_cpu", "Idle CPU (mean)", "%", "matrix.idle.cpu", "idle_cpu_pct_mean", "1dp"),
    ("disk", "Disk footprint after install", "MB", "matrix.disk", "disk_mb", "int"),
]


def os_trend(views_oldest_first: list[ReleaseView], check_id: str, metric: str) -> dict[str, list[float | None]]:
    out = {}
    for p in PLATFORM_IDS:
        vals = []
        for rv in views_oldest_first:
            m = per_os_metric(rv, check_id, metric)[p]
            vals.append(m["value"] if m else None)
        out[p] = vals
    return out
