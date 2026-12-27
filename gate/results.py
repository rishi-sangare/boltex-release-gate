"""The common results format every suite writes.

One file per (version, suite, platform):  results/<version>/<suite>[.<platform>].json
Schema: schemas/result.schema.json  (id "boltex-gate/result@1").

Statuses, and what they mean (keep these honest):
  pass    the check ran and the release met the expectation
  fail    the check ran and the release did not meet it (a finding candidate)
  warn    ran; something worth a human look but not a clear failure
  skip    not applicable to this release/platform (say why in notes)
  manual  needs a person (pairing, admin password, sign-in); see the runbook named in notes
  error   the gate itself broke; says nothing about the release

Sensitive results: a check with "sensitive": true is anything security-relevant.
The writer refuses to put it in results/; it goes to private/results/ instead, and the
public file leaves it out completely (no placeholder, not counted in the summary).
"""

from __future__ import annotations

import json
import os
import platform as _platform
import socket
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import config

STATUSES = ("pass", "fail", "warn", "skip", "manual", "error")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _gate_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        return (
            subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=config.REPO_ROOT, capture_output=True, text=True, timeout=5
            ).stdout.strip()
            or None
        )
    except Exception:
        return None


def runner_info() -> dict:
    run_url = None
    if os.environ.get("GITHUB_RUN_ID"):
        run_url = (
            f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/"
            f"{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        )
    return {
        "os": _platform.system().lower(),
        "os_release": _platform.release(),
        "arch": _platform.machine().lower(),
        "ci": bool(os.environ.get("CI")),
        "runner_name": os.environ.get("RUNNER_NAME") or ("local:" + socket.gethostname().split(".")[0][:3] + "*"),
        "run_url": run_url,
    }


@dataclass
class Check:
    id: str  # dotted, stable across releases: "<suite>.<area>.<thing>[.<asset>]"
    title: str
    status: str
    asset: str | None = None
    expected: Any = None
    actual: Any = None
    metrics: dict[str, float | int | None] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)  # repo-relative paths, URLs, or short text
    notes: str | None = None
    sensitive: bool = False
    duration_ms: int | None = None

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError(f"bad status {self.status!r} for {self.id}")


class Suite:
    """Collects checks for one (suite, version, platform) and writes the result file.

    with Suite("integrity", "1.0.12") as s:
        s.add(Check(...))
    """

    def __init__(self, suite: str, version: str, platform: str = "any", root: Path | None = None):
        self.suite = suite
        self.version = version.lstrip("v")
        self.platform = platform
        self.root = root
        self.checks: list[Check] = []
        self.started_at = _now()
        self._t0 = time.monotonic()
        self.path: Path | None = None

    def add(self, check: Check) -> Check:
        self.checks.append(check)
        return check

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc is not None:
            self.add(
                Check(
                    id=f"{self.suite}.gate.crashed",
                    title="Gate crashed while running this suite",
                    status="error",
                    notes=f"{exc_type.__name__}: {exc}"[:500],
                )
            )
        self.path = self.write()
        return False  # re-raise

    def document(self, include_sensitive: bool) -> dict:
        checks = []
        for c in self.checks:
            if c.sensitive and not include_sensitive:
                # Left out of the public file entirely. A placeholder would still leak through its
                # position, its status, the summary counts and its neighbours' ids.
                continue
            checks.append(asdict(c))
        summary = {s: 0 for s in STATUSES}
        for c in checks:
            summary[c["status"]] += 1
        return {
            "schema": "boltex-gate/result@1",
            "suite": self.suite,
            "version": self.version,
            "platform": self.platform,
            "started_at": self.started_at,
            "finished_at": _now(),
            "duration_s": round(time.monotonic() - self._t0, 1),
            "gate_commit": _gate_commit(),
            "runner": runner_info(),
            "summary": summary,
            "checks": checks,
        }

    def filename(self) -> str:
        return f"{self.suite}.json" if self.platform == "any" else f"{self.suite}.{self.platform}.json"

    def write(self) -> Path:
        base = self.root or config.RESULTS_DIR
        pub = base / self.version / self.filename()
        pub.parent.mkdir(parents=True, exist_ok=True)
        doc = self.document(include_sensitive=False)
        validate(doc)
        pub.write_text(json.dumps(doc, indent=2, default=str) + "\n")
        if any(c.sensitive for c in self.checks):
            priv = config.PRIVATE_DIR / "results" / self.version / self.filename()
            priv.parent.mkdir(parents=True, exist_ok=True)
            priv.write_text(json.dumps(self.document(include_sensitive=True), indent=2, default=str) + "\n")
        return pub


_schema_cache: dict | None = None


def validate(doc: dict) -> None:
    global _schema_cache
    import jsonschema

    if _schema_cache is None:
        _schema_cache = json.loads((config.SCHEMAS_DIR / "result.schema.json").read_text())
    jsonschema.validate(doc, _schema_cache)


def is_other_document(doc: dict) -> bool:
    """A non-result document kept beside the results (it names its own boltex-gate schema)."""
    s = doc.get("schema") if isinstance(doc, dict) else None
    return isinstance(s, str) and s.startswith("boltex-gate/") and s != "boltex-gate/result@1"


def load_all(root: Path | None = None) -> list[dict]:
    base = root or config.RESULTS_DIR
    docs = [json.loads(p.read_text()) for p in sorted(base.glob("*/*.json"))]
    return [d for d in docs if not is_other_document(d)]
