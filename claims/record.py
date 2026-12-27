"""Record the outcome of a manual claim check (part of the exploratory pass).

  uv run python -m claims.record --version 1.0.12 \
      --slug flicker-free-macos-zen-summon-and-lower-background-overhead \
      --status pass --note "0 rim frames in 10 summons, MacBook Air M2, macOS 15.2" \
      --evidence "recordings kept locally: zen-summon-60fps.mov"

Writes (or updates) results/<v>/exploratory.json with check id exploratory.claims.<slug>.
The claim evaluator picks it up on its next run. Use --sensitive for anything
security-relevant: details then go only to private/results/.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import fields

from gate import config
from gate.results import Check, Suite

from . import extract, registry

SUITE = "exploratory"


def _existing(version: str) -> list[Check]:
    pub = config.RESULTS_DIR / version / f"{SUITE}.json"
    priv = config.PRIVATE_DIR / "results" / version / f"{SUITE}.json"
    src = priv if priv.exists() else pub
    if not src.exists():
        return []
    names = {f.name for f in fields(Check)}
    return [Check(**{k: v for k, v in c.items() if k in names}) for c in json.loads(src.read_text())["checks"]]


def record(version: str, slug: str, status: str, note: str, evidence: list[str], sensitive: bool) -> str:
    v = version.lstrip("v")
    known = {c["slug"] for c in extract.extract(v)["claims"]}
    if slug not in known:
        raise SystemExit(f"{slug!r} is not a claim of {v}")
    entry = registry.load().get(v, {}).get(slug, {})
    cid = f"{SUITE}.claims.{slug}"
    checks = [c for c in _existing(v) if c.id != cid]
    checks.append(Check(id=cid, title=f"Manual check of claim {slug}", status=status,
                        expected=(entry.get("manual") or {}).get("pass"), notes=note, evidence=evidence,
                        sensitive=sensitive))
    s = Suite(SUITE, v)
    for c in checks:
        s.add(c)
    return str(s.write())


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="claims.record")
    p.add_argument("--version", required=True)
    p.add_argument("--slug", required=True)
    p.add_argument("--status", required=True, choices=["pass", "fail", "warn"])
    p.add_argument("--note", required=True)
    p.add_argument("--evidence", action="append", default=[])
    p.add_argument("--sensitive", action="store_true")
    a = p.parse_args(argv)
    print(record(a.version, a.slug, a.status, a.note, a.evidence, a.sensitive))
    return 0


if __name__ == "__main__":
    sys.exit(main())
