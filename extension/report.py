"""Playwright JSON report -> results/<v>/extension.<browser>.json (via gate.results).

    uv run python -m extension.report --version 1.0.12
    uv run python -m extension.report --version 1.0.12 --report extension/test-results/report-1.0.12.json

Each Playwright test hands its gate checks over as `gate-check` annotations (JSON). A test that
crashed or timed out without recording anything becomes an `error` check (the gate broke, not the
release). The Playwright project name is the browser (chrome, firefox) and the result platform.

Also adds `extension.newtab.vs-previous.<browser>`: this release's new tab timings next to the
previous release's, read from results/<previous>/extension.<browser>.json if it exists.

Sensitive checks go to $BOLTEX_PRIVATE/results/ only; this script prints just their count.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from gate import config, release
from gate.results import Check, Suite

FIELDS = ("id", "title", "status", "asset", "expected", "actual", "metrics", "evidence", "notes", "sensitive")
COMPARE = ("newtab_fcp_ms_median", "newtab_text_opaque_ms_median", "newtab_first_paint_ms_median", "newtab_load_wall_ms_median")


def _walk(suite: dict):
    for spec in suite.get("specs", []):
        for t in spec.get("tests", []):
            yield spec, t
    for s in suite.get("suites", []):
        yield from _walk(s)


def checks_from_report(report: dict) -> dict[str, list[Check]]:
    by_browser: dict[str, list[Check]] = {}
    for top in report.get("suites", []):
        for spec, t in _walk(top):
            browser = t.get("projectName") or "unknown"
            results = t.get("results") or []
            last = results[-1] if results else {}
            duration = last.get("duration")
            anns = list(t.get("annotations") or [])
            for r in results:
                anns += r.get("annotations") or []
            seen: set[str] = set()
            got = []
            for a in anns:
                if a.get("type") != "gate-check":
                    continue
                d = json.loads(a["description"])
                if d["id"] in seen:
                    continue
                seen.add(d["id"])
                kw = {k: d[k] for k in FIELDS if k in d and d[k] is not None}
                kw.setdefault("metrics", {})
                kw.setdefault("evidence", [])
                got.append(Check(duration_ms=int(duration) if duration is not None else None, **kw))
            status = last.get("status")
            if status == "skipped" and not got:
                continue  # opt-in step that was not requested (e.g. MASKING unset)
            if status not in (None, "passed", "skipped") or not got:
                errs = "; ".join((e.get("message") or "")[:300] for e in last.get("errors") or [])
                slug = re.sub(r"[^a-z0-9]+", "-", spec.get("title", "test").lower()).strip("-")[:60]
                got.append(
                    Check(
                        id=f"extension.gate.{slug}.{browser}",
                        title=f"Suite step '{spec.get('title')}' did not complete",
                        status="error",
                        notes=(f"Playwright status {status}. " + re.sub(r"\x1b\[[0-9;]*m", "", errs))[:800],
                        duration_ms=int(duration) if duration is not None else None,
                    )
                )
            by_browser.setdefault(browser, []).extend(got)
    return by_browser


def vs_previous(version: str, browser: str, checks: list[Check]) -> Check | None:
    cur = next((c for c in checks if c.id == f"extension.newtab.{browser}"), None)
    if cur is None or cur.status in ("skip", "error"):
        return None
    prev = (release.load(version) or {}).get("previous")
    if not prev:
        return None
    p = config.RESULTS_DIR / prev / f"extension.{browser}.json"
    if not p.exists():
        return Check(
            id=f"extension.newtab.vs-previous.{browser}",
            title=f"New tab timing compared with {prev}",
            status="skip",
            notes=f"results/{prev}/extension.{browser}.json not found; run the suite for {prev} first.",
        )
    old = next((c for c in json.loads(p.read_text())["checks"] if c["id"] == f"extension.newtab.{browser}"), None)
    if old is None:
        return None
    om, cm = old.get("metrics") or {}, cur.metrics
    rows, slower, metrics = {}, [], {}
    for k in COMPARE:
        a, b = om.get(k), cm.get(k)
        rows[k] = {prev: a, version: b}
        metrics[f"{k}_prev"] = a
        metrics[k] = b
        if a is not None and b is not None and a > 0 and b > a * 1.2 and b - a > 100:
            slower.append(f"{k} {a} -> {b}")
    gained = [k for k in COMPARE if om.get(k) is None and cm.get(k) is not None]
    lost = [k for k in COMPARE if om.get(k) is not None and cm.get(k) is None]
    status = "warn" if slower or lost else "pass"
    parts = []
    if slower:
        parts.append("slower than the previous release: " + ", ".join(slower))
    if lost:
        parts.append("measured before but missing now: " + ", ".join(lost))
    if gained:
        parts.append("missing in the previous release, present now: " + ", ".join(gained))
    if not parts:
        parts.append("no comparable metric is more than 20% and 100 ms slower")
    return Check(
        id=f"extension.newtab.vs-previous.{browser}",
        title=f"New tab timing compared with {prev} (same suite, same machine type)",
        status=status,
        expected="not slower than the previous release",
        actual={
            "pairing": "unpaired",
            "metrics": rows,
            "on_screen": {prev: (old.get("actual") or {}).get("visible_text_first_run"),
                          version: (cur.actual or {}).get("visible_text_first_run")},
            "previous_runner": (json.loads(p.read_text()).get("runner") or {}).get("runner_name"),
        },
        metrics=metrics,
        evidence=[f"results/{prev}/extension.{browser}.json", f"results/{version}/extension.{browser}.json"],
        notes="[unpaired] " + "; ".join(parts) + ". Compare with what each new tab shows (on_screen): the pages differ, "
        "so a later first visible text can mean different content, not a slower page. Only meaningful when both runs came "
        "from the same kind of machine.",
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", required=True)
    ap.add_argument("--report", action="append",
                    help="Playwright JSON report (default extension/test-results/report-<v>.json). Repeatable: "
                         "later reports replace checks with the same id from earlier ones (re-running one spec).")
    ap.add_argument("--platform", action="append", default=[], metavar="PROJECT=PLATFORM",
                    help="write a Playwright project's checks under another platform name, "
                         "e.g. chrome=chrome-policy-block for the managed-policy block-mode run")
    args = ap.parse_args(argv)
    rename = dict(x.split("=", 1) for x in args.platform)
    v = args.version.lstrip("v")
    reports = [Path(r) for r in args.report] if args.report else [config.REPO_ROOT / "extension" / "test-results" / f"report-{v}.json"]
    by_browser: dict[str, list[Check]] = {}
    for rp in reports:
        if not rp.exists():
            print(f"no report at {rp}", file=sys.stderr)
            return 2
        for browser, checks in checks_from_report(json.loads(rp.read_text())).items():
            browser = rename.get(browser, browser)
            merged = {c.id: c for c in by_browser.get(browser, [])}
            merged.update({c.id: c for c in checks})
            by_browser[browser] = list(merged.values())
    for browser, checks in sorted(by_browser.items()):
        cmp = vs_previous(v, browser, checks) if browser in ("chrome", "firefox") else None
        if cmp:
            checks.append(cmp)
        with Suite("extension", v, platform=browser) as s:
            for c in checks:
                s.add(c)
        public = [c for c in checks if not c.sensitive]  # the log matches the public file
        summary = {k: sum(1 for c in public if c.status == k) for k in ("pass", "fail", "warn", "skip", "manual", "error")}
        print(f"{s.path.relative_to(config.REPO_ROOT)}: {summary}")
    # No count: in a public log, how many checks went private would hint at results.
    print("Private details, if any, are in private/ (never printed or uploaded unsealed).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
