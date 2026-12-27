"""Evaluate every release-note claim of one release and write results/<v>/claims.json.

  uv run python -m claims.evaluate --version 1.0.12
  uv run python -m claims.evaluate --version 1.0.12 --no-static     # skip artifact downloads
  uv run python -m claims.evaluate --all --summary-md               # every release + a markdown table

Inputs: claims/registry.yaml, claims/auto/<v>.json (re-extracted on the fly), every other
results/<v>/*.json, the previous release's results for comparative oracles, the person-
recorded outcomes in results/<v>/exploratory.json, and the static checks in
claims/static_checks.py.

Claim status -> result status:
  verified -> pass, failed -> fail, partly -> warn, untested-yet -> skip ("check not run yet"),
  manual -> manual, not-testable -> skip ("not testable black-box: <reason>").
"""

from __future__ import annotations

import argparse
import collections
import fnmatch
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from gate import config, release
from gate.results import Check, Suite

from . import extract, registry, static_checks

CLAIM_TO_RESULT = {
    "verified": "pass",
    "failed": "fail",
    "partly": "warn",
    "untested-yet": "skip",
    "manual": "manual",
    "not-testable": "skip",
}
CLAIM_STATUSES = tuple(CLAIM_TO_RESULT)
SUITE = "claims"


# ---------------------------------------------------------------- results loading


def load_results(version: str, results_root: Path | None = None, private_root: Path | None = None) -> list[dict]:
    """All result documents of one release except our own. A private copy (real details of
    sensitive checks) replaces the public one when it exists."""
    base = (results_root or config.RESULTS_DIR) / version
    priv = (private_root or (config.PRIVATE_DIR / "results")) / version
    docs = {}
    for root in (base, priv):
        if not root.exists():
            continue
        for p in sorted(root.glob("*.json")):
            if p.name == f"{SUITE}.json":
                continue
            try:
                d = json.loads(p.read_text())
            except json.JSONDecodeError:
                continue
            d["_path"] = str(p)
            docs[p.name] = d  # private (second loop) wins
    return list(docs.values())


def runner_type(doc: dict) -> str:
    r = doc.get("runner", {}) or {}
    rel = ".".join(str(r.get("os_release", "")).split(".")[:2])
    parts = [r.get("os", "?"), r.get("arch", "?"), "ci" if r.get("ci") else "local", rel]
    if r.get("image"):
        parts.append(str(r["image"]))
    return "/".join(parts)


def find_checks(docs: list[dict], pattern: str) -> list[tuple[dict, dict]]:
    out = []
    for d in docs:
        for c in d.get("checks", []):
            if fnmatch.fnmatchcase(c["id"], pattern):
                out.append((d, c))
    return out


# ---------------------------------------------------------------- items


@dataclass
class ItemResult:
    label: str
    status: str  # pass | fail | warn | notrun | manual | error
    summary: str
    evidence: list[str] = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    sensitive: bool = False


def _rel(path: str) -> str:
    try:
        return str(Path(path).resolve().relative_to(config.REPO_ROOT))
    except ValueError:
        return Path(path).name


def eval_result_item(item: dict, docs: list[dict]) -> ItemResult:
    pat = item["check"]
    label = item.get("label") or pat
    hits = find_checks(docs, pat)
    sensitive = any(c.get("sensitive") for _d, c in hits)
    if not hits:
        return ItemResult(label, "notrun", f"{pat}: check not run yet")
    ev = []
    for d, c in hits:
        line = f"{c['id']} [{d.get('platform', 'any')}] {c['status']}"
        if c.get("notes"):
            line += f": {c['notes'][:160]}"
        ev.append(line + f" ({_rel(d['_path'])})")
    sts = [c["status"] for _d, c in hits]
    plats_req = item.get("platforms") or []
    have = {d.get("platform") for d, c in hits if c["status"] not in ("skip", "error")}
    missing = [p for p in plats_req if p not in have]
    if "fail" in sts:
        st, s = "fail", f"{pat}: {sts.count('fail')} of {len(sts)} failed"
    elif "warn" in sts:
        st, s = "warn", f"{pat}: {sts.count('warn')} warning(s)"
    elif "pass" in sts and missing:
        st, s = "warn", f"{pat}: passed where run; not run yet on {', '.join(missing)}"
    elif "pass" in sts:
        st, s = "pass", f"{pat}: {sts.count('pass')} passed"
    elif "manual" in sts:
        st, s = "manual", f"{pat}: waiting for a person"
    elif "error" in sts:
        st, s = "notrun", f"{pat}: gate error, no verdict"
    else:
        st, s = "notrun", f"{pat}: skipped (not applicable or not run)"
    return ItemResult(label, st, s, ev, {}, sensitive)


def eval_compare_item(item: dict, version: str, docs: list[dict], prev: str | None,
                      prev_docs: list[dict]) -> ItemResult:
    pat = item["check"]
    cmp = item["compare"]
    metric, direction, floor = cmp["metric"], cmp.get("direction", "lower"), float(cmp.get("min_change_pct", 0))
    label = item.get("label") or f"{pat}:{metric}"
    if not prev:
        return ItemResult(label, "notrun", f"{pat}: no previous release to compare with")
    cur_hits = find_checks(docs, pat)
    if not cur_hits:
        return ItemResult(label, "notrun", f"{pat}: check not run yet")
    plats = item.get("platforms") or sorted({d.get("platform") for d, _c in cur_hits})
    per, ev, metrics = [], [], {}
    sensitive = any(c.get("sensitive") for _d, c in cur_hits)
    for p in plats:
        cur = next(((d, c) for d, c in cur_hits if d.get("platform") == p), None)
        base = next(((d, c) for d, c in find_checks(prev_docs, pat) if d.get("platform") == p), None)
        if cur is None:
            per.append("notrun")
            ev.append(f"{p}: {pat} not run yet on {version}")
            continue
        cd, cc = cur
        if cc["status"] in ("fail", "error") and metric not in (cc.get("metrics") or {}):
            per.append("fail" if cc["status"] == "fail" else "notrun")
            ev.append(f"{p}: {pat} {cc['status']} on {version} with no {metric}")
            continue
        if base is None:
            per.append("notrun")
            ev.append(f"{p}: baseline {prev} not measured")
            continue
        bd, bc = base
        cv, bv = (cc.get("metrics") or {}).get(metric), (bc.get("metrics") or {}).get(metric)
        if cv is None or bv is None:
            per.append("notrun")
            ev.append(f"{p}: {metric} missing ({version}={cv}, {prev}={bv})")
            continue
        rt_c, rt_b = runner_type(cd), runner_type(bd)
        if rt_c != rt_b:
            per.append("notrun")
            ev.append(f"{p}: refusing to compare {metric}: runner types differ ({version} on {rt_c}, {prev} on {rt_b})")
            continue
        if not bv:
            per.append("notrun")
            ev.append(f"{p}: baseline {metric} is 0, relative change undefined")
            continue
        change = 100.0 * (cv - bv) / bv
        metrics[f"{metric}.{p}"] = cv
        metrics[f"{metric}.{p}.previous"] = bv
        metrics[f"{metric}.{p}.change_pct"] = round(change, 2)
        better = -change if direction == "lower" else change
        st = "pass" if better >= floor else ("warn" if better > 0 else "fail")
        per.append(st)
        ev.append(f"{p}: {metric} {version}={cv} vs {prev}={bv} ({change:+.2f}%, need {'-' if direction == 'lower' else '+'}"
                  f"{floor:g}% or better) on runner type {rt_c}: {st}")
    if "fail" in per:
        st = "fail"
    elif "warn" in per or ("pass" in per and "notrun" in per):
        st = "warn"
    elif per and all(x == "pass" for x in per):
        st = "pass"
    else:
        st = "notrun"
    summary = f"{pat} {metric} vs {prev}: " + ", ".join(f"{p}={s}" for p, s in zip(plats, per))
    return ItemResult(label, st, summary, ev, metrics, sensitive)


def eval_static_item(item: dict, version: str, run_static: bool, cache: dict) -> ItemResult:
    name = item["check"].removeprefix("static.")
    label = item.get("label") or item["check"]
    if not run_static:
        return ItemResult(label, "notrun", f"{item['check']}: static checks disabled for this run")
    key = (name, version, json.dumps(item.get("params") or {}, sort_keys=True))
    if key not in cache:
        cache[key] = static_checks.run(name, version, item.get("params"))
    r = cache[key]
    st = {"pass": "pass", "fail": "fail", "warn": "warn", "skip": "notrun", "error": "notrun"}[r.status]
    summary = f"{item['check']}: {r.status}: {r.summary}"
    return ItemResult(label, st, summary, [f"{item['check']}: {e}" for e in r.evidence],
                      {f"{name}.{k}": v for k, v in r.metrics.items()}, r.sensitive)


# ---------------------------------------------------------------- claims


@dataclass
class ClaimResult:
    slug: str
    status: str
    check: Check


def _title(c: dict | None, e: dict) -> str:
    if c and c.get("lead_in"):
        return c["lead_in"]
    text = (c or {}).get("text") or e.get("quote", "")
    return text if len(text) <= 90 else text[:87].rsplit(" ", 1)[0] + "..."


def combine(items: list[ItemResult], entry: dict, manual_record: dict | None) -> tuple[str, str]:
    """Item statuses + registry entry -> (claim status, one-line reason)."""
    sts = [i.status for i in items]
    covers_partial = entry.get("covers", "full") == "partial"
    has_manual = bool(entry.get("manual"))
    nt = entry.get("not_testable")
    rec = manual_record["status"] if manual_record else None

    if "fail" in sts or rec == "fail":
        return "failed", "a check failed"
    if items and all(s == "pass" for s in sts):
        if rec == "pass" and not nt:
            return "verified", "automated checks and the manual check passed"
        if covers_partial:
            rest = "manual part pending" if has_manual and rec is None else "rest not testable black-box"
            return "partly", f"all automated checks passed; {rest}"
        if has_manual and rec is None:
            return "partly", "automated checks passed; manual check pending"
        return "verified", "all automated checks passed"
    if "pass" in sts or "warn" in sts or rec in ("pass", "warn"):
        if not items and rec == "pass" and not (covers_partial and nt):
            return "verified", "manual check passed"
        return "partly", "some checks passed or warned; others not run yet or not conclusive"
    if any(s in ("notrun", "manual") for s in sts):
        return "untested-yet", "check not run yet"
    if has_manual:
        return "manual", "needs a person"
    if nt:
        return "not-testable", nt
    return "untested-yet", "no oracle defined"


def evaluate_claim(entry: dict, claim: dict | None, version: str, docs, prev, prev_docs, run_static, cache,
                   child_results: list[ClaimResult]) -> ClaimResult:
    slug = entry["slug"]
    items: list[ItemResult] = []
    for it in entry.get("testable_by") or []:
        if it["check"].startswith("static."):
            items.append(eval_static_item(it, version, run_static, cache))
        elif it.get("compare"):
            items.append(eval_compare_item(it, version, docs, prev, prev_docs))
        else:
            items.append(eval_result_item(it, docs))
    rec_hits = find_checks(docs, f"exploratory.claims.{slug}")
    manual_record = rec_hits[0][1] if rec_hits else None
    # rolled-up children count as items
    child_map = {"verified": "pass", "failed": "fail", "partly": "warn", "untested-yet": "notrun",
                 "manual": "manual"}
    for ch in child_results:
        if ch.status in child_map:
            items.append(ItemResult(f"sub-claim {ch.slug}", child_map[ch.status], f"sub-claim {ch.slug}: {ch.status}",
                                    [], {}, ch.check.sensitive))
    if entry.get("rollup") and child_results and all(ch.status == "not-testable" for ch in child_results) \
            and not entry.get("testable_by"):
        status, reason = "not-testable", "every sub-claim is not testable black-box"
    elif entry.get("rollup") and items and all(i.status == "manual" for i in items):
        status, reason = "manual", "every sub-claim needs a person"
    else:
        status, reason = combine(items, entry, manual_record)

    if status == "untested-yet":
        pending = [i.label for i in items if i.status in ("notrun", "manual")]
        notes = "check not run yet: " + ", ".join(pending) if pending else "check not run yet"
        if entry.get("manual"):
            notes += "; manual steps in claims/registry.yaml"
    elif status == "not-testable":
        notes = f"not testable black-box: {entry.get('not_testable') or reason}"
    elif status == "manual":
        m = entry.get("manual") or {}
        notes = f"manual: {m.get('pass', 'see steps')} (steps: claims/registry.yaml, slug {slug})"
    elif status == "failed":
        failed = [i.summary for i in items if i.status == "fail"]
        notes = "failed: " + "; ".join(failed) if failed else "failed: manual check recorded fail"
    else:
        notes = reason
        if status == "partly":
            open_items = [i.label for i in items if i.status in ("notrun", "manual", "warn")]
            if open_items:
                notes += f" (open: {', '.join(open_items)})"
        if status == "partly" and entry.get("not_testable"):
            notes += f"; not testable black-box: {entry['not_testable']}"
    evidence = [f"quote: {entry.get('quote')}", f"notes: releases/{version}/NOTES.md line {claim['line'] if claim else '?'}"]
    for i in items:
        evidence.append(f"[{i.status}] {i.summary}")
        evidence.extend(f"    {e}" for e in i.evidence)
    if manual_record:
        evidence.append(f"[manual record] {manual_record['status']}: {manual_record.get('notes') or ''}".strip())
    metrics = {"items": len(items), **{f"items_{s}": sum(1 for i in items if i.status == s)
                                         for s in ("pass", "fail", "warn", "notrun", "manual")}}
    for i in items:
        metrics.update({k: v for k, v in i.metrics.items() if isinstance(v, (int, float)) or v is None})
    chk = Check(
        id=f"claims.{version}.{slug}",
        title=_title(claim, entry),
        status=CLAIM_TO_RESULT[status],
        expected=entry.get("oracle"),
        actual={"claim_status": status, "category": entry.get("category"),
                "items": {i.label: i.status for i in items}},
        metrics=metrics,
        evidence=evidence,
        notes=notes[:1000],
        sensitive=any(i.sensitive for i in items) or bool(manual_record and manual_record.get("sensitive")),
    )
    return ClaimResult(slug, status, chk)


def evaluate(version: str, run_static: bool = True, results_root: Path | None = None,
             write: bool = True, reg: dict | None = None) -> dict:
    v = version.lstrip("v")
    auto = extract.with_curation(extract.extract(v), reg)
    entries = (reg if reg is not None else registry.load()).get(v, {})
    claims_by_slug = {c["slug"]: c for c in auto["claims"] if c["is_claim"]}
    doc = release.load(v)
    prev = doc.get("previous")
    docs = load_results(v, results_root)
    prev_docs = load_results(prev, results_root) if prev else []
    cache: dict = {}
    results: dict[str, ClaimResult] = {}
    order = [c["slug"] for c in auto["claims"] if c["is_claim"]]
    # children before parents so roll-ups can use them
    for slug in sorted(order, key=lambda s: 0 if claims_by_slug[s]["parent"] else 1):
        c = claims_by_slug[slug]
        e = entries.get(slug)
        if e is None:
            results[slug] = ClaimResult(slug, "untested-yet", Check(
                id=f"claims.{v}.{slug}", title=_title(c, {}), status="skip",
                expected=None, actual={"claim_status": "needs-curation"},
                evidence=[f"quote: {c['quote'][:300]}", f"notes: releases/{v}/NOTES.md line {c['line']}"],
                notes="needs curation: auto-extracted from NOTES.md, no oracle in claims/registry.yaml yet",
            ))
            continue
        kids = [results[k] for k in c.get("children", []) if k in results]
        results[slug] = evaluate_claim(e, c, v, docs, prev, prev_docs, run_static, cache, kids)

    counts = collections.Counter(r.status for r in results.values())
    by_cat: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    auto_n = manual_n = nt_n = 0
    for slug, r in results.items():
        e = entries.get(slug)
        if not e:
            continue
        by_cat[e.get("category", "other")][r.status] += 1
        if e.get("testable_by"):
            auto_n += 1
        elif e.get("manual") or (e.get("rollup") and r.status == "manual"):
            manual_n += 1
        else:
            nt_n += 1
    needs = auto["needs_curation"]
    meta_metrics = {"claims": len(results), "curated": auto["counts"]["curated"],
                    "with_automated_check": auto_n, "manual_only": manual_n, "not_testable_only": nt_n,
                    **{f"status_{k.replace('-', '_')}": counts.get(k, 0) for k in CLAIM_STATUSES}}
    meta = Check(
        id=f"claims.{v}.meta.coverage",
        title="Release-note claim coverage",
        status="warn" if needs or auto["registry_slugs_not_in_notes"] else "pass",
        expected="every claim in NOTES.md has a curated registry entry",
        actual={"needs_curation": needs, "uncurated": auto["uncurated_slugs"],
                "registry_slugs_not_in_notes": auto["registry_slugs_not_in_notes"],
                "by_category": {k: dict(v2) for k, v2 in sorted(by_cat.items())}},
        metrics=meta_metrics,
        evidence=[f"claims/auto/{v}.json", "claims/registry.yaml"],
        notes=("needs curation: " + ", ".join(auto["uncurated_slugs"][:20])) if needs else
              f"{len(results)} claims curated: {auto_n} with an automated check, {manual_n} manual only, "
              f"{nt_n} not testable black-box",
    )
    out = {"version": v, "previous": prev, "counts": dict(counts), "meta": meta,
           "claims": {s: r for s, r in results.items()}, "needs_curation": needs, "path": None}
    if write:
        s = Suite(SUITE, v, root=results_root)
        for slug in order:
            s.add(results[slug].check)
        s.add(meta)
        out["path"] = s.write()
    return out


def summary_markdown(outs: list[dict]) -> str:
    lines = ["| release | claims | verified | partly | failed | untested-yet | manual | not testable | with automated check | manual only | not testable only |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for o in outs:
        c, m = o["counts"], o["meta"].metrics
        lines.append(f"| {o['version']} | {m['claims']} | {c.get('verified', 0)} | {c.get('partly', 0)} | "
                     f"{c.get('failed', 0)} | {c.get('untested-yet', 0)} | {c.get('manual', 0)} | "
                     f"{c.get('not-testable', 0)} | {m['with_automated_check']} | {m['manual_only']} | "
                     f"{m['not_testable_only']} |")
    return "\n".join(lines)


def manual_markdown(version: str, reg: dict | None = None) -> str:
    """The manual checks a person should run for one release, as a markdown list."""
    entries = (reg if reg is not None else registry.load()).get(version, {})
    order = [c["slug"] for c in extract.extract(version)["claims"] if c["is_claim"]]
    out = []
    n = 0
    for slug in order:
        e = entries.get(slug)
        if not e or not e.get("manual"):
            continue
        n += 1
        kind = "only a person can check this" if not e.get("testable_by") else "the part automation cannot reach"
        out.append(f"{n}. **{slug}** ({e['category']}; {kind})")
        for s in e["manual"]["steps"]:
            out.append(f"   - {s}")
        out.append(f"   - Pass: {e['manual']['pass']}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="claims.evaluate")
    p.add_argument("--manual-md", metavar="VERSION", help="print the manual checklist for a release and exit")
    p.add_argument("--version")
    p.add_argument("--all", action="store_true", help="every recorded release that has a registry entry, plus the latest")
    p.add_argument("--no-static", action="store_true", help="do not run static artifact checks (no downloads)")
    p.add_argument("--summary-md", action="store_true", help="print a markdown coverage table")
    a = p.parse_args(argv)
    if a.manual_md:
        print(manual_markdown(a.manual_md.lstrip("v")))
        return 0
    if a.all:
        reg = registry.load()
        vs = [v for v in release.known_versions() if v in reg]
        latest = release.latest()
        if latest and latest not in vs:
            vs.append(latest)
    elif a.version:
        vs = [a.version.lstrip("v")]
    else:
        p.print_help()
        return 2
    outs = []
    for v in vs:
        extract.write_auto(v)
        o = evaluate(v, run_static=not a.no_static)
        outs.append(o)
        c = o["counts"]
        print(f"{v}: " + ", ".join(f"{k}={c.get(k, 0)}" for k in CLAIM_STATUSES)
              + (" (needs curation)" if o["needs_curation"] else "") + f" -> {_rel(str(o['path']))}")
    if a.summary_md:
        print()
        print(summary_markdown(outs))
    return 0


if __name__ == "__main__":
    sys.exit(main())
