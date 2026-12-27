import json

import pytest

from claims import evaluate, registry
from gate import config
from gate.results import Check, Suite


@pytest.fixture
def roots(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PRIVATE_DIR", tmp_path / "private")
    return tmp_path / "results"


def _runner(doc_path, **kw):
    d = json.loads(doc_path.read_text())
    d["runner"].update(kw)
    doc_path.write_text(json.dumps(d))


def _matrix(root, v, platform, rss, runner_os="linux", status="pass", sensitive=False):
    s = Suite("matrix", v, platform=platform, root=root)
    s.add(Check(id="matrix.idle.ram", title="idle RAM", status=status, metrics={"idle_rss_mb_mean": rss},
                sensitive=sensitive))
    p = s.write()
    _runner(p, os=runner_os, arch="x86_64", ci=True, os_release="6.8.0-1021-azure")
    return p


def _entry(slug, platforms=("linux-x86_64",), floor=5):
    return {"release": "1.0.10", "slug": slug, "quote": "x", "category": "performance", "oracle": "o",
            "covers": "full", "testable_by": [{"check": "matrix.idle.ram", "platforms": list(platforms),
                                               "compare": {"metric": "idle_rss_mb_mean", "direction": "lower",
                                                           "min_change_pct": floor}}]}


def _reg(entry):
    reg = registry.load()
    reg = {k: dict(v) for k, v in reg.items()}
    reg["1.0.10"][entry["slug"]] = entry
    return reg


SLUG = "lower-idle-memory-and-zero-background-leaks"


@pytest.mark.parametrize("cur,expect", [(80.0, "verified"), (98.0, "partly"), (104.0, "failed")])
def test_comparative_oracle(roots, cur, expect):
    _matrix(roots, "1.0.9", "linux-x86_64", 100.0)
    _matrix(roots, "1.0.10", "linux-x86_64", cur)
    out = evaluate.evaluate("1.0.10", run_static=False, results_root=roots, write=False, reg=_reg(_entry(SLUG)))
    r = out["claims"][SLUG]
    assert r.status == expect
    assert r.check.metrics["idle_rss_mb_mean.linux-x86_64.change_pct"] == pytest.approx((cur - 100), abs=0.01)
    assert any("runner type linux/x86_64/ci/6.8" in e for e in r.check.evidence)


def test_refuses_to_compare_across_runner_types(roots):
    _matrix(roots, "1.0.9", "linux-x86_64", 100.0, runner_os="linux")
    p = _matrix(roots, "1.0.10", "linux-x86_64", 50.0)
    _runner(p, ci=False)
    out = evaluate.evaluate("1.0.10", run_static=False, results_root=roots, write=False, reg=_reg(_entry(SLUG)))
    r = out["claims"][SLUG]
    assert r.status == "untested-yet"
    assert any("refusing to compare" in e for e in r.check.evidence)


def test_missing_baseline_is_untested(roots):
    _matrix(roots, "1.0.10", "linux-x86_64", 50.0)
    out = evaluate.evaluate("1.0.10", run_static=False, results_root=roots, write=False, reg=_reg(_entry(SLUG)))
    assert out["claims"][SLUG].status == "untested-yet"


def test_partial_platform_coverage_is_partly(roots):
    _matrix(roots, "1.0.9", "linux-x86_64", 100.0)
    _matrix(roots, "1.0.10", "linux-x86_64", 80.0)
    e = _entry(SLUG, platforms=("linux-x86_64", "windows-x86_64"))
    out = evaluate.evaluate("1.0.10", run_static=False, results_root=roots, write=False, reg=_reg(e))
    assert out["claims"][SLUG].status == "partly"


def test_statuses_and_notes_with_no_results(roots):
    out = evaluate.evaluate("1.0.12", run_static=False, results_root=roots, write=True)
    doc = json.loads(out["path"].read_text())
    by = {c["id"]: c for c in doc["checks"]}
    air = by["claims.1.0.12.hard-air-gap-switch-and-verifiable-local-egress-ledger"]
    assert air["status"] == "skip" and air["notes"].startswith("check not run yet")
    zen = by["claims.1.0.12.flicker-free-macos-zen-summon-and-lower-background-overhead"]
    assert zen["status"] == "skip"  # automated CPU part exists, not run yet
    kb = by["claims.1.0.12.conflict-free-zero-mouse-keyboard-reachability"]
    assert kb["status"] == "manual"
    meta = by["claims.1.0.12.meta.coverage"]
    assert meta["status"] == "pass" and meta["metrics"]["claims"] == 23
    assert sum(1 for c in doc["checks"] if c["id"] != meta["id"]) == 23


def test_not_testable_note(roots):
    out = evaluate.evaluate("1.0.11", run_static=False, results_root=roots, write=False)
    r = out["claims"]["isolated-background-ai-rate-limit-cooldowns"]
    assert r.status == "not-testable"
    assert r.check.status == "skip" and r.check.notes.startswith("not testable black-box: ")


def test_manual_record_and_sensitive_propagation(roots):
    s = Suite("exploratory", "1.0.12", root=roots)
    s.add(Check(id="exploratory.claims.conflict-free-zero-mouse-keyboard-reachability", title="t", status="pass",
                notes="all reached"))
    s.write()
    s = Suite("masking", "1.0.12", root=roots)
    s.add(Check(id="masking.airgap.dns", title="t", status="fail", sensitive=True))
    s.write()
    out = evaluate.evaluate("1.0.12", run_static=False, results_root=roots, write=True)
    assert out["claims"]["conflict-free-zero-mouse-keyboard-reachability"].status == "verified"
    air = out["claims"]["hard-air-gap-switch-and-verifiable-local-egress-ledger"]
    assert air.status == "failed" and air.check.sensitive
    pub = json.loads(out["path"].read_text())
    assert not any(x["id"].endswith("hard-air-gap-switch-and-verifiable-local-egress-ledger") for x in pub["checks"])
    assert not any(x.get("sensitive") for x in pub["checks"])
    assert (config.PRIVATE_DIR / "results" / "1.0.12" / "claims.json").exists()


def test_rollup_uses_children(roots):
    s = Suite("exploratory", "1.0.12", root=roots)
    for slug in ("local-brand-clone-detection-flags-lookalike", "vault-off-origin-password-reuse-warnings-catch",
                 "download-risk-badges-inspect-downloaded"):
        s.add(Check(id=f"exploratory.claims.{slug}", title="t", status="pass"))
    s.write()
    out = evaluate.evaluate("1.0.12", run_static=False, results_root=roots, write=False)
    assert out["claims"]["anti-phishing-and-password-reuse-defenses"].status == "verified"


def test_uncurated_release_needs_curation(roots):
    out = evaluate.evaluate("1.0.9", run_static=False, results_root=roots, write=False, reg={})
    assert out["needs_curation"]
    assert out["meta"].status == "warn"
    assert all(r.check.notes.startswith("needs curation") for r in out["claims"].values())
