import json
import re
import shutil
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import pytest

from dashboard import build as B
from dashboard import charts, model
from gate import config
from gate.results import validate

HERE = Path(__file__).resolve().parent
FIX = HERE / "fixtures" / "results"
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)


def _build(tmp_path, results=FIX, fixtures=True, **kw):
    out = tmp_path / "site"
    rep = B.build(
        releases_dir=config.RELEASES_DIR, results_dir=results, out=out, fixtures=fixtures,
        now=NOW, commit="abc1234def5678", **kw,
    )
    return out, rep


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out, rep = _build(tmp_path_factory.mktemp("fx"))
    return out, rep


# ------------------------------------------------------------- fixtures


def test_fixtures_valid_and_marked():
    files = sorted(FIX.glob("*/*.json"))
    assert len(files) >= 15
    statuses = set()
    sensitive = 0
    for p in files:
        d = json.loads(p.read_text())
        validate(d)
        assert model.is_fixture(d)
        assert d["version"] == p.parent.name
        for c in d["checks"]:
            statuses.add(c["status"])
            sensitive += bool(c.get("sensitive"))
    assert statuses == {"pass", "fail", "warn", "skip", "manual", "error"}
    assert sensitive >= 1
    assert {p.parent.name for p in files} == {"1.0.10", "1.0.11", "1.0.12"}


# ------------------------------------------------------------- safety


def test_real_build_refuses_tests_dir(tmp_path):
    with pytest.raises(model.UnsafeSource):
        _build(tmp_path, fixtures=False)


def test_real_build_refuses_fixture_docs_anywhere(tmp_path):
    copy = tmp_path / "results"
    shutil.copytree(FIX, copy)
    with pytest.raises(model.UnsafeSource, match="fixture"):
        _build(tmp_path, results=copy, fixtures=False)


def test_real_build_refuses_symlink_into_tests(tmp_path):
    res = tmp_path / "results" / "1.0.12"
    res.mkdir(parents=True)
    (res / "integrity.json").symlink_to(FIX / "1.0.12" / "integrity.json")
    with pytest.raises(model.UnsafeSource):
        _build(tmp_path, results=tmp_path / "results", fixtures=False)


def test_refuses_private_dir(tmp_path):
    with pytest.raises(model.UnsafeSource):
        model.check_source(config.REPO_ROOT / "private" / "results", allow_fixtures=True)


def test_fixture_build_may_not_write_dist(tmp_path):
    with pytest.raises(model.UnsafeSource):
        B.build(releases_dir=config.RELEASES_DIR, results_dir=FIX, out=B.DEFAULT_OUT, fixtures=True)


def _real_doc(v="1.0.12", checks=None):
    d = json.loads((FIX / v / "integrity.json").read_text())
    d.pop("fixture")
    d["gate_commit"] = "0" * 40
    d["runner"]["runner_name"] = "GitHub Actions 7"
    if checks is not None:
        d["checks"] = checks
        d["summary"] = {s: sum(c["status"] == s for c in checks) for s in d["summary"]}
    return d


def test_unredacted_sensitive_check_stops_build(tmp_path):
    leak = {"id": "integrity.installer.tamper.install-sh", "title": "Tampered installer accepted", "status": "fail",
            "sensitive": True, "notes": "details", "evidence": ["x"], "metrics": {}}
    d = _real_doc(checks=[leak])
    p = tmp_path / "results" / "1.0.12" / "integrity.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(d))
    with pytest.raises(model.UnsafeSource, match="sensitive"):
        _build(tmp_path, results=tmp_path / "results", fixtures=False)


def test_real_build_with_no_results(tmp_path):
    out, rep = _build(tmp_path, results=tmp_path / "nothing", fixtures=False)
    html = (out / "index.html").read_text()
    assert rep["result_files"] == 0
    assert "Fixture preview" not in html
    assert html.count("not run on any OS") == 13
    assert "Not run yet: no results for any release" in html
    # release metadata charts are real today
    assert "ch-assets" in html and "1.42" in html
    for v in model.load_releases(config.RELEASES_DIR):
        page = (out / "release" / f"{v['version']}.html").read_text()
        assert "No suite has run against this release yet" in page


# ------------------------------------------------------------- content


def test_index_populated(site):
    out, rep = site
    html = (out / "index.html").read_text()
    assert rep["result_files"] == len(list(FIX.glob("*/*.json")))
    assert "Fixture preview" in html and 'name="robots" content="noindex"' in html
    assert "Independent project, not affiliated with Sparcle. Built with Claude Code." in html
    assert "abc1234def56" in html and "2026-12-27 12:00 UTC" in html
    assert "docs/METHOD.md" in html
    # newest first
    assert html.index(">1.0.12<") < html.index(">1.0.11<") < html.index(">1.0.0<")
    # 1.0.10 had no Windows matrix run, older releases have nothing
    assert "not run on any OS" in html
    assert "3,640" in html and "6,480" in html  # cold start values
    assert "recall 91.7%" in html and "FPR 0.80%" in html
    assert "verified" in html and "untestable" in html


def test_sensitive_never_rendered(site):
    out, _ = site
    for p in out.rglob("*.html"):
        t = p.read_text()
        assert "installer.tamper" not in t
        assert "masking.leak" not in t
    page = (out / "release" / "1.0.12.html").read_text()
    assert page.count("<td colspan=\"4\" class=\"withheld\">Withheld pending coordinated disclosure</td>") == 2


def test_release_page_has_everything(site):
    out, _ = site
    page = (out / "release" / "1.0.12.html").read_text()
    for sid in ("suite-integrity", "suite-matrix", "suite-masking", "suite-extension", "suite-claims", 'id="assets"'):
        assert sid in page
    assert "matrix.cold-start" in page and "&lt;= 6000 ms" in page
    assert 'href="https://github.com/rishi-sangare/boltex-release-gate/blob/main/evidence/1.0.12/integrity/minisig.txt"' in page
    assert "cold_start_ms" in page
    assert "st-error" in (out / "release" / "1.0.11.html").read_text()


def test_repo_url_configurable(tmp_path):
    out, _ = _build(tmp_path, repo_url="https://example.test/blob/abc")
    page = (out / "release" / "1.0.12.html").read_text()
    assert 'href="https://example.test/blob/abc/docs/METHOD.md"' in page


def test_embedded_json_parses_and_is_safe(site):
    out, _ = site
    for name in ("index.html", "release/1.0.12.html"):
        t = (out / name).read_text()
        m = re.search(r'<script type="application/json" id="gate-data">(.*?)</script>', t, re.S)
        data = json.loads(m.group(1))
        assert data["fixture"] is True
        assert "</" not in m.group(1)
    rel = json.loads(re.search(r'id="gate-data">(.*?)</script>', (out / "release/1.0.12.html").read_text(), re.S).group(1))
    withheld = [c for f in rel["files"] for c in f["checks"] if c.get("withheld")]
    assert withheld and all(c == {"withheld": True} for c in withheld)


def test_svgs_are_well_formed(site):
    out, _ = site
    html = (out / "index.html").read_text()
    svgs = re.findall(r"<svg class=\"chart\".*?</svg>", html, re.S)
    assert len(svgs) == 7
    for s in svgs:
        root = ET.fromstring(s)
        assert root.find("{http://www.w3.org/2000/svg}title").text
        assert root.find("{http://www.w3.org/2000/svg}desc").text


# ------------------------------------------------------------- units


def test_escaping_and_link_safety(tmp_path):
    bad = {"id": "integrity.keys.pinned", "title": "<script>alert(1)</script>", "status": "pass",
           "evidence": ["javascript:alert(1)", "results/1.0.12/x.json", "https://ok.example/a?b=1&c=2", "plain words"],
           "notes": "<img src=x onerror=alert(1)>", "expected": {"k": "</script>"}, "metrics": {}}
    p = tmp_path / "results" / "1.0.12" / "integrity.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps(_real_doc(checks=[bad])))
    out, _ = _build(tmp_path, results=tmp_path / "results", fixtures=False)
    page = (out / "release" / "1.0.12.html").read_text()
    assert "<script>alert" not in page and "<img src=x" not in page
    assert 'href="javascript:' not in page
    assert 'href="https://ok.example/a?b=1&amp;c=2"' in page
    assert "/blob/main/results/1.0.12/x.json" in page


def test_worst_and_counts():
    assert model.worst(["pass", "skip"]) == "pass"
    assert model.worst(["skip"]) == "skip"
    assert model.worst(["pass", "manual", "warn"]) == "warn"
    assert model.worst(["error", "fail"]) == "fail"
    assert model.worst([]) is None


def test_line_chart_gaps_and_empty():
    labels = ["1.0.0", "1.0.1", "1.0.2", "1.0.3"]
    svg = charts.line_chart("t", "T", "ms", labels, [("Linux", "s1", [1.0, None, 3.0, 4.0])])
    assert svg.count("<polyline") == 1  # 1.0.0 is isolated: dot only, no line through the gap
    assert svg.count("<circle") == 3
    empty = charts.line_chart("e", "E", "ms", labels, [("Linux", "s1", [None] * 4)])
    assert "Not run yet" in empty and "<circle" not in empty


def test_nice_ticks():
    assert charts.nice_ticks(6480) == [0, 2000, 4000, 6000, 8000]
    assert charts.nice_ticks(1.3)[-1] >= 1.3
    assert charts.nice_ticks(0) == [0.0, 1.0]


def test_fixture_generator_is_reproducible(tmp_path, monkeypatch):
    import importlib.util

    spec = importlib.util.spec_from_file_location("mkfx", HERE / "make_fixtures.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "OUT", tmp_path / "fx")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    mod.main()
    for p in FIX.glob("*/*.json"):
        assert (tmp_path / "fx" / p.parent.name / p.name).read_text() == p.read_text()
