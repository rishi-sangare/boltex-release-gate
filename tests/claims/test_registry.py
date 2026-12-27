import re

import pytest

from claims import extract, registry, static_checks

CATEGORIES = {"security", "privacy/egress", "performance", "UI/visual", "compatibility", "upgrade",
              "accessibility", "extension", "other"}
CURATED = ("1.0.10", "1.0.11", "1.0.12")
REG = registry.load()


@pytest.mark.parametrize("v", CURATED)
def test_every_claim_is_curated_and_nothing_extra(v):
    slugs = {c["slug"] for c in extract.extract(v)["claims"] if c["is_claim"]}
    assert set(REG[v]) == slugs


@pytest.mark.parametrize("v", CURATED)
def test_entries_are_well_formed(v):
    claims = {c["slug"]: c for c in extract.extract(v)["claims"]}
    for slug, e in REG[v].items():
        assert e["quote"] in claims[slug]["quote"], f"{slug}: quote is not exact"
        assert e["category"] in CATEGORIES, slug
        assert e.get("covers", "full") in ("full", "partial"), slug
        assert e.get("oracle"), slug
        has = bool(e.get("testable_by")) or bool(e.get("manual")) or bool(e.get("not_testable")) or e.get("rollup")
        assert has, f"{slug}: needs testable_by, manual, not_testable or rollup"
        if e.get("rollup"):
            assert claims[slug]["children"], f"{slug}: rollup without sub-bullets"
        if e.get("manual"):
            assert e["manual"].get("steps") and e["manual"].get("pass"), slug
        for it in e.get("testable_by") or []:
            assert re.fullmatch(r"[a-z0-9][a-z0-9_.*:@/+-]*", it["check"]), it
            if it["check"].startswith("static."):
                assert it["check"].removeprefix("static.") in static_checks.REGISTRY, it
            if it.get("compare"):
                assert it["compare"]["metric"] and it["compare"]["direction"] in ("lower", "higher")
        for pc in e.get("proposed_checks") or []:
            assert any(it["check"] == pc for it in e.get("testable_by") or []), (slug, pc)


def test_no_secret_looking_literals_in_registry():
    text = registry.REGISTRY_PATH.read_text()
    assert not re.search(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY)", text)
