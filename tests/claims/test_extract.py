from claims import extract


def _claims(v):
    return [c for c in extract.extract(v)["claims"] if c["is_claim"]]


def test_counts_on_real_notes():
    assert len(_claims("1.0.10")) == 24
    assert len(_claims("1.0.11")) == 32
    assert len(_claims("1.0.12")) == 23


def test_bold_lead_in_slugs_1_0_10():
    cs = {c["slug"]: c for c in _claims("1.0.10")}
    c = cs["lower-idle-cpu"]
    assert c["lead_in"] == "Lower idle CPU"
    assert c["section"] == "Dramatically Lighter on Disk, Memory & Battery"
    assert c["subsection"] is None
    assert c["text"].startswith("Buckets non-urgent relative timestamps")
    assert c["quote"].startswith("**Lower idle CPU.**")
    assert "boltex-signed-security-and-filter-pack" in cs  # '&' becomes 'and'
    assert cs["upgrade-in-place"]["section"] == "Upgrading"


def test_highlights_subsections_and_sub_bullets_1_0_11():
    cs = {c["slug"]: c for c in _claims("1.0.11")}
    p = cs["better-real-site-and-video-meeting-compatibility"]
    assert p["section"] == "Highlights"
    assert p["subsection"] == "Faster, More Reliable Built-in Browser"
    assert len(p["children"]) == 4
    child = cs["fixed-youtube-search-showing-youre-offline"]
    assert child["parent"] == p["slug"] and child["kind"] == "sub-bullet"
    assert child["lead_in"] is None
    # colon inside the bold lead-in is stripped
    assert cs["one-unified-dialog-everywhere"]["lead_in"] == "One unified dialog everywhere"
    # bullets without a lead-in get a slug from their first words
    assert "fixed-dark-mode-cancel-button-contrast" in cs


def test_sentences_keep_inline_code_whole_1_0_12():
    cs = {c["slug"]: c for c in _claims("1.0.12")}
    s = cs["hard-air-gap-switch-and-verifiable-local-egress-ledger"]["sentences"]
    assert len(s) == 1
    up = cs["upgrade-in-place"]["sentences"]
    assert up[0] == "Update in place from `1.0.11` on macOS, Windows, and Linux."
    assert len(up) == 2


def test_deterministic_and_unique():
    for v in ("1.0.10", "1.0.11", "1.0.12"):
        a, b = extract.extract(v), extract.extract(v)
        assert a == b
        slugs = [c["slug"] for c in a["claims"]]
        assert len(slugs) == len(set(slugs))
        assert all(len(s) <= 60 for s in slugs)


def test_every_recorded_release_extracts():
    from gate import release

    for v in release.known_versions():
        d = extract.extract(v)
        assert d["summary"], v
        assert len([c for c in d["claims"] if c["is_claim"]]) >= 5, v


def test_acknowledgements_and_roadmap_are_not_claims():
    d = extract.extract("1.0.2")
    assert not any(c["section"] == "Security acknowledgements" for c in d["claims"])
    d7 = extract.extract("1.0.7")
    nxt = [c for c in d7["claims"] if c["lead_in"] == "Coming next"]
    assert nxt and not nxt[0]["is_claim"]


def test_synthetic_duplicates_paragraphs_and_continuations():
    md = (
        "Intro line.\n\n## New\n\n- **Faster start.** One.\n- **Faster start.** Two\n  continues here.\n"
        "\nA paragraph claim under a heading.\n\n## Upgrading\n\n- Update in place from `1.0.1`.\n"
        "- The bundled browser extension updates to `1.0.66` automatically.\n"
    )
    d = extract.parse(md, "9.9.9")
    slugs = [c["slug"] for c in d["claims"]]
    assert slugs == ["faster-start", "faster-start-2", "a-paragraph-claim-under-a-heading",
                     "upgrade-in-place", "bundled-extension-version"]
    assert d["claims"][1]["text"] == "Two continues here."
    assert d["summary"] == "Intro line."


def test_slugify():
    assert extract.slugify("Zen & Quiet View: 60fps!") == "zen-and-quiet-view-60fps"
    assert extract.slugify("You're offline") == "youre-offline"
    long = extract.slugify("a " * 10 + "very long lead in that keeps going and going across many words")
    assert len(long) <= 60 and not long.endswith("-and")
