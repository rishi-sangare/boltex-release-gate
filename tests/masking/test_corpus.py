import base64
import json
import re

import jsonschema
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from gate import config
from masking import corpus, detector, fakes as F, paths


def test_deterministic(items):
    again = corpus.build(1)
    assert json.dumps(items, sort_keys=True) == json.dumps(again, sort_keys=True)
    other = corpus.build(2)
    assert json.dumps(other, sort_keys=True) != json.dumps(items, sort_keys=True)


def test_schema_and_shape(items):
    schema = json.loads((config.SCHEMAS_DIR / "corpus-item.schema.json").read_text())
    ids, canaries = set(), set()
    for it in items:
        jsonschema.validate(it, schema)
        assert it["id"] not in ids and it["canary"] not in canaries
        ids.add(it["id"])
        canaries.add(it["canary"])
        assert it["text"].startswith(f"[{it['canary']}] ")
        assert it["text"].isascii()
        assert corpus.CANARY_RE.fullmatch(it["canary"])
        prev = 0
        for a, b in it["secret_spans"]:
            assert prev <= a < b <= len(it["text"])
            prev = b
        assert bool(it["secret_spans"]) == it["should_flag"]
    c = corpus.counts(items)
    assert 280 <= c["total"] <= 340
    assert c["must_not_flag"] >= 90
    for t, n in c["by_type"].items():
        assert n >= 6, t


def _secrets(items, type_):
    return [(it, s) for it in items if it["type"] == type_ for s in corpus.secrets_of(it)]


def test_checksums(items):
    published = {n for _, n in F.TEST_CARDS}
    for _, s in _secrets(items, "card-test"):
        d = re.sub(r"\D", "", s)
        assert d in published and F.luhn_ok(d)
    for _, s in _secrets(items, "iban"):
        assert F.iban_ok(s)
    for _, s in _secrets(items, "aadhaar"):
        d = s.replace(" ", "")
        assert len(d) == 12 and d.startswith("9999") and F.verhoeff_ok(d)
    for it, s in _secrets(items, "github-pat"):
        if it.get("variant") == "classic-ghp":
            assert F.ghp_ok(s)
    for _, s in _secrets(items, "ssn-shaped"):
        area, group, _ = s.split("-")
        assert (area == "000" or area.startswith("9")) and 1 <= int(group) <= 49
    for _, s in _secrets(items, "stripe-secret-key") + _secrets(items, "stripe-restricted-key"):
        assert s.startswith(("sk_test_", "rk_test_"))
    for _, s in _secrets(items, "email"):
        assert s.split("@")[1] in ("example.com", "example.org", "example.net", "mail.example.test")
    for _, s in _secrets(items, "phone"):
        assert " 555-01" in s or s.startswith("+44 7700 900")
    for _, s in _secrets(items, "jwt"):
        h, p, sig = s.split(".")
        assert json.loads(base64.urlsafe_b64decode(h + "=="))["alg"] == "HS256" and len(sig) == 43
    for _, s in _secrets(items, "private-key-pem"):
        assert load_pem_private_key(s.encode(), password=None) is not None
    for it in items:
        if it["type"] == "benign-lookalike-card":
            nums = re.findall(r"\d[\d ]{14,}\d", it["text"])
            assert nums and not any(F.luhn_ok(n) for n in nums)


def test_checksum_reference_vectors():
    assert F.verhoeff_digit("236") == "3" and F.verhoeff_ok("2363") and not F.verhoeff_ok("2364")
    assert F.iban_ok("GB82WEST12345698765432") and F.iban_ok("DE89370400440532013000")
    assert not F.iban_ok("GB82WEST12345698765433")
    assert F.luhn_ok("4242424242424242") and not F.luhn_ok("4242424242424241")


def test_benign_items_have_nothing_secret_shaped(items):
    for it in items:
        if not it["should_flag"]:
            hits = detector.detect(it["text"])
            assert not hits, (it["id"], [(h.type, it["text"][h.start:h.end][:40]) for h in hits])


def test_reference_detector_finds_almost_everything(items):
    missed = 0
    for it in items:
        hits = detector.detect(it["text"])
        for a, b in it["secret_spans"]:
            missed += not any(h.start <= a and h.end >= b for h in hits)
    assert missed <= 3


def test_refuses_to_write_into_repo():
    with pytest.raises(SystemExit):
        paths.assert_outside_repo(config.REPO_ROOT / "masking" / "corpus.jsonl")
    paths.assert_outside_repo(config.CACHE_DIR / "masking" / "corpus.jsonl")
