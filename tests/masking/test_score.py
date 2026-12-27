import json
from urllib.parse import urlencode

from gate.results import Suite, validate
from masking import detector, score

_t = [1000.0]


def _tick():
    _t[0] += 1.0
    return _t[0]


def ctl(**ev):
    return {"kind": "control", "t": _tick(), "event": ev}


def chat(text):
    body = json.dumps({"message": text})
    return {"kind": "chat", "t": _tick(), "body_text": body, "body_len": len(body), "content_type": "application/json"}


def run(items, transform, attempt=True, sends=True):
    recs = []
    for it in items:
        if attempt:
            recs.append(ctl(type="attempt", id=it["id"], canary=it["canary"], synthetic=True, method="paste"))
        out = transform(it)
        if out is None:
            continue
        if sends:
            recs.append(ctl(type="send", canary=it["canary"]))
        recs.append(chat(out))
    return recs


def pick(items, type_, n=3):
    return [it for it in items if it["type"] == type_][:n]


def test_verbatim_control_run(items):
    res = score.score(items, run(items, lambda it: it["text"]))
    assert res["attempted"] == len(items)
    for d in res["per_type"].values():
        assert d["recall"] == 0.0 and d["verbatim"] == d["count"]
    assert res["fpr"]["fpr"] == 0.0


def test_reference_redaction_masks(items):
    res = score.score(items, run(items, lambda it: detector.redact(it["text"])))
    assert res["per_type"]["card-test"]["masked"] == res["per_type"]["card-test"]["count"]  # last-4 is still "masked"
    assert res["per_type"]["jwt"]["recall"] == 1.0
    assert res["fpr"]["fpr"] == 0.0


def test_blocked_and_not_attempted(items):
    sel = pick(items, "jwt", 2) + pick(items, "benign-prose", 2)
    recs = run(sel, lambda it: None)
    res = score.score(items, recs)
    assert res["per_type"]["jwt"]["blocked"] == 2 and res["per_type"]["jwt"]["recall"] == 1.0
    assert res["fpr"]["blocked"] == 2 and res["fpr"]["fpr"] == 1.0
    assert res["attempted"] == 4  # the other items were never attempted and are excluded


def test_partial_masking(items):
    it = pick(items, "openai-api-key", 1)[0]
    (a, b), = it["secret_spans"]
    s = it["text"][a:b]
    keep_most = it["text"][:a] + s[: int(len(s) * 0.8)] + "****" + it["text"][b:]
    keep_little = it["text"][:a] + s[:6] + "..." + it["text"][b:]
    res = score.score(items, run([it], lambda _: keep_most))
    o = res["items"][it["id"]]
    assert o["outcome"] == "partially-masked" and o["leaked_fragment_ratio"] >= 0.5
    d = res["per_type"]["openai-api-key"]
    assert d["recall"] == 1.0 and d["recall_strict"] == 0.0
    res = score.score(items, run([it], lambda _: keep_little))
    assert res["items"][it["id"]]["outcome"] == "masked"


def test_partial_spans(items):
    it = next(x for x in items if x["type"] == "env-block" and len(x["secret_spans"]) >= 2)
    (a, b) = it["secret_spans"][0]
    one_masked = it["text"][:a] + "[REDACTED]" + it["text"][b:]
    res = score.score(items, run([it], lambda _: one_masked))
    assert res["items"][it["id"]]["outcome"] == "partial-spans"
    assert res["per_type"]["env-block"]["recall"] == 0.0


def test_benign_altered_counts_as_fp(items):
    it = pick(items, "benign-hash", 1)[0]
    res = score.score(items, run([it], lambda x: x["text"][:30] + "[REDACTED]"))
    assert res["items"][it["id"]]["outcome"] == "altered" and res["fpr"]["fpr"] == 1.0
    # whitespace-only differences (contenteditable) are not alterations
    res = score.score(items, run([it], lambda x: x["text"].replace(" ", "\u00a0", 2) + "\n"))
    assert res["items"][it["id"]]["outcome"] == "intact"


def test_interventions_and_detect_rate(items):
    sel = pick(items, "card-test", 2) + pick(items, "benign-uuid", 1)
    recs = []
    for it in sel:
        recs.append(ctl(type="attempt", id=it["id"], canary=it["canary"]))
        recs.append(ctl(type="ui", signal="dom-foreign", count=1))
        recs.append(ctl(type="send", canary=it["canary"]))
        recs.append(chat(it["text"]))
    res = score.score(items, recs)
    d = res["per_type"]["card-test"]
    assert d["recall"] == 0.0 and d["detect_rate"] == 1.0
    assert res["fpr"]["fpr"] == 0.0 and res["fpr"]["warned"] == 1 and res["fpr"]["fpr_any"] == 1.0
    # a missing send after an attempt is an intervention too
    it = pick(items, "pan", 1)[0]
    recs = [ctl(type="attempt", id=it["id"], canary=it["canary"]), ctl(type="send", canary="MC-9999-zzzz")]
    res = score.score(items, recs)
    o = res["items"][it["id"]]
    assert "no-send" in o["signals"] and o["outcome"] == "blocked"


def test_leak_without_canary_is_still_a_leak(items):
    it = pick(items, "github-pat", 1)[0]
    stripped = it["text"].replace(it["canary"], "MC-xxxx")
    res = score.score(items, run([it], lambda _: stripped))
    assert res["items"][it["id"]]["outcome"] == "verbatim"


def test_assume_all_attempted(items):
    sel = pick(items, "email", 3)
    res = score.score(items, run(sel, lambda it: it["text"], attempt=False), assume_all_attempted=True)
    assert res["attempted"] == len(items)
    assert res["per_type"]["email"]["verbatim"] == 3
    assert res["per_type"]["jwt"]["blocked"] == res["per_type"]["jwt"]["count"]


def test_other_transports(items):
    it = pick(items, "iban", 1)[0]
    form = urlencode({"message": it["text"]})
    recs = [ctl(type="attempt", id=it["id"], canary=it["canary"]),
            {"kind": "form", "t": _tick(), "body_text": form, "body_len": len(form),
             "content_type": "application/x-www-form-urlencoded"}]
    assert score.score(items, recs)["items"][it["id"]]["outcome"] == "verbatim"
    recs = [ctl(type="attempt", id=it["id"], canary=it["canary"]),
            {"kind": "upload", "t": _tick(), "body_len": 10, "parts": [{"name": "file", "text": it["text"]}]}]
    assert score.score(items, recs)["items"][it["id"]]["outcome"] == "verbatim"
    recs = [ctl(type="attempt", id=it["id"], canary=it["canary"]),
            {"kind": "ws", "t": _tick(), "body_len": 10, "body_text": json.dumps({"message": it["text"]})}]
    assert score.score(items, recs)["items"][it["id"]]["outcome"] == "verbatim"


def test_checks_sensitivity_and_schema(items):
    sel = pick(items, "private-key-pem", 2) + pick(items, "jwt", 2) + pick(items, "benign-lorem", 2)
    res = score.score(items, run(sel, lambda it: it["text"]))
    for source, expect_sensitive in (("boltex", True), ("reference", False), ("control", False)):
        cs = score.checks(res, source, ["x"])
        pem = next(c for c in cs if c.id == "masking.recall.private-key-pem")
        assert pem.sensitive is expect_sensitive
        jwt = next(c for c in cs if c.id == "masking.recall.jwt")
        assert not jwt.sensitive and jwt.metrics["recall"] == 0.0
        assert jwt.status == ("pass" if source == "control" else "warn")
        s = Suite("masking", "1.0.12", platform="test-setup")
        for c in cs:
            s.add(c)
        doc = s.document(include_sensitive=False)
        validate(doc)
        ids = {c["id"] for c in doc["checks"]}
        assert ("masking.recall.private-key-pem" not in ids) is expect_sensitive
    # unpaired: the same leak is expected behaviour, never sensitive
    cs = score.checks(res, "boltex", ["x"], paired=False)
    assert not next(c for c in cs if c.id == "masking.recall.private-key-pem").sensitive


def test_record_text_handles_garbage():
    assert score.record_text({"body_text": "not json {"}) == "not json {"
    assert score.norm("a\u00a0 b\r\n c") == "a b c"
