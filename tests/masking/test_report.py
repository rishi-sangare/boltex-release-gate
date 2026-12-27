import json

from gate import config
from masking import paths, report


def _capture(tmp_path, items, transform):
    lines, t = [], 1000.0
    for it in items:
        t += 1
        lines.append({"kind": "control", "t": t, "event": {"type": "attempt", "id": it["id"], "canary": it["canary"]}})
        t += 1
        out = transform(it)
        lines.append({"kind": "chat", "t": t, "body_text": json.dumps({"message": out}), "body_len": len(out)})
    p = tmp_path / "cap.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    return p


def _corpus(tmp_path, items):
    p = tmp_path / "corpus.jsonl"
    p.write_text("\n".join(json.dumps(x) for x in items) + "\n")
    return p


def test_report_out_and_manual(tmp_path, items, capsys):
    sel = [it for it in items if it["type"] in ("jwt", "benign-prose")]
    cap = _capture(tmp_path, sel, lambda it: it["text"])
    out = tmp_path / "doc.json"
    assert report.main(["--setup", "extension-chrome-unpaired", "--source", "control", "--corpus",
                        str(_corpus(tmp_path, items)), "--capture", str(cap), "--out", str(out), "--version", "1.0.12"]) == 0
    doc = json.loads(out.read_text())
    ids = {c["id"]: c for c in doc["checks"]}
    assert ids["masking.recall.jwt"]["metrics"]["recall"] == 0.0 and ids["masking.recall.jwt"]["status"] == "pass"
    assert "masking.banner.non-ai-quiet" not in ids  # control runs carry no product observations
    assert "masking.airgap.no-egress" not in ids  # extension setup: no air-gap checks


def test_report_desktop_writes_private(tmp_path, items, monkeypatch, capsys):
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setattr(config, "PRIVATE_DIR", tmp_path / "private")
    monkeypatch.setattr(paths, "PRIVATE", tmp_path / "private" / "masking")
    sel = [it for it in items if it["type"] in ("private-key-pem", "benign-lorem")]
    cap = _capture(tmp_path, sel, lambda it: it["text"])
    assert report.main(["--setup", "desktop-paired-darwin", "--corpus", str(_corpus(tmp_path, items)),
                        "--capture", str(cap), "--version", "1.0.12"]) == 0
    printed = capsys.readouterr().out
    assert "sensitive checks" not in printed and "private-key" not in printed
    pub = json.loads((tmp_path / "results" / "1.0.12" / "masking.desktop-paired-darwin.json").read_text())
    ids = {c["id"]: c for c in pub["checks"]}
    assert "masking.recall.private-key-pem" not in ids
    assert not any(c.get("sensitive") for c in pub["checks"])
    assert ids["masking.airgap.no-egress"]["status"] == "manual"
    assert ids["masking.ledger.zero-pii"]["status"] == "manual"
    priv = json.loads((tmp_path / "private" / "results" / "1.0.12" / "masking.desktop-paired-darwin.json").read_text())
    assert next(c for c in priv["checks"] if c["id"] == "masking.recall.private-key-pem")["status"] == "fail"
    assert "private-key-pem" in (tmp_path / "private" / "masking" / "NOTES.md").read_text()


def test_display_path_hides_home(tmp_path):
    p = config.CACHE_DIR / "masking" / "captures" / "x.jsonl"
    assert report.display_path(p) == "$BOLTEX_CACHE/masking/captures/x.jsonl"
    assert report.display_path(config.REPO_ROOT / "masking" / "x") == "./masking/x"
