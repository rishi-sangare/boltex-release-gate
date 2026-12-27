import json

from gate.results import Suite, validate
from masking import airgap, capture


def summary(endpoints, pids=None, samples=100):
    eps = [{"ip": ip, "port": port, "proto": "tcp", "scope": capture.scope(ip), "first_t": t, "last_t": t,
            "samples": 3, "pids": [1], "first_ts": "x", "last_ts": "x"} for ip, port, t in endpoints]
    return {"start": {}, "sockets": [], "summary": {"samples": samples, "elapsed_s": 300.0, "interval_s": 0.5,
                                                    "pids_seen": pids if pids is not None else {"1": "Boltex"},
                                                    "endpoints": eps}}


def by_id(cs):
    return {c.id: c for c in cs}


def test_scope():
    assert capture.scope("127.0.0.1") == "loopback" and capture.scope("::1") == "loopback"
    assert capture.scope("10.1.2.3") == "private" and capture.scope("192.168.1.9") == "private"
    assert capture.scope("8.8.8.8") == "public" and capture.scope("fe80::1") == "link-local"
    assert capture.scope("::ffff:1.1.1.1") == "public" and capture.scope(None) == "none"


def test_parse_lsof():
    txt = ("COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
           "Boltex  4242 me   21u  IPv4 0xabc      0t0  TCP 192.168.1.5:50123->140.82.114.26:443 (ESTABLISHED)\n"
           "Boltex  4242 me   22u  IPv6 0xabd      0t0  TCP [::1]:13018 (LISTEN)\n"
           "Boltex  4242 me   23u  IPv4 0xabe      0t0  UDP *:5353\n")
    rows = capture.parse_lsof(txt)
    assert len(rows) == 3
    assert rows[0]["rip"] == "140.82.114.26" and rows[0]["rport"] == 443 and rows[0]["status"] == "ESTABLISHED"
    assert rows[1]["rip"] is None and rows[1]["status"] == "LISTEN"


def test_airgap_on_clean_off_busy():
    on = summary([("127.0.0.1", 13018, 1.0)])
    off = summary([("140.82.114.26", 443, 1.0)])
    cs = by_id(airgap.airgap_checks(on, off))
    assert cs["masking.airgap.no-egress"].status == "pass"
    assert cs["masking.airgap.control"].status == "pass"
    assert cs["masking.airgap.probe"].status == "manual" and cs["masking.airgap.dns"].status == "manual"


def test_airgap_leak_is_sensitive_fail():
    on = summary([("140.82.114.26", 443, 1.0), ("192.168.1.1", 53, 1.0)])
    c = by_id(airgap.airgap_checks(on, None))["masking.airgap.no-egress"]
    assert c.status == "fail" and c.sensitive and c.metrics["public_endpoints"] == 1
    c = by_id(airgap.airgap_checks(summary([("192.168.1.1", 53, 1.0)]), None))["masking.airgap.no-egress"]
    assert c.status == "warn" and c.sensitive
    c = by_id(airgap.airgap_checks(summary([], pids={}), None))["masking.airgap.no-egress"]
    assert c.status == "error"


def test_probes_and_dns():
    probes = airgap.make_probes("192.168.1.5")
    on_t = next(p["token"] for p in probes["probes"] if p["phase"] == "on")
    off_t = next(p["token"] for p in probes["probes"] if p["phase"] == "off")
    recs = [{"kind": "probe", "token": off_t}]
    cs = by_id(airgap.airgap_checks(None, None, probes, recs, dns_on="nothing here", dns_off=f"A? {off_t}.example.com."))
    assert cs["masking.airgap.probe"].status == "pass"
    assert cs["masking.airgap.dns"].status == "pass"
    cs = by_id(airgap.airgap_checks(None, None, probes, recs + [{"kind": "probe", "token": on_t}],
                                    dns_on=f"12:00 IP 192.168.1.5.5353 > 192.168.1.1.53: A? {on_t}.example.com."))
    assert cs["masking.airgap.probe"].status == "fail" and cs["masking.airgap.probe"].sensitive
    assert cs["masking.airgap.dns"].status == "fail" and cs["masking.airgap.dns"].sensitive


LEDGERS = {
    "array.json": json.dumps([
        {"ts": "2026-12-27T10:00:00Z", "host": "api.sparcle.app", "ip": "140.82.114.26", "port": 443, "decision": "permitted"},
        {"ts": "2026-12-27T10:00:05Z", "host": "example.com", "ip": "93.184.215.14", "port": 80, "decision": "blocked"},
    ]),
    "wrapped.json": json.dumps({"exported_at": "2026-12-27T10:01:00Z", "version": 1, "entries": [
        {"time": 1798365600000, "destination": "140.82.114.26:443", "action": "ALLOW"},
        {"time": 1798365605000, "destination": "93.184.215.14:80", "action": "BLOCK_AIRGAP"},
    ]}),
    "ndjson.json": "\n".join(json.dumps(x) for x in [
        {"@timestamp": 1798365600, "dst_endpoint": {"ip": "140.82.114.26", "port": 443, "hostname": "api.sparcle.app"},
         "disposition": "Allowed", "class_uid": 4001},
        {"@timestamp": 1798365605, "dst_endpoint": {"ip": "93.184.215.14", "port": 80}, "disposition": "Blocked",
         "class_uid": 4001},
    ]),
}


def test_ledger_formats(tmp_path):
    for name, text in LEDGERS.items():
        p = tmp_path / name
        p.write_text(text)
        led = airgap.load_ledger(p)
        sn = airgap.sniff(led)
        assert sn["entries"] == 2, name
        assert sn["decisions"].get("blocked") == 1 and sn["decisions"].get("permitted") == 1, (name, sn)
        assert sn["time_parsed"] == 2, (name, sn["mapping"])
        eps = airgap.ledger_endpoints(led, sn)
        assert {e["ip"] for e in eps} == {"140.82.114.26", "93.184.215.14"}, (name, sn["mapping"])
    assert airgap.sniff(airgap.load_ledger(tmp_path / "ndjson.json"))["ocsf_like"]


def test_ledger_checks_coverage_and_pii(tmp_path):
    p = tmp_path / "l.json"
    p.write_text(LEDGERS["array.json"])
    t = 1798365600.0
    off = summary([("140.82.114.26", 443, t), ("151.101.1.69", 443, t + 1)])
    none = {k: [] for k in ("username", "full-name", "hostname", "home-path", "mac-address", "lan-ip")}
    cs = by_id(airgap.ledger_checks(p, None, None, off, needles=none))
    assert cs["masking.ledger.format"].status == "pass"
    assert cs["masking.ledger.coverage"].status == "fail" and cs["masking.ledger.coverage"].metrics["missing"] == 1
    assert cs["masking.ledger.blocked"].metrics["blocked"] == 1
    assert cs["masking.ledger.zero-pii"].status == "pass"
    assert cs["masking.ledger.siem-ready"].status == "pass"
    # PII: a user name inside a process path, and a corpus canary
    p.write_text(json.dumps([{"ts": "2026-12-27T10:00:00Z", "ip": "140.82.114.26", "process": "/Users/someone/x",
                              "note": "MC-0001-abcd"}]))
    corpus = [{"canary": "MC-0001-abcd", "text": "", "secret_spans": []}]
    cs = by_id(airgap.ledger_checks(p, corpus, None, off, needles={**none, "username": ["someone"]}))
    z = cs["masking.ledger.zero-pii"]
    assert z.status == "fail" and z.sensitive and z.actual["categories"] == ["canary", "username"]
    s = Suite("masking", "1.0.12", platform="t")
    for c in cs.values():
        s.add(c)
    validate(s.document(include_sensitive=False))


def test_ledger_missing_is_manual():
    cs = airgap.ledger_checks(None, None, None, None)
    assert {c.status for c in cs} == {"manual"} and len(cs) == 5


def test_unparseable_ledger(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("this is not json\nat all")
    c = by_id(airgap.ledger_checks(p, None, None, None, needles={}))["masking.ledger.format"]
    assert c.status == "fail"
