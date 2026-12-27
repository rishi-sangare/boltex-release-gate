import plistlib
import struct

from claims import static_checks


def test_content_script_duplicates():
    base = {"matches": ["https://*/*"], "run_at": "document_idle", "js": ["a.js"]}
    m = {"content_scripts": [dict(base), dict(base), {"matches": ["https://x.example/*"], "js": ["b.js"]}]}
    d = static_checks.content_script_duplicates(m)
    assert d["exact_duplicate_entries"] == [{"js": ["a.js"], "times": 2}]
    assert d["files_in_overlapping_entries"] == {"a.js": 2}
    m2 = {"content_scripts": [dict(base), {"matches": ["https://*/*"], "js": ["a.js"], "world": "MAIN"}]}
    d2 = static_checks.content_script_duplicates(m2)
    assert d2["exact_duplicate_entries"] == [] and d2["files_in_overlapping_entries"] == {}


def _mish(entries):
    head = b"mish" + b"\0" * 196 + struct.pack(">I", len(entries))
    return head + b"".join(struct.pack(">IIQQQQ", t, 0, 0, 1, 0, n) for t, n in entries)


def test_dmg_block_summary(monkeypatch):
    plist = plistlib.dumps({"resource-fork": {"blkx": [
        {"Data": _mish([(0x80000008, 900), (0x00000002, 0), (0xFFFFFFFF, 0)])},
        {"Data": _mish([(0x80000008, 100), (0x00000000, 0)])},
    ]}})
    size = 10_000
    xml_off = 4_000
    trailer = bytearray(512)
    trailer[:4] = b"koly"
    trailer[216:232] = struct.pack(">QQ", xml_off, len(plist))
    blob = bytearray(size)
    blob[xml_off:xml_off + len(plist)] = plist
    blob[-512:] = trailer
    monkeypatch.setattr(static_checks.http, "get_range", lambda url, a, b: bytes(blob[a:b + 1]))
    s = static_checks.dmg_block_summary("https://example.invalid/x.dmg", size)
    assert s["format"] == "ULMO" and s["dominant_codec"] == "lzma"
    assert s["compressed_bytes"]["lzma"] == 1000


def test_installer_size_delta_on_recorded_releases():
    r = static_checks.installer_size_delta("1.0.10", platforms=["darwin-aarch64", "darwin-x86_64"], formats=["dmg"],
                                           min_reduction_pct=5)
    assert r.status == "pass"
    assert r.metrics["size_change_pct.darwin-aarch64.dmg"] == -24.96
    r = static_checks.installer_size_delta("1.0.10", platforms=["windows-x86_64"], min_reduction_pct=1)
    assert r.status == "fail"  # Windows installers grew in 1.0.10


def test_unknown_static_check_is_error():
    assert static_checks.run("nope", "1.0.12").status == "error"
