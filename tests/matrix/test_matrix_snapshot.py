"""Leftover snapshot parsers and before/after diffing."""

from pathlib import Path

from matrix import snapshot

SECURITY_OUT = '''SHA-256 hash: AAAA1111
SHA-1 hash: 1111
keychain: "/Library/Keychains/System.keychain"
version: 512
class: 0x80001000
attributes:
    "alis"<blob>="Example Test Root CA"
    "labl"<blob>="Example Test Root CA"
SHA-256 hash: BBBB2222
SHA-1 hash: 2222
keychain: "/Library/Keychains/System.keychain"
attributes:
    "labl"<blob>=0x41424300  "ABC\\000"
'''

DUMP_KEYCHAIN = '''keychain: "/Users/runner/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>="vault-key"
    "svce"<blob>="app.sparcle.bolt.enterprise"
keychain: "/Users/runner/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="x"
    "svce"<blob>="com.apple.something"
'''

LSREG = '''--------------------------------------------------------------------------------
bundle id:                  com.apple.Safari
path:                       /Applications/Safari.app
claimed schemes:            http:, https:
--------------------------------------------------------------------------------
bundle id:                  app.sparcle.bolt.enterprise (0x1234)
path:                       /Applications/Boltex.app
claimed schemes:            bolt:, boltex:
--------------------------------------------------------------------------------
'''

TRUST = '''pkcs11:id=%AA;type=cert
    type: certificate
    label: ISRG Root X1
    trust: anchor
    category: authority

pkcs11:id=%BB;type=cert
    type: certificate
    label: Sparcle Dev CA
    trust: anchor
    category: authority
'''

CERTUTIL = '''
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Sparcle Local Root                                           CT,C,C
some other                                                   ,,
'''


def test_parse_security_certs():
    certs = snapshot.parse_security_certs(SECURITY_OUT, "/Library/Keychains/System.keychain")
    assert [c["sha256"] for c in certs] == ["aaaa1111", "bbbb2222"]
    assert certs[0]["label"] == "Example Test Root CA"
    assert certs[1]["label"] == "ABC\\000"
    assert certs[0]["key"] == "/Library/Keychains/System.keychain:aaaa1111"


def test_parse_keychain_dump_keeps_only_ours():
    items = snapshot.parse_keychain_dump(DUMP_KEYCHAIN)
    assert len(items) == 1 and items[0]["service"] == "app.sparcle.bolt.enterprise"


def test_parse_lsregister_schemes():
    items = snapshot.parse_lsregister(LSREG)
    assert items == [{"key": "/Applications/Boltex.app|bolt,boltex", "path": "/Applications/Boltex.app",
                      "schemes": ["bolt", "boltex"]}]


def test_parse_trust_list_and_nss():
    labels = [i["label"] for i in snapshot.parse_trust_list(TRUST)]
    assert labels == ["ISRG Root X1", "Sparcle Dev CA"]
    nss = snapshot.parse_certutil_nss(CERTUTIL, "/h/.pki/nssdb")
    assert [i["label"] for i in nss] == ["Sparcle Local Root", "some other"]


def test_trust_settings_and_desktop_schemes():
    ts = snapshot.parse_trust_settings("Number of trusted certs = 1\nCert 0: Sparcle Root\n   Number of trust settings : 1",
                                       "admin")
    assert ts == [{"key": "admin:Sparcle Root", "label": "Sparcle Root"}]
    assert snapshot.desktop_schemes("[Desktop Entry]\nMimeType=x-scheme-handler/bolt;text/plain;\n") == ["bolt"]


def test_scan_named_and_summary(tmp_path):
    (tmp_path / "app.sparcle.bolt.enterprise" / "db").mkdir(parents=True)
    (tmp_path / "app.sparcle.bolt.enterprise" / "db" / "a.bin").write_bytes(b"x" * 10)
    (tmp_path / "Boltex.desktop").write_text("x")
    (tmp_path / "boltd").mkdir()  # Thunderbolt daemon, not ours
    (tmp_path / "unrelated").mkdir()
    items = {Path(i["key"]).name: i for i in snapshot.scan_named([tmp_path])}
    assert set(items) == {"app.sparcle.bolt.enterprise", "Boltex.desktop"}
    assert items["app.sparcle.bolt.enterprise"]["files"] == 1 and items["app.sparcle.bolt.enterprise"]["bytes"] == 10


def test_scan_by_content(tmp_path):
    (tmp_path / "x.service").write_text("ExecStart=/usr/lib/Boltex/bolt-api\n")
    (tmp_path / "y.service").write_text("ExecStart=/usr/bin/other\n")
    assert [Path(i["key"]).name for i in snapshot.scan_by_name_or_content([tmp_path])] == ["x.service"]


def test_diff_and_sensitive_split():
    before = {"files": [{"key": "/a"}], "root_certs": [{"key": "sys:1"}], "services": []}
    installed = {"files": [{"key": "/a"}, {"key": "/data"}], "root_certs": [{"key": "sys:1"}, {"key": "sys:2"}]}
    after = {"files": [{"key": "/a"}, {"key": "/data"}], "root_certs": [{"key": "sys:1"}, {"key": "sys:2"}],
             "services": []}
    left = snapshot.diff(before, after)
    assert left == {"files": [{"key": "/data"}], "root_certs": [{"key": "sys:2"}]}
    plain, sens = snapshot.split_sensitive(left)
    assert set(plain) == {"files"} and set(sens) == {"root_certs"}
    assert snapshot.counts(snapshot.diff(before, installed)) == {"files": 1, "root_certs": 1}
    assert snapshot.removed(installed, before) == {"files": [{"key": "/data"}], "root_certs": [{"key": "sys:2"}]}


def test_collect_linux_with_fake_runner(tmp_path, monkeypatch):
    monkeypatch.setenv("MATRIX_HOME", str(tmp_path))
    monkeypatch.setenv("MATRIX_WORK", str(tmp_path / "work"))
    (tmp_path / ".local/share/app.sparcle.bolt.enterprise").mkdir(parents=True)
    apps = tmp_path / ".local/share/applications"
    apps.mkdir(parents=True)
    (apps / "Boltex.desktop").write_text("[Desktop Entry]\nExec=/x/Boltex.AppImage\nMimeType=x-scheme-handler/bolt;\n")

    def fake_run(cmd, timeout=60):
        if cmd[0] == "trust":
            return 0, TRUST
        if cmd[0] == "dpkg-query":
            return 0, "bolt rc  1.0.12\n"
        return None, ""

    snap = snapshot.collect_linux(run=fake_run, packages=["bolt"])
    keys = {i["key"] for i in snap["files"]}
    assert str(tmp_path / ".local/share/app.sparcle.bolt.enterprise") in keys
    assert snap["url_handlers"][0]["scheme"] == "bolt"
    assert len(snap["root_certs"]) == 2
    assert snap["packages"] == [{"key": "bolt rc  1.0.12"}]


def test_lsregister_path_hex_suffix_is_stripped():
    text = LSREG.replace("/Applications/Boltex.app", "/Applications/Boltex.app (0x3dc8)")
    assert snapshot.parse_lsregister(text)[0]["path"] == "/Applications/Boltex.app"


def test_reset_home_leftovers_only_under_home(tmp_path):
    home = tmp_path / "home"
    (home / "data").mkdir(parents=True)
    (home / "data" / "x").write_text("x")
    (home / "auto.desktop").write_text("x")
    outside = tmp_path / "outside"
    outside.mkdir()
    left = {"files": [{"key": str(home / "data")}, {"key": str(outside)}],
            "autostart": [{"key": str(home / "auto.desktop")}], "root_certs": [{"key": "sys:1"}]}
    gone = snapshot.reset_home_leftovers(left, home)
    assert sorted(gone) == sorted([str(home / "data"), str(home / "auto.desktop")])
    assert outside.exists() and not (home / "data").exists()
