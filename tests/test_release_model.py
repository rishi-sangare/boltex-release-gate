from gate import release, versions
from gate.results import Check, Suite
import json


def test_classify_installers():
    c = release.classify("Bolt-Enterprise-1.0.12-x86_64-unknown-linux-gnu.deb")
    assert (c["kind"], c["platform"], c["format"]) == ("desktop-installer", "linux-x86_64", "deb")
    c = release.classify("Bolt-Enterprise-1.0.12-aarch64-apple-darwin.app.tar.gz")
    assert (c["kind"], c["platform"]) == ("updater-bundle", "darwin-aarch64")
    c = release.classify("Bolt-Enterprise-1.0.12-x86_64-pc-windows-msvc.msi.sig")
    assert c["kind"] == "tauri-sig" and c["signature_of"].endswith(".msi")


def test_classify_misc():
    assert release.classify("bolt-chrome-1.0.95.zip")["kind"] == "extension"
    assert release.classify("bolt-firefox.xpi")["platform"] == "firefox"
    assert release.classify("bolt-cli-1.0.12-x86_64-pc-windows-msvc.exe")["platform"] == "windows-x86_64"
    assert release.classify("latest-enterprise-darwin-aarch64.json")["platform"] == "darwin-aarch64"
    assert release.classify("SHA256SUMS.minisig")["signature_of"] == "SHA256SUMS"
    assert release.classify("bolt-1.0.12.cdx.json")["kind"] == "sbom"
    assert release.classify("bolt-1.0.12-allowlist-x86_64.zip")["kind"] == "allowlist"


def test_sha256sums_parse():
    t = "a" * 64 + "  file one\n" + "b" * 64 + " *bin.exe\n# comment\n"
    assert release.parse_sha256sums(t) == {"one": "a" * 64, "bin.exe": "b" * 64}


def test_versions():
    assert versions.key("v1.0.12") > versions.key("1.0.9")
    assert versions.ge("1.0.0", "1.0.0")


def test_sensitive_routes_private(tmp_path, monkeypatch):
    from gate import config
    monkeypatch.setattr(config, "PRIVATE_DIR", tmp_path / "private")
    with Suite("demo", "1.0.12", root=tmp_path / "results") as s:
        s.add(Check(id="demo.ok", title="fine", status="pass"))
        s.add(Check(id="demo.secret", title="real details", status="fail", actual="xyz", sensitive=True))
    pub = json.loads((tmp_path / "results/1.0.12/demo.json").read_text())
    assert "real details" not in json.dumps(pub) and "xyz" not in json.dumps(pub) and "demo.secret" not in json.dumps(pub)
    priv = json.loads((tmp_path / "private/results/1.0.12/demo.json").read_text())
    assert priv["checks"][1]["actual"] == "xyz"
