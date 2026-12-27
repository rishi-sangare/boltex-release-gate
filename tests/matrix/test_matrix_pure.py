"""Version judging, data inventory, disk sizing, asset picking, installer helpers."""

import plistlib
from pathlib import Path

import pytest

from gate import release
from matrix import assets, clitool, disk, installers, inventory, vercheck


def test_normalize_versions():
    for raw in ("1.0.12", "v1.0.12", "1.0.12-1", "1.0.12.0", "bolt 1.0.12 (abc)"):
        assert vercheck.normalize(raw) == "1.0.12"
    assert vercheck.normalize("") is None and vercheck.normalize("dev") is None


def test_judge():
    assert vercheck.judge("1.0.12", {"dpkg": "1.0.12", "health": "1.0.12", "cli": None})["status"] == "pass"
    r = vercheck.judge("1.0.12", {"dpkg": "1.0.12", "health": "1.0.11"})
    assert r["status"] == "fail" and r["disagree"] == {"health": "1.0.11"}
    r = vercheck.judge("1.0.12", {"plist": "1.0.12", "health": None})
    assert r["status"] == "warn" and r["unreadable"] == ["health"]


def test_inventory_survival(tmp_path):
    d = tmp_path / "data"
    (d / "pg" / "base").mkdir(parents=True)
    (d / "logs").mkdir()
    (d / "settings.json").write_text("{}")
    (d / "pg" / "base" / "1").write_bytes(b"x")
    (d / "pg" / "postmaster.pid").write_text("1")
    (d / "logs" / "app.log").write_text("x")
    before = inventory.inventory([d])
    assert set(before["files"]) == {f"{d}|settings.json", f"{d}|pg/base/1"}
    (d / "logs" / "app.log").unlink()
    (d / "new.db").write_text("x")
    assert inventory.compare(before, inventory.inventory([d]))["status"] == "pass"
    (d / "settings.json").unlink()
    r = inventory.compare(before, inventory.inventory([d]))
    assert r["status"] == "warn" and r["top_level_missing"] == {str(d): ["settings.json"]}
    import shutil
    shutil.rmtree(d)
    assert inventory.compare(before, inventory.inventory([d]))["status"] == "fail"


def test_disk_footprint(tmp_path):
    inst = tmp_path / "Boltex.app"
    (inst / "Contents").mkdir(parents=True)
    (inst / "Contents" / "bin").write_bytes(b"x" * (2 * 1024 * 1024))
    (inst / "link").symlink_to(inst / "Contents" / "bin")
    data = tmp_path / "data"
    data.mkdir()
    (data / "db").write_bytes(b"y" * (1024 * 1024))
    r = disk.footprint([inst], None, [data, tmp_path / "missing"])
    assert (r["install_mb"], r["data_mb"], r["disk_mb"]) == (2.0, 1.0, 3.0)
    f = disk.files_bytes([str(inst / "Contents" / "bin"), str(inst / "link"), str(inst)])
    assert f == 2 * 1024 * 1024


def test_pick_and_expected_sha():
    doc = release.load("1.0.12")
    a = assets.pick(doc, "linux-x86_64", "deb")
    assert a["name"] == "Bolt-Enterprise-1.0.12-x86_64-unknown-linux-gnu.deb"
    sha, src = assets.expected_sha256(a)
    assert src == "SHA256SUMS" and len(sha) == 64
    cli = assets.pick(doc, "windows-x86_64", "exe", kind="cli")
    assert cli["name"].startswith("bolt-cli-1.0.12-x86_64-pc-windows-msvc")
    with pytest.raises(LookupError):
        assets.pick(doc, "linux-x86_64", "msi")
    for v in ("1.0.11", "1.0.12"):
        d = release.load(v)
        for plat, fmts in (("linux-x86_64", ("deb", "AppImage")), ("darwin-aarch64", ("dmg", "pkg")),
                           ("windows-x86_64", ("msi", "exe"))):
            for fm in fmts:
                assert assets.expected_sha256(assets.pick(d, plat, fm))[1] == "SHA256SUMS"


def test_fetch_detects_mismatch(tmp_path):
    f = tmp_path / "x.deb"
    f.write_bytes(b"hello")
    a = {"name": "x.deb", "url": "u", "size": 5, "sha256_published": "0" * 64, "sha256_github": None}
    r = assets.fetch("1.0.0", a, downloader=lambda *args: f)
    assert not r["ok"] and r["sha256_source"] == "SHA256SUMS"
    import hashlib
    a["sha256_published"] = hashlib.sha256(b"hello").hexdigest()
    assert assets.fetch("1.0.0", a, downloader=lambda *args: f)["ok"]


def test_find_mac_app_by_bundle_id_not_name(tmp_path):
    for name, bid in (("Bolt Safari.app", "com.other.safari"), ("Boltex.app", "app.sparcle.bolt.enterprise")):
        c = tmp_path / name / "Contents"
        c.mkdir(parents=True)
        with open(c / "Info.plist", "wb") as fh:
            plistlib.dump({"CFBundleIdentifier": bid, "CFBundleShortVersionString": "1.0.12",
                           "CFBundleExecutable": "bolt"}, fh)
    app = installers.find_mac_app([tmp_path])
    assert app.name == "Boltex.app"
    assert installers.bundle_info(app)["short_version"] == "1.0.12"


def test_uninstall_string_and_entries():
    assert installers.parse_uninstall_string('"C:\\Users\\r\\AppData\\Local\\Boltex\\uninstall.exe" /P') == \
        ["C:\\Users\\r\\AppData\\Local\\Boltex\\uninstall.exe", "/P"]
    assert installers.parse_uninstall_string("C:\\x\\uninstall.exe") == ["C:\\x\\uninstall.exe"]
    es = [{"DisplayName": "Boltex", "Publisher": "Sparcle"}, {"DisplayName": "Bolt Safari", "Publisher": "Other"},
          {"DisplayName": "Git", "Publisher": "Git"}]
    assert [e["DisplayName"] for e in installers.match_uninstall_entries(es)] == ["Boltex"]


def test_parse_subcommands():
    h = """bolt-cli 1.0.12

Usage: bolt-cli <COMMAND>

Commands:
  connect  Pair this machine
  status   Show connection status
  help     Print this message

Options:
  -h, --help     Print help
"""
    assert clitool.parse_subcommands(h) == ["connect", "status"]


class Recorder(installers.Sh):
    def __init__(self, tmp):
        super().__init__(tmp)
        self.cmds = []

    dpkg = "ii |1.0.11"

    def run(self, cmd, log, timeout=0, env=None, kind="installer", cwd=None):
        self.cmds.append([str(c) for c in cmd])
        if "remove" in cmd:
            self.dpkg = "rc |1.0.11"
        if "purge" in cmd:
            self.dpkg = ""
        return {"cmd": " ".join(map(str, cmd)), "rc": 0, "ms": 1, "timed_out": False, "log": log}

    def capture(self, cmd, timeout=60, env=None):
        self.cmds.append([str(c) for c in cmd])
        if cmd[:2] == ["dpkg-deb", "-f"]:
            return 0, "bolt\n" if cmd[-1] == "Package" else "1.0.11\n"
        if cmd[0] == "dpkg-query":
            return (0, self.dpkg) if self.dpkg else (1, "")
        return 0, ""


def test_deb_commands(tmp_path):
    sh = Recorder(tmp_path)
    ad = installers.LinuxDeb(sh)
    r = ad.install("/tmp/x.deb", "previous")
    assert r["ok"] and r["package"] == "bolt"
    assert ["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
            "--no-install-recommends", "--allow-downgrades", str(Path("/tmp/x.deb").resolve())] in sh.cmds
    assert ad.version_sources() == {"dpkg": "1.0.11"}
    u = ad.uninstall()
    runs = [c for c in sh.cmds if c[0] == "sudo"]
    assert runs[-2][-3:] == ["remove", "-y", "bolt"] and runs[-1][-3:] == ["purge", "-y", "bolt"]
    assert u["ok"] and u["dpkg_status_after"] == ""
    # remove that leaves no config files: no purge needed, still ok
    sh2 = Recorder(tmp_path)
    ad2 = installers.LinuxDeb(sh2, {"package": "bolt"})
    sh2.dpkg = "ii |1.0.12"
    orig = sh2.run

    def run_clean(cmd, log, **kw):
        r = orig(cmd, log, **kw)
        if "remove" in cmd:
            sh2.dpkg = ""
        return r

    sh2.run = run_clean
    u2 = ad2.uninstall()
    assert u2["ok"] and "skipped" in u2["purge"]


def test_windows_msi_commands(tmp_path):
    sh = Recorder(tmp_path)
    ad = installers.WinMsi(sh, {"current_path": "C:\\dl\\N.msi"})
    ad.install("C:\\dl\\P.msi", "previous")
    c = sh.cmds[-1]
    assert c[:4] == ["msiexec", "/i", "C:\\dl\\P.msi", "/qn"] and "ALLUSERS=1" in c and "/l*v" in c
    ad.uninstall()
    assert sh.cmds[-1][:4] == ["msiexec", "/x", "C:\\dl\\N.msi", "/qn"]


def test_mac_pkg_and_uninstall_commands(tmp_path, monkeypatch):
    sh = Recorder(tmp_path)
    monkeypatch.setattr(installers, "find_mac_app", lambda *a, **k: None)
    ad = installers.MacPkg(sh, {"uninstall_sh": "/c/uninstall.sh"})
    ad.install("/dl/x.pkg", "previous")
    assert sh.cmds[-1] == ["sudo", "installer", "-pkg", "/dl/x.pkg", "-target", "/", "-verboseR"]
    r = ad.uninstall()
    assert sh.cmds[-1] == ["sh", "/c/uninstall.sh", "--yes"] and r["ok"]


def test_self_report_flags():
    # Synthetic text, made up to exercise each pattern the parser looks for.
    text = "removed data\n  keychain example/item (secure storage failure: example)\n" \
           "  example: root CA is still installed; trust store could not be read\n"
    f = installers.self_report_flags(text)
    assert f["says_root_ca_still_installed"] and f["says_trust_store_unreadable"]
    assert f["keychain_lines_with_failure"] == 1 and f["lines"] == 3
    assert not any(v for k, v in installers.self_report_flags("all removed\n").items() if k != "lines")
