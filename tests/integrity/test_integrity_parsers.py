"""Unit tests for the integrity suite's parsers and judges (no network)."""

from checks.integrity import fam_ext, fam_installer, fam_macos, fam_sbom, keys

SH = '''
BOLT_MINISIGN_PUBKEY="RWRy5b3tvpm+7D6NivaAYoCh3DmRxotJEYxoInIC2BEmEPdz6s7G21Dc"
BOLT_MINISIGN_KEY_LADDER="RWRy5b3tvpm+7D6NivaAYoCh3DmRxotJEYxoInIC2BEmEPdz6s7G21Dc|0.1.165||
RWR2ScxIU/+LI0lDeKbGHojohQzWQYg3xVfeih2GyYptecMoow1+GWMz|0.1.163|0.1.164|
RWSd12rmLcdOLGl9yZ2hL7tigihN0ZGT923La8KNXaLQfW3lsSsPom0Q|0.1.48|0.1.162|forgeable"
BOLT_RELEASE_SUMS_PUBKEY="RWQBt+ogkSEKs9EHr6yPmogrPedM92bneMQlz4SZS2bpSfzhABNpJ7vk"
'''
PS1 = '''
$BoltMinisignPubKey = "RWRy5b3tvpm+7D6NivaAYoCh3DmRxotJEYxoInIC2BEmEPdz6s7G21Dc"
$BoltMinisignKeyLadder = @(
  @{ Key = "RWRy5b3tvpm+7D6NivaAYoCh3DmRxotJEYxoInIC2BEmEPdz6s7G21Dc"; First = "0.1.165"; Last = ""; Forgeable = $false },
  @{ Key = "RWR2ScxIU/+LI0lDeKbGHojohQzWQYg3xVfeih2GyYptecMoow1+GWMz"; First = "0.1.163"; Last = "0.1.164"; Forgeable = $false },
  @{ Key = "RWSd12rmLcdOLGl9yZ2hL7tigihN0ZGT923La8KNXaLQfW3lsSsPom0Q"; First = "0.1.48"; Last = "0.1.162"; Forgeable = $true }
)
$BoltReleaseSumsPubKey = "RWQBt+ogkSEKs9EHr6yPmogrPedM92bneMQlz4SZS2bpSfzhABNpJ7vk"
'''


def test_sh_and_ps1_parse_the_same():
    a, b = keys.parse_sh(SH), keys.parse_ps1(PS1)
    assert not a.errors and not b.errors
    assert a.as_dict() == b.as_dict()
    assert [r.forgeable for r in a.ladder] == [False, False, True]
    assert keys.key_id(a.release_sums) == "B30A219120EAB701"
    assert [keys.key_id(r.key) for r in a.ladder] == ["ECBE99BEEDBDE572", "238BFF5348CC4976", "2C4EC72DE66AD79D"]


def test_ladder_windows():
    sk = keys.parse_sh(SH)
    assert [keys.key_id(r.key) for r in keys.updater_keys_for(sk, "1.0.12")] == ["ECBE99BEEDBDE572"]
    assert [keys.key_id(r.key) for r in keys.updater_keys_for(sk, "0.1.164")] == ["238BFF5348CC4976"]
    assert [keys.key_id(r.key) for r in keys.updater_keys_for(sk, "0.1.100")] == ["2C4EC72DE66AD79D"]
    assert keys.updater_keys_for(sk, "0.1.0") == []


def test_missing_keys_reported():
    assert keys.parse_sh("echo hi").errors
    assert keys.parse_ps1("Write-Host hi").errors


def test_pinned_diff_detects_rotation():
    sk = keys.parse_sh(SH)
    pinned = {"updater_current": sk.updater_current, "release_sums": sk.release_sums,
              "updater_current_key_id": "x", "release_sums_key_id": "y",
              "ladder": [{"key": r.key, "first": r.first, "last": r.last, "forgeable": r.forgeable} for r in sk.ladder]}
    assert keys.diff_against_pinned(pinned, sk) == []
    rotated = keys.parse_sh(SH.replace('BOLT_RELEASE_SUMS_PUBKEY="RWQB', 'BOLT_RELEASE_SUMS_PUBKEY="RWQC'))
    assert any("release-sums key changed" in c for c in keys.diff_against_pinned(pinned, rotated))


def _bom(*comps):
    return {"bomFormat": "CycloneDX", "components": list(comps)}


def test_sbom_diff():
    old = _bom({"name": "serde", "version": "1.0.1", "purl": "pkg:cargo/serde@1.0.1",
                "licenses": [{"license": {"id": "MIT"}}]},
               {"name": "left-pad", "version": "1.0.0", "purl": "pkg:npm/left-pad@1.0.0"},
               {"name": "@scope/x", "version": "2", "purl": "pkg:npm/%40scope/x@2?package-id=abc"})
    new = _bom({"name": "serde", "version": "1.0.2", "purl": "pkg:cargo/serde@1.0.2",
                "licenses": [{"license": {"id": "Apache-2.0"}}]},
               {"name": "@scope/x", "version": "2", "purl": "pkg:npm/%40scope/x@2?package-id=def"},
               {"name": "tokio", "version": "1", "purl": "pkg:cargo/tokio@1"},
               {"type": "file", "name": "/a.yml"})
    d = fam_sbom.diff(old, new)
    assert d["counts"]["added"] == 2 and d["counts"]["removed"] == 1
    assert d["version_changed"] == [{"package": "pkg:cargo/serde", "from": ["1.0.1"], "to": ["1.0.2"]}]
    assert d["license_changed"][0]["to"] == ["Apache-2.0"]
    assert d["added_by_ecosystem"] == {"(no purl: file)": 1, "cargo": 1}
    assert d["ecosystems_new"]["npm"] == 1


def test_extension_surface_diff():
    old = {"manifest_version": 3, "version": "1", "permissions": ["tabs"], "host_permissions": ["https://a/*"],
           "content_scripts": [{"matches": ["https://a/*"]}]}
    new = {"manifest_version": 3, "version": "2", "permissions": ["tabs", "cookies"], "host_permissions": [],
           "content_scripts": [{"matches": ["https://a/*", "<all_urls>"], "all_frames": True}],
           "content_security_policy": {"extension_pages": "script-src 'self'"}}
    d = fam_ext.diff_surface(fam_ext.surface(old), fam_ext.surface(new))
    assert d["permissions"]["added"] == ["cookies"]
    assert d["host_permissions"]["removed"] == ["https://a/*"]
    assert d["content_scripts_matches"]["added"] == ["<all_urls>"]
    assert d["content_scripts_all_frames"] == {"from": False, "to": True}
    assert "content_security_policy" in d


VT = """# scan
- **Bolt-Enterprise-1.0.12-aarch64-apple-darwin.dmg** — https://www.virustotal.com/gui/file/""" + "a" * 64 + """

## Inner macOS executables (Santa / Upvote)

- **Contents/MacOS/bolt (arm64)** — https://www.virustotal.com/gui/file/""" + "1" * 64 + """
- **Contents/PlugIns/X.appex/Contents/MacOS/X (universal (x86_64 arm64))** — https://www.virustotal.com/gui/file/""" + "2" * 64 + """
- **Contents/MacOS/bolt (x86_64)** — https://www.virustotal.com/gui/file/""" + "3" * 64 + """
- **Contents/PlugIns/X.appex/Contents/MacOS/X (universal (x86_64 arm64))** — https://www.virustotal.com/gui/file/""" + "4" * 64 + """
"""


def test_virustotal_parsing():
    inner = fam_macos.virustotal_inner(VT)
    assert [p for p, _ in inner["arm64"]] == ["Contents/MacOS/bolt", "Contents/PlugIns/X.appex/Contents/MacOS/X"]
    assert [h[0] for _, h in inner["x86_64"]] == ["3", "4"]
    assert fam_macos.virustotal_outer(VT) == {"Bolt-Enterprise-1.0.12-aarch64-apple-darwin.dmg": "a" * 64}


def _row(case, **kw):
    base = {"case": case, "exit": 1, "verified_line": "no", "checksum_failed_line": "no",
            "signature_failed_line": "no", "refused_line": "no", "reached_install_step": "no",
            "dpkg_install_attempted": "no", "cli_installed": "no", "download_left_in_cache": "no"}
    return base | kw


def test_installer_judge():
    good = [_row("control", verified_line="yes", reached_install_step="yes", download_left_in_cache="yes"),
            _row("tampered-asset", checksum_failed_line="yes"),
            _row("tampered-asset-and-sums", signature_failed_line="yes"),
            _row("withheld-sums-signature", refused_line="yes")]
    assert fam_installer.judge("install.sh", good)[0] == "pass"
    bad = good[:1] + [_row("tampered-asset", verified_line="yes", reached_install_step="yes", exit=0)] + good[2:]
    status, problems, accepted = fam_installer.judge("install.sh", bad)
    assert status == "fail" and accepted
    broken = [_row("control")] + good[1:]
    assert fam_installer.judge("install.sh", broken)[0] == "error"


def test_macho_detection_uses_magic_and_file(tmp_path):
    app = tmp_path / "X.app" / "Contents"
    (app / "Resources").mkdir(parents=True)
    (app / "Resources" / "script.js").write_text("export const a = 1;\n")
    (app / "Resources" / "fake.bin").write_bytes(b"\xca\xfe\xba\xbe" + b"\x00" * 60)  # magic only, not Mach-O
    found = fam_macos.macho_files(tmp_path / "X.app")
    assert [p.name for p, _ in found if p.name == "script.js"] == []


def test_installer_judge_windows_launch_field():
    rows = [
        {"script": "install.ps1", "case": "control", "verified_line": "yes", "reached_install_step": "yes",
         "installer_launch_attempted": "yes"},
        {"script": "install.ps1", "case": "tampered-asset", "checksum_failed_line": "yes",
         "installer_launch_attempted": "no", "reached_install_step": "no"},
        {"script": "install.ps1", "case": "tampered-asset-and-sums", "signature_failed_line": "yes",
         "installer_launch_attempted": "no", "reached_install_step": "no"},
        {"script": "install.ps1", "case": "withheld-sums-signature", "refused_line": "yes",
         "installer_launch_attempted": "no", "reached_install_step": "no"},
    ]
    base = {"exit": 1, "verified_line": "no", "checksum_failed_line": "no", "signature_failed_line": "no",
            "refused_line": "no", "dpkg_install_attempted": "n/a", "cli_installed": "no",
            "download_left_in_cache": "no", "sudo_calls": 0}
    rows = [base | r for r in rows]
    status, problems, accepted = fam_installer.judge("install.ps1", rows)
    assert status == "pass" and not accepted, problems
    rows[1]["installer_launch_attempted"] = "yes"
    status, problems, accepted = fam_installer.judge("install.ps1", rows)
    assert status == "fail" and accepted
