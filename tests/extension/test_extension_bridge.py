import json
import zipfile

import pytest

from extension import prep, report


def _report(annotations, status="passed", errors=None, project="chrome", title="t"):
    return {
        "suites": [
            {
                "title": "x.spec.ts",
                "specs": [
                    {
                        "title": title,
                        "tests": [
                            {
                                "projectName": project,
                                "annotations": annotations,
                                "results": [{"status": status, "duration": 1234, "errors": errors or [], "annotations": []}],
                            }
                        ],
                    }
                ],
                "suites": [],
            }
        ]
    }


def test_annotations_become_checks():
    ann = {
        "type": "gate-check",
        "description": json.dumps(
            {"id": "extension.load.chrome", "title": "loads", "status": "pass", "metrics": {"uncaught_errors": 0}, "notes": "[unpaired] ok"}
        ),
    }
    out = report.checks_from_report(_report([ann, ann]))  # duplicate annotation counted once
    assert list(out) == ["chrome"]
    (c,) = out["chrome"]
    assert c.id == "extension.load.chrome" and c.status == "pass" and c.duration_ms == 1234


def test_crashed_test_without_annotation_is_error():
    out = report.checks_from_report(_report([], status="timedOut", errors=[{"message": "\x1b[31mTimeout\x1b[0m"}], project="firefox", title="extension.load.firefox"))
    (c,) = out["firefox"]
    assert c.status == "error" and c.id == "extension.gate.extension-load-firefox.firefox"
    assert "Timeout" in c.notes and "\x1b" not in c.notes


def test_safe_unzip_rejects_traversal(tmp_path):
    z = tmp_path / "bad.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("../evil.txt", "x")
    with pytest.raises(ValueError):
        prep.safe_unzip(z, tmp_path / "out")


def test_safe_unzip_ok(tmp_path):
    z = tmp_path / "ok.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("manifest.json", "{}")
        f.writestr("icons/a.png", "x")
    assert prep.safe_unzip(z, tmp_path / "out") == 2
    assert (tmp_path / "out" / "icons" / "a.png").exists()


def test_summarize_manifest():
    m = {
        "manifest_version": 3,
        "name": "N",
        "version": "1.0.95",
        "background": {"service_worker": "background.js"},
        "chrome_url_overrides": {"newtab": "newtab.html"},
        "options_ui": {"page": "options.html"},
        "content_scripts": [{"matches": ["https://claude.ai/*"], "js": ["a.js", "b.js"]}],
        "browser_specific_settings": {"gecko": {"id": "x@y"}},
    }
    s = prep.summarize_manifest(m)
    assert s["newtab"] == "newtab.html" and s["options"] == "options.html" and s["popup"] is None
    assert s["content_scripts"][0]["js_count"] == 2 and s["gecko_id"] == "x@y"
