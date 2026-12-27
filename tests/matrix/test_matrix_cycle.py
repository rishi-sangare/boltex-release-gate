"""End-to-end cycle and result assembly with a fake package and a fake app.

The fake app is a real local HTTP server process on 18588 (builder's port range), so
launch, health readiness, process sampling and stop run for real; only the package
manager and the OS snapshot are faked.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

from gate import results
from matrix import assets, config, cycle, installers, report, snapshot
from matrix.state import State

PORT = 18588
APP = """
import http.server, json, sys
v = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            b = json.dumps({"status": "ok", "version": v}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers()
            self.wfile.write(b)
        else:
            self.send_response(404); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[2])), H).serve_forever()
"""


class FakeAdapter(installers.Adapter):
    fmt, family = "deb", "linux"

    def __init__(self, sh, tmp, leave_cert=False, data_dir=None):
        super().__init__(sh, {})
        self.tmp, self.leave_cert, self.data = tmp, leave_cert, data_dir
        self.installed = None
        self.proc = None
        (tmp / "app.py").write_text(APP)

    def install(self, path, which):
        self.installed = Path(path).read_text().strip()
        self.data.mkdir(parents=True, exist_ok=True)
        (self.data / "settings.json").write_text("{}")
        return {"ok": True, "rc": 0, "ms": 5, "route": "fake", "log": f"fake-{which}.log"}

    def locate(self):
        self.loc = {"exe": sys.executable, "install_paths": [], "file_list": None}
        return self.loc

    def version_sources(self):
        return {"package": self.installed}

    def exe_version_output(self):
        return None

    def launch(self, label):
        wall, t0 = time.time(), time.monotonic()
        self.proc = subprocess.Popen([sys.executable, str(self.tmp / "app.py"), self.installed, str(PORT)])
        return self.proc, t0, wall

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(5)
        return {"terminated": 1}

    def uninstall(self):
        return {"ok": True, "route": "fake remove", "rc": 0}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "PORT_BASE", PORT)
    monkeypatch.setattr(config, "PORT_RANGE", 1)
    monkeypatch.setattr(config, "IDLE_SECONDS", 2)
    monkeypatch.setattr(config, "IDLE_INTERVAL_S", 0.5)
    monkeypatch.setattr(config, "IDLE_SETTLE_S", 0)
    monkeypatch.setattr(config, "HEALTH_TIMEOUT_S", 20)
    monkeypatch.setattr(config, "DAEMON_TIMEOUT_S", 1)
    monkeypatch.setattr(config, "HEALTH_TIMEOUT_FIRST_RUN_S", 20)
    monkeypatch.setenv("MATRIX_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("MATRIX_WORK", str(tmp_path / "work"))
    real_sleep = time.sleep
    monkeypatch.setattr(time, "sleep", lambda s: None if s >= 3 else real_sleep(s))
    monkeypatch.setattr("gate.config.PRIVATE_DIR", tmp_path / "private")

    def fake_fetch(version, a, downloader=None):
        p = tmp_path / "dl" / a["name"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(version)
        return {"ok": True, "asset": a["name"], "path": str(p), "sha256_source": "SHA256SUMS", "download_ms": 1}

    monkeypatch.setattr(assets, "fetch", fake_fetch)
    return tmp_path


def _wire(monkeypatch, ad, data_dir, leave_cert):
    state = {"phase": "before"}

    def app_procs(install_paths=(), since=None):
        if ad.proc and ad.proc.poll() is None:
            return [psutil.Process(ad.proc.pid)]
        return []

    def collect(platform, **kw):
        files = [{"key": str(data_dir)}] if data_dir.exists() else []
        certs = [{"key": "sys:root1"}]
        if ad.installed and (state["phase"] != "before"):
            certs.append({"key": "sys:sparcle-ca"})
        return {"files": files, "root_certs": certs}

    orig_uninstall = ad.uninstall

    def uninstall():
        r = orig_uninstall()
        if not leave_cert:
            ad.installed = None  # removes "cert"
        return r

    def install(path, which, _orig=ad.install):
        state["phase"] = "installed"
        return _orig(path, which)

    ad.uninstall, ad.install = uninstall, install
    monkeypatch.setattr(installers, "app_processes", app_procs)
    monkeypatch.setattr(installers, "wait_gone", lambda *a, **k: True)
    monkeypatch.setattr(snapshot, "collect", collect)


@pytest.mark.parametrize("leave_cert", [False, True])
def test_full_cycle_and_report(env, monkeypatch, leave_cert):
    data_dir = env / "home" / ".local/share" / config.APP_ID
    sh = installers.Sh(env / "work" / "logs")
    ad = FakeAdapter(sh, env, data_dir=data_dir)
    _wire(monkeypatch, ad, data_dir, leave_cert)
    st = State(env / "work" / "state.json")
    try:
        cycle.run_format(st, "linux-x86_64", "deb", "1.0.12", "1.0.11", primary=True, sh=sh, adapter=ad)
    finally:
        ad.stop()

    assert st.get("launch.deb.previous")["ok"], st.get("launch.deb.previous")
    assert st.get("version.deb.previous")["status"] == "pass"  # package + health response
    assert st.get("version.deb.current")["sources"]["health response"] == "1.0.12"
    assert st.get("upgrade.deb.data")["status"] == "pass"
    idle = st.get("idle")
    assert idle["ok"] and idle["idle_rss_mb_mean"] > 0 and len(idle["samples"]) == 4

    path, info = report.write(st, "1.0.12", "linux-x86_64", root=env / "results")
    doc = json.loads(Path(path).read_text())
    results.validate(doc)
    by = {c["id"]: c for c in doc["checks"]}
    assert by["matrix.install.deb"]["status"] == "pass"
    assert by["matrix.upgrade.install.deb"]["status"] == "pass"
    assert by["matrix.cold-start.deb"]["metrics"]["cold_start_ms"] > 0
    assert by["matrix.version.deb"]["status"] == "pass"
    assert by["matrix.idle.ram"]["metrics"]["idle_rss_mb_p95"] > 0
    assert by["matrix.upgrade.user-content"]["status"] == "manual"
    assert by["matrix.uninstall.leftovers.deb"]["status"] == "warn"  # data dir kept
    if leave_cert:
        # Public file: no trace of the sensitive check. Private file: the details.
        assert "matrix.uninstall.trust-store.deb" not in by
        assert not any(c.get("sensitive") for c in doc["checks"])
        assert "sparcle-ca" not in Path(path).read_text()
        priv = json.loads((env / "private" / "results" / "1.0.12" / "matrix.linux-x86_64.json").read_text())
        pt = {c["id"]: c for c in priv["checks"]}["matrix.uninstall.trust-store.deb"]
        assert pt["status"] == "fail" and pt["actual"]["left"]["root_certs"] == [{"key": "sys:sparcle-ca"}]
        assert info["sensitive"] == 1
    else:
        # Always private, even when it passes, so its absence from the public file means nothing.
        assert "matrix.uninstall.trust-store.deb" not in by
        priv = json.loads((env / "private" / "results" / "1.0.12" / "matrix.linux-x86_64.json").read_text())
        trust = {c["id"]: c for c in priv["checks"]}["matrix.uninstall.trust-store.deb"]
        assert trust["status"] == "pass" and trust.get("sensitive")
        assert trust["actual"]["added_while_installed_counts"] == {"root_certs": 1}
    assert by["matrix.daemon.health"]["status"] in ("pass", "fail", "error")


def test_report_with_empty_state_is_valid(tmp_path, monkeypatch):
    monkeypatch.setattr("gate.config.PRIVATE_DIR", tmp_path / "private")
    st = State(tmp_path / "s.json")
    st.put("format.dmg", {"ok": True, "format": "dmg", "primary": True, "version": "1.0.12", "previous": "1.0.11"})
    st.put("install.dmg.previous", {"ok": False, "gate_error": "boom"})
    path, info = report.write(st, "1.0.12", "darwin-aarch64", root=tmp_path / "r")
    doc = json.loads(Path(path).read_text())
    by = {c["id"]: c for c in doc["checks"]}
    assert by["matrix.install.dmg"]["status"] == "error"
    assert by["matrix.uninstall.leftovers.dmg"]["status"] == "error"
    assert "matrix.daemon.health" not in by


def test_state_step_records_crash(tmp_path):
    st = State(tmp_path / "s.json")
    r = st.step("x", lambda: 1 / 0)
    assert not r["ok"] and r["gate_error"].startswith("ZeroDivisionError")
    assert State(tmp_path / "s.json").get("x")["gate_error"]
