"""Health probe against real local servers on the builder's port range (18580-18589)."""

import json
import shutil
import ssl
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from gate import http
from matrix import health

BASE = 18580


def serve(port, routes, tls_dir=None):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            code, body = routes.get(self.path, (404, "nope"))
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    if tls_dir:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls_dir / "c.pem", tls_dir / "k.pem")
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_candidate_order_matches_installers():
    urls = health.candidate_urls(13018, 10)
    assert len(urls) == 40
    assert urls[:4] == ["http://127.0.0.1:13018/health", "https://127.0.0.1:13018/health",
                        "http://127.0.0.1:13018/api/health", "https://127.0.0.1:13018/api/health"]
    assert urls[-1] == "https://127.0.0.1:13027/api/health"


def test_finds_http_on_later_port_and_skips_404():
    a = serve(BASE + 1, {"/health": (404, "no")})  # wrong path answers 404 only
    b = serve(BASE + 3, {"/api/health": (200, {"status": "ok", "version": "1.0.12"})})
    try:
        p = health.wait_ready(5, urls=health.candidate_urls(BASE, 5), interval_s=0.05)
        assert p.ok and p.url == f"http://127.0.0.1:{BASE + 3}/api/health"
        assert health.body_version(p.body) == "1.0.12"
        assert health.body_shape(p.body) == {"status": "str", "version": "str"}
    finally:
        a.shutdown(); b.shutdown()


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl to make a self-signed cert")
def test_https_self_signed(tmp_path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-keyout", str(tmp_path / "k.pem"), "-out", str(tmp_path / "c.pem")],
                   check=True, capture_output=True)
    s = serve(BASE + 6, {"/health": (200, "OK")}, tls_dir=tmp_path)
    try:
        p = health.wait_ready(5, urls=health.candidate_urls(BASE + 6, 1), interval_s=0.05)
        assert p.ok and p.url == f"https://127.0.0.1:{BASE + 6}/health"
        assert p.body == "OK" and health.body_version(p.body) is None
    finally:
        s.shutdown()


def test_timeout_reports_not_ok_with_fake_clock():
    t = [0.0]

    def get(url, timeout):
        raise ConnectionError

    def sleep(s):
        t[0] += s

    p = health.wait_ready(2, t0=0.0, urls=["http://127.0.0.1:1/health"], get=get, interval_s=0.5,
                          clock=lambda: t[0], sleep=sleep)
    assert not p.ok and p.elapsed_ms == 2000 and p.attempts == 5


def test_cold_start_measured_from_launch(monkeypatch):
    t = [10.0]
    calls = []

    class R:
        status_code = 200
        text = '{"app": {"version": "v1.0.11"}}'

    def get(url, timeout):
        calls.append(url)
        if t[0] < 13.0:
            raise ConnectionError
        return R()

    p = health.wait_ready(60, t0=10.0, urls=["http://127.0.0.1:1/health"], get=get, interval_s=1,
                          clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s))
    assert p.ok and p.elapsed_ms == 3000
    assert health.body_version(p.body) == "1.0.11"


def test_get_loopback_refuses_other_hosts():
    with pytest.raises(ValueError):
        http.get_loopback("https://sparcle.app/health")
