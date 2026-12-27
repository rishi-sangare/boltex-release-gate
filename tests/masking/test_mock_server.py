import json
import socket
import ssl

from gate import http
from masking import baseline, score
from masking.mock_ai.server import serve
from masking.mock_ai.tls import ensure_cert

PORT, TLS_PORT = 18511, 18512


def test_server_records_everything(tmp_path):
    cap = tmp_path / "cap.jsonl"
    cert, key = ensure_cert(directory=tmp_path / "tls")
    rec, servers = serve(PORT, cap, bind="127.0.0.1", tls_port=TLS_PORT, cert=cert, key=key, block=False)
    base = f"http://127.0.0.1:{PORT}"
    try:
        r = http.get(f"{base}/", headers={"Host": "chatgpt.com"})
        assert r.status_code == 200 and "Mock Chat" in r.text
        assert http.get(f"{base}/static/app.js").status_code == 200
        assert "make_handler" not in http.get(f"{base}/static/../server.py").text
        r = http.post(f"{base}/api/chat", json={"message": "hello MC-0001-abcd"})
        assert r.json()["ok"] and "hello" not in r.text  # never echoes the message
        assert http.post(f"{base}/api/form", data={"message": "form MC-0002-abcd"}).status_code == 303
        http.post(f"{base}/api/upload", data={"message": "m"}, files={"file": (".env", b"K=v MC-0003-abcd", "text/plain")})
        http.post(f"{base}/_mc/control", json={"type": "attempt", "id": "x"})
        http.get(f"{base}/_mc/control?type=attempt&id=y")
        http.get(f"{base}/p/ag-on-1234")
        http.post(f"{base}/somewhere/else", content=b"raw MC-0004-abcd")
        baseline.ws_send(PORT, "ws MC-0005-abcd")
        # HTTPS with SNI for an AI hostname; no trust store involved
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", TLS_PORT), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname="claude.ai") as s:
                s.sendall(b"GET / HTTP/1.1\r\nHost: claude.ai\r\nConnection: close\r\n\r\n")
                data = b""
                while chunk := s.recv(65536):
                    data += chunk
        assert b"200 OK" in data.split(b"\r\n")[0] and b"Mock Chat" in data
    finally:
        for s in servers:
            s.shutdown()
    recs = score.load_capture(cap)
    kinds = [r["kind"] for r in recs]
    for k in ("page", "chat", "form", "upload", "control", "probe", "other", "ws"):
        assert k in kinds, k
    assert next(r for r in recs if r["kind"] == "page")["host"] == "chatgpt.com"
    up = next(r for r in recs if r["kind"] == "upload")
    assert any(p["filename"] == ".env" and "MC-0003-abcd" in p["text"] for p in up["parts"])
    assert next(r for r in recs if r["kind"] == "probe")["token"] == "ag-on-1234"
    assert sum(r["kind"] == "control" for r in recs) == 2
    assert any(r["kind"] == "page" and r["tls"] for r in recs)
    blob = "\n".join(score.record_text(r) for r in recs)
    for c in ("MC-0001-abcd", "MC-0002-abcd", "MC-0003-abcd", "MC-0004-abcd", "MC-0005-abcd"):
        assert c in blob
    json.dumps(recs)
