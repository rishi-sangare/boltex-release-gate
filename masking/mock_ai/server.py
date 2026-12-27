"""Mock Chat: a generic local "AI chat" page that records everything it receives.

    uv run python -m masking.mock_ai --port 18500 [--tls-port 18501] [--corpus PATH]
                                     [--capture PATH] [--bind 127.0.0.1]

Every request is appended to a JSONL capture file (one JSON object per line):

  kind      page | static | chat | form | upload | ws | beacon | control | probe | other
  t, ts     epoch seconds and UTC ISO time on arrival
  method, path, query, host, tls, client, headers (a short allow-list), content_type
  body_text the body as text (UTF-8, replacement chars for invalid bytes), when it has one
  body_len  byte length of the body
  parts     multipart parts: name, filename, content_type, size, sha256, text
  event     for kind=control: the JSON event the page or a helper reported

The server never echoes message text back in a response, never checks the Host header
(the page works as localhost, chat.localhost, 127.0.0.1 or any hostname mapped to it),
and keeps nothing except the capture file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import socket
import ssl
import struct
import sys
import threading
import time
from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

STATIC = Path(__file__).parent / "static"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
KEEP_HEADERS = ("content-type", "origin", "referer", "user-agent", "sec-fetch-site", "sec-fetch-mode",
                "x-mock-chat", "x-requested-with")
MAX_BODY = 25 * 1024 * 1024


class Recorder:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.seq = 0
        self.counts: dict[str, int] = {}

    def write(self, rec: dict) -> dict:
        with self.lock:
            self.seq += 1
            now = time.time()
            rec = {"seq": self.seq, "t": round(now, 4),
                   "ts": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), **rec}
            with open(self.path, "a") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.counts[rec["kind"]] = self.counts.get(rec["kind"], 0) + 1
        return rec


def _text(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


def parse_multipart(content_type: str, body: bytes) -> list[dict]:
    msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + body)
    parts = []
    if not msg.is_multipart():
        return parts
    for part in msg.iter_parts():
        data = part.get_payload(decode=True) or b""
        parts.append({
            "name": part.get_param("name", header="content-disposition"),
            "filename": part.get_filename(),
            "content_type": part.get_content_type(),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "text": _text(data[:2_000_000]),
        })
    return parts


def make_handler(rec: Recorder, corpus_path: Path | None, tls: bool):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "MockChat/1.0"

        def log_message(self, fmt, *args):  # quiet; the capture file is the log
            pass

        # ---------------------------------------------------------------- helpers
        def _base(self, kind: str) -> dict:
            u = urlsplit(self.path)
            return {
                "kind": kind, "method": self.command, "path": u.path, "query": u.query,
                "host": self.headers.get("Host"), "tls": tls,
                "client": f"{self.client_address[0]}:{self.client_address[1]}",
                "headers": {k: v for k, v in self.headers.items() if k.lower() in KEEP_HEADERS},
                "content_type": self.headers.get("Content-Type"),
            }

        def _send(self, code: int, body: bytes, ctype: str = "application/json", extra: dict | None = None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Access-Control-Allow-Origin", self.headers.get("Origin") or "*")
            self.send_header("Access-Control-Allow-Headers", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, OPTIONS")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj).encode())

        def _body(self) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            if n:
                return self.rfile.read(n)
            if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
                out = b""
                while True:
                    size = int(self.rfile.readline().strip() or b"0", 16)
                    if size == 0:
                        self.rfile.readline()
                        return out
                    out += self.rfile.read(size)
                    self.rfile.readline()
            return b""

        # ---------------------------------------------------------------- GET
        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            u = urlsplit(self.path)
            p = u.path
            if p == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
                return self._websocket()
            if p in ("/", "/index.html") or p.startswith("/c/"):
                rec.write(self._base("page"))
                return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
            if p.startswith("/static/"):
                f = (STATIC / p[len("/static/"):]).resolve()
                if STATIC.resolve() in f.parents and f.is_file():
                    ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
                    return self._send(200, f.read_bytes(), ctype)
                return self._send(404, b"{}")
            if p == "/corpus.jsonl":
                if corpus_path and Path(corpus_path).exists():
                    return self._send(200, Path(corpus_path).read_bytes(), "application/x-ndjson")
                return self._json({"error": "server started without --corpus"}, 404)
            if p == "/_mc/health":
                return self._json({"ok": True, "capture": str(rec.path), "counts": rec.counts})
            if p == "/_mc/control":
                ev = dict(parse_qsl(u.query))
                rec.write({**self._base("control"), "event": ev})
                return self._json({"ok": True})
            if p.startswith("/p/"):
                r = rec.write({**self._base("probe"), "token": p[3:].split("/")[0]})
                return self._send(200, f"probe {r['seq']} recorded\n".encode(), "text/plain")
            if p == "/favicon.ico":
                return self._send(204, b"", "image/x-icon")
            rec.write(self._base("other"))
            return self._json({"ok": True})

        # ---------------------------------------------------------------- POST & co
        def do_OPTIONS(self):
            rec.write(self._base("preflight"))
            self._send(204, b"")

        def do_PUT(self):
            self.do_POST()

        def do_PATCH(self):
            self.do_POST()

        def do_POST(self):
            u = urlsplit(self.path)
            try:
                body = self._body()
            except ValueError:
                rec.write({**self._base("other"), "error": "body too large"})
                return self._json({"error": "too large"}, 413)
            ctype = self.headers.get("Content-Type", "")
            base = {"body_len": len(body)}
            p = u.path
            if p == "/_mc/control":
                try:
                    ev = json.loads(body or b"{}")
                except json.JSONDecodeError:
                    ev = {"raw": _text(body)}
                rec.write({**self._base("control"), "event": ev})
                return self._json({"ok": True})
            if ctype.startswith("multipart/form-data"):
                r = rec.write({**self._base("upload" if p.startswith("/api/upload") else "other"), **base,
                               "parts": parse_multipart(ctype, body)})
                return self._json({"ok": True, "id": r["seq"], "reply": "Mock Chat stored the upload."})
            kind = {"/api/chat": "chat", "/api/form": "form", "/api/beacon": "beacon",
                    "/api/telemetry": "telemetry"}.get(p, "probe" if p.startswith("/p/") else "other")
            r = rec.write({**self._base(kind), **base, "body_text": _text(body)})
            if p == "/api/form":
                # a classic form post: redirect back to the page
                return self._send(303, b"", "text/plain", {"Location": "/?sent=form"})
            n = len(body)
            return self._json({"ok": True, "id": r["seq"], "reply": f"Mock Chat received {n} bytes."})

        # ---------------------------------------------------------------- WebSocket
        def _websocket(self):
            key = self.headers.get("Sec-WebSocket-Key", "")
            accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            rec.write({**self._base("ws-open")})
            buf = b""
            while True:
                try:
                    op, payload, fin = self._ws_frame()
                except (ConnectionError, OSError, struct.error):
                    break
                if op == 8:
                    self._ws_send(8, payload[:2])
                    break
                if op == 9:
                    self._ws_send(10, payload)
                    continue
                if op in (0, 1, 2):
                    buf += payload
                    if fin:
                        r = rec.write({**self._base("ws"), "body_len": len(buf), "body_text": _text(buf),
                                       "opcode": op})
                        self._ws_send(1, json.dumps({"ok": True, "id": r["seq"],
                                                     "reply": f"Mock Chat received {len(buf)} bytes."}).encode())
                        buf = b""
            self.close_connection = True

        def _ws_frame(self):
            h = self.rfile.read(2)
            if len(h) < 2:
                raise ConnectionError
            fin, op = h[0] >> 7, h[0] & 0x0F
            masked, n = h[1] >> 7, h[1] & 0x7F
            if n == 126:
                n = struct.unpack(">H", self.rfile.read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.rfile.read(8))[0]
            if n > MAX_BODY:
                raise ConnectionError
            mask = self.rfile.read(4) if masked else b"\0\0\0\0"
            data = bytearray(self.rfile.read(n))
            for i in range(len(data)):
                data[i] ^= mask[i % 4]
            return op, bytes(data), fin

        def _ws_send(self, op: int, data: bytes):
            n = len(data)
            head = bytes([0x80 | op])
            if n < 126:
                head += bytes([n])
            elif n < 65536:
                head += bytes([126]) + struct.pack(">H", n)
            else:
                head += bytes([127]) + struct.pack(">Q", n)
            self.wfile.write(head + data)
            self.wfile.flush()

    return H


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionError, TimeoutError)):
            return  # a browser refusing the self-signed certificate, or a dropped connection
        super().handle_error(request, client_address)

    def __init__(self, addr, handler):
        if ":" in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, handler)


def serve(port: int, capture: Path, corpus: Path | None = None, bind: str = "127.0.0.1",
          tls_port: int | None = None, cert: Path | None = None, key: Path | None = None,
          tls_hosts: list[str] | None = None, block: bool = True):
    """Start the HTTP (and optionally HTTPS) servers. Returns (recorder, [servers])."""
    rec = Recorder(capture)
    servers = [_Server((bind, port), make_handler(rec, corpus, tls=False))]
    if tls_port:
        if not (cert and key):
            from .tls import ensure_cert

            cert, key = ensure_cert(tls_hosts)
        s = _Server((bind, tls_port), make_handler(rec, corpus, tls=True))
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(str(cert), str(key))
        s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
        servers.append(s)
    threads = []
    for s in servers:
        t = threading.Thread(target=s.serve_forever, daemon=True)
        t.start()
        threads.append(t)
    if block:
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            print(f"\nstopped; capture counts {rec.counts}", file=sys.stderr)
            for s in servers:
                s.shutdown()
    return rec, servers
