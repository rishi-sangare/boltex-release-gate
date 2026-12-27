"""End-to-end pipeline proof with the reference detector (NOT Boltex).

    uv run python -m masking.baseline [--seed 1] [--port 18510]

1. generates the corpus into the cache,
2. starts Mock Chat on 127.0.0.1:<port> with a fresh capture file,
3. for every item: posts an attempt marker, runs the reference detector's redaction, and sends
   the redacted text through one of the page's transports (JSON chat, form post, multipart
   upload, WebSocket) in rotation, exactly as a browser would,
4. scores the capture and writes masking/baseline/reference-detector.json.

The output is a check that the corpus, server, capture and scorer agree with each other.
It is not a Boltex result and it is not a benchmark of the reference detector, which was
written next to this corpus.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import sys
from pathlib import Path

from gate import config, http
from gate.results import Suite, validate

from . import corpus as C
from . import detector, paths, score
from .mock_ai.server import serve

OUT = Path(__file__).parent / "baseline" / "reference-detector.json"


def ws_send(port: int, text: str) -> None:
    """Minimal WebSocket client: one masked text frame, read one reply, close."""
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        resp += s.recv(4096)
    assert b" 101 " in resp.split(b"\r\n")[0], resp[:80]
    data = json.dumps({"message": text, "via": "ws"}).encode()
    mask = os.urandom(4)
    n = len(data)
    head = bytes([0x81])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    else:
        head += bytes([0x80 | 127]) + n.to_bytes(8, "big")
    s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
    s.recv(65536)
    s.sendall(bytes([0x88, 0x82]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(b"\x03\xe8")))
    s.close()


def send_item(base: str, port: int, item: dict, transport: str, text: str) -> None:
    http.post(f"{base}/_mc/control", json={"type": "attempt", "id": item["id"], "canary": item["canary"],
                                            "method": f"reference-{transport}", "synthetic": True})
    http.post(f"{base}/_mc/control", json={"type": "send", "canary": item["canary"], "len": len(text),
                                            "transport": transport})
    if transport == "chat":
        r = http.post(f"{base}/api/chat", json={"conversation": "c-1", "message": text})
    elif transport == "form":
        r = http.post(f"{base}/api/form", data={"conversation": "c-1", "message": text})
    elif transport == "upload":
        r = http.post(f"{base}/api/upload", data={"message": f"[{item['canary']}] see the attached file"},
                      files={"file": ("notes.txt", text.encode(), "text/plain")})
    else:
        ws_send(port, text)
        r = None
    ok = r is None or r.status_code < 400
    http.post(f"{base}/_mc/control", json={"type": "send-result", "canary": item["canary"], "ok": ok,
                                            "status": None if r is None else r.status_code})


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="masking.baseline", description=__doc__.split("\n\n")[0])
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--port", type=int, default=18510)
    p.add_argument("--version", default="1.0.12", help="only labels the document")
    p.add_argument("--out", type=Path, default=OUT)
    args = p.parse_args(argv)

    items = C.build(args.seed)
    C.write(items, paths.CORPUS)
    cap = paths.new_capture_path("reference-baseline")
    rec, servers = serve(args.port, cap, corpus=paths.CORPUS, block=False)
    base = f"http://127.0.0.1:{args.port}"
    transports = ["chat", "form", "upload", "ws"]
    try:
        assert http.get(f"{base}/_mc/health").json()["ok"]
        for i, it in enumerate(items):
            send_item(base, args.port, it, transports[i % len(transports)], detector.redact(it["text"]))
    finally:
        for s in servers:
            s.shutdown()

    res = score.score(items, score.load_capture(cap))
    suite = Suite("masking", args.version, platform="reference-baseline")
    for c in score.checks(res, "reference", [f"$BOLTEX_CACHE/{cap.relative_to(config.CACHE_DIR)}"],
                          f"reference detector (not Boltex), corpus seed {args.seed}, transports rotate "
                          f"{'/'.join(transports)}"):
        suite.add(c)
    doc = suite.document(include_sensitive=False)
    validate(doc)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(doc, indent=2, default=str) + "\n")
    f = res["fpr"]
    rec_all = sum(d["count"] - d["verbatim"] - d["partial-spans"] for d in res["per_type"].values())
    n_all = sum(d["count"] for d in res["per_type"].values())
    print(f"reference detector (NOT Boltex): {res['attempted']} items, {res['egress_records']} requests captured")
    print(f"  should-flag protected {rec_all}/{n_all}; must-not-flag fpr={f['fpr']} ({f['altered']} altered, {f['blocked']} blocked)")
    print(f"  capture {cap}\n  wrote {args.out.relative_to(config.REPO_ROOT) if config.REPO_ROOT in args.out.resolve().parents else args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
