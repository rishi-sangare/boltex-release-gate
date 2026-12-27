"""uv run python -m masking.mock_ai --port 18500 [--tls-port 18501] [--corpus PATH] [--capture PATH]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .. import paths
from .server import serve
from .tls import AI_HOSTS, LOCAL_HOSTS


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="masking.mock_ai", description="Mock Chat: local AI-chat-like page that records every request")
    p.add_argument("--port", type=int, default=18500)
    p.add_argument("--tls-port", type=int, default=None, help="also serve HTTPS here (self-signed unless --cert/--key)")
    p.add_argument("--cert", type=Path)
    p.add_argument("--key", type=Path)
    p.add_argument("--bind", default="127.0.0.1", help="0.0.0.0 or a LAN IP only for the air-gap probe")
    p.add_argument("--corpus", type=Path, default=paths.CORPUS, help="served at /corpus.jsonl for autoplay")
    p.add_argument("--capture", type=Path, default=None, help="JSONL capture file (default: new file in the cache)")
    args = p.parse_args(argv)
    capture = args.capture or paths.new_capture_path("mock-chat")
    paths.assert_outside_repo(capture)
    print(f"Mock Chat on http://{args.bind}:{args.port}/  (also http://chat.localhost:{args.port}/)")
    if args.tls_port:
        print(f"          and https://{args.bind}:{args.tls_port}/  (certificate SANs: "
              f"{', '.join(LOCAL_HOSTS + AI_HOSTS)})")
    print(f"capture -> {capture}")
    print(f"corpus  <- {args.corpus}{'' if args.corpus.exists() else '  (missing: autoplay disabled)'}")
    sys.stdout.flush()
    serve(args.port, capture, corpus=args.corpus, bind=args.bind, tls_port=args.tls_port,
          cert=args.cert, key=args.key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
