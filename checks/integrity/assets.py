"""Getting release bytes: gate.http's limiter and headers, the shared cache, and hashing.

One deviation from gate.http.download/stream_digests: a short *connect* timeout. One of
GitHub's four release-asset IPs was unreachable from the test machine (SYN dropped),
and with gate.http's single 600 s timeout every request that drew that address waited
on it. A 4 s connect timeout lets the socket layer fall over to the next address.
Read timeouts stay long. Requests still go through gate.http._before (rate limit) and
gate.http._headers (User-Agent, researcher header), so the politeness rules hold.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import httpx

from gate import config, http, release

# Anything at or below this size is cached on disk; anything bigger is stream-hashed.
SMALL_LIMIT = 6 * 1024 * 1024
TIMEOUT = httpx.Timeout(600.0, connect=4.0)
RETRIES = 4


def _client() -> httpx.Client:
    return httpx.Client(follow_redirects=True, timeout=TIMEOUT)


def _retrying(fn):
    last = None
    for attempt in range(RETRIES):
        try:
            return fn()
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.RemoteProtocolError) as e:
            last = e
            time.sleep(2 + 3 * attempt)
    raise last


def download(url: str, dest: Path, expected_size: int | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and (expected_size is None or dest.stat().st_size == expected_size):
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")

    def go():
        http._before(url)
        with _client() as c, c.stream("GET", url, headers=http._headers(url)) as r:
            r.raise_for_status()
            with open(tmp, "wb") as f:
                for block in r.iter_bytes(1 << 20):
                    f.write(block)
        if expected_size is not None and tmp.stat().st_size != expected_size:
            raise httpx.RemoteProtocolError(f"short download {tmp.stat().st_size} != {expected_size}")
        tmp.replace(dest)
        return dest

    return _retrying(go)


def stream_digests(url: str) -> dict:
    """Like gate.http.stream_digests: sha256 + blake2b-512 without keeping the bytes."""

    def go():
        http._before(url)
        sha = hashlib.sha256()
        b2 = hashlib.blake2b(digest_size=64)
        size = 0
        t0 = time.monotonic()
        with _client() as c, c.stream("GET", url, headers=http._headers(url)) as r:
            r.raise_for_status()
            for block in r.iter_bytes(1 << 20):
                sha.update(block)
                b2.update(block)
                size += len(block)
        return {"size": size, "sha256": sha.hexdigest(), "blake2b512": b2.hexdigest(),
                "seconds": round(time.monotonic() - t0, 1)}

    return _retrying(go)


def get_bytes(url: str) -> bytes:
    def go():
        http._before(url)
        with _client() as c:
            r = c.get(url, headers=http._headers(url))
        r.raise_for_status()
        return r.content

    return _retrying(go)


def status_of(url: str) -> int:
    """HTTP status after redirects, for 'does this asset exist' (HEAD)."""

    def go():
        http._before(url)
        with _client() as c:
            return c.head(url, headers=http._headers(url)).status_code

    return _retrying(go)


def cache_path(version: str, name: str) -> Path:
    return config.CACHE_DIR / version / name


def meta(version: str, name: str) -> dict:
    a = release.asset(release.load(version), name)
    if a is None:
        raise KeyError(f"{name} is not an asset of {version}")
    return a


def fetch(version: str, name: str) -> Path:
    """Cache one asset of a recorded release and return its path."""
    a = meta(version, name)
    return download(a["url"], cache_path(version, name), a["size"])


def read_bytes(version: str, name: str) -> bytes:
    return fetch(version, name).read_bytes()


def read_text(version: str, name: str) -> str:
    return read_bytes(version, name).decode("utf-8")


def file_digests(path: Path) -> dict:
    sha = hashlib.sha256()
    b2 = hashlib.blake2b(digest_size=64)
    size = 0
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            sha.update(block)
            b2.update(block)
            size += len(block)
    return {"size": size, "sha256": sha.hexdigest(), "blake2b512": b2.hexdigest()}


_digest_memo: dict[tuple[str, str], dict] = {}


def digests(version: str, name: str) -> dict:
    """sha256 + blake2b-512 of an asset: from the cache if it is there, else streamed."""
    k = (version, name)
    if k in _digest_memo:
        return _digest_memo[k]
    a = meta(version, name)
    p = cache_path(version, name)
    if p.exists() and p.stat().st_size == a["size"]:
        d = file_digests(p) | {"source": "cache"}
    elif a["size"] <= SMALL_LIMIT:
        d = file_digests(fetch(version, name)) | {"source": "cache"}
    else:
        # Streamed digests are remembered on disk next to the cache, so a re-run does not
        # download 1.4 GB again. Keyed by size and GitHub's digest, so a re-uploaded asset
        # is streamed afresh.
        memo_path = config.CACHE_DIR / version / ".stream-digests.json"
        memo = json.loads(memo_path.read_text()) if memo_path.exists() else {}
        m = memo.get(name)
        if m and m.get("size") == a["size"] and m.get("github") == a.get("sha256_github"):
            d = {k: m[k] for k in ("size", "sha256", "blake2b512", "seconds")} | {
                "source": "stream", "streamed_at": m.get("streamed_at")}
        else:
            d = stream_digests(a["url"]) | {"source": "stream"}
            d["streamed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            memo[name] = {k: d[k] for k in ("size", "sha256", "blake2b512", "seconds", "streamed_at")} | {
                "github": a.get("sha256_github")}
            memo_path.parent.mkdir(parents=True, exist_ok=True)
            memo_path.write_text(json.dumps(memo, indent=1))
    _digest_memo[k] = d
    return d
