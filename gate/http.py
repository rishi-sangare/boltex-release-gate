"""One polite HTTP client for the whole gate.

- Sparcle hosts: token bucket capped at 5 requests/second, researcher header on every request.
- GitHub API: uses GITHUB_TOKEN (or `gh auth token`) when present, conditional requests via ETag.
- Downloads stream to disk or straight into hashers, so a 200 MB installer never sits in memory.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

from . import config


class _RateLimiter:
    def __init__(self, rps: float):
        self.min_gap = 1.0 / rps
        self.lock = threading.Lock()
        self.last = 0.0

    def wait(self) -> None:
        with self.lock:
            now = time.monotonic()
            gap = now - self.last
            if gap < self.min_gap:
                time.sleep(self.min_gap - gap)
            self.last = time.monotonic()


_sparcle_limiter = _RateLimiter(config.SPARCLE_MAX_RPS)
_github_token: str | None = None


def is_sparcle_host(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == s or host.endswith("." + s) for s in config.SPARCLE_HOST_SUFFIXES)


def github_token() -> str | None:
    global _github_token
    if _github_token is not None:
        return _github_token or None
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not tok and shutil.which("gh"):
        try:
            tok = subprocess.run(
                ["gh", "auth", "token"], capture_output=True, text=True, timeout=10
            ).stdout.strip()
        except Exception:
            tok = ""
    _github_token = tok or ""
    return _github_token or None


def _headers(url: str, extra: dict | None = None) -> dict:
    h = {"User-Agent": config.USER_AGENT}
    host = (urlparse(url).hostname or "").lower()
    if host == "api.github.com":
        h["Accept"] = "application/vnd.github+json"
        tok = github_token()
        if tok:
            h["Authorization"] = f"Bearer {tok}"
    if is_sparcle_host(url):
        h.update(config.RESEARCHER_HEADER)
    if extra:
        h.update(extra)
    return h


def _before(url: str) -> None:
    if is_sparcle_host(url):
        _sparcle_limiter.wait()


def get(url: str, headers: dict | None = None, timeout: float = 60.0) -> httpx.Response:
    _before(url)
    with httpx.Client(follow_redirects=True, timeout=timeout) as c:
        r = c.get(url, headers=_headers(url, headers))
    # Redirect hops to Sparcle hosts are rare; we count the first request only, which is
    # safe because the limiter's gap is far above one request's latency.
    return r


def post(url: str, json=None, data=None, files=None, content: bytes | None = None,
         headers: dict | None = None, timeout: float = 60.0) -> httpx.Response:
    """POST with the same politeness rules as get(). Redirects are not followed."""
    _before(url)
    with httpx.Client(follow_redirects=False, timeout=timeout) as c:
        return c.post(url, json=json, data=data, files=files, content=content, headers=_headers(url, headers))


def get_json(url: str, etag: str | None = None) -> tuple[int, object | None, str | None]:
    """Returns (status, json-or-None, etag). 304 means unchanged."""
    extra = {"If-None-Match": etag} if etag else None
    r = get(url, headers=extra)
    if r.status_code == 304:
        return 304, None, etag
    r.raise_for_status()
    return r.status_code, r.json(), r.headers.get("ETag")


def get_text(url: str) -> str:
    r = get(url)
    r.raise_for_status()
    return r.text


def get_bytes(url: str) -> bytes:
    r = get(url)
    r.raise_for_status()
    return r.content


def get_range(url: str, start: int, end: int, timeout: float = 120.0) -> bytes:
    """Bytes start..end (inclusive) of a remote file via an HTTP Range request.

    Refuses to read the body unless the server answers 206 with exactly the requested
    length, so a server that ignores Range never turns this into a full download.
    """
    if end < start:
        raise ValueError("end < start")
    want = end - start + 1
    _before(url)
    with httpx.Client(follow_redirects=True, timeout=timeout) as c:
        with c.stream("GET", url, headers=_headers(url, {"Range": f"bytes={start}-{end}"})) as r:
            if r.status_code != 206:
                raise RuntimeError(f"range request not honoured: HTTP {r.status_code}")
            out = bytearray()
            for block in r.iter_bytes(1 << 16):
                out += block
                if len(out) > want:
                    raise RuntimeError("server sent more bytes than requested")
    if len(out) != want:
        raise RuntimeError(f"short range read: {len(out)} of {want} bytes")
    return bytes(out)


def stream_digests(url: str, chunk: int = 1 << 20) -> dict:
    """Download without keeping the bytes: returns size, sha256 and blake2b-512 (hex).

    blake2b-512 is what minisign's prehashed ('ED') signatures sign, so this one pass is
    enough to check both the published SHA256SUMS line and a minisign/Tauri signature.
    """
    _before(url)
    sha = hashlib.sha256()
    b2 = hashlib.blake2b(digest_size=64)
    size = 0
    with httpx.Client(follow_redirects=True, timeout=600.0) as c:
        with c.stream("GET", url, headers=_headers(url)) as r:
            r.raise_for_status()
            for block in r.iter_bytes(chunk):
                sha.update(block)
                b2.update(block)
                size += len(block)
    return {"size": size, "sha256": sha.hexdigest(), "blake2b512": b2.hexdigest()}


def download(url: str, dest: Path, expected_size: int | None = None) -> Path:
    """Download to dest (atomic rename). Skips if dest exists with the expected size."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and expected_size is not None and dest.stat().st_size == expected_size:
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    _before(url)
    with httpx.Client(follow_redirects=True, timeout=600.0) as c:
        with c.stream("GET", url, headers=_headers(url)) as r:
            r.raise_for_status()
            with open(tmp, "wb") as f:
                for block in r.iter_bytes(1 << 20):
                    f.write(block)
    tmp.replace(dest)
    return dest


def cached_asset(version: str, name: str, url: str, size: int | None = None) -> Path:
    """Shared, git-ignored cache of release bytes: $BOLTEX_CACHE/<version>/<name>."""
    return download(url, config.CACHE_DIR / version / name, expected_size=size)


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def get_loopback(url: str, timeout: float = 1.0) -> httpx.Response:
    """GET a service on this machine (e.g. an app's local API with a self-signed cert).

    Only loopback hosts are allowed, so turning certificate checks off cannot leak to the
    network. No proxy, no redirects: a local health endpoint has no reason to send us away.
    """
    host = (urlparse(url).hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(f"get_loopback only talks to loopback hosts, not {host!r}")
    with httpx.Client(verify=False, trust_env=False, follow_redirects=False, timeout=timeout) as c:
        return c.get(url, headers={"User-Agent": config.USER_AGENT})
