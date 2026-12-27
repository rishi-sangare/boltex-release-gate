"""Readiness probe for the app's local API, the same way Sparcle's installers do it.

install.sh / install.ps1 poll 127.0.0.1 ports 13018..13027, paths /health and
/api/health, plain http first and then https with the sidecar's self-signed cert.
A 2xx answer means ready. We only ever send GET to these two read-only paths.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from gate import http

from . import config

VERSION_RE = re.compile(r"(?<![\d.])(\d+\.\d+\.\d+)(?![\d])")


@dataclass
class Probe:
    url: str | None = None
    status: int | None = None
    body: object = None
    elapsed_ms: int | None = None
    attempts: int = 0
    tried: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.url is not None


def candidate_urls(port_base: int | None = None, port_range: int | None = None) -> list[str]:
    base = config.PORT_BASE if port_base is None else port_base
    rng = config.PORT_RANGE if port_range is None else port_range
    out = []
    for port in range(base, base + rng):
        for path in config.HEALTH_PATHS:
            for scheme in config.SCHEMES:
                out.append(f"{scheme}://127.0.0.1:{port}{path}")
    return out


def _parse_body(text: str) -> object:
    try:
        return json.loads(text)
    except ValueError:
        return text[:500]


def probe_once(urls: list[str], get: Callable = http.get_loopback, timeout: float = 0.5) -> Probe:
    p = Probe()
    for url in urls:
        p.attempts += 1
        try:
            r = get(url, timeout=timeout)
        except Exception:
            continue
        if 200 <= r.status_code < 300:
            p.url, p.status, p.body = url, r.status_code, _parse_body(r.text)
            return p
    return p


def wait_ready(
    timeout_s: float,
    t0: float | None = None,
    urls: list[str] | None = None,
    get: Callable = http.get_loopback,
    interval_s: float = 0.25,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Probe:
    """Poll until a health URL answers 2xx. elapsed_ms is measured from t0 (the launch)."""
    t0 = clock() if t0 is None else t0
    urls = urls or candidate_urls()
    attempts = 0
    while True:
        p = probe_once(urls, get=get)
        attempts += p.attempts
        if p.ok:
            p.elapsed_ms = int((clock() - t0) * 1000)
            p.attempts = attempts
            return p
        if clock() - t0 >= timeout_s:
            return Probe(attempts=attempts, elapsed_ms=int((clock() - t0) * 1000))
        sleep(interval_s)


def body_version(body: object) -> str | None:
    """A version the health response reports about itself, if it reports one."""
    if isinstance(body, dict):
        for key in ("version", "app_version", "appVersion", "build_version", "api_version"):
            v = body.get(key)
            if isinstance(v, str) and VERSION_RE.search(v):
                return VERSION_RE.search(v).group(1)
        for v in body.values():
            if isinstance(v, dict):
                got = body_version(v)
                if got:
                    return got
    return None


def body_shape(body: object) -> object:
    """What the response looked like, without values (safe for public results)."""
    if isinstance(body, dict):
        return {k: type(v).__name__ for k, v in list(body.items())[:30]}
    if isinstance(body, str):
        return f"text ({len(body)} chars)"
    return type(body).__name__
