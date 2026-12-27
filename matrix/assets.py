"""Pick a release asset for this platform and format, download it, check its sha256."""

from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Callable

from gate import http, release


def pick(doc: dict, platform: str, fmt: str, kind: str = "desktop-installer") -> dict:
    """The one asset of `kind` for platform+format. Raises if there is not exactly one."""
    found = [a for a in doc["assets"] if a["kind"] == kind and a["platform"] == platform
             and (fmt is None or a["format"] == fmt)]
    if len(found) != 1:
        raise LookupError(f"{doc['version']}: expected one {kind} {fmt} for {platform}, found {len(found)}")
    return found[0]


def expected_sha256(a: dict) -> tuple[str | None, str | None]:
    """(sha256, source). Prefer the signed SHA256SUMS line; fall back to GitHub's digest."""
    if a.get("sha256_published"):
        return a["sha256_published"].lower(), "SHA256SUMS"
    if a.get("sha256_github"):
        return a["sha256_github"].lower(), "github-digest"
    return None, None


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch(version: str, a: dict, downloader: Callable = http.cached_asset) -> dict:
    """Download (into $BOLTEX_CACHE/<version>/) and verify. ok=False on a mismatch."""
    t0 = time.monotonic()
    path = downloader(version, a["name"], a["url"], a["size"])
    dl_ms = int((time.monotonic() - t0) * 1000)
    exp, source = expected_sha256(a)
    actual = sha256_file(path)
    ok = exp is not None and actual == exp and Path(path).stat().st_size == a["size"]
    return {
        "ok": ok,
        "asset": a["name"],
        "path": str(path),
        "size": Path(path).stat().st_size,
        "expected_size": a["size"],
        "sha256": actual,
        "sha256_expected": exp,
        "sha256_source": source,
        "also_matches_github_digest": (a.get("sha256_github") or "").lower() == actual,
        "download_ms": dl_ms,
    }


def load_release(version: str) -> dict:
    return release.load(version)
