"""What every integrity check family gets: the release, its keys, and a digest source."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from gate import config, release
from gate.release import parse_sha256sums

from . import assets, keys


@dataclass
class Context:
    version: str
    full: bool  # full: stream-hash every big asset; otherwise metadata and small assets only
    doc: dict = field(init=False)
    previous: str | None = field(init=False)
    script_keys: dict[str, keys.ScriptKeys] = field(init=False)
    sums: dict[str, str] = field(init=False)
    private_notes: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.doc = release.load(self.version)
        self.previous = self.doc.get("previous")
        self.script_keys = {}
        for s in ("install.sh", "install.ps1", "install-cli.sh", "install-cli.ps1"):
            if release.asset(self.doc, s):
                self.script_keys[s] = keys.parse(s, assets.read_text(self.version, s))
        self.sums = (
            parse_sha256sums(assets.read_text(self.version, "SHA256SUMS"))
            if release.asset(self.doc, "SHA256SUMS")
            else {}
        )

    @property
    def keys(self) -> keys.ScriptKeys:
        """The keys this release's own install.sh carries (the reference copy)."""
        return self.script_keys["install.sh"]

    def asset(self, name: str) -> dict | None:
        return release.asset(self.doc, name)

    def of_kind(self, kind: str) -> list[dict]:
        return release.assets_of(self.doc, kind)

    def is_small(self, a: dict) -> bool:
        return a["size"] <= assets.SMALL_LIMIT

    def digests(self, name: str) -> dict | None:
        """Digests if allowed in this mode (small assets always, big ones only when full)."""
        a = self.asset(name)
        if a is None:
            return None
        cached = assets.cache_path(self.version, name)
        if self.full or self.is_small(a) or (cached.exists() and cached.stat().st_size == a["size"]):
            return assets.digests(self.version, name)
        return None

    def cache_dir(self) -> Path:
        return config.CACHE_DIR / self.version


class Timer:
    def __enter__(self):
        self.t0 = time.monotonic()
        return self

    def __exit__(self, *a):
        self.ms = int((time.monotonic() - self.t0) * 1000)
        return False
