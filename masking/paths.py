"""Where generated and captured data lives. Never inside the repo.

Corpus files and captures contain fake secrets. They are harmless, but secret scanners
cannot tell fake from real, so they stay in the shared cache, outside git.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from gate import config

ROOT = config.CACHE_DIR / "masking"
CORPUS = ROOT / "corpus.jsonl"
CAPTURES = ROOT / "captures"
TLS = ROOT / "tls"
PRIVATE = config.PRIVATE_DIR / "masking"


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def new_capture_path(prefix: str = "capture") -> Path:
    CAPTURES.mkdir(parents=True, exist_ok=True)
    return CAPTURES / f"{prefix}-{stamp()}.jsonl"


def assert_outside_repo(p: Path) -> None:
    """Refuse to write generated secrets into the git checkout."""
    p = Path(p).resolve()
    repo = config.REPO_ROOT.resolve()
    if p == repo or repo in p.parents:
        raise SystemExit(
            f"refusing to write {p}: generated fake secrets must stay outside the repo "
            f"(default {CORPUS})"
        )
