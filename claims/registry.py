"""Load claims/registry.yaml: {release: {slug: entry}}."""

from __future__ import annotations

from pathlib import Path

import yaml

REGISTRY_PATH = Path(__file__).resolve().parent / "registry.yaml"


def load(path: Path | None = None) -> dict[str, dict[str, dict]]:
    p = path or REGISTRY_PATH
    if not p.exists():
        return {}
    doc = yaml.safe_load(p.read_text()) or {}
    out: dict[str, dict[str, dict]] = {}
    for e in doc.get("claims", []):
        out.setdefault(str(e["release"]), {})[e["slug"]] = e
    return out
