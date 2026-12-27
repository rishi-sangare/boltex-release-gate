"""Release watcher.

Polls the public GitHub releases list for SparcleHQ/sparcle.app at most once every
30 minutes (state in releases/.watch-state.json, conditional request with ETag),
records every 1.0.x release it has not seen as releases/<version>/release.json, and
prints the new versions so CI can fan out the suites.

A release can change after publishing (assets re-uploaded). We store the asset list
and GitHub's own sha256 digests, so `gate watch` also reports drift on known releases.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone

from . import config, http, release, versions

STATE = config.RELEASES_DIR / ".watch-state.json"


def _load_state() -> dict:
    if STATE.exists():
        return json.loads(STATE.read_text())
    return {}


def _save_state(st: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(st, indent=2) + "\n")


def fetch_releases(etag: str | None) -> tuple[int, list | None, str | None]:
    return http.get_json(f"{config.RELEASES_API}?per_page=100", etag=etag)


def tracked(rels: list[dict]) -> list[dict]:
    out = [
        r
        for r in rels
        if not r.get("draft") and not r.get("prerelease") and versions.ge(r["tag_name"], config.FIRST_TRACKED)
    ]
    return sorted(out, key=lambda r: versions.key(r["tag_name"]))


def drift(old: dict, rel: dict) -> list[str]:
    """Differences between a stored release.json and what GitHub serves now."""
    notes = []
    old_assets = {a["name"]: a for a in old["assets"]}
    new_assets = {a["name"]: a for a in rel["assets"]}
    for n in sorted(set(old_assets) - set(new_assets)):
        notes.append(f"asset removed: {n}")
    for n in sorted(set(new_assets) - set(old_assets)):
        notes.append(f"asset added: {n}")
    for n in sorted(set(old_assets) & set(new_assets)):
        o, a = old_assets[n], new_assets[n]
        nd = (a.get("digest") or "").removeprefix("sha256:") or None
        if o["size"] != a["size"] or (o.get("sha256_github") and nd and o["sha256_github"] != nd):
            notes.append(f"asset replaced: {n} ({o['size']} -> {a['size']} bytes)")
    return notes


def watch(force: bool = False, rebuild: bool = False) -> dict:
    st = _load_state()
    last = st.get("last_checked_epoch", 0)
    if not force and time.time() - last < config.MIN_POLL_INTERVAL_S:
        wait = int(config.MIN_POLL_INTERVAL_S - (time.time() - last))
        return {"skipped": True, "reason": f"polled {int(time.time() - last)} s ago; next poll allowed in {wait} s",
                "new": [], "drift": {}}

    status, rels, etag = fetch_releases(None if (force or rebuild) else st.get("etag"))
    st["last_checked_epoch"] = int(time.time())
    st["last_checked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if status == 304:
        _save_state(st)
        return {"skipped": False, "unchanged": True, "new": [], "drift": {}}
    st["etag"] = etag

    known = set(release.known_versions())
    rels = tracked(rels or [])
    new, drifted = [], {}
    prev = None
    for r in rels:
        v = r["tag_name"].lstrip("v")
        if v not in known or rebuild:
            doc = release.build(r, previous=prev)
            release.save(doc, r.get("body") or "")
            if v not in known:
                new.append(v)
        else:
            d = drift(release.load(v), r)
            if d:
                drifted[v] = d
        prev = v
    st["latest"] = rels[-1]["tag_name"].lstrip("v") if rels else None
    _save_state(st)
    return {"skipped": False, "unchanged": False, "new": new, "drift": drifted, "latest": st["latest"]}
