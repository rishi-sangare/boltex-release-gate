"""Fetch, verify and unpack the extensions shipped in one Boltex release.

    uv run python -m extension.prep --version 1.0.12

- Downloads bolt-chrome-<ext>.zip and bolt-firefox-<ext>.xpi into the shared cache
  ($BOLTEX_CACHE/<version>/) through gate.http.cached_asset.
- Verifies each file's sha256 against release.json `sha256_github` (GitHub's own digest
  of the uploaded asset). The extension archives are not listed in SHA256SUMS, so that is
  the only published digest we can check here; signatures are the integrity suite's job.
- Unzips each one into a fresh directory under the cache (deleted and recreated every run),
  refusing absolute paths, `..` and symlinks.
- Reads only manifest.json (never the extension's JavaScript) to find the pages and match
  patterns the Playwright suite needs.
- Writes $BOLTEX_CACHE/<version>/extension/prep.json and prints it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import stat
import sys
import zipfile
from pathlib import Path, PurePosixPath

from gate import config, http, release


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def safe_unzip(archive: Path, dest: Path) -> int:
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    root = dest.resolve()
    n = 0
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            name = info.filename
            pp = PurePosixPath(name)
            if pp.is_absolute() or ".." in pp.parts or "\\" in name:
                raise ValueError(f"unsafe path in archive: {name!r}")
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"symlink in archive: {name!r}")
            target = (dest / name).resolve()
            if not str(target).startswith(str(root)):
                raise ValueError(f"path escapes dest: {name!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
            n += 1
    return n


def summarize_manifest(m: dict) -> dict:
    """Only what the browser itself reads from manifest.json: entry points and match patterns."""
    bg = m.get("background") or {}
    action = m.get("action") or m.get("browser_action") or {}
    overrides = m.get("chrome_url_overrides") or {}
    options = (m.get("options_ui") or {}).get("page") or m.get("options_page")
    cs = []
    for c in m.get("content_scripts") or []:
        cs.append(
            {
                "matches": c.get("matches", []),
                "exclude_matches": c.get("exclude_matches", []),
                "run_at": c.get("run_at"),
                "all_frames": c.get("all_frames", False),
                "world": c.get("world"),
                "js_count": len(c.get("js", [])),
                "css_count": len(c.get("css", [])),
            }
        )
    gecko = ((m.get("browser_specific_settings") or m.get("applications") or {}).get("gecko")) or {}
    return {
        "name": m.get("name"),
        "version": m.get("version"),
        "manifest_version": m.get("manifest_version"),
        "background_service_worker": bg.get("service_worker"),
        "background_scripts": bg.get("scripts"),
        "background_page": bg.get("page"),
        "newtab": overrides.get("newtab"),
        "popup": action.get("default_popup"),
        "options": options,
        "content_scripts": cs,
        "permissions": m.get("permissions", []),
        "optional_permissions": m.get("optional_permissions", []),
        "host_permissions": m.get("host_permissions", []),
        "gecko_id": gecko.get("id"),
        "gecko_strict_min_version": gecko.get("strict_min_version"),
        "has_key": "key" in m,
    }


def prep(version: str) -> dict:
    doc = release.load(version)
    ext_versions = doc.get("extension_versions") or {}
    out: dict = {"version": version, "cache": str(config.CACHE_DIR / version), "browsers": {}}
    want = {
        "chrome": f"bolt-chrome-{ext_versions.get('chrome')}.zip",
        "firefox": f"bolt-firefox-{ext_versions.get('firefox')}.xpi",
    }
    for browser, name in want.items():
        a = release.asset(doc, name)
        if a is None:
            out["browsers"][browser] = {"error": f"{name} not in release.json"}
            continue
        path = http.cached_asset(version, name, a["url"], size=a["size"])
        got = sha256_file(path)
        ok = got == a["sha256_github"]
        entry = {
            "asset": name,
            "archive": str(path),
            "size": path.stat().st_size,
            "sha256": got,
            "sha256_github": a["sha256_github"],
            "sha256_ok": ok,
            "signature_asset": a.get("signature_asset"),
        }
        if not ok:
            entry["error"] = "sha256 does not match release.json sha256_github; not unpacked"
            out["browsers"][browser] = entry
            continue
        dest = config.CACHE_DIR / version / "extension" / f"{browser}-unpacked"
        entry["files"] = safe_unzip(path, dest)
        entry["dir"] = str(dest)
        manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8-sig"))
        entry["manifest"] = summarize_manifest(manifest)
        out["browsers"][browser] = entry
    p = config.CACHE_DIR / version / "extension" / "prep.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=2) + "\n")
    out["prep_json"] = str(p)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", required=True)
    args = ap.parse_args(argv)
    out = prep(args.version.lstrip("v"))
    print(json.dumps(out, indent=2))
    bad = [b for b, e in out["browsers"].items() if "error" in e]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
