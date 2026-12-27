"""The shared release model: releases/<version>/release.json.

Built only from public GitHub release metadata plus the small SHA256SUMS asset.
Every check reads this file instead of calling the GitHub API itself.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from . import config, http, versions

TRIPLE_TO_PLATFORM = {
    "aarch64-apple-darwin": "darwin-aarch64",
    "x86_64-apple-darwin": "darwin-x86_64",
    "x86_64-pc-windows-msvc": "windows-x86_64",
    "x86_64-unknown-linux-gnu": "linux-x86_64",
}

_TRIPLE_RE = "(" + "|".join(re.escape(t) for t in TRIPLE_TO_PLATFORM) + ")"


def classify(name: str) -> dict:
    """Asset name -> {kind, platform, format, signature_of}. Pure function, unit tested."""
    out = {"kind": "other", "platform": "any", "format": None, "signature_of": None}
    if name.endswith(".minisig"):
        out.update(kind="minisig", signature_of=name[: -len(".minisig")])
    elif name.endswith(".sig"):
        out.update(kind="tauri-sig", signature_of=name[: -len(".sig")])
    elif name.endswith(".sigstore.json"):
        out.update(kind="sigstore-bundle", signature_of=name[: -len(".sigstore.json")])
    elif name == "SHA256SUMS":
        out.update(kind="checksums")
    elif name.endswith(".cdx.json"):
        out.update(kind="sbom", format="cyclonedx-json")
    elif name.startswith("latest-enterprise-") and name.endswith(".json"):
        plat = name[len("latest-enterprise-") : -len(".json")]
        out.update(kind="updater-manifest", platform=plat, format="tauri-updater-json")
    elif name == "bolt-extension-compat.json":
        out.update(kind="extension-compat")
    elif name == "bolt-firefox-updates.json":
        out.update(kind="firefox-update-manifest")
    elif re.match(r"bolt-chrome-[\d.]+\.zip$", name):
        out.update(kind="extension", platform="chrome", format="zip")
    elif re.match(r"bolt-firefox(-[\d.]+)?\.xpi$", name):
        out.update(kind="extension", platform="firefox", format="xpi")
    elif name.endswith((".sh", ".ps1")):
        out.update(kind="script", format=name.rsplit(".", 1)[1])
    elif name.endswith(".md"):
        out.update(kind="doc")
    elif m := re.match(r"bolt-[\d.]+-allowlist-(aarch64|x86_64)\.zip$", name):
        out.update(kind="allowlist", platform=f"darwin-{m.group(1)}", format="zip")
    elif m := re.match(rf"bolt-cli-[\d.]+-{_TRIPLE_RE}(\.exe)?$", name):
        out.update(kind="cli", platform=TRIPLE_TO_PLATFORM[m.group(1)], format="exe" if m.group(2) else "bin")
    elif m := re.match(rf"Bolt-Enterprise-[\d.]+-{_TRIPLE_RE}\.(app\.tar\.gz|dmg|pkg|msi|exe|deb|AppImage)$", name):
        fmt = m.group(2)
        kind = "updater-bundle" if fmt == "app.tar.gz" else "desktop-installer"
        out.update(kind=kind, platform=TRIPLE_TO_PLATFORM[m.group(1)], format=fmt)
    return out


def parse_sha256sums(text: str) -> dict[str, str]:
    sums = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            sums[parts[-1].lstrip("*")] = parts[0]
    return sums


def build(rel: dict, previous: str | None) -> dict:
    """GitHub release JSON -> our release.json document."""
    version = rel["tag_name"].lstrip("v")
    assets_by_name = {a["name"]: a for a in rel["assets"]}
    sums: dict[str, str] = {}
    if "SHA256SUMS" in assets_by_name:
        sums = parse_sha256sums(http.get_text(assets_by_name["SHA256SUMS"]["browser_download_url"]))

    names = set(assets_by_name)
    assets = []
    for a in sorted(rel["assets"], key=lambda a: a["name"]):
        c = classify(a["name"])
        sig = None
        for suffix in (".sig", ".minisig"):
            if a["name"] + suffix in names:
                sig = a["name"] + suffix
        digest = a.get("digest") or ""
        assets.append(
            {
                "name": a["name"],
                "size": a["size"],
                "url": a["browser_download_url"],
                "content_type": a.get("content_type"),
                "kind": c["kind"],
                "platform": c["platform"],
                "format": c["format"],
                "signature_of": c["signature_of"],
                "signature_asset": sig,
                "sha256_published": sums.get(a["name"]),
                "sha256_github": digest.split(":", 1)[1] if digest.startswith("sha256:") else None,
                "uploaded_at": a.get("updated_at"),
            }
        )

    ext = {}
    for a in assets:
        if a["kind"] == "extension":
            m = re.search(r"-([\d.]+)\.(zip|xpi)$", a["name"])
            if m:
                ext[a["platform"]] = m.group(1)

    body = rel.get("body") or ""
    return {
        "schema": "boltex-gate/release@1",
        "tag": rel["tag_name"],
        "version": version,
        "previous": previous,
        "published_at": rel["published_at"],
        "html_url": rel["html_url"],
        "prerelease": rel.get("prerelease", False),
        "draft": rel.get("draft", False),
        "notes_sha256": hashlib.sha256(body.encode()).hexdigest(),
        "extension_versions": ext,
        "asset_count": len(assets),
        "total_bytes": sum(a["size"] for a in assets),
        "assets": assets,
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def release_dir(version: str) -> Path:
    return config.RELEASES_DIR / version


def save(doc: dict, notes: str) -> Path:
    d = release_dir(doc["version"])
    d.mkdir(parents=True, exist_ok=True)
    (d / "NOTES.md").write_text(notes if notes.endswith("\n") else notes + "\n")
    p = d / "release.json"
    p.write_text(json.dumps(doc, indent=2) + "\n")
    return p


def load(version: str) -> dict:
    return json.loads((release_dir(version.lstrip("v")) / "release.json").read_text())


def known_versions() -> list[str]:
    if not config.RELEASES_DIR.exists():
        return []
    vs = [p.name for p in config.RELEASES_DIR.iterdir() if (p / "release.json").exists()]
    return sorted(vs, key=versions.key)


def latest() -> str | None:
    vs = known_versions()
    return vs[-1] if vs else None


def asset(doc: dict, name: str) -> dict | None:
    return next((a for a in doc["assets"] if a["name"] == name), None)


def assets_of(doc: dict, kind: str, platform: str | None = None) -> list[dict]:
    return [a for a in doc["assets"] if a["kind"] == kind and (platform is None or a["platform"] == platform)]
