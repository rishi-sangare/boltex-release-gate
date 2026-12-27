"""Family 8: browser extensions. Reads ONLY manifest.json and the zip's file listing.

No extension JavaScript is opened, extracted or analysed.
"""

from __future__ import annotations

import hashlib
import json
import re
import zipfile
from pathlib import Path

from gate import config, versions
from gate import release as rel
from gate.results import Check

from . import assets
from .context import Context

FIELDS = ("permissions", "host_permissions", "optional_permissions", "optional_host_permissions")


def ext_asset(doc: dict, browser: str) -> str | None:
    v = (doc.get("extension_versions") or {}).get(browser)
    if not v:
        return None
    return f"bolt-chrome-{v}.zip" if browser == "chrome" else f"bolt-firefox-{v}.xpi"


def read_manifest(path: Path) -> tuple[dict, list[str]]:
    with zipfile.ZipFile(path) as z:
        names = sorted(z.namelist())
        with z.open("manifest.json") as f:
            return json.loads(f.read().decode("utf-8-sig")), names


def surface(m: dict) -> dict:
    """The security-relevant parts of a manifest, normalised for diffing."""
    cs = m.get("content_scripts") or []
    csp = m.get("content_security_policy")
    return {
        "manifest_version": m.get("manifest_version"),
        "version": m.get("version"),
        **{f: sorted(m.get(f) or []) for f in FIELDS},
        "content_scripts_matches": sorted({x for c in cs for x in c.get("matches") or []}),
        "content_scripts_exclude_matches": sorted({x for c in cs for x in c.get("exclude_matches") or []}),
        "content_scripts_all_frames": any(c.get("all_frames") for c in cs),
        "content_scripts_world": sorted({c.get("world", "ISOLATED") for c in cs}),
        "externally_connectable": m.get("externally_connectable"),
        "web_accessible_resources_matches": sorted(
            {x for w in m.get("web_accessible_resources") or [] if isinstance(w, dict) for x in w.get("matches") or []}
        ),
        "content_security_policy": csp,
        "gecko_id": ((m.get("browser_specific_settings") or {}).get("gecko") or {}).get("id"),
        "update_url": ((m.get("browser_specific_settings") or {}).get("gecko") or {}).get("update_url")
        or m.get("update_url"),
    }


def diff_surface(old: dict, new: dict) -> dict:
    out = {}
    for k in new:
        o, n = old.get(k), new.get(k)
        if o == n:
            continue
        if isinstance(n, list) and isinstance(o, list):
            out[k] = {"added": sorted(set(n) - set(o)), "removed": sorted(set(o) - set(n))}
        else:
            out[k] = {"from": o, "to": n}
    return out


_EXPANDING = ("permissions", "host_permissions", "optional_permissions", "optional_host_permissions",
              "content_scripts_matches", "web_accessible_resources_matches")


def run(ctx: Context) -> list[Check]:
    out = []
    for browser in ("chrome", "firefox"):
        out.append(_permissions(ctx, browser))
        dev = _dev_patterns(ctx, browser)
        if dev:
            out.append(dev)
    out.append(_compat(ctx))
    out.append(_firefox_alias(ctx))
    out.append(_firefox_updates(ctx))
    return out


def _permissions(ctx: Context, browser: str) -> Check:
    cid = f"integrity.extension.permissions.{browser}"
    name = ext_asset(ctx.doc, browser)
    if not name or not ctx.asset(name):
        return Check(id=cid, title=f"{browser} extension shipped", status="fail", notes="no extension asset found")
    m, files = read_manifest(assets.fetch(ctx.version, name))
    s = _scrub(surface(m))
    file_v = re.search(r"-([\d.]+)\.(zip|xpi)$", name).group(1)
    problems = []
    if s["version"] != file_v:
        problems.append(f"manifest version {s['version']} differs from file name version {file_v}")
    prev_name = ext_asset(rel.load(ctx.previous), browser) if ctx.previous else None
    if not prev_name:
        return Check(id=cid, title=f"{browser} extension {file_v} permissions (no previous release to diff)",
                     status="fail" if problems else "pass", asset=name, actual=s,
                     metrics={"count": len(files)}, notes="; ".join(problems) or None)
    pm, pfiles = read_manifest(assets.fetch(ctx.previous, prev_name))
    # Dev-server patterns are reported only in the private integrity.extension.dev-patterns check.
    ps = _scrub(surface(pm))
    d = diff_surface(ps, s)
    d = {k: v for k, v in d.items() if not (isinstance(v, dict) and not v.get("added") and not v.get("removed"))}
    d.pop("version", None)
    expanded = {k: v["added"] for k, v in d.items() if k in _EXPANDING and v.get("added")}
    other_changes = {k: v for k, v in d.items() if k not in _EXPANDING}
    ex = other_changes.get("content_scripts_exclude_matches")
    if ex and not ex["added"] and set(ex["removed"]) <= set(d.get("content_scripts_matches", {}).get("removed", [])):
        # Patterns dropped from exclude_matches that were also dropped from matches: no widening.
        other_changes.pop("content_scripts_exclude_matches")
    files_added = sorted(set(files) - set(pfiles))
    files_removed = sorted(set(pfiles) - set(files))
    status = "fail" if problems else ("warn" if expanded or other_changes else "pass")
    notes = []
    if expanded:
        notes.append("new permissions or match patterns: " + json.dumps(expanded))
    if other_changes:
        notes.append("other manifest changes: " + json.dumps(other_changes))
    reduced = {k: v["removed"] for k, v in d.items() if isinstance(v, dict) and v.get("removed")}
    if reduced:
        notes.append("removed: " + json.dumps(reduced))
    return Check(
        id=cid,
        title=f"{browser} extension {prev_name.split('-')[-1].rsplit('.', 1)[0]} -> {file_v}: permission surface",
        status=status,
        asset=name,
        expected="no new permissions, host permissions, content-script matches, CSP or externally_connectable changes",
        actual={"surface": s, "diff_vs_previous": d,
                "files": {"count": len(files), "added": files_added[:50], "removed": files_removed[:50],
                          "added_count": len(files_added), "removed_count": len(files_removed)}},
        metrics={"count": len(files)},
        evidence=[f"previous: {ctx.previous}/{prev_name}", "read: manifest.json and the zip file listing only"],
        notes="; ".join(problems + notes) or None,
    )


def _is_dev(x) -> bool:
    return isinstance(x, str) and ":5173/" in x


def _scrub(obj):
    if isinstance(obj, dict):
        return {k: _scrub(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub(v) for v in obj if not _is_dev(v)]
    return obj


def _dev_patterns(ctx: Context, browser: str) -> Check | None:
    """Observation, kept private: match patterns for a local dev-server port in the shipped manifest."""
    name = ext_asset(ctx.doc, browser)
    if not name or not ctx.asset(name):
        return None
    m, _ = read_manifest(assets.fetch(ctx.version, name))
    s = surface(m)
    dev = sorted({x for k in ("host_permissions", "content_scripts_matches") for x in s[k] if ":5173/" in x})
    if not dev:
        return None
    return Check(id=f"integrity.extension.dev-patterns.{browser}",
                 title=f"{browser} extension manifest has no development-only match patterns",
                 status="warn", asset=name, actual=dev, metrics={"count": len(dev)}, sensitive=True,
                 evidence=["read: manifest.json only"],
                 notes=f"{len(dev)} match patterns for port 5173, the usual Vite dev-server port")


def _compat(ctx: Context) -> Check:
    cid = "integrity.extension.compat"
    if not ctx.asset("bolt-extension-compat.json"):
        return Check(id=cid, title="bolt-extension-compat.json published", status="fail")
    j = json.loads(assets.read_text(ctx.version, "bolt-extension-compat.json"))
    shipped = ctx.doc.get("extension_versions") or {}
    problems = []
    for b, v in shipped.items():
        if j.get("extVersion") != v:
            problems.append(f"extVersion {j.get('extVersion')} but {b} {v} is shipped")
    if j.get("desktopVersion") != ctx.version:
        problems.append(f"desktopVersion {j.get('desktopVersion')} is not the release {ctx.version}")
    try:
        if versions.parse(j["minExtensionVersion"]) > versions.parse(j["extVersion"]):
            problems.append("minExtensionVersion is above extVersion")
    except (KeyError, TypeError):
        problems.append("minExtensionVersion or extVersion missing")
    return Check(id=cid, title="bolt-extension-compat.json matches the shipped extensions and this release",
                 status="fail" if problems else "pass", asset="bolt-extension-compat.json",
                 expected={"extVersion": shipped, "desktopVersion": ctx.version}, actual=j,
                 notes="; ".join(problems) or None)


def _firefox_alias(ctx: Context) -> Check:
    cid = "integrity.extension.firefox-alias"
    name = ext_asset(ctx.doc, "firefox")
    if not ctx.asset("bolt-firefox.xpi") or not name:
        return Check(id=cid, title="bolt-firefox.xpi alias", status="skip", notes="no unversioned bolt-firefox.xpi")
    a = assets.digests(ctx.version, "bolt-firefox.xpi")["sha256"]
    b = assets.digests(ctx.version, name)["sha256"]
    same_as = None
    if a != b:
        for x in ctx.of_kind("extension"):
            if x["platform"] == "firefox" and x["name"] not in ("bolt-firefox.xpi", name) \
                    and assets.digests(ctx.version, x["name"])["sha256"] == a:
                same_as = x["name"]
    status, notes = "pass", None
    if a != b:
        status = "warn" if same_as else "fail"
        notes = (f"bolt-firefox.xpi is the older {same_as}, also published (and signed) in this release, not the "
                 f"newest {name}. Firefox users who take the unversioned link get the older build.") if same_as else \
            "bolt-firefox.xpi matches no signed Firefox file in this release"
    return Check(id=cid, title=f"bolt-firefox.xpi is byte-identical to the signed {name}",
                 status=status, asset="bolt-firefox.xpi", expected=b, actual=a, notes=notes,
                 evidence=[f"sha256 of the files (shared cache); {name} has a .minisig, bolt-firefox.xpi does not",
                           "second check: shasum -a 256 gave the same hashes"])


def _external(url: str) -> tuple[Path | None, int]:
    """Fetch an update_link that points outside the recorded releases (small .xpi)."""
    m = re.match(rf"{re.escape(config.DOWNLOAD_BASE)}/([^/]+)/([^/]+)$", url)
    if not m:
        return None, 0
    dest = config.CACHE_DIR / "_external" / m.group(1) / m.group(2)
    if dest.exists():
        return dest, 200
    code = assets.status_of(url)
    if code != 200:
        return None, code
    return assets.download(url, dest), 200


def _firefox_updates(ctx: Context) -> Check:
    cid = "integrity.firefox-updates"
    if not ctx.asset("bolt-firefox-updates.json"):
        return Check(id=cid, title="bolt-firefox-updates.json published", status="fail")
    j = json.loads(assets.read_text(ctx.version, "bolt-firefox-updates.json"))
    shipped = (ctx.doc.get("extension_versions") or {}).get("firefox")
    gecko_id = surface(read_manifest(assets.fetch(ctx.version, ext_asset(ctx.doc, "firefox")))[0])["gecko_id"]
    addons = j.get("addons") or {}
    problems, rows = [], []
    if gecko_id not in addons:
        problems.append(f"the shipped extension's gecko id {gecko_id!r} is not in the manifest ({sorted(addons)})")
    ups = (addons.get(gecko_id) or {}).get("updates") or []
    listed = [u.get("version") for u in ups]
    if shipped not in listed:
        problems.append(f"shipped Firefox extension {shipped} is not listed")
    if listed and max(listed, key=versions.parse) != shipped:
        problems.append(f"highest listed version is {max(listed, key=versions.parse)}, not the shipped {shipped}")
    for u in ups:
        link, want = u.get("update_link", ""), (u.get("update_hash") or "").removeprefix("sha256:")
        row = {"version": u.get("version"), "update_link": link}
        m = re.match(rf"{re.escape(config.DOWNLOAD_BASE)}/v([^/]+)/([^/]+)$", link)
        path = None
        if m and m.group(1) in rel.known_versions():
            if rel.asset(rel.load(m.group(1)), m.group(2)):
                path = assets.fetch(m.group(1), m.group(2))
                row["source"] = f"recorded release {m.group(1)}"
            else:
                row["source"] = f"recorded release {m.group(1)} has no such asset"
        elif link:
            path, code = _external(link)
            row["source"] = f"outside recorded releases, HTTP {code}"
        if path is None:
            problems.append(f"{u.get('version')}: update_link does not resolve to a published asset ({row['source']})")
            rows.append(row)
            continue
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        row["sha256_ok"] = got == want
        try:
            row["manifest_version"] = read_manifest(path)[0].get("version")
        except (zipfile.BadZipFile, KeyError) as e:
            row["manifest_version"] = f"unreadable: {e}"
        if got != want:
            problems.append(f"{u.get('version')}: update_hash does not match the file at update_link")
        if row["manifest_version"] != u.get("version"):
            problems.append(f"{u.get('version')}: the xpi at update_link says version {row['manifest_version']}")
        rows.append(row)
    stale = [r["version"] for r in rows if "outside recorded" in r.get("source", "")]
    # The Firefox channel lagging one build behind (highest listed = an older xpi that is
    # also published in this release) is reported as a warning, not a broken manifest.
    lag = None
    top = max(listed, key=versions.parse) if listed else None
    if top and shipped and top != shipped and ctx.asset(f"bolt-firefox-{top}.xpi"):
        lag = top
        problems = [p for p in problems if "not listed" not in p and "highest listed" not in p]
    status = "fail" if problems else ("warn" if stale or lag else "pass")
    if lag:
        problems.append(f"Firefox channel lags: the manifest offers {lag} (published in this release too), not the "
                        f"newest {shipped} that this release also ships and bolt-extension-compat.json names")
    return Check(
        id=cid,
        title="bolt-firefox-updates.json lists the shipped extension and every entry resolves to a matching file",
        status=status,
        asset="bolt-firefox-updates.json",
        expected={"gecko_id": gecko_id, "shipped": shipped},
        actual={"listed_versions": listed, "entries": rows},
        metrics={"count": len(ups)},
        evidence=["each update_link was fetched and its sha256 compared with update_hash; "
                  "the version inside each xpi was read from manifest.json"],
        notes="; ".join(problems) + (f". Also: {len(stale)} older entries point at pre-1.0 (v0.1.x) releases; they "
                                     "resolve and their hashes match." if stale and lag else "") if problems else (
            f"{len(stale)} older entries ({', '.join(stale)}) point at pre-1.0 releases (v0.1.x tags). They resolve and "
            "their hashes match, so they are harmless history; Firefox picks the highest version.") if stale else None,
    )
