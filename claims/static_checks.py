"""Small static checks that verify release-note claims from published artifacts alone.

Black-box only. Inputs are release.json, small JSON assets, extension manifest.json and
zip file listings (names, sizes, CRCs), the vendor's published allowlist manifest, and the
UDIF trailer + XML header of each macOS .dmg read with two HTTP Range requests (the same
metadata `hdiutil imageinfo` prints). Nothing here reads extension JavaScript or binaries.

Each check is `fn(version, **params) -> StaticResult`. The registry names them as
`static.<name>` (for example `static.dmg-compression`), and the evaluator attaches the
result to the claim it supports. Downloads go to the shared cache via gate.http.
"""

from __future__ import annotations

import collections
import json
import plistlib
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from gate import config, http, release, versions

STATUSES = ("pass", "fail", "warn", "skip", "error")


@dataclass
class StaticResult:
    name: str
    status: str  # pass | fail | warn | skip | error
    summary: str
    evidence: list[str] = field(default_factory=list)
    metrics: dict[str, float | int | None] = field(default_factory=dict)
    sensitive: bool = False

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "summary": self.summary,
            "evidence": self.evidence,
            "metrics": self.metrics,
            "sensitive": self.sensitive,
        }


REGISTRY: dict[str, Callable[..., StaticResult]] = {}


def check(name: str):
    def deco(fn):
        REGISTRY[name] = fn
        return fn

    return deco


# ---------------------------------------------------------------- helpers


def _doc(v: str) -> dict:
    return release.load(v)


def _prev(v: str) -> str | None:
    return _doc(v).get("previous")


def _fetch(v: str, name: str) -> Path:
    a = release.asset(_doc(v), name)
    if a is None:
        raise FileNotFoundError(f"{name} is not an asset of {v}")
    return http.cached_asset(v, name, a["url"], a["size"])


def _json_asset(v: str, name: str):
    return json.loads(_fetch(v, name).read_text())


def _ext_asset(v: str, browser: str) -> dict | None:
    """The versioned extension package of a release (bolt-chrome-X.zip / bolt-firefox-X.xpi)."""
    doc = _doc(v)
    want = doc.get("extension_versions", {}).get(browser)
    for a in release.assets_of(doc, "extension", browser):
        if want and a["name"].endswith(f"-{want}.{'zip' if browser == 'chrome' else 'xpi'}"):
            return a
    return None


def _ext_zip(v: str, browser: str) -> tuple[zipfile.ZipFile, dict, str]:
    a = _ext_asset(v, browser)
    if a is None:
        raise FileNotFoundError(f"no versioned {browser} extension in {v}")
    z = zipfile.ZipFile(_fetch(v, a["name"]))
    return z, json.loads(z.read("manifest.json")), a["name"]


def _pct(new: float, old: float) -> float:
    return round(100.0 * (new - old) / old, 2)


def _mb(n: int) -> str:
    return f"{n / 1e6:.1f} MB"


def _worst(statuses: list[str]) -> str:
    for s in ("error", "fail", "warn", "pass"):
        if s in statuses:
            return s
    return "skip"


# ---------------------------------------------------------------- size checks


@check("installer-size-delta")
def installer_size_delta(v: str, platforms: list[str] | None = None, formats: list[str] | None = None,
                         kinds: tuple[str, ...] = ("desktop-installer", "updater-bundle"),
                         min_reduction_pct: float = 1.0) -> StaticResult:
    """Each matching asset must be at least `min_reduction_pct` smaller than the same
    (platform, format) asset of the previous release. Sizes are exact bytes from the release
    record, so there is no measurement noise; the floor only excludes build-to-build drift."""
    name = "installer-size-delta"
    pv = _prev(v)
    if not pv:
        return StaticResult(name, "skip", "no previous release to compare with")
    cur, old = _doc(v), _doc(pv)

    def pick(doc):
        out = {}
        for a in doc["assets"]:
            if a["kind"] not in kinds:
                continue
            if platforms and a["platform"] not in platforms:
                continue
            if formats and a["format"] not in formats:
                continue
            out[(a["platform"], a["format"])] = a
        return out

    c, o = pick(cur), pick(old)
    ev, metrics, sts = [], {}, []
    for key in sorted(c):
        if key not in o:
            ev.append(f"{c[key]['name']}: no {key[1]} for {key[0]} in {pv}")
            sts.append("warn")
            continue
        n, p = c[key]["size"], o[key]["size"]
        d = _pct(n, p)
        metrics[f"size_change_pct.{key[0]}.{key[1]}"] = d
        ok = d <= -min_reduction_pct
        sts.append("pass" if ok else "fail")
        ev.append(f"{c[key]['name']}: {n} bytes vs {o[key]['name']} {p} bytes ({d:+.2f}%)")
    if not c:
        return StaticResult(name, "skip", "no matching assets", ev)
    st = _worst(sts)
    summary = (f"{sum(s == 'pass' for s in sts)} of {len(sts)} assets at least {min_reduction_pct}% smaller "
               f"than in {pv}")
    return StaticResult(name, st, summary, ev, metrics)


# UDIF block types, from Apple's published UDIF format (the values hdiutil reports).
_UDIF_TYPES = {
    0x00000000: "zero-fill", 0x00000001: "raw", 0x00000002: "ignore",
    0x80000004: "adc", 0x80000005: "zlib", 0x80000006: "bzip2",
    0x80000007: "lzfse", 0x80000008: "lzma", 0x7FFFFFFE: "comment", 0xFFFFFFFF: "end",
}
_UDIF_FORMAT = {"zlib": "UDZO", "bzip2": "UDBZ", "lzfse": "ULFO", "lzma": "ULMO", "adc": "UDCO"}


def dmg_block_summary(url: str, size: int) -> dict:
    """Read the 512-byte koly trailer and the XML property list of a .dmg by Range requests,
    and count compressed bytes per UDIF block type. Returns a JSON-able summary."""
    trailer = http.get_range(url, size - 512, size - 1)
    if trailer[:4] != b"koly":
        raise ValueError("no UDIF koly trailer")
    xml_off, xml_len = struct.unpack(">QQ", trailer[216:232])
    if not (0 < xml_len < 8 << 20) or xml_off + xml_len > size:
        raise ValueError(f"implausible XML header location {xml_off}+{xml_len}")
    plist = plistlib.loads(http.get_range(url, xml_off, xml_off + xml_len - 1))
    count: collections.Counter = collections.Counter()
    comp: collections.Counter = collections.Counter()
    for blk in plist.get("resource-fork", {}).get("blkx", []):
        data = blk["Data"]
        if data[:4] != b"mish":
            continue
        n = struct.unpack(">I", data[200:204])[0]
        for i in range(n):
            et, _c, _sn, _sc, _co, clen = struct.unpack(">IIQQQQ", data[204 + 40 * i : 244 + 40 * i])
            t = _UDIF_TYPES.get(et, hex(et))
            count[t] += 1
            comp[t] += clen
    compressed = {k: v for k, v in comp.items() if k in _UDIF_FORMAT}
    dominant = max(compressed, key=compressed.get) if compressed else None
    return {
        "xml_length": xml_len,
        "chunks": dict(count),
        "compressed_bytes": dict(comp),
        "dominant_codec": dominant,
        "format": _UDIF_FORMAT.get(dominant or "", "unknown"),
    }


def _dmg_summary_cached(v: str, a: dict) -> dict:
    p = config.CACHE_DIR / v / "claims-static" / f"{a['name']}.udif.json"
    if p.exists():
        s = json.loads(p.read_text())
        if s.get("sha256_github") == a.get("sha256_github"):
            return s
    s = dmg_block_summary(a["url"], a["size"])
    s["sha256_github"] = a.get("sha256_github")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(s, indent=2) + "\n")
    return s


@check("dmg-compression")
def dmg_compression(v: str, expect: str = "lzma", min_share: float = 0.95) -> StaticResult:
    """Every macOS .dmg must carry at least `min_share` of its compressed bytes in `expect`
    blocks (lzma = ULMO, Apple's native LZMA). The previous release is read too, as context."""
    name = "dmg-compression"
    ev, metrics, sts = [], {}, []
    pv = _prev(v)
    for ver in [x for x in (v, pv) if x]:
        for a in release.assets_of(_doc(ver), "desktop-installer"):
            if a["format"] != "dmg":
                continue
            s = _dmg_summary_cached(ver, a)
            total = sum(b for k, b in s["compressed_bytes"].items() if k in _UDIF_FORMAT) or 1
            share = s["compressed_bytes"].get(expect, 0) / total
            ev.append(f"{a['name']}: format {s['format']}, {share:.1%} of compressed bytes in {expect} blocks "
                      f"(chunks: {s['chunks']})")
            if ver == v:
                metrics[f"{expect}_share.{a['platform']}"] = round(share, 4)
                sts.append("pass" if share >= min_share else "fail")
            else:
                metrics[f"{expect}_share_previous.{a['platform']}"] = round(share, 4)
    if not sts:
        return StaticResult(name, "skip", "no .dmg in this release", ev)
    st = _worst(sts)
    return StaticResult(name, st, f"{sum(s == 'pass' for s in sts)} of {len(sts)} macOS .dmg files are "
                        f"{_UDIF_FORMAT.get(expect, expect)} ({expect})", ev, metrics)


# ---------------------------------------------------------------- extension checks


@check("extension-version-bump")
def extension_version_bump(v: str, browsers: tuple[str, ...] = ("chrome", "firefox")) -> StaticResult:
    """The release ships a newer versioned extension than the previous release, per browser."""
    name = "extension-version-bump"
    pv = _prev(v)
    cur = _doc(v).get("extension_versions", {})
    old = _doc(pv).get("extension_versions", {}) if pv else {}
    ev, sts = [], []
    for b in browsers:
        c, o = cur.get(b), old.get(b)
        if not c:
            ev.append(f"{b}: no versioned package in {v}")
            sts.append("fail")
            continue
        newer = o is None or versions.parse(c) > versions.parse(o)
        ev.append(f"{b}: {o} in {pv} -> {c} in {v}")
        sts.append("pass" if newer else "fail")
    return StaticResult(name, _worst(sts), f"extension versions {cur} (previous {old})", ev)


@check("extension-compat")
def extension_compat(v: str) -> StaticResult:
    """bolt-extension-compat.json names this desktop version and the shipped extension version."""
    name = "extension-compat"
    try:
        c = _json_asset(v, "bolt-extension-compat.json")
    except FileNotFoundError as e:
        return StaticResult(name, "fail", str(e))
    shipped = set(_doc(v).get("extension_versions", {}).values())
    ev = [f"bolt-extension-compat.json: {json.dumps(c, sort_keys=True)}", f"shipped extension versions: {sorted(shipped)}"]
    ok = c.get("desktopVersion") == v and c.get("extVersion") in shipped
    return StaticResult(name, "pass" if ok else "fail",
                        "compat file matches the release" if ok else "compat file does not match the shipped versions",
                        ev)


def _entry_key(cs: dict) -> tuple:
    return (
        tuple(cs.get("matches", [])), tuple(cs.get("exclude_matches", [])), cs.get("run_at", "document_idle"),
        bool(cs.get("all_frames", False)), cs.get("world", "ISOLATED"), bool(cs.get("match_about_blank", False)),
    )


def _patterns_overlap(a: list[str], b: list[str]) -> bool:
    """Conservative: two match lists overlap if they share a pattern or either has a
    scheme-wide wildcard host (`*://*/*`, `http://*/*`, `https://*/*`, `<all_urls>`)."""
    wide = re.compile(r"^(<all_urls>|(\*|https?)://\*/\*)$")
    if set(a) & set(b):
        return True
    return any(wide.match(p) for p in a) and bool(b) or any(wide.match(p) for p in b) and bool(a)


def content_script_duplicates(manifest: dict) -> dict:
    cs = manifest.get("content_scripts", [])
    keys = collections.Counter((_entry_key(c), tuple(c.get("js", []))) for c in cs)
    exact = [{"js": list(k[1]), "times": n} for k, n in keys.items() if n > 1]
    by_file: dict[str, list[int]] = collections.defaultdict(list)
    for i, c in enumerate(cs):
        for f in c.get("js", []):
            by_file[f].append(i)
    overlapping = {}
    for f, idx in by_file.items():
        clash = set()
        for x in idx:
            for y in idx:
                if x < y and cs[x].get("world", "ISOLATED") == cs[y].get("world", "ISOLATED") and _patterns_overlap(
                    cs[x].get("matches", []), cs[y].get("matches", [])
                ):
                    clash |= {x, y}
        if clash:
            overlapping[f] = len(clash)
    return {"entries": len(cs), "exact_duplicate_entries": exact, "files_in_overlapping_entries": overlapping}


@check("extension-duplicate-content-scripts")
def extension_duplicate_content_scripts(v: str, browsers: tuple[str, ...] = ("chrome", "firefox")) -> StaticResult:
    """From manifest.json only: no two content_scripts entries are identical (same files,
    matches, run_at, frames, world). As a second, stricter view, count files that are listed
    in more than one entry whose match patterns overlap in the same world: those can be
    injected twice into one page unless the script guards itself, which we do not inspect."""
    name = "extension-duplicate-content-scripts"
    pv = _prev(v)
    ev, metrics, sts = [], {}, []
    for b in browsers:
        _z, m, n = _ext_zip(v, b)
        d = content_script_duplicates(m)
        prev_txt = ""
        if pv and _ext_asset(pv, b):
            _pz, pm, pn = _ext_zip(pv, b)
            pd = content_script_duplicates(pm)
            prev_txt = f"; {pn}: {pd['entries']} entries, {len(pd['exact_duplicate_entries'])} exact duplicate(s) {pd['exact_duplicate_entries']}"
            metrics[f"exact_duplicates_previous.{b}"] = len(pd["exact_duplicate_entries"])
        metrics[f"exact_duplicates.{b}"] = len(d["exact_duplicate_entries"])
        metrics[f"files_in_overlapping_entries.{b}"] = len(d["files_in_overlapping_entries"])
        ev.append(f"{n}: {d['entries']} entries, {len(d['exact_duplicate_entries'])} exact duplicate(s){prev_txt}")
        if d["files_in_overlapping_entries"]:
            ev.append(f"{n}: files listed in several overlapping entries: {d['files_in_overlapping_entries']}")
        if d["exact_duplicate_entries"]:
            sts.append("fail")
        elif d["files_in_overlapping_entries"]:
            sts.append("warn")
        else:
            sts.append("pass")
    st = _worst(sts)
    summary = {
        "pass": "no duplicate content-script entries and no overlapping repeats",
        "warn": "no identical duplicate entries remain; some files are still listed in several overlapping entries "
                "(possible double injection unless the scripts guard themselves, which a black-box manifest check cannot see)",
        "fail": "identical duplicate content-script entries are still present",
    }[st]
    return StaticResult(name, st, summary, ev, metrics)


@check("extension-permissions-narrowed")
def extension_permissions_narrowed(v: str, browser: str = "firefox") -> StaticResult:
    """API permissions and host permissions of `browser` are a subset of the previous release's,
    and no host permission points outside loopback."""
    name = "extension-permissions-narrowed"
    pv = _prev(v)
    _z, m, n = _ext_zip(v, browser)
    if not pv or not _ext_asset(pv, browser):
        return StaticResult(name, "skip", "no previous extension to compare with")
    _pz, pm, pn = _ext_zip(pv, browser)
    perms, pperms = set(m.get("permissions", [])), set(pm.get("permissions", []))
    hosts, phosts = set(m.get("host_permissions", [])), set(pm.get("host_permissions", []))
    nonlocal_hosts = sorted(h for h in hosts if not re.match(r"^https?://(localhost|127\.0\.0\.1)(:\d+)?/", h))
    ev = [
        f"{pn} -> {n}: permissions removed {sorted(pperms - perms)}, added {sorted(perms - pperms)}",
        # Counts only: host lists can describe hardening gaps, which stay private.
        f"host_permissions {len(phosts)} -> {len(hosts)}: removed {len(phosts - hosts)}, added {len(hosts - phosts)}",
        f"non-loopback host permissions: {nonlocal_hosts}",
    ]
    metrics = {"permissions": len(perms), "permissions_previous": len(pperms),
               "host_permissions": len(hosts), "host_permissions_previous": len(phosts)}
    if perms - pperms or hosts - phosts or nonlocal_hosts:
        return StaticResult(name, "fail", "permissions grew or include non-loopback hosts", ev, metrics)
    if perms == pperms and hosts == phosts:
        return StaticResult(name, "warn", "permissions unchanged (nothing narrowed at the manifest level)", ev, metrics)
    return StaticResult(name, "pass", "permission set narrowed, loopback-only hosts", ev, metrics)


@check("firefox-update-channel")
def firefox_update_channel(v: str) -> StaticResult:
    """Firefox users get the shipped version: bolt-firefox-updates.json in this release offers
    the versioned xpi, its update_hash matches GitHub's digest of that xpi when it points at it,
    and the unversioned bolt-firefox.xpi download is the same file as the versioned one."""
    name = "firefox-update-channel"
    doc = _doc(v)
    want = doc.get("extension_versions", {}).get("firefox")
    xpi = _ext_asset(v, "firefox")
    if not want or not xpi:
        return StaticResult(name, "skip", "no versioned Firefox extension in this release")
    ev, sts, sensitive = [], [], False
    try:
        upd = _json_asset(v, "bolt-firefox-updates.json")
        entries = next(iter(upd.get("addons", {}).values()), {}).get("updates", [])
    except FileNotFoundError:
        entries = []
        ev.append("bolt-firefox-updates.json missing")
    offered = [e.get("version") for e in entries]
    newest = max(offered, key=versions.parse) if offered else None
    ev.append(f"bolt-firefox-updates.json offers {offered}; newest {newest}; shipped {want}")
    sts.append("pass" if want in offered and newest == want else "fail")
    entry = next((e for e in entries if e.get("version") == want), None)
    if entry and xpi.get("sha256_github"):
        link_name = entry.get("update_link", "").rsplit("/", 1)[-1]
        if link_name == xpi["name"] or entry.get("update_link", "").endswith(f"/v{v}/{xpi['name']}"):
            same = entry.get("update_hash", "").removeprefix("sha256:") == xpi["sha256_github"]
            ev.append(f"update_hash for {want} {'matches' if same else 'does not match'} GitHub's digest of {xpi['name']}")
            if not same:
                sts.append("fail")
                sensitive = True
        else:
            ev.append(f"update_link for {want} points at {entry.get('update_link')}")
    latest = release.asset(doc, "bolt-firefox.xpi")
    if latest:
        same = latest.get("sha256_github") and latest.get("sha256_github") == xpi.get("sha256_github")
        ev.append(f"bolt-firefox.xpi ({latest['size']} bytes) is {'the same file as' if same else 'NOT the same file as'} "
                  f"{xpi['name']} ({xpi['size']} bytes)")
        if not same:
            older = [a["name"] for a in release.assets_of(doc, "extension", "firefox")
                     if a["name"] != "bolt-firefox.xpi" and a.get("sha256_github") == latest.get("sha256_github")]
            if older:
                ev.append(f"bolt-firefox.xpi is byte-identical to {older}")
            sts.append("fail")
    st = _worst(sts)
    summary = "Firefox update channel and download link serve the shipped version" if st == "pass" else \
        "Firefox users are not offered the shipped extension version through the published channel"
    return StaticResult(name, st, summary, ev, {}, sensitive=sensitive)


@check("extension-newtab-packaged")
def extension_newtab_packaged(v: str, browsers: tuple[str, ...] = ("chrome", "firefox")) -> StaticResult:
    """The New Tab override is a page inside the package, extension pages may only run
    packaged scripts (no remote script-src), and the New Tab files changed versus the
    previous release (names, sizes and CRCs from the zip directory; contents not read)."""
    name = "extension-newtab-packaged"
    pv = _prev(v)
    ev, sts = [], []
    for b in browsers:
        z, m, n = _ext_zip(v, b)
        page = (m.get("chrome_url_overrides") or {}).get("newtab")
        files = {i.filename: (i.file_size, i.CRC) for i in z.infolist()}
        csp = (m.get("content_security_policy") or {}).get("extension_pages", "")
        script_src = next((d.strip() for d in csp.split(";") if d.strip().startswith("script-src")), "")
        remote_script = [t for t in script_src.split()[1:] if not t.startswith("'")]
        ok = bool(page) and page in files and not remote_script
        ev.append(f"{n}: newtab override {page!r} {'is' if page in files else 'is NOT'} in the package; "
                  f"extension_pages {script_src!r}")
        changed = []
        if pv and _ext_asset(pv, b):
            pz, _pm, pn = _ext_zip(pv, b)
            pfiles = {i.filename: (i.file_size, i.CRC) for i in pz.infolist()}
            for f in sorted(files):
                if f.startswith("newtab") and pfiles.get(f) != files[f]:
                    changed.append(f"{f} {pfiles.get(f, (None,))[0]} -> {files[f][0]} bytes")
            ev.append(f"{n} vs {pn}: New Tab files changed: {changed or 'none'}")
        sts.append("pass" if ok else "fail")
    return StaticResult(name, _worst(sts), "New Tab is packaged and scripts are local-only" if _worst(sts) == "pass"
                        else "New Tab is not fully packaged or allows remote scripts", ev)


def _allowlist(v: str, arch: str) -> dict | None:
    for a in release.assets_of(_doc(v), "allowlist"):
        if a["name"].endswith(f"-{arch}.zip"):
            z = zipfile.ZipFile(_fetch(v, a["name"]))
            return json.loads(z.read("manifest.json"))
    return None


@check("safari-appex-signed-universal")
def safari_appex_signed_universal(v: str) -> StaticResult:
    """Sparcle's own published allowlist manifest (measured from the shipped .dmg) lists the
    Safari extension appex as a universal binary signed by the release Team ID, and its sha256
    changed versus the previous release. This is the vendor's measurement, not ours; the gate's
    own codesign checks on the extracted app are the independent confirmation."""
    name = "safari-appex-signed-universal"
    pv = _prev(v)
    ev, sts = [], []
    for arch in ("aarch64", "x86_64"):
        m = _allowlist(v, arch)
        if m is None:
            ev.append(f"no allowlist manifest for {arch}")
            sts.append("fail")
            continue
        team = m.get("macos", {}).get("team_id")
        apx = [b for b in m.get("macos", {}).get("binaries", []) if ".appex/" in b.get("path", "")]
        if not apx:
            ev.append(f"{arch}: no .appex listed")
            sts.append("fail")
            continue
        for b in apx:
            universal = "universal" in (b.get("arch") or "") and "arm64" in b["arch"] and "x86_64" in b["arch"]
            signed = b.get("team_id") == team and bool(b.get("signing_id"))
            prev_sha = None
            if pv:
                pm = _allowlist(pv, arch)
                prev_sha = next((x.get("sha256") for x in (pm or {}).get("macos", {}).get("binaries", [])
                                 if x.get("path") == b["path"]), None)
            updated = prev_sha is None or prev_sha != b.get("sha256")
            ev.append(f"{arch}: {b['path']} arch={b.get('arch')} signing_id={b.get('signing_id')} team={b.get('team_id')} "
                      f"(release team {team}); sha256 {'changed' if updated else 'UNCHANGED'} vs {pv}")
            sts.append("pass" if universal and signed and updated else ("warn" if universal and signed else "fail"))
    st = _worst(sts)
    return StaticResult(name, st, {"pass": "vendor manifest: appex is universal, team-signed and updated",
                                   "warn": "vendor manifest: appex is universal and team-signed but its hash did not change",
                                   "fail": "vendor manifest does not show a universal, team-signed appex"}.get(st, st), ev)


# ---------------------------------------------------------------- upgrade channel


@check("updater-manifests-current")
def updater_manifests_current(v: str, platforms: tuple[str, ...] = (
        "darwin-aarch64", "darwin-x86_64", "linux-x86_64", "windows-x86_64")) -> StaticResult:
    """In-place update precondition: every latest-enterprise-<platform>.json in the release
    names this version, points at an asset of this release, and carries exactly the signature
    published next to that asset (.sig). Whether the update then keeps user data is the matrix
    suite's job (matrix.upgrade.data-survives)."""
    name = "updater-manifests-current"
    doc = _doc(v)
    names = {a["name"] for a in doc["assets"]}
    ev, sts = [], []
    for p in platforms:
        fn = f"latest-enterprise-{p}.json"
        if fn not in names:
            ev.append(f"{fn}: missing")
            sts.append("fail")
            continue
        m = _json_asset(v, fn)
        ok_v = m.get("version") == v
        plats = m.get("platforms", {})
        sub_ok = []
        for key, ent in plats.items():
            url = ent.get("url", "")
            target = url.rsplit("/", 1)[-1]
            in_rel = target in names and f"/download/v{v}/" in url
            sig_ok = None
            if in_rel and target + ".sig" in names:
                sig_ok = _fetch(v, target + ".sig").read_text().strip() == (ent.get("signature") or "").strip()
            sub_ok.append(in_rel and sig_ok is not False)
            ev.append(f"{fn} [{key}]: version {m.get('version')}, url -> {target} "
                      f"({'in this release' if in_rel else 'NOT in this release'}), "
                      f"signature {'equals' if sig_ok else ('differs from' if sig_ok is False else 'has no')} {target}.sig")
        sts.append("pass" if ok_v and plats and all(sub_ok) else "fail")
    return StaticResult(name, _worst(sts), f"{sum(s == 'pass' for s in sts)} of {len(sts)} updater manifests point at "
                        "this release with matching signatures", ev)


def run(name: str, version: str, params: dict | None = None) -> StaticResult:
    fn = REGISTRY.get(name)
    if fn is None:
        return StaticResult(name, "error", f"unknown static check {name!r}")
    try:
        return fn(version.lstrip("v"), **(params or {}))
    except Exception as e:  # the gate broke, not the release
        return StaticResult(name, "error", f"{type(e).__name__}: {e}"[:400])


if __name__ == "__main__":
    import sys

    ver = sys.argv[1]
    for n in sys.argv[2:] or sorted(REGISTRY):
        r = run(n, ver)
        print(json.dumps(r.as_dict(), indent=2))
