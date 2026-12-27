"""Before/after snapshots of everything an install can leave on a machine, and the diff.

A snapshot is {category: [item, ...]}; every item is a dict with a unique "key". The
leftovers of an uninstall are the items present after it that were not there before the
first install. Trust stores are listed in full (not filtered by name), so a root
certificate shows up in the diff whatever it is called.

Snapshots can name certificates and keychain entries, so they are written to the
runner's scratch folder only, never printed and never uploaded.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable

from . import config

SENSITIVE_CATEGORIES = ("root_certs", "trust_settings", "keychain_items")
WALK_CAP = 20000


def run(cmd: list[str], timeout: float = 60) -> tuple[int | None, str]:
    """Run a read-only command. (None, "") when it does not exist or times out."""
    if not shutil.which(cmd[0]) and not os.path.isabs(cmd[0]):
        return None, ""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


# ── files ────────────────────────────────────────────────────────────────────

def summarize_path(p: Path) -> dict:
    """{"key": path, "type": file|dir|link, "files": n, "bytes": n} without following links."""
    item = {"key": str(p)}
    try:
        if p.is_symlink():
            item.update(type="link", target=os.readlink(p))
            return item
        if p.is_file():
            item.update(type="file", files=1, bytes=p.stat().st_size)
            return item
    except OSError:
        item.update(type="unreadable")
        return item
    files = size = 0
    capped = False
    for root, dirs, names in os.walk(p, onerror=lambda e: None, followlinks=False):
        for n in names:
            files += 1
            try:
                size += os.lstat(os.path.join(root, n)).st_size
            except OSError:
                pass
            if files >= WALK_CAP:
                capped = True
                break
        if capped:
            break
    item.update(type="dir", files=files, bytes=size, capped=capped)
    return item


def scan_named(parents: list[Path], name_re: re.Pattern = config.OURS_NAME_RE,
               exclude: tuple[str, ...] = ()) -> list[dict]:
    """Top-level entries of each parent folder whose name looks like Boltex's."""
    out = []
    for parent in parents:
        try:
            entries = list(os.scandir(parent))
        except OSError:
            continue
        for e in entries:
            if not name_re.search(e.name):
                continue
            path = Path(e.path)
            if any(str(path).startswith(x) for x in exclude if x):
                continue
            out.append(summarize_path(path))
    return out


def scan_exact(paths: list[Path]) -> list[dict]:
    return [summarize_path(p) for p in paths if os.path.lexists(p)]


def _dedupe(items: list[dict]) -> list[dict]:
    seen = {}
    for it in items:
        seen.setdefault(it["key"], it)
    return list(seen.values())


def _read_small(p: Path, limit: int = 65536) -> str:
    try:
        with open(p, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def scan_by_name_or_content(dirs: list[Path], recursive: bool = False) -> list[dict]:
    """Files in dirs whose name or (first 64 KB of) content mentions Boltex/Sparcle."""
    out = []
    for d in dirs:
        if not d.is_dir():
            continue
        it = d.rglob("*") if recursive else d.iterdir()
        try:
            for p in it:
                try:
                    if not p.is_file():
                        continue
                except OSError:
                    continue
                if config.OURS_NAME_RE.search(p.name) or config.OURS_RE.search(_read_small(p)):
                    out.append({"key": str(p)})
        except OSError:
            continue
    return out


def lines_matching(text: str, pattern: re.Pattern = config.OURS_RE) -> list[dict]:
    return [{"key": ln.strip()} for ln in text.splitlines() if ln.strip() and pattern.search(ln)]


# ── macOS parsers (pure, unit tested) ────────────────────────────────────────

_ATTR_RE = re.compile(r'^\s*"(\w{4})"<\w+>=(?:"(.*)"|0x[0-9A-Fa-f]+\s+"(.*)"|(.*))$')


def parse_security_certs(text: str, keychain: str) -> list[dict]:
    """`security find-certificate -a -Z <keychain>` -> [{key, sha256, label, keychain}]."""
    out = []
    cur: dict | None = None
    for ln in text.splitlines():
        if ln.startswith("SHA-256 hash:"):
            if cur:
                out.append(cur)
            cur = {"sha256": ln.split(":", 1)[1].strip().lower(), "label": None, "keychain": keychain}
        elif cur is not None:
            m = _ATTR_RE.match(ln)
            if m and m.group(1) in ("labl", "alis") and not cur.get("label"):
                cur["label"] = m.group(2) or m.group(3) or None
    if cur:
        out.append(cur)
    for c in out:
        c["key"] = f"{keychain}:{c['sha256']}"
    return out


def parse_trust_settings(text: str, domain: str) -> list[dict]:
    """`security dump-trust-settings [-d]` -> one item per certificate name."""
    out = []
    for ln in text.splitlines():
        m = re.match(r"^Cert \d+:\s*(.+)$", ln.strip())
        if m:
            out.append({"key": f"{domain}:{m.group(1).strip()}", "label": m.group(1).strip()})
    return out


def parse_keychain_dump(text: str) -> list[dict]:
    """`security dump-keychain` (attributes only, no secrets) -> items naming Boltex."""
    out = []
    cur: dict = {}

    def flush():
        if cur and any(config.OURS_RE.search(str(v) or "") for v in cur.values()):
            out.append({"key": f"{cur.get('class', '?')}:{cur.get('svce') or cur.get('labl')}:{cur.get('acct')}",
                        "class": cur.get("class"), "service": cur.get("svce") or cur.get("labl")})

    for ln in text.splitlines():
        if ln.startswith("keychain:"):
            flush()
            cur = {}
        elif ln.startswith("class:"):
            cur["class"] = ln.split(":", 1)[1].strip().strip('"')
        else:
            m = _ATTR_RE.match(ln)
            if m and m.group(1) in ("svce", "acct", "labl"):
                cur[m.group(1)] = m.group(2) or m.group(3)
    flush()
    return out


def parse_lsregister(text: str, bundle_id: str = config.APP_ID) -> list[dict]:
    """Records of `lsregister -dump` that belong to bundle_id, with their URL schemes."""
    out = []
    for block in re.split(r"\n-{20,}\n", text):
        if bundle_id not in block:
            continue
        path = re.search(r"^path:\s*(.+)$", block, re.M)
        schemes = set()
        for m in re.finditer(r"^(?:claimed schemes|bindings):\s*(.+)$", block, re.M):
            for s in m.group(1).split(","):
                s = s.strip()
                if s.endswith(":"):
                    schemes.add(s[:-1])
        p = re.sub(r"\s*\(0x[0-9a-fA-F]+\)$", "", path.group(1).strip()) if path else "?"
        out.append({"key": f"{p}|{','.join(sorted(schemes))}", "path": p, "schemes": sorted(schemes)})
    return out


# ── Linux parsers ────────────────────────────────────────────────────────────

def parse_trust_list(text: str) -> list[dict]:
    """`trust list --filter=ca-anchors` -> one item per anchor label."""
    out = []
    for block in text.split("\n\n"):
        label = re.search(r"^\s*label:\s*(.+)$", block, re.M)
        if label:
            out.append({"key": f"p11-kit:{label.group(1).strip()}", "label": label.group(1).strip()})
    return out


def parse_certutil_nss(text: str, db: str) -> list[dict]:
    """`certutil -d sql:<db> -L`: nickname lines after the header."""
    out = []
    for ln in text.splitlines()[4:]:
        m = re.match(r"^(.*?)\s{2,}\S*,\S*,\S*\s*$", ln)
        if m and m.group(1).strip():
            out.append({"key": f"nss:{db}:{m.group(1).strip()}", "label": m.group(1).strip()})
    return out


def desktop_schemes(text: str) -> list[str]:
    for ln in text.splitlines():
        if ln.startswith("MimeType="):
            return sorted(t.split("/", 1)[1] for t in ln[9:].split(";") if t.startswith("x-scheme-handler/"))
    return []


# ── collectors ───────────────────────────────────────────────────────────────

def _excludes() -> tuple[str, ...]:
    return tuple(x for x in (str(config.work_dir()), os.environ.get("GITHUB_WORKSPACE"),
                             os.environ.get("RUNNER_TEMP"), os.environ.get("RUNNER_TOOL_CACHE")) if x)


def collect_darwin(run: Callable = run, extra_paths: list[Path] = ()) -> dict:
    h = config.home()
    lib = h / "Library"
    parents = [Path("/Applications"), h / "Applications", Path("/Library/Application Support"),
               Path("/Library/PrivilegedHelperTools"), Path("/usr/local/bin"), h / ".local" / "bin",
               h / ".local" / "share", h / ".config", h / ".cache"]
    parents += [lib / d for d in ("Application Support", "Caches", "Preferences", "Logs", "WebKit",
                                  "HTTPStorages", "Saved Application State", "Containers",
                                  "Group Containers", "Application Scripts", "Cookies")]
    snap: dict[str, list] = {}
    snap["files"] = _dedupe(scan_named(parents, exclude=_excludes())
                            + scan_exact(config.data_dirs("darwin") + list(extra_paths)))
    snap["launch_items"] = scan_by_name_or_content(
        [h / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")])
    rc, out = run(["launchctl", "list"])
    snap["launchctl"] = lines_matching(out)
    rc, out = run(["sudo", "-n", "sfltool", "dumpbtm"], timeout=60)
    snap["background_items"] = [i for i in lines_matching(out) if not i["key"].startswith("UUID")]
    rc, out = run(["systemextensionsctl", "list"])
    snap["system_extensions"] = [{"key": re.sub(r"\s+", " ", i["key"])} for i in lines_matching(out)]
    rc, out = run(["pkgutil", "--pkgs"])
    snap["pkg_receipts"] = lines_matching(out)
    lsreg = ("/System/Library/Frameworks/CoreServices.framework/Frameworks/"
             "LaunchServices.framework/Support/lsregister")
    rc, out = run([lsreg, "-dump"], timeout=180)
    snap["url_handlers"] = parse_lsregister(out)
    certs = []
    for kc in ("/Library/Keychains/System.keychain", str(h / "Library/Keychains/login.keychain-db")):
        rc, out = run(["security", "find-certificate", "-a", "-Z", kc])
        certs += parse_security_certs(out, kc)
    snap["root_certs"] = certs
    ts = []
    rc, out = run(["security", "dump-trust-settings", "-d"])
    ts += parse_trust_settings(out, "admin")
    rc, out = run(["security", "dump-trust-settings"])
    ts += parse_trust_settings(out, "user")
    snap["trust_settings"] = ts
    rc, out = run(["security", "dump-keychain", str(h / "Library/Keychains/login.keychain-db")], timeout=60)
    snap["keychain_items"] = parse_keychain_dump(out)
    return snap


def collect_linux(run: Callable = run, extra_paths: list[Path] = (), packages: list[str] = ()) -> dict:
    h = config.home()
    parents = [h / ".local" / "share", h / ".config", h / ".cache", h / ".local" / "state",
               h / ".local" / "bin", h / ".local" / "opt", Path("/opt"), Path("/usr/lib"),
               Path("/usr/bin"), Path("/usr/local/bin"), Path("/usr/share/applications"),
               h / ".local/share/applications", Path("/usr/share/pixmaps"),
               Path("/usr/share/icons/hicolor/256x256/apps"), Path("/usr/share/icons/hicolor/128x128/apps"),
               h / ".local/share/icons/hicolor/256x256/apps", Path("/etc"), Path("/var/lib")]
    snap: dict[str, list] = {}
    snap["files"] = _dedupe(scan_named(parents, exclude=_excludes())
                            + scan_exact(config.data_dirs("linux") + list(extra_paths)))
    unit_dirs = [h / ".config/systemd/user", Path("/etc/systemd/system"), Path("/etc/systemd/user"),
                 Path("/usr/lib/systemd/user"), Path("/usr/lib/systemd/system")]
    snap["systemd_units"] = scan_by_name_or_content(unit_dirs, recursive=True)
    snap["autostart"] = scan_by_name_or_content([h / ".config/autostart", Path("/etc/xdg/autostart")])
    handlers = []
    for d in (h / ".local/share/applications", Path("/usr/share/applications")):
        for it in scan_by_name_or_content([d]):
            if it["key"].endswith(".desktop"):
                for s in desktop_schemes(_read_small(Path(it["key"]))):
                    handlers.append({"key": f"{it['key']}|{s}", "scheme": s})
    for f in (h / ".config/mimeapps.list", h / ".local/share/applications/mimeapps.list"):
        for i in lines_matching(_read_small(f), re.compile(r"x-scheme-handler/.*(bolt|sparcle)", re.I)):
            handlers.append({"key": f"{f}:{i['key']}"})
    snap["url_handlers"] = handlers
    certs = [{"key": f"file:{p}"} for p in Path("/usr/local/share/ca-certificates").rglob("*") if p.is_file()] \
        if Path("/usr/local/share/ca-certificates").is_dir() else []
    rc, out = run(["trust", "list", "--filter=ca-anchors"], timeout=60)
    certs += parse_trust_list(out)
    nss = h / ".pki" / "nssdb"
    if nss.is_dir():
        rc, out = run(["certutil", "-d", f"sql:{nss}", "-L"])
        certs += parse_certutil_nss(out, str(nss))
    snap["root_certs"] = certs
    pk = []
    if packages:
        rc, out = run(["dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev} ${Version}\n", *packages])
        pk = [{"key": ln.strip()} for ln in out.splitlines() if ln.strip()]
    snap["packages"] = pk
    return snap


def collect_windows(run: Callable = run, extra_paths: list[Path] = ()) -> dict:
    env = os.environ
    h = config.home()
    local = Path(env.get("LOCALAPPDATA", h / "AppData/Local"))
    roaming = Path(env.get("APPDATA", h / "AppData/Roaming"))
    pd = Path(env.get("ProgramData", r"C:\ProgramData"))
    parents = [local, local / "Programs", roaming, pd, Path(env.get("ProgramFiles", r"C:\Program Files")),
               Path(env.get("ProgramFiles(x86)", r"C:\Program Files (x86)")),
               roaming / "Microsoft/Windows/Start Menu/Programs", pd / "Microsoft/Windows/Start Menu/Programs",
               roaming / "Microsoft/Windows/Start Menu/Programs/Startup", h / "Desktop",
               Path(env.get("PUBLIC", r"C:\Users\Public")) / "Desktop"]
    snap: dict[str, list] = {}
    snap["files"] = _dedupe(scan_named(parents, exclude=_excludes())
                            + scan_exact(config.data_dirs("windows") + list(extra_paths)))
    script = Path(__file__).parent / "scripts" / "win-snapshot.ps1"
    rc, out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                   "-File", str(script)], timeout=300)
    try:
        extra = json.loads(out) if out.strip() else {}
    except ValueError:
        extra = {"_parse_error": [{"key": "win-snapshot.ps1 output was not JSON"}]}
    for cat, items in extra.items():
        if isinstance(items, dict):
            items = [items]
        snap[cat] = [i if isinstance(i, dict) and "key" in i else {"key": str(i)} for i in (items or [])]
    return snap


def collect(platform: str, **kw) -> dict:
    fam = config.os_family(platform)
    if fam == "darwin":
        return collect_darwin(extra_paths=kw.get("extra_paths", ()))
    if fam == "windows":
        return collect_windows(extra_paths=kw.get("extra_paths", ()))
    return collect_linux(extra_paths=kw.get("extra_paths", ()), packages=kw.get("packages", ()))


def save(snap: dict, label: str) -> Path:
    d = config.work_dir() / "snapshots"
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{label}.json"
    p.write_text(json.dumps(snap, indent=1, default=str))
    return p


def load(path: Path | str) -> dict:
    return json.loads(Path(path).read_text())


# ── diff ─────────────────────────────────────────────────────────────────────

def diff(before: dict, after: dict) -> dict[str, list[dict]]:
    """Items in `after` whose key was not in `before`, per category."""
    out = {}
    for cat, items in after.items():
        old = {i["key"] for i in before.get(cat, [])}
        new = [i for i in items if i["key"] not in old]
        if new:
            out[cat] = new
    return out


def removed(before: dict, after: dict) -> dict[str, list[dict]]:
    return diff(after, before)


def split_sensitive(d: dict[str, list]) -> tuple[dict, dict]:
    sens = {k: v for k, v in d.items() if k in SENSITIVE_CATEGORIES}
    plain = {k: v for k, v in d.items() if k not in SENSITIVE_CATEGORIES}
    return plain, sens


def reset_home_leftovers(left: dict[str, list], home: Path) -> list[str]:
    """Delete leftover files/folders under the user's home so the next format starts clean.

    Only paths that appeared during this cycle (they are in `left`, the diff against the
    snapshot taken before the first install) and only under `home`.
    """
    removed_paths = []
    home_s = str(home)
    for it in left.get("files", []) + left.get("autostart", []):
        p = Path(it["key"])
        if not str(p).startswith(home_s + os.sep):
            continue
        try:
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
            else:
                p.unlink()
            removed_paths.append(str(p))
        except OSError:
            continue
    return removed_paths


def counts(d: dict[str, list]) -> dict[str, int]:
    return {k: len(v) for k, v in sorted(d.items())}


if __name__ == "__main__":  # manual debugging: python -m matrix.snapshot > file (never in CI logs)
    json.dump(collect(config.host_platform()), sys.stdout, indent=1, default=str)
