"""Family 10: macOS code signing, notarization and Gatekeeper, on an Apple-silicon Mac.

The .dmg is mounted read-only with no Finder window. Nothing is copied out of it,
installed or launched. Tools used: hdiutil, codesign, spctl, xcrun stapler, pkgutil,
`file` (to find Mach-O files) and sha256. No disassembly, no string dumps.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from pathlib import Path

from gate import config
from gate.results import Check

from . import assets
from .context import Context

PLATFORM = "darwin-aarch64"
TRIPLE = "aarch64-apple-darwin"

# Entitlements that switch off part of the hardened runtime.
WEAKENING = {
    "com.apple.security.cs.disable-library-validation": "loads libraries not signed by the same team",
    "com.apple.security.cs.allow-unsigned-executable-memory": "allows writable+executable memory without MAP_JIT",
    "com.apple.security.cs.allow-dyld-environment-variables": "honours DYLD_* injection variables",
    "com.apple.security.get-task-allow": "lets other processes attach a debugger (development builds)",
    "com.apple.security.cs.disable-executable-page-protection": "turns off executable page protection",
    "com.apple.security.cs.debugger": "may attach to other processes",
    "com.apple.security.cs.allow-jit": "allows MAP_JIT memory (normal for JavaScript engines)",
}
# allow-jit is expected for any app with a JS engine (WebKit); reported, never flagged.
EXPECTED = {"com.apple.security.cs.allow-jit"}


def sh(*cmd: str, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)


def _out(p: subprocess.CompletedProcess) -> str:
    return (p.stdout + p.stderr).strip()


@contextmanager
def mounted(dmg: Path):
    mp = Path(tempfile.mkdtemp(prefix="boltex-dmg-", dir=os.environ.get("TMPDIR")))
    p = sh("hdiutil", "attach", "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", str(mp), str(dmg))
    if p.returncode != 0:
        mp.rmdir()
        raise RuntimeError(f"hdiutil attach failed: {_out(p)[:300]}")
    try:
        yield mp
    finally:
        sh("hdiutil", "detach", str(mp), "-quiet")
        if mp.exists() and not any(mp.iterdir()):
            mp.rmdir()


MACHO_MAGIC = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",  # thin 32/64
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",  # universal (also Java .class; `file` decides)
}


def macho_files(app: Path) -> list[tuple[Path, str]]:
    """Every Mach-O file in the bundle with its `file` description (headers only).

    Candidates by magic number, then confirmed one file at a time with `file -b`: a
    universal binary's `file` output spans several lines, so batching misaligns.
    """
    found = []
    for p in sorted(app.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        with open(p, "rb") as f:
            if f.read(4) not in MACHO_MAGIC:
                continue
        line = sh("file", "-b", "--", str(p)).stdout.strip()
        if "Mach-O" in line:
            found.append((p, line.splitlines()[0]))
    return found


def sig_info(path: Path) -> dict:
    p = sh("codesign", "-dvvv", "--", str(path))
    text = _out(p)
    info = {"signed": p.returncode == 0, "authority": re.findall(r"^Authority=(.*)$", text, re.M)}
    for key in ("Identifier", "TeamIdentifier", "Timestamp", "Format", "Runtime Version", "Notarization Ticket"):
        m = re.search(rf"^{re.escape(key)}=(.*)$", text, re.M)
        info[key] = m.group(1) if m else None
    m = re.search(r"^CodeDirectory .*flags=(0x[0-9a-f]+)\(([^)]*)\)", text, re.M)
    info["flags"] = m.group(2).split(",") if m else []
    info["hardened_runtime"] = "runtime" in info["flags"]
    info["secure_timestamp"] = info["Timestamp"] is not None
    if not info["signed"]:
        info["error"] = text[:200]
    e = sh("codesign", "-d", "--entitlements", ":-", "--", str(path))
    ents = {}
    raw = e.stdout.strip()
    if raw.startswith("<?xml") or raw.startswith("<plist"):
        try:
            ents = plistlib.loads(raw.encode())
        except Exception:
            ents = {"_unparsed": True}
    info["entitlements"] = ents
    return info


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def virustotal_inner(text: str) -> dict[str, list[tuple[str, str]]]:
    """Inner-executable list in VIRUSTOTAL.md -> {"arm64": [(path, sha256)], "x86_64": [...]}.

    The file lists the arm64 build's executables first, then the x86_64 build's; a
    universal binary is attributed to the block it appears in.
    """
    sec = text.split("## Inner macOS executables", 1)
    if len(sec) < 2:
        return {}
    out: dict[str, list] = {"arm64": [], "x86_64": []}
    block = "arm64"
    for m in re.finditer(r"\*\*(.+?) \(([^)]*(?:\([^)]*\))?)\)\*\* — https://www\.virustotal\.com/gui/file/([0-9a-f]{64})", sec[1]):
        path, arch, h = m.group(1), m.group(2), m.group(3)
        if arch == "x86_64":
            block = "x86_64"
        out[block].append((path, h))
    return out


def virustotal_outer(text: str) -> dict[str, str]:
    head = text.split("## Inner macOS executables", 1)[0]
    return {m.group(1): m.group(2) for m in
            re.finditer(r"\*\*([^*]+)\*\* — https://www\.virustotal\.com/gui/file/([0-9a-f]{64})", head)}


def run(ctx: Context, with_pkg: bool = True, with_tarball: bool = True) -> list[Check]:
    v = ctx.version
    out: list[Check] = []
    dmg_name = f"Bolt-Enterprise-{v}-{TRIPLE}.dmg"
    dmg = assets.fetch(v, dmg_name)
    d = assets.file_digests(dmg)
    out.append(Check(id=f"integrity.sha256.{dmg_name.lower()}.local", title=f"{dmg_name} on disk matches SHA256SUMS",
                     status="pass" if d["sha256"] == ctx.sums.get(dmg_name) else "fail", asset=dmg_name,
                     expected=ctx.sums.get(dmg_name), actual=d["sha256"],
                     evidence=["hashed before mounting, so the checks below are about the published bytes"]))

    # The dmg itself: Gatekeeper's view and the stapled ticket.
    p = sh("spctl", "-a", "-t", "open", "--context", "context:primary-signature", "-vvv", str(dmg))
    out.append(Check(id=f"integrity.gatekeeper.{dmg_name.lower()}", title=f"Gatekeeper accepts {dmg_name}",
                     status="pass" if p.returncode == 0 else "fail", asset=dmg_name,
                     actual=_out(p).replace(str(dmg), dmg_name)[:600],
                     evidence=["spctl -a -t open --context context:primary-signature -vvv"]))
    p = sh("xcrun", "stapler", "validate", str(dmg))
    out.append(Check(id=f"integrity.notarization.{dmg_name.lower()}", title=f"{dmg_name} has a valid stapled notarization ticket",
                     status="pass" if p.returncode == 0 else "fail", asset=dmg_name,
                     actual=_out(p).replace(str(dmg), dmg_name)[-300:], evidence=["xcrun stapler validate"]))

    vt = virustotal_inner(assets.read_text(v, "VIRUSTOTAL.md")) if ctx.asset("VIRUSTOTAL.md") else {}
    app_exec_hash = None
    with mounted(dmg) as mp:
        apps = sorted(mp.glob("*.app"))
        if not apps:
            out.append(Check(id=f"integrity.codesign.{PLATFORM}.app", title="dmg contains an app", status="fail",
                             asset=dmg_name, notes=f"no .app at the top of the dmg: {sorted(os.listdir(mp))}"))
            return out
        app = apps[0]
        rel = lambda p: str(p.relative_to(app.parent))
        roots = sorted({str(app.parent) + "/", os.path.realpath(app.parent) + "/"}, key=len, reverse=True)

        def clean(text: str) -> str:
            for r in roots:
                text = text.replace(r, "")
            return text

        p = sh("codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app))
        out.append(Check(id=f"integrity.codesign.{PLATFORM}.app", title=f"codesign --verify --deep --strict on {app.name}",
                         status="pass" if p.returncode == 0 else "fail", asset=dmg_name,
                         actual=clean(_out(p))[-800:],
                         evidence=["codesign --verify --deep --strict --verbose=2"], sensitive=p.returncode != 0))
        p = sh("spctl", "--assess", "--type", "execute", "-vvv", str(app))
        out.append(Check(id=f"integrity.gatekeeper.{PLATFORM}.app", title=f"Gatekeeper (spctl --assess --type execute) accepts {app.name}",
                         status="pass" if p.returncode == 0 else "fail", asset=dmg_name,
                         actual=clean(_out(p))[:600]))
        p = sh("xcrun", "stapler", "validate", str(app))
        out.append(Check(id=f"integrity.notarization.{PLATFORM}.app", title=f"{app.name} has a stapled notarization ticket",
                         status="pass" if p.returncode == 0 else "warn", asset=dmg_name,
                         actual=clean(_out(p))[-300:],
                         notes=None if p.returncode == 0 else
                         "No ticket stapled to the app inside the dmg. Gatekeeper can still look the ticket up online, "
                         "and the dmg's own ticket covers a first launch from the dmg."))

        machos = macho_files(app)
        main = sig_info(app)
        team = main.get("TeamIdentifier")
        rows, weak, problems = [], {}, []
        for m, ftype in machos:
            info = sig_info(m)
            is_exec = "executable" in ftype
            h = sha256(m)
            rp = rel(m)
            row = {"path": rp, "sha256": h, "signed": info["signed"], "team": info["TeamIdentifier"],
                   "identifier": info["Identifier"], "type": "executable" if is_exec else "library/bundle",
                   "hardened_runtime": info["hardened_runtime"],
                   "timestamp": info["secure_timestamp"], "authority": info["authority"][:1],
                   "entitlements": sorted(info["entitlements"])}
            rows.append(row)
            if not info["signed"]:
                problems.append(f"{rp}: not signed")
            elif info["TeamIdentifier"] != team:
                problems.append(f"{rp}: team {info['TeamIdentifier']} differs from the app's {team}")
            if info["signed"] and is_exec and not info["hardened_runtime"]:
                problems.append(f"{rp}: hardened runtime flag not set")
            if info["signed"] and not info["secure_timestamp"]:
                problems.append(f"{rp}: no secure timestamp")
            for k, val in info["entitlements"].items():
                if k in WEAKENING and val is True:
                    weak.setdefault(k, []).append(rp)
            if rp.endswith("/Contents/MacOS/" + app.stem) or rp == f"{app.name}/Contents/MacOS/bolt":
                app_exec_hash = h
        out.append(Check(
            id=f"integrity.codesign.{PLATFORM}.binaries",
            title=f"Every Mach-O in {app.name} is signed by team {team}, with hardened runtime and a secure timestamp",
            status="fail" if problems else "pass",
            asset=dmg_name,
            expected={"team": team, "hardened_runtime": True, "timestamp": True},
            actual={"app": {k: main.get(k) for k in ("Identifier", "TeamIdentifier", "authority", "flags", "Timestamp",
                                                     "Runtime Version", "Notarization Ticket")},
                    "macho_count": len(machos), "files": rows},
            metrics={"count": len(machos)},
            evidence=["found with `file -b`; read with `codesign -dvvv` and `codesign -d --entitlements :-`"],
            notes="; ".join(problems[:20]) or None,
        ))
        flagged = {k: v for k, v in weak.items() if k not in EXPECTED}
        out.append(Check(
            id=f"integrity.codesign.{PLATFORM}.entitlements",
            title="Entitlements that relax the hardened runtime",
            status="warn" if flagged else "pass",
            asset=dmg_name,
            actual={k: {"why": WEAKENING[k], "binaries": v} for k, v in weak.items()},
            notes=("Observation, not a public failure: these entitlements relax hardened-runtime protections for "
                   "the listed binaries.") if flagged else None,
            sensitive=bool(flagged),
        ))

        # Inner executables vs the hash list Sparcle publishes in VIRUSTOTAL.md.
        listed = vt.get("arm64") or []
        if listed:
            mism, missing = [], []
            for path, h in listed:
                f = app / path
                if not f.exists():
                    missing.append(path)
                elif sha256(f) != h:
                    mism.append(path)
            out.append(Check(
                id=f"integrity.virustotal.inner.{PLATFORM}",
                title="Inner executables match the hashes listed in VIRUSTOTAL.md",
                status="fail" if mism or missing else "pass",
                asset="VIRUSTOTAL.md",
                expected=len(listed), actual={"matched": len(listed) - len(mism) - len(missing),
                                              "mismatched": mism, "missing": missing},
                metrics={"count": len(listed)},
                evidence=["sha256 of each file inside the mounted dmg vs the arm64 block of VIRUSTOTAL.md"],
            ))
        else:
            out.append(Check(
                id=f"integrity.virustotal.inner.{PLATFORM}",
                title="Inner executables match the hashes listed in VIRUSTOTAL.md",
                status="skip", asset="VIRUSTOTAL.md",
                notes="this release's VIRUSTOTAL.md has no inner-executable list (only the outer files)"
                if ctx.asset("VIRUSTOTAL.md") else "this release has no VIRUSTOTAL.md",
            ))

    if with_pkg:
        out += _pkg(ctx)
    if with_tarball:
        out += _tarball(ctx, app_exec_hash)
    return out


def _pkg(ctx: Context) -> list[Check]:
    name = f"Bolt-Enterprise-{ctx.version}-{TRIPLE}.pkg"
    if not ctx.asset(name):
        return []
    pkg = assets.fetch(ctx.version, name)
    out = []
    ok_hash = assets.file_digests(pkg)["sha256"] == ctx.sums.get(name)
    p = sh("pkgutil", "--check-signature", str(pkg))
    text = _out(p).replace(str(pkg), name)
    status = "pass" if p.returncode == 0 and ok_hash and "Developer ID Installer" in text else "fail"
    out.append(Check(id=f"integrity.codesign.{PLATFORM}.pkg", title=f"{name} is signed with a Developer ID Installer certificate",
                     status=status, asset=name, actual=text[:900], evidence=["pkgutil --check-signature",
                     f"file sha256 matches SHA256SUMS: {ok_hash}"]))
    p = sh("spctl", "-a", "-t", "install", "-vvv", str(pkg))
    out.append(Check(id=f"integrity.gatekeeper.{name.lower()}", title=f"Gatekeeper accepts {name} for install",
                     status="pass" if p.returncode == 0 else "fail", asset=name,
                     actual=_out(p).replace(str(pkg), name)[:600], evidence=["spctl -a -t install -vvv"]))
    p = sh("xcrun", "stapler", "validate", str(pkg))
    out.append(Check(id=f"integrity.notarization.{name.lower()}", title=f"{name} has a stapled notarization ticket",
                     status="pass" if p.returncode == 0 else "fail", asset=name,
                     actual=_out(p).replace(str(pkg), name)[-300:]))
    return out


def _tarball(ctx: Context, dmg_exec_hash: str | None) -> list[Check]:
    """The updater bundle: extract into a temp dir in the cache, verify the app, delete."""
    name = f"Bolt-Enterprise-{ctx.version}-{TRIPLE}.app.tar.gz"
    if not ctx.asset(name):
        return []
    tgz = assets.fetch(ctx.version, name)
    work = Path(tempfile.mkdtemp(prefix="updater-", dir=config.CACHE_DIR / ctx.version))
    try:
        with tarfile.open(tgz) as t:
            t.extractall(work, filter="data")  # refuses absolute paths, links out of the tree, devices
        apps = sorted(work.glob("*.app"))
        if not apps:
            return [Check(id=f"integrity.codesign.{PLATFORM}.updater-bundle", title="updater bundle holds an app",
                          status="fail", asset=name, notes=f"top level: {sorted(os.listdir(work))}")]
        app = apps[0]
        p = sh("codesign", "--verify", "--deep", "--strict", "--verbose=2", str(app))
        info = sig_info(app)
        g = sh("spctl", "--assess", "--type", "execute", "-vvv", str(app))
        main = app / "Contents" / "MacOS" / "bolt"
        same = dmg_exec_hash is not None and main.exists() and sha256(main) == dmg_exec_hash
        status = "pass" if p.returncode == 0 and g.returncode == 0 else "fail"
        return [Check(
            id=f"integrity.codesign.{PLATFORM}.updater-bundle",
            title=f"App inside {name} verifies, passes Gatekeeper, and matches the dmg's app",
            status=status if same or dmg_exec_hash is None else ("warn" if status == "pass" else status),
            asset=name,
            actual={"codesign_verify": _out(p).replace(str(work) + "/", "")[-400:],
                    "spctl": _out(g).replace(str(work) + "/", "")[:400],
                    "team": info.get("TeamIdentifier"), "hardened_runtime": info["hardened_runtime"],
                    "main_executable_same_as_dmg": same},
            evidence=["extracted with tarfile filter='data' into the shared cache, verified, then deleted"],
            notes=None if same or dmg_exec_hash is None else "main executable differs from the dmg's",
        )]
    finally:
        shutil.rmtree(work, ignore_errors=True)
