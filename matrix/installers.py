"""Per-OS, per-format glue: install, locate, launch, stop, uninstall.

Kept thin on purpose. Each adapter only builds commands and runs them through `Sh`, so
tests can swap `Sh` for a recorder and check the exact commands without installing
anything. The routes follow what Sparcle's own installers do (install.sh, install.ps1,
uninstall.sh), with the native package tool in place of their curl|sh wrapper.
"""

from __future__ import annotations

import os
import plistlib
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import config, proctree


# ── running commands ─────────────────────────────────────────────────────────

class Sh:
    """Runs a command with output to a log file. Never raises on a non-zero exit."""

    def __init__(self, logdir: Path):
        self.logdir = Path(logdir)
        (self.logdir / "installer").mkdir(parents=True, exist_ok=True)
        (self.logdir / "app").mkdir(parents=True, exist_ok=True)

    def log_path(self, name: str, kind: str = "installer") -> Path:
        return self.logdir / kind / name

    def run(self, cmd: list[str], log: str, timeout: float = 1200, env: dict | None = None,
            kind: str = "installer", cwd: str | None = None) -> dict:
        lp = self.log_path(log, kind)
        t0 = time.monotonic()
        timed_out = False
        with open(lp, "ab") as f:
            f.write(f"$ {' '.join(shlex.quote(str(c)) for c in cmd)}\n".encode())
            f.flush()
            try:
                r = subprocess.run([str(c) for c in cmd], stdout=f, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, timeout=timeout, env=env, cwd=cwd)
                rc = r.returncode
            except subprocess.TimeoutExpired:
                rc, timed_out = None, True
            except OSError as e:
                f.write(f"could not start: {e}\n".encode())
                rc = None
        return {"cmd": " ".join(str(c) for c in cmd), "rc": rc, "ms": int((time.monotonic() - t0) * 1000),
                "timed_out": timed_out, "log": lp.name}

    def capture(self, cmd: list[str], timeout: float = 60, env: dict | None = None) -> tuple[int | None, str]:
        try:
            r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, errors="replace",
                               timeout=timeout, env=env, stdin=subprocess.DEVNULL)
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except (OSError, subprocess.TimeoutExpired):
            return None, ""

    def spawn(self, cmd: list[str], log: str, env: dict | None = None, **kw) -> subprocess.Popen:
        f = open(self.log_path(log, "app"), "ab")
        extra = {}
        if sys.platform.startswith("win"):
            extra["creationflags"] = 0x00000008 | 0x00000200  # DETACHED_PROCESS | NEW_PROCESS_GROUP
        else:
            extra["start_new_session"] = True
        return subprocess.Popen([str(c) for c in cmd], stdout=f, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, env=env, **extra, **kw)


def ok_rc(r: dict, allowed=(0,)) -> bool:
    return r.get("rc") in allowed and not r.get("timed_out")


# ── shared helpers (pure where possible) ─────────────────────────────────────

def bundle_info(app: Path) -> dict | None:
    try:
        with open(app / "Contents" / "Info.plist", "rb") as f:
            pl = plistlib.load(f)
    except (OSError, plistlib.InvalidFileException, ValueError):
        return None
    return {"id": pl.get("CFBundleIdentifier"), "short_version": pl.get("CFBundleShortVersionString"),
            "version": pl.get("CFBundleVersion"), "executable": pl.get("CFBundleExecutable")}


def find_mac_app(dirs: list[Path] | None = None, bundle_id: str = config.APP_ID) -> Path | None:
    """The installed bundle whose CFBundleIdentifier is ours (identity by id, never name)."""
    dirs = dirs or [Path("/Applications"), config.home() / "Applications"]
    for d in dirs:
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for app in entries:
            if app.suffix == ".app":
                info = bundle_info(app)
                if info and info["id"] == bundle_id:
                    return app
    return None


def parse_uninstall_string(s: str) -> list[str]:
    """'"C:\\x\\uninstall.exe" /foo' -> ['C:\\x\\uninstall.exe', '/foo']."""
    s = (s or "").strip()
    if not s:
        return []
    if s.startswith('"'):
        end = s.find('"', 1)
        return [s[1:end]] + s[end + 1 :].split()
    m = re.match(r"(?i)^(.+?\.exe)(\s.*)?$", s)
    if m:
        return [m.group(1)] + (m.group(2) or "").split()
    return s.split()


def match_uninstall_entries(entries: list[dict]) -> list[dict]:
    """Add/Remove Programs entries that are Boltex's (by name and publisher)."""
    out = []
    for e in entries:
        name = (e.get("DisplayName") or "").strip()
        pub = (e.get("Publisher") or "")
        if name in config.PRODUCT_NAMES or config.OURS_RE.search(f"{name} {pub}"):
            if name.lower().startswith("bolt") or "sparcle" in pub.lower():
                out.append(e)
    return out


def win_uninstall_entries() -> list[dict]:
    import winreg  # type: ignore

    roots = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    out = []
    for hive, path in roots:
        try:
            k = winreg.OpenKey(hive, path)
        except OSError:
            continue
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(k, i)
            except OSError:
                break
            i += 1
            try:
                sk = winreg.OpenKey(k, sub)
            except OSError:
                continue
            e = {"key": f"{path}\\{sub}", "hive": "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM"}
            for v in ("DisplayName", "DisplayVersion", "Publisher", "InstallLocation", "UninstallString",
                      "QuietUninstallString", "WindowsInstaller"):
                try:
                    e[v] = winreg.QueryValueEx(sk, v)[0]
                except OSError:
                    pass
            out.append(e)
    return match_uninstall_entries(out)


def self_report_flags(text: str) -> dict:
    """What the app's own `uninstall --yes` said it could not remove. Counts and flags only:
    the text names keychain items and certificates, so it is never stored."""
    low = text.lower()
    return {
        "says_root_ca_still_installed": "root ca is still installed" in low or "ca is still trusted" in low,
        "says_trust_store_unreadable": "trust store could not be read" in low,
        "keychain_lines_with_failure": sum(1 for ln in low.splitlines()
                                           if "keychain" in ln and ("failure" in ln or "could not" in ln)),
        "lines": len(text.splitlines()),
    }


def app_processes(install_paths=(), since=None):
    import psutil

    return proctree.find_app_processes(psutil, install_paths=install_paths, since=since,
                                       include_mac_webkit=sys.platform == "darwin")


def stop_processes(install_paths=(), grace_s: float = 15.0) -> dict:
    import psutil

    procs = app_processes(install_paths)
    res = proctree.terminate_tree(psutil, procs, grace_s=grace_s)
    res["names"] = sorted({proctree._safe(p.name, "?") for p in procs})
    return res


def wait_gone(install_paths=(), timeout_s: float = 20.0) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_s:
        if not app_processes(install_paths):
            return True
        time.sleep(0.5)
    return not app_processes(install_paths)


# ── adapters ─────────────────────────────────────────────────────────────────

class Adapter:
    fmt = "?"
    family = "?"

    def __init__(self, sh: Sh, ctx: dict | None = None):
        self.sh = sh
        self.ctx = ctx or {}  # e.g. {"uninstall_sh": path, "sig_path": path}
        self.loc: dict = {}

    # install / upgrade: same route, different file
    def install(self, path: str, which: str) -> dict: raise NotImplementedError
    def locate(self) -> dict: raise NotImplementedError
    def version_sources(self) -> dict: return {}
    def launch_cmd(self) -> list[str]: return [self.loc["exe"]]
    def launch_env(self) -> dict: return dict(os.environ)
    def uninstall(self) -> dict: raise NotImplementedError
    def cleanup(self) -> dict: return {}
    def packages(self) -> list[str]: return []

    def launch(self, label: str):
        """Start the app the way a user would. Returns (Popen or None, t0 monotonic, wall t0)."""
        wall = time.time()
        t0 = time.monotonic()
        p = self.sh.spawn(self.launch_cmd(), f"app-{self.fmt}-{label}.log", env=self.launch_env())
        return p, t0, wall

    def stop(self) -> dict:
        return stop_processes(self.loc.get("install_paths", ()))

    def exe_version_output(self) -> str | None:
        """`<app> --version`, with a timeout. Linux runs it on the virtual display."""
        exe = self.loc.get("exe")
        if not exe:
            return None
        env = dict(self.launch_env())
        cmd = [exe, "--version"]
        if self.family == "linux":
            cmd = self.launch_cmd()[:-1] + cmd
        rc, out = self.sh.capture(cmd, timeout=30, env=env)
        self.ctx["exe_version_rc"] = rc
        return out if rc == 0 else None


class LinuxDeb(Adapter):
    fmt, family = "deb", "linux"

    def install(self, path, which):
        rc, pkg = self.sh.capture(["dpkg-deb", "-f", path, "Package"])
        rc2, ver = self.sh.capture(["dpkg-deb", "-f", path, "Version"])
        self.ctx["package"] = pkg.strip() or self.ctx.get("package") or "bolt"
        r = self.sh.run(["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y",
                         "--no-install-recommends", "--allow-downgrades", str(Path(path).resolve())],
                        f"apt-install-{which}.log")
        status = self._status()
        r.update(ok=ok_rc(r) and status.startswith("ii"), package=self.ctx["package"],
                 package_file_version=ver.strip(), dpkg_status=status)
        return r

    def _status(self) -> str:
        rc, out = self.sh.capture(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}|${Version}", self.ctx["package"]])
        return out.strip() if rc == 0 else ""

    def packages(self):
        return [self.ctx["package"]] if self.ctx.get("package") else []

    def locate(self):
        pkg = self.ctx.get("package", "bolt")
        rc, out = self.sh.capture(["dpkg-query", "-L", pkg])
        files = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("/")]
        exe = "/usr/bin/bolt" if "/usr/bin/bolt" in files else next(
            (f for f in files if re.match(r"^/usr(/local)?/bin/", f) and not f.endswith("/bolt-api")
             and os.path.isfile(f)), None)
        libdirs = sorted({"/".join(f.split("/")[:4]) for f in files if f.startswith("/usr/lib/")
                          and len(f.split("/")) > 4 and f.split("/")[3] not in ("systemd", "x86_64-linux-gnu")})
        bins = [f for f in files if re.match(r"^/usr(/local)?/bin/", f)]
        self.loc = {"exe": exe, "install_paths": libdirs + bins, "file_list": files, "package": pkg}
        return self.loc

    def version_sources(self):
        st = self._status()
        return {"dpkg": st.split("|", 1)[1] if "|" in st else None}

    def launch_cmd(self):
        cmd = ["xvfb-run", "-a", "-s", "-screen 0 1280x800x24"]
        # One session bus (with an unlocked keyring) for the whole job when the workflow
        # provides it; otherwise a fresh bus per launch.
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and shutil.which("dbus-run-session"):
            cmd += ["dbus-run-session", "--"]
        return cmd + [self.loc["exe"]]

    def launch_env(self):
        env = dict(os.environ)
        env.pop("WAYLAND_DISPLAY", None)
        env.setdefault("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        return env

    def uninstall(self):
        pkg = self.ctx.get("package", "bolt")
        r1 = self.sh.run(["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "remove", "-y", pkg],
                         "apt-remove.log")
        after_remove = self._status()
        out = {"route": "apt-get remove, then apt-get purge if config files remain", "remove": r1,
               "dpkg_status_after_remove": after_remove}
        if after_remove.startswith("rc"):  # config files left: purge them
            out["purge"] = self.sh.run(["sudo", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "purge", "-y",
                                        pkg], "apt-purge.log")
        else:
            out["purge"] = {"skipped": "dpkg lists no config files after remove"}
        final = self._status()
        out["dpkg_status_after"] = final
        out["ok"] = ok_rc(r1) and (not final or final.startswith("un")) and \
            (ok_rc(out["purge"]) if "rc" in out["purge"] else True)
        return out


class LinuxAppImage(Adapter):
    fmt, family = "AppImage", "linux"

    @property
    def dest(self) -> Path:
        # install.sh: INSTALL_DIR=~/.local/bin, DEST=${INSTALL_DIR}/${APP_FILE_NAME}.AppImage
        return config.home() / ".local" / "bin" / "Boltex.AppImage"

    def install(self, path, which):
        t0 = time.monotonic()
        self.dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.dest.with_suffix(".AppImage.part")
        shutil.copyfile(path, tmp)
        os.chmod(tmp, 0o755)
        os.replace(tmp, self.dest)
        sig = self.ctx.get(f"sig_path_{which}")
        if sig and Path(sig).exists():  # install.sh copies the .sig next to it for the self-check
            shutil.copyfile(sig, str(self.dest) + ".sig")
        return {"ok": os.access(self.dest, os.X_OK), "route": "copy to ~/.local/bin/Boltex.AppImage + chmod 755 "
                "(what install.sh does)", "rc": 0, "ms": int((time.monotonic() - t0) * 1000),
                "sig_copied": bool(sig)}

    def locate(self):
        self.loc = {"exe": str(self.dest) if self.dest.exists() else None, "install_paths": [str(self.dest)],
                    "file_list": None}
        return self.loc

    def fuse_usable(self) -> bool:
        if not os.path.exists("/dev/fuse"):
            return False
        rc, out = self.sh.capture(["sh", "-c", "ldconfig -p | grep -q 'libfuse.so.2' && echo yes"])
        return "yes" in out

    def launch_env(self):
        env = dict(os.environ)
        env.pop("WAYLAND_DISPLAY", None)
        env.setdefault("WEBKIT_DISABLE_COMPOSITING_MODE", "1")
        if self.ctx.get("extract_and_run") or not self.fuse_usable():
            env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
            self.ctx["extract_and_run"] = True
        return env

    def launch_cmd(self):
        return LinuxDeb.launch_cmd(self)

    def version_sources(self):
        """X-AppImage-Version from the AppImage's own desktop entry (packaged metadata, read
        with the AppImage runtime's documented --appimage-extract, like reading Info.plist)."""
        out = {"AppImage desktop entry": None}
        if not self.dest.exists():
            return out
        d = tempfile.mkdtemp(prefix="appimage-meta-")
        try:
            subprocess.run([str(self.dest), "--appimage-extract", "*.desktop"], cwd=d,
                           capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
            for f in Path(d, "squashfs-root").glob("*.desktop"):
                m = re.search(r"^X-AppImage-Version=(.+)$", f.read_text(errors="replace"), re.M)
                if m:
                    out["AppImage desktop entry"] = m.group(1).strip()
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            shutil.rmtree(d, ignore_errors=True)
        return out

    def uninstall(self):
        # uninstall.sh looks for ~/.local/bin/bolt, /usr/local/bin/bolt and /usr/bin/bolt only,
        # so we first ask it (dry run, changes nothing) whether it sees this install at all.
        dry = {}
        if self.ctx.get("uninstall_sh"):
            rc, out = self.sh.capture(["sh", self.ctx["uninstall_sh"], "--dry-run"], timeout=120)
            dry = {"rc": rc, "found_install": "No Bolt installation found" not in out}
        env = self.launch_env()
        env.pop("DISPLAY", None)
        # The app's own uninstall output names keychain items and certificates: app log, not uploaded.
        r = self.sh.run([str(self.dest), "uninstall", "--yes"], "appimage-uninstall.log", timeout=600, env=env,
                        kind="app")
        lp = self.sh.log_path("appimage-uninstall.log", "app")
        flags = self_report_flags(lp.read_text(errors="replace") if lp.exists() else "")
        for p in (self.dest, Path(str(self.dest) + ".sig")):
            try:
                p.unlink()
            except OSError:
                pass
        return {"ok": ok_rc(r) and not self.dest.exists(), "route": "`Boltex.AppImage uninstall --yes`, then "
                "delete the AppImage (the steps uninstall.sh takes)", "uninstall": r, "uninstall_sh_dry_run": dry,
                "self_report": flags}


class MacBase(Adapter):
    family = "darwin"

    def locate(self):
        app = find_mac_app()
        info = bundle_info(app) if app else None
        exe = str(app / "Contents" / "MacOS" / (info.get("executable") or "bolt")) if app and info else None
        self.loc = {"exe": exe, "bundle": str(app) if app else None, "install_paths": [str(app)] if app else [],
                    "file_list": None, "bundle_info": info}
        return self.loc

    def version_sources(self):
        info = self.loc.get("bundle_info") or {}
        return {"Info.plist CFBundleShortVersionString": info.get("short_version")}

    def launch(self, label):
        wall = time.time()
        t0 = time.monotonic()
        r = self.sh.run(["open", self.loc["bundle"]], f"open-{label}.log", timeout=60, kind="app")
        return None, t0, wall

    def stop(self):
        self.sh.capture(["osascript", "-e", f'tell application id "{config.APP_ID}" to quit'], timeout=20)
        graceful = wait_gone(self.loc.get("install_paths", ()), timeout_s=15)
        res = stop_processes(self.loc.get("install_paths", ()))
        res["quit_via_apple_event"] = graceful
        return res

    def uninstall(self):
        sh_path = self.ctx.get("uninstall_sh")
        if not sh_path:
            return {"ok": False, "gate_error": "uninstall.sh was not downloaded"}
        # uninstall.sh prints the app's own report (keychain items, CA): app log, not uploaded.
        r = self.sh.run(["sh", sh_path, "--yes"], f"uninstall-sh-{self.fmt}.log", timeout=300, kind="app")
        still = find_mac_app()
        lp = self.sh.log_path(f"uninstall-sh-{self.fmt}.log", "app")
        text = lp.read_text(errors="replace") if lp.exists() else ""
        # Flags only (the text itself names keychain items and certificates).
        flags = {"said_nothing_to_do": "No Bolt installation found" in text,
                 "said_could_not_remove": "could not remove" in text,
                 "said_left_in_place": "LEFT IN PLACE" in text,
                 "said_removed_bundle": "removed /Applications/" in text}
        owner = None
        if still:
            try:
                owner = "root" if still.stat().st_uid == 0 else "user"
            except OSError:
                pass
        return {"ok": ok_rc(r) and still is None, "route": "uninstall.sh --yes (from the release)",
                "uninstall": r, "bundle_still_present": str(still) if still else None,
                "bundle_owner": owner, "output_flags": flags, "self_report": self_report_flags(text)}


class MacDmg(MacBase):
    fmt = "dmg"

    def install(self, path, which):
        mnt = tempfile.mkdtemp(prefix="bolt-dmg-")
        t0 = time.monotonic()
        att = self.sh.run(["hdiutil", "attach", path, "-nobrowse", "-readonly", "-noautoopen",
                           "-mountpoint", mnt], f"hdiutil-attach-{which}.log", timeout=300)
        res = {"attach": att}
        try:
            apps = [p for p in Path(mnt).iterdir() if p.suffix == ".app"] if ok_rc(att) else []
            if not apps:
                res.update(ok=False, error="no .app in the disk image")
                return res
            src = apps[0]
            dest = Path("/Applications") / src.name
            if dest.exists():
                shutil.rmtree(dest, ignore_errors=True)  # install.sh: rm -rf, then copy
            cp = self.sh.run(["ditto", str(src), str(dest)], f"ditto-{which}.log", timeout=600)
            info = bundle_info(dest)
            res.update(copy=cp, bundle=str(dest), ok=ok_rc(cp) and bool(info) and info["id"] == config.APP_ID)
        finally:
            res["detach"] = self.sh.run(["hdiutil", "detach", mnt, "-force"], f"hdiutil-detach-{which}.log",
                                        timeout=120)
        res["ms"] = int((time.monotonic() - t0) * 1000)
        res["rc"] = 0 if res.get("ok") else 1
        res["route"] = "hdiutil attach, ditto the .app into /Applications, hdiutil detach"
        return res


class MacPkg(MacBase):
    fmt = "pkg"

    def install(self, path, which):
        r = self.sh.run(["sudo", "installer", "-pkg", path, "-target", "/", "-verboseR"],
                        f"installer-pkg-{which}.log", timeout=900)
        r.update(ok=ok_rc(r) and find_mac_app() is not None, route="sudo installer -pkg ... -target /")
        return r

    def version_sources(self):
        out = super().version_sources()
        rc, pkgs = self.sh.capture(["pkgutil", "--pkgs"])
        ids = [p.strip() for p in pkgs.splitlines() if config.OURS_RE.search(p) or "bolt" in p.lower()]
        for pid in ids[:3]:
            rc, info = self.sh.capture(["pkgutil", "--pkg-info", pid])
            m = re.search(r"^version:\s*(\S+)", info, re.M)
            if m:
                out[f"pkgutil {pid}"] = m.group(1)
        return out


class WinBase(Adapter):
    family = "windows"

    def locate(self):
        entries = win_uninstall_entries() if sys.platform.startswith("win") else []
        self.ctx["uninstall_entries"] = entries
        exe = None
        roots = []
        for e in entries:
            if e.get("InstallLocation"):
                roots.append(Path(e["InstallLocation"]))
        env = os.environ
        for n in config.PRODUCT_NAMES:  # install.ps1 $SearchRoots, same order
            for base in (env.get("LOCALAPPDATA"), os.path.join(env.get("LOCALAPPDATA", ""), "Programs"),
                         env.get("ProgramFiles")):
                if base:
                    roots.append(Path(base) / n)
        for r in roots:
            if (r / "bolt.exe").exists():
                exe = r / "bolt.exe"
                break
        root = str(exe.parent) if exe else None
        self.loc = {"exe": str(exe) if exe else None, "install_paths": [root] if root else [], "file_list": None,
                    "uninstall_entries": [{k: e.get(k) for k in ("DisplayName", "DisplayVersion", "hive")}
                                          for e in entries]}
        return self.loc

    def version_sources(self):
        out = {}
        for i, e in enumerate(self.ctx.get("uninstall_entries", [])[:2]):
            out[f"registry DisplayVersion ({e.get('hive')})" + (f" #{i}" if i else "")] = e.get("DisplayVersion")
        if self.loc.get("exe"):
            rc, v = self.sh.capture(["powershell", "-NoProfile", "-Command",
                                     f"(Get-Item -LiteralPath '{self.loc['exe']}').VersionInfo.ProductVersion"])
            out["bolt.exe ProductVersion"] = v.strip() if rc == 0 else None
        return out

    def stop(self):
        # taskkill without /F asks windows to close first (lets postgres shut down cleanly).
        self.sh.capture(["taskkill", "/IM", "bolt.exe", "/T"], timeout=30)
        graceful = wait_gone(self.loc.get("install_paths", ()), timeout_s=15)
        res = stop_processes(self.loc.get("install_paths", ()))
        res["closed_without_force"] = graceful
        return res


class WinMsi(WinBase):
    fmt = "msi"

    def install(self, path, which):
        log = self.sh.log_path(f"msiexec-install-{which}.log")
        r = self.sh.run(["msiexec", "/i", path, "/qn", "/norestart", "/l*v", str(log), "ALLUSERS=1"],
                        f"msiexec-install-{which}.out", timeout=1200)
        r.update(ok=ok_rc(r, (0, 3010)), route="msiexec /i ... /qn /norestart ALLUSERS=1", msi_log=log.name)
        return r

    def uninstall(self):
        msi = self.ctx.get("current_path")
        log = self.sh.log_path("msiexec-uninstall.log")
        r = self.sh.run(["msiexec", "/x", msi, "/qn", "/norestart", "/l*v", str(log)],
                        "msiexec-uninstall.out", timeout=1200)
        return {"ok": ok_rc(r, (0, 3010)), "route": "msiexec /x <msi> /qn", "uninstall": r}


class WinNsis(WinBase):
    fmt = "exe"

    def install(self, path, which):
        r = self.sh.run([path, "/S"], f"nsis-install-{which}.log", timeout=1200)
        loc = self.locate()
        r.update(ok=ok_rc(r) and bool(loc.get("exe")), route="<setup>.exe /S (currentUser NSIS)")
        return r

    def uninstall(self):
        entries = [e for e in self.ctx.get("uninstall_entries", []) if not e.get("WindowsInstaller")]
        if not entries:
            self.locate()
            entries = [e for e in self.ctx.get("uninstall_entries", []) if not e.get("WindowsInstaller")]
        if not entries:
            return {"ok": False, "error": "no NSIS uninstall entry found"}
        cmd = parse_uninstall_string(entries[0].get("QuietUninstallString") or entries[0].get("UninstallString"))
        if "/S" not in cmd:
            cmd.append("/S")
        r = self.sh.run(cmd, "nsis-uninstall.log", timeout=600)
        # The NSIS uninstaller re-launches itself from %TEMP% and returns at once; wait
        # until its Add/Remove Programs entry is gone (or 180 s pass).
        t0 = time.monotonic()
        while time.monotonic() - t0 < 180:
            left = [e for e in win_uninstall_entries() if not e.get("WindowsInstaller")]
            if not left:
                break
            time.sleep(2)
        return {"ok": ok_rc(r) and not left, "route": "UninstallString /S", "uninstall": r,
                "waited_ms": int((time.monotonic() - t0) * 1000)}


ADAPTERS = {
    ("linux", "deb"): LinuxDeb,
    ("linux", "AppImage"): LinuxAppImage,
    ("darwin", "dmg"): MacDmg,
    ("darwin", "pkg"): MacPkg,
    ("windows", "msi"): WinMsi,
    ("windows", "exe"): WinNsis,
}


def adapter_for(platform: str, fmt: str, sh: Sh, ctx: dict | None = None) -> Adapter:
    return ADAPTERS[(config.os_family(platform), fmt)](sh, ctx)
