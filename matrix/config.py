"""What the matrix knows about Boltex, and where each fact came from.

Every value here is read from what Sparcle publishes: the release's own install.sh,
install.ps1, uninstall.sh and install-cli.* (identical in 1.0.11 and 1.0.12), and the
release notes. Nothing comes from their binaries.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

# install.sh: BOLT_APP_IDENTIFIER="app.sparcle.bolt.enterprise" (bundle id and data folder name)
APP_ID = "app.sparcle.bolt.enterprise"
# install.sh: APP_NAME="Boltex" (productName: macOS bundle and Windows install folder).
# Older names are still searched for, the same way their installers do.
PRODUCT_NAMES = ("Boltex", "Bolt", "Bolt Enterprise", "Bolt Personal")
# uninstall.sh: OUR_TEAM_ID
APPLE_TEAM_ID = "4VSW7NBZ2S"

# install.sh / install.ps1: DEFAULT_BOLT_API_PORT_BASE=13018, RANGE=10.
# install.ps1 notes that bolt-api routes /health and that /api/health answers 404;
# install.sh tries both. We try /health first, both schemes, like install.ps1.
PORT_BASE = int(os.environ.get("MATRIX_PORT_BASE", "13018"))
PORT_RANGE = int(os.environ.get("MATRIX_PORT_RANGE", "10"))
HEALTH_PATHS = ("/health", "/api/health")
SCHEMES = ("http", "https")

# Process names. install.sh: the .deb names the GUI binary `bolt` and the sidecar
# `bolt-api`; install.ps1 stops 'bolt', 'bolt-api', 'Bolt', 'Bolt Personal',
# 'Bolt Enterprise'. Children (embedded postgres, WebKit/WebView2 helpers) are found by
# walking the process tree from these roots.
ROOT_PROCESS_NAMES = {"bolt", "bolt-api", "boltex", "bolt enterprise", "bolt personal"}
# Postgres can be re-parented to init when its parent dies; we still count it when its
# command line points into the app's data folder.
POSTGRES_NAMES = {"postgres", "postgres.exe", "pg_ctl", "pg_ctl.exe"}

# Words that mark a file, unit, key or certificate as Boltex's in leftover scans.
OURS_RE = re.compile(r"(sparcle|boltex|bolt[-_ .]?enterprise|bolt-api|bolt-cli|app\.sparcle)", re.I)
# Broader, for names at the top of well-known folders ("Bolt.desktop", "Bolt/").
OURS_NAME_RE = re.compile(r"(^bolt\b|^bolt[-_. ]|sparcle|boltex)", re.I)

HEALTH_TIMEOUT_FIRST_RUN_S = int(os.environ.get("MATRIX_FIRST_RUN_TIMEOUT", "300"))
DAEMON_TIMEOUT_S = int(os.environ.get("MATRIX_DAEMON_TIMEOUT", "60"))
HEALTH_TIMEOUT_S = int(os.environ.get("MATRIX_HEALTH_TIMEOUT", "180"))
IDLE_SECONDS = int(os.environ.get("IDLE_SECONDS", "300"))
IDLE_INTERVAL_S = float(os.environ.get("IDLE_INTERVAL", "5"))
# Let the app settle after it reports healthy before idle sampling starts. 1.0.10 notes
# say heavy models unload after 2 minutes idle; the 300 s window covers that.
IDLE_SETTLE_S = int(os.environ.get("IDLE_SETTLE_SECONDS", "20"))


def host_platform() -> str:
    """The gate's platform name for this machine."""
    import platform

    m = platform.machine().lower()
    arch = "aarch64" if m in ("arm64", "aarch64") else "x86_64"
    if sys.platform == "darwin":
        return f"darwin-{arch}"
    if sys.platform.startswith("win"):
        return f"windows-{arch}"
    return f"linux-{arch}"


def os_family(platform: str) -> str:
    return platform.split("-", 1)[0]


# Formats per OS: (primary, secondary). The primary format gets the full cycle
# (idle, disk, CLI, daemon); the secondary gets install, upgrade, version and uninstall.
FORMATS = {
    "linux": ("deb", "AppImage"),
    "darwin": ("dmg", "pkg"),
    "windows": ("msi", "exe"),
}


def fmt_id(fmt: str) -> str:
    """Format as it appears in a check id (ids are lowercase)."""
    return fmt.lower()


def home() -> Path:
    return Path(os.environ.get("MATRIX_HOME") or Path.home())


def data_dirs(platform: str) -> list[Path]:
    """Folders the app keeps user data in (install.sh bolt_app_data_dir, install.ps1
    Get-VaultStoreFloorPath), plus the usual Tauri/WebView companions."""
    h = home()
    fam = os_family(platform)
    if fam == "darwin":
        lib = h / "Library"
        return [
            lib / "Application Support" / APP_ID,
            lib / "Caches" / APP_ID,
            lib / "WebKit" / APP_ID,
            lib / "HTTPStorages" / APP_ID,
            lib / "Logs" / APP_ID,
        ]
    if fam == "windows":
        appdata = Path(os.environ.get("APPDATA", h / "AppData" / "Roaming"))
        local = Path(os.environ.get("LOCALAPPDATA", h / "AppData" / "Local"))
        return [appdata / APP_ID, local / APP_ID]
    xdg_data = Path(os.environ.get("XDG_DATA_HOME", h / ".local" / "share"))
    xdg_conf = Path(os.environ.get("XDG_CONFIG_HOME", h / ".config"))
    xdg_cache = Path(os.environ.get("XDG_CACHE_HOME", h / ".cache"))
    return [xdg_data / APP_ID, xdg_conf / APP_ID, xdg_cache / APP_ID]


def primary_data_dir(platform: str) -> Path:
    return data_dirs(platform)[0]


def work_dir() -> Path:
    """Scratch space for downloads, logs and snapshots. Outside every scanned folder."""
    base = os.environ.get("MATRIX_WORK") or os.environ.get("RUNNER_TEMP")
    p = Path(base) / "matrix" if base else Path.cwd() / "_matrix"
    p.mkdir(parents=True, exist_ok=True)
    return p
