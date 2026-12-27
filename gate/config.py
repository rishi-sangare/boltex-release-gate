"""Fixed settings. Change these only on purpose: several are promises we made.

Black-box rule: we only download, install and run what Sparcle ships. Nothing in
this repo decompiles, disassembles or patches their binaries.
"""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

UPSTREAM_OWNER = "SparcleHQ"
UPSTREAM_REPO = "sparcle.app"
UPSTREAM = f"{UPSTREAM_OWNER}/{UPSTREAM_REPO}"
RELEASES_API = f"https://api.github.com/repos/{UPSTREAM}/releases"
DOWNLOAD_BASE = f"https://github.com/{UPSTREAM}/releases/download"

# Politeness promises (see docs/METHOD.md).
# Requests to any Sparcle-operated host: at most 5 per second, always with this header.
SPARCLE_HOST_SUFFIXES = ("sparcle.app",)
SPARCLE_MAX_RPS = 5.0
RESEARCHER_HEADER = {"X-Security-Researcher": "rishi-sangare"}
# GitHub release polling: at most once every 30 minutes.
MIN_POLL_INTERVAL_S = 30 * 60

USER_AGENT = "boltex-release-gate/0.1 (+https://github.com/rishi-sangare/boltex-release-gate)"

# Only releases from this one onward are tracked (1.0.x line).
FIRST_TRACKED = "1.0.0"

RELEASES_DIR = REPO_ROOT / "releases"
RESULTS_DIR = REPO_ROOT / "results"
SCHEMAS_DIR = REPO_ROOT / "schemas"
# Anything security-relevant goes here. Git-ignored. Never publish.
PRIVATE_DIR = Path(os.environ.get("BOLTEX_PRIVATE", REPO_ROOT / "private"))

# Downloaded release bytes are untrusted and large. One shared cache outside the
# repo so parallel worktrees do not each download 1.6 GB per release.
CACHE_DIR = Path(os.environ.get("BOLTEX_CACHE", Path.home() / "Work" / "boltex-cache"))
