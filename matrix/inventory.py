"""Data survival across an upgrade, judged from the outside.

No release note or published script documents a CLI command or local API call that
creates user content (a note, a clip, a setting), so the gate cannot seed real data
without poking undocumented endpoints, which it does not do. What it can check without
touching anything: the data folder N-1 created on first start is still there after the
upgrade to N, and the files in it (minus logs, locks and caches, which apps rotate on
their own) were not wiped. Seeding real content stays a manual step (README).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

VOLATILE = re.compile(
    r"(^|/)(logs?|cache|caches|tmp|temp|crashpad|gpucache|code cache|shadercache|blob_storage|"
    r"service worker/cachestorage|pg_wal|pg_stat_tmp|pg_subtrans|pg_xact|pg_multixact|pg_notify|"
    r"pg_logical|pg_replslot|pg_snapshots|pg_stat|pg_dynshmem|pg_commit_ts)(/|$)"
    r"|\.(log|lock|pid|tmp|journal|wal|shm|part)$|\.tmp-[0-9-]+$|(^|/)(postmaster\.(pid|opts)|lock|lockfile|singletonlock)$",
    re.I,
)
CAP = 50000


def inventory(dirs: list[Path]) -> dict:
    """{"dirs": {dir: exists}, "files": {"<dir>|<relpath>": size}} for non-volatile files."""
    out = {"dirs": {}, "files": {}, "top_level": {}}
    for d in dirs:
        d = Path(d)
        out["dirs"][str(d)] = d.is_dir()
        if not d.is_dir():
            continue
        out["top_level"][str(d)] = sorted(e.name for e in os.scandir(d))
        n = 0
        for root, subdirs, files in os.walk(d, onerror=lambda e: None, followlinks=False):
            for f in files:
                full = os.path.join(root, f)
                rel = os.path.relpath(full, d).replace(os.sep, "/")
                if VOLATILE.search(rel):
                    continue
                try:
                    out["files"][f"{d}|{rel}"] = os.lstat(full).st_size
                except OSError:
                    continue
                n += 1
                if n >= CAP:
                    break
            if n >= CAP:
                break
    return out


def compare(before: dict, after: dict, min_kept: float = 0.9) -> dict:
    """pass: every data dir that existed still exists and >= min_kept of its files remain.
    fail: a data dir vanished, or most files did. warn: some top-level entries vanished."""
    gone_dirs = [d for d, ex in before["dirs"].items() if ex and not after["dirs"].get(d)]
    b, a = set(before["files"]), set(after["files"])
    kept = len(b & a)
    ratio = kept / len(b) if b else None
    missing_top = {
        d: sorted(set(names) - set(after["top_level"].get(d, [])))
        for d, names in before["top_level"].items()
        if set(names) - set(after["top_level"].get(d, []))
    }
    existed = [d for d, ex in before["dirs"].items() if ex]
    if not existed:
        status = "warn"
    elif gone_dirs or (ratio is not None and ratio < 0.5):
        status = "fail"
    elif (ratio is not None and ratio < min_kept) or missing_top:
        status = "warn"
    else:
        status = "pass"
    return {
        "status": status,
        "data_dirs_before": existed,
        "data_dirs_gone": gone_dirs,
        "files_before": len(b),
        "files_after": len(a),
        "files_kept": kept,
        "kept_ratio": None if ratio is None else round(ratio, 3),
        "top_level_missing": missing_top,
        "sample_missing": sorted(b - a)[:20],
    }
