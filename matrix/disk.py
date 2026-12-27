"""Disk footprint: bytes on disk of the install and of the data folders."""

from __future__ import annotations

import os
from pathlib import Path

MB = 1024 * 1024


def path_bytes(p: Path) -> int:
    """Apparent size of a file or a whole tree. Symlinks are not followed or counted twice."""
    p = Path(p)
    if not os.path.lexists(p):
        return 0
    if p.is_symlink():
        return 0
    if p.is_file():
        return p.stat().st_size
    total = 0
    for root, dirs, files in os.walk(p, followlinks=False):
        for n in files:
            try:
                st = os.lstat(os.path.join(root, n))
            except OSError:
                continue
            total += st.st_size
    return total


def files_bytes(paths: list[str]) -> int:
    """Sum of regular files in a list (e.g. `dpkg -L` output), each counted once."""
    seen = set()
    total = 0
    for s in paths:
        p = Path(s)
        try:
            if p.is_symlink() or not p.is_file():
                continue
            st = p.stat()
        except OSError:
            continue
        if (st.st_dev, st.st_ino) in seen:
            continue
        seen.add((st.st_dev, st.st_ino))
        total += st.st_size
    return total


def footprint(install_paths: list[Path], install_file_list: list[str] | None, data_paths: list[Path]) -> dict:
    if install_file_list:
        install = files_bytes(install_file_list)
    else:
        install = sum(path_bytes(p) for p in install_paths)
    per_data = {str(p): round(path_bytes(p) / MB, 1) for p in data_paths if os.path.lexists(p)}
    data = sum(path_bytes(p) for p in data_paths)
    return {
        "install_mb": round(install / MB, 1),
        "data_mb": round(data / MB, 1),
        "disk_mb": round((install + data) / MB, 1),
        "data_dirs_mb": per_data,
        "install_paths": [str(p) for p in install_paths],
        "install_from_package_file_list": bool(install_file_list),
    }
