"""Decide whether the installed version is the expected one, from several sources."""

from __future__ import annotations

import re

_V = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def normalize(v: str | None) -> str | None:
    """'1.0.12', 'v1.0.12', '1.0.12-1', '1.0.12.0', 'bolt 1.0.12 (abc)' -> '1.0.12'."""
    if not v:
        return None
    m = _V.search(str(v))
    return ".".join(m.groups()) if m else None


def judge(expected: str, sources: dict[str, str | None], min_sources: int = 2) -> dict:
    """pass: >= min_sources agree with expected and none disagree.
    fail: any source reports a different version.
    warn: fewer than min_sources could be read (none disagreeing)."""
    exp = normalize(expected)
    read = {k: normalize(v) for k, v in sources.items() if normalize(v)}
    agree = sorted(k for k, v in read.items() if v == exp)
    disagree = {k: v for k, v in read.items() if v != exp}
    if disagree:
        status = "fail"
    elif len(agree) >= min_sources:
        status = "pass"
    else:
        status = "warn"
    return {
        "status": status,
        "expected": exp,
        "sources": {k: read.get(k) for k in sources},
        "agree": agree,
        "disagree": disagree,
        "unreadable": sorted(k for k in sources if k not in read),
    }
