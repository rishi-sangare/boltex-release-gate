"""Find the app's whole process tree and sample its memory and CPU.

The tree is: every process whose name is one of the app's own binaries (bolt, bolt-api,
Boltex, ...) or whose executable lives inside the install location, plus all of their
descendants (embedded postgres, WebKitGTK / WebView2 helpers), plus any postgres whose
command line points into the app's data folder (it can outlive or be re-parented away
from its parent).

On macOS, WKWebView content processes are XPC services started by launchd, not
children of the app. They are counted when they started after the app was launched,
and are labelled so in the breakdown, because that attribution is by time only.

`ps` is the psutil module or a fake with the same small surface, so this is testable.
"""

from __future__ import annotations

import math
import os
import time
from typing import Callable, Iterable

from . import config

MB = 1024 * 1024
MAC_WEBKIT_PREFIX = "com.apple.webkit."


def _base(name: str) -> str:
    n = (name or "").lower()
    return n[:-4] if n.endswith(".exe") else n


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:
        return default


def find_app_processes(
    ps,
    install_paths: Iterable[str] = (),
    since: float | None = None,
    include_mac_webkit: bool = False,
    data_marker: str = config.APP_ID,
) -> list:
    me = os.getpid()
    install_paths = [os.path.normcase(str(p)) for p in install_paths if p]
    roots, extra = [], []
    for p in ps.process_iter():
        if p.pid == me:
            continue
        name = _base(_safe(p.name, "") or "")
        exe = os.path.normcase(_safe(p.exe, "") or "")
        if name in config.ROOT_PROCESS_NAMES or (exe and any(exe.startswith(ip) for ip in install_paths)):
            roots.append(p)
            continue
        if name in {_base(n) for n in config.POSTGRES_NAMES}:
            cmd = " ".join(_safe(p.cmdline, []) or [])
            if data_marker and data_marker in cmd:
                extra.append(p)
                continue
        if include_mac_webkit and name.startswith(MAC_WEBKIT_PREFIX) and since is not None:
            ct = _safe(p.create_time, 0) or 0
            if ct >= since:
                extra.append(p)
    seen: dict[int, object] = {}
    for r in roots:
        seen[r.pid] = r
        for c in _safe(lambda: r.children(recursive=True), []) or []:
            seen.setdefault(c.pid, c)
    for p in extra:
        seen.setdefault(p.pid, p)
    return list(seen.values())


def percentile(values: list[float], pct: float) -> float | None:
    """Nearest-rank percentile (no interpolation): the value at rank ceil(pct/100 * n)."""
    if not values:
        return None
    s = sorted(values)
    rank = max(1, math.ceil(pct / 100.0 * len(s)))
    return s[rank - 1]


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def _label(p) -> str:
    name = _safe(p.name, "?") or "?"
    if _base(name).startswith(MAC_WEBKIT_PREFIX):
        return f"{name} (attributed by start time)"
    return name


def sample(
    finder: Callable[[], list],
    seconds: float,
    interval: float,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict:
    """Sample summed RSS and CPU% of finder()'s processes every `interval` s for `seconds` s.

    CPU% is psutil's per-process cpu_percent (100 = one full core), summed over the tree.
    The first reading of each process only primes its CPU counter; a process first seen
    mid-run contributes CPU from its second reading on.
    """
    primed: set[tuple] = set()

    def key(p):
        return (p.pid, _safe(p.create_time, 0))

    # Priming pass so the first real sample has a CPU delta.
    for p in finder():
        if _safe(lambda: p.cpu_percent(None)) is not None:
            primed.add(key(p))
    sleep(interval)

    n = max(1, int(round(seconds / interval)))
    samples = []
    per_name: dict[str, dict[str, list[float]]] = {}
    t_start = clock()
    for i in range(n):
        rss_total = 0
        cpu_total = 0.0
        count = 0
        by_name_rss: dict[str, float] = {}
        by_name_cpu: dict[str, float] = {}
        by_name_n: dict[str, int] = {}
        for p in finder():
            k = key(p)
            mi = _safe(p.memory_info)
            if mi is None:
                continue
            cpu = _safe(lambda: p.cpu_percent(None))
            if k not in primed:
                primed.add(k)
                cpu = None  # priming read, not a measurement
            label = _label(p)
            rss_total += mi.rss
            count += 1
            by_name_rss[label] = by_name_rss.get(label, 0) + mi.rss / MB
            by_name_n[label] = by_name_n.get(label, 0) + 1
            if cpu is not None:
                cpu_total += cpu
                by_name_cpu[label] = by_name_cpu.get(label, 0.0) + cpu
        samples.append(
            {"t_s": round(clock() - t_start, 1), "rss_mb": round(rss_total / MB, 1),
             "cpu_pct": round(cpu_total, 2), "procs": count}
        )
        for label in set(per_name) | set(by_name_rss):
            d = per_name.setdefault(label, {"rss": [], "cpu": [], "n": []})
            d["rss"].append(by_name_rss.get(label, 0.0))
            d["cpu"].append(by_name_cpu.get(label, 0.0))
            d["n"].append(by_name_n.get(label, 0))
        if i < n - 1:
            sleep(interval)

    # Labels first seen after sample 0 have shorter lists; pad the front with zeros.
    for d in per_name.values():
        for k in ("rss", "cpu", "n"):
            d[k] = [0.0] * (len(samples) - len(d[k])) + d[k]

    rss = [s["rss_mb"] for s in samples]
    cpu = [s["cpu_pct"] for s in samples]
    live = [s for s in samples if s["procs"] > 0]
    return {
        "seconds": seconds,
        "interval_s": interval,
        "samples": samples,
        "samples_with_processes": len(live),
        "idle_rss_mb_mean": _round(_mean(rss)),
        "idle_rss_mb_p95": _round(percentile(rss, 95)),
        "idle_rss_mb_max": _round(max(rss) if rss else None),
        "idle_cpu_pct_mean": _round(_mean(cpu), 2),
        "idle_cpu_pct_p95": _round(percentile(cpu, 95), 2),
        "process_count_max": max((s["procs"] for s in samples), default=0),
        "per_process": {
            label: {
                "rss_mb_mean": _round(_mean(d["rss"])),
                "cpu_pct_mean": _round(_mean(d["cpu"]), 2),
                "instances_max": max(d["n"]) if d["n"] else 0,
            }
            for label, d in sorted(per_name.items())
        },
        "process_names": sorted(per_name),
        "cpu_count": os.cpu_count(),
    }


def _round(v, nd=1):
    return None if v is None else round(v, nd)


def terminate_tree(ps, procs: list, grace_s: float = 10.0) -> dict:
    """TERM every process, wait, then KILL what is left. Returns counts."""
    alive = [p for p in procs if _safe(p.is_running, False)]
    for p in alive:
        _safe(p.terminate)
    gone, still = _safe(lambda: ps.wait_procs(alive, timeout=grace_s), (alive, []))
    killed = 0
    for p in still:
        _safe(p.kill)
        killed += 1
    if still:
        _safe(lambda: ps.wait_procs(still, timeout=5))
    return {"terminated": len(alive), "killed_after_grace": killed}
