"""Process-level egress capture without root.

    uv run python -m masking.capture procs [--match Boltex --match bolt] [--pid N]
                                           [--interval 0.5] [--duration 600] [--out PATH]
    uv run python -m masking.capture list            # show which processes would be watched

What it does: every `--interval` seconds it finds the Boltex process tree (name, exe path
or command line matching `--match`, plus all children), reads each process's sockets with
psutil (falling back to `lsof -i -n -P` on macOS when psutil is refused), and writes one
JSONL line the first time each (pid, protocol, local, remote) socket is seen, then a
summary line at the end with every remote endpoint, first/last seen and sample counts.

Each remote address is classified as loopback, private (RFC 1918 / ULA), link-local,
multicast, unspecified or public, so "no outbound traffic" can be checked as "no
non-loopback remote endpoints".

Limits, stated plainly:
- It is polling. A connection that opens and closes between two samples is never seen.
  At 0.5 s that misses short HTTP requests on fast links. Use it as "at least these
  connections happened", never as "nothing else happened". The application-layer capture
  (mock server) and a packet capture (tcpdump, admin) are the complements.
- DNS lookups on macOS are made by mDNSResponder, not by the app, so they never appear
  under the Boltex process. Proving "blocked before DNS resolution" needs a packet capture;
  see masking/RUNBOOK.md (admin).
- Unconnected UDP sockets have no remote address and are recorded only as "bound".
- Processes of other users (for example a root helper) are invisible without root.
- Reverse DNS (`--resolve`) itself makes DNS queries from this Python process; leave it off
  during an air-gap run and resolve afterwards.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil

DEFAULT_MATCH = ["boltex", "bolt-enterprise", "bolt enterprise", "bolt-cli", "bolt helper", "bolt.app"]
# never watch ourselves: this repo's own path contains "boltex"
EXCLUDE = ["boltex-release-gate", "boltex-cache", "masking.capture"]


def scope(ip: str | None) -> str:
    if not ip:
        return "none"
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return "unknown"
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if a.is_loopback:
        return "loopback"
    if a.is_unspecified:
        return "unspecified"
    if a.is_link_local:
        return "link-local"
    if a.is_multicast:
        return "multicast"
    if a.is_private:
        return "private"
    return "public"


def hostport(ip: str | None, port: int | None) -> str:
    return f"[{ip}]:{port}" if ip and ":" in ip else f"{ip}:{port}"


def is_outbound(scope_: str) -> bool:
    return scope_ not in ("loopback", "unspecified", "none")


def _matches(p: psutil.Process, pats: list[str]) -> bool:
    try:
        hay = " ".join([p.name() or "", p.exe() or "", " ".join(p.cmdline() or [])]).lower()
        if any(x in hay for x in EXCLUDE):
            return False
    except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        try:
            hay = (p.name() or "").lower()
        except Exception:
            return False
    return any(x.lower() in hay for x in pats)


def find_tree(pats: list[str], pids: list[int] | None = None, exclude_self: bool = True) -> dict[int, str]:
    roots: list[psutil.Process] = []
    if pids:
        for pid in pids:
            try:
                roots.append(psutil.Process(pid))
            except psutil.NoSuchProcess:
                pass
    else:
        me = psutil.Process().pid
        for p in psutil.process_iter():
            if exclude_self and p.pid == me:
                continue
            if _matches(p, pats):
                roots.append(p)
    out: dict[int, str] = {}
    for r in roots:
        for p in [r] + _children(r):
            try:
                out[p.pid] = p.name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
    return out


def _children(p: psutil.Process) -> list[psutil.Process]:
    try:
        return p.children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return []


_LSOF_RE = re.compile(r"^(?P<cmd>\S+)\s+(?P<pid>\d+)\s+.*?\s(?P<proto>TCP|UDP)\s+(?P<addr>\S+)(?:\s+\((?P<st>[A-Z_]+)\))?\s*$")


def _split_hostport(s: str) -> tuple[str, int | None]:
    if s.startswith("["):
        host, _, port = s[1:].partition("]:")
    else:
        host, _, port = s.rpartition(":")
    return host, (int(port) if port.isdigit() else None)


def parse_lsof(text: str) -> list[dict]:
    """Parse `lsof -i -n -P` output lines into socket dicts."""
    out = []
    for line in text.splitlines()[1:]:
        m = _LSOF_RE.match(line)
        if not m:
            continue
        addr = m.group("addr")
        local, _, remote = addr.partition("->")
        lh, lp = _split_hostport(local)
        rh, rp = _split_hostport(remote) if remote else (None, None)
        out.append({"pid": int(m.group("pid")), "name": m.group("cmd"), "proto": m.group("proto").lower(),
                    "laddr": f"{lh}:{lp}", "rip": rh, "rport": rp, "status": m.group("st") or "NONE",
                    "source": "lsof"})
    return out


def sockets_for(pids: dict[int, str]) -> tuple[list[dict], list[str]]:
    socks, notes = [], []
    denied = []
    for pid, name in pids.items():
        try:
            conns = psutil.Process(pid).net_connections(kind="inet")
        except psutil.NoSuchProcess:
            continue
        except psutil.AccessDenied:
            denied.append(pid)
            continue
        for c in conns:
            proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
            l = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None
            socks.append({"pid": pid, "name": name, "proto": proto, "laddr": l,
                          "rip": c.raddr.ip if c.raddr else None, "rport": c.raddr.port if c.raddr else None,
                          "status": c.status, "source": "psutil"})
    if denied and shutil.which("lsof"):
        try:
            txt = subprocess.run(["lsof", "-i", "-n", "-P", "-a", "-p", ",".join(map(str, denied))],
                                 capture_output=True, text=True, timeout=10).stdout
            socks += parse_lsof(txt)
        except (subprocess.TimeoutExpired, OSError) as e:
            notes.append(f"lsof failed: {e}")
    elif denied:
        notes.append(f"access denied for pids {denied} and no lsof")
    return socks, notes


def now_iso(t: float | None = None) -> str:
    return datetime.fromtimestamp(t or time.time(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def run(out: Path, pats: list[str], pids: list[int] | None, interval: float, duration: float,
        label: str | None = None, resolve: bool = False, quiet: bool = False) -> dict:
    out.parent.mkdir(parents=True, exist_ok=True)
    seen: dict[tuple, dict] = {}
    endpoints: dict[tuple, dict] = {}
    pids_seen: dict[int, str] = {}
    samples = 0
    t0 = time.time()
    notes: set[str] = set()
    with open(out, "a") as f:
        f.write(json.dumps({"type": "start", "t": t0, "ts": now_iso(t0), "label": label, "match": pats,
                            "pids": pids, "interval_s": interval, "duration_s": duration}) + "\n")
        try:
            while time.time() - t0 < duration:
                ts = time.time()
                tree = find_tree(pats, pids)
                pids_seen.update(tree)
                socks, n = sockets_for(tree)
                notes.update(n)
                samples += 1
                for s in socks:
                    sc = scope(s["rip"])
                    key = (s["pid"], s["proto"], s["laddr"], s["rip"], s["rport"])
                    if key not in seen:
                        rec = {"type": "socket", "t": round(ts, 3), "ts": now_iso(ts), **s, "scope": sc,
                               "outbound": is_outbound(sc) and s["rip"] is not None}
                        seen[key] = rec
                        f.write(json.dumps(rec) + "\n")
                        f.flush()
                        if not quiet and rec["outbound"]:
                            print(f"{rec['ts']} {s['name']}[{s['pid']}] {s['proto']} -> {hostport(s['rip'], s['rport'])} ({sc})",
                                  file=sys.stderr)
                    if s["rip"]:
                        ek = (s["rip"], s["rport"], s["proto"])
                        e = endpoints.setdefault(ek, {"ip": s["rip"], "port": s["rport"], "proto": s["proto"],
                                                      "scope": sc, "first_t": ts, "last_t": ts, "samples": 0,
                                                      "pids": set()})
                        e["last_t"] = ts
                        e["samples"] += 1
                        e["pids"].add(s["pid"])
                time.sleep(max(0.0, interval - (time.time() - ts)))
        except KeyboardInterrupt:
            pass
        t1 = time.time()
        eps = []
        for e in sorted(endpoints.values(), key=lambda e: e["first_t"]):
            e = {**e, "pids": sorted(e["pids"]), "first_ts": now_iso(e["first_t"]), "last_ts": now_iso(e["last_t"])}
            if resolve:
                try:
                    e["rdns"] = socket.gethostbyaddr(e["ip"])[0]
                except OSError:
                    e["rdns"] = None
            eps.append(e)
        summary = {"type": "summary", "t": t1, "ts": now_iso(t1), "label": label, "samples": samples,
                   "elapsed_s": round(t1 - t0, 1), "interval_s": interval, "pids_seen": pids_seen,
                   "endpoints": eps, "outbound_endpoints": sum(1 for e in eps if is_outbound(e["scope"])),
                   "notes": sorted(notes)}
        f.write(json.dumps(summary) + "\n")
    return summary


def load(path: Path | str) -> dict:
    """Read a capture JSONL into {start, sockets, summary} (tolerates a missing summary)."""
    start, socks, summary = None, [], None
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        if r.get("type") == "start":
            start = r
        elif r.get("type") == "socket":
            socks.append(r)
        elif r.get("type") == "summary":
            summary = r
    return {"start": start, "sockets": socks, "summary": summary}


def main(argv=None) -> int:
    from . import paths

    p = argparse.ArgumentParser(prog="masking.capture", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("procs", help="poll the socket table of the Boltex process tree")
    pr.add_argument("--match", action="append", help=f"substring of process name/exe/cmdline (default {DEFAULT_MATCH})")
    pr.add_argument("--pid", type=int, action="append")
    pr.add_argument("--interval", type=float, default=0.5)
    pr.add_argument("--duration", type=float, default=600)
    pr.add_argument("--label", help="e.g. airgap-on, airgap-off")
    pr.add_argument("--resolve", action="store_true", help="reverse-resolve endpoints at the end (makes DNS queries)")
    pr.add_argument("--out", type=Path)
    ls = sub.add_parser("list", help="show the processes that would be watched")
    ls.add_argument("--match", action="append")
    args = p.parse_args(argv)
    pats = args.match or DEFAULT_MATCH
    if args.cmd == "list":
        tree = find_tree(pats)
        for pid, name in sorted(tree.items()):
            print(pid, name)
        print(f"{len(tree)} processes match {pats}")
        return 0 if tree else 1
    out = args.out or paths.new_capture_path(f"procs-{args.label or 'run'}")
    print(f"polling every {args.interval} s for {args.duration} s -> {out}  (Ctrl-C to stop early)", file=sys.stderr)
    s = run(out, pats, args.pid, args.interval, args.duration, label=args.label, resolve=args.resolve)
    print(f"{s['samples']} samples, {len(s['pids_seen'])} processes, {len(s['endpoints'])} remote endpoints, "
          f"{s['outbound_endpoints']} non-loopback -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
