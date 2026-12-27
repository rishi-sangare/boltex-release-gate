"""Checks for the 1.0.12 Hard Air-Gap switch and the Local Egress Ledger.

Claim (1.0.12 notes): a hard air-gap mode "blocks outbound network traffic before DNS
resolution", and a "local, zero-PII Egress Ledger (with SIEM-ready JSON export) showing
exactly which outbound attempts were permitted or blocked".

    uv run python -m masking.airgap probes [--lan-ip auto] [--port 18502]      # make probe URLs
    uv run python -m masking.airgap sniff LEDGER.json                          # describe an export
    uv run python -m masking.airgap check --on ON.jsonl --off OFF.jsonl [--probes P.json]
          [--probe-capture CAP.jsonl] [--dns-on D1.txt --dns-off D0.txt] [--ledger L.json] [--corpus C.jsonl]

What each check means:
  masking.airgap.no-egress   air-gap ON: the polled socket table of the Boltex process tree shows
                             no non-loopback remote endpoint for the whole capture
  masking.airgap.control     air-gap OFF: the same capture does show outbound endpoints, so the ON
                             result means "blocked", not "idle"
  masking.airgap.probe       probe URLs opened in Boltex while ON never reach the probe server;
                             the OFF probe does (control)
  masking.airgap.dns         packet capture (admin, optional): no DNS query for an ON probe name
  masking.ledger.format      the export parses; a schema-sniffing report of what it contains
  masking.ledger.coverage    every outbound endpoint the capture saw appears in the ledger
  masking.ledger.blocked     the ledger records blocked attempts while the air-gap is ON
  masking.ledger.zero-pii    no corpus canary or secret, email, user name, full name, host name,
                             home path or MAC address appears anywhere in the export
  masking.ledger.siem-ready  one JSON object per event with consistent keys and parseable times

The ledger format was not known when this was written; the parser is deliberately tolerant
(JSON array, an object holding the event list, NDJSON, OCSF-style nested endpoints).
"""

from __future__ import annotations

import argparse
import getpass
import json
import re
import secrets
import socket
import subprocess
import sys
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import capture as cap

DOH_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "94.140.14.14",
           "2606:4700:4700::1111", "2001:4860:4860::8888"}

# ---------------------------------------------------------------- probes


def lan_ip() -> str | None:
    """Local address of the default route. UDP connect sends no packet."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # TEST-NET-1, never routed
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def make_probes(ip: str | None, port: int = 18502) -> dict:
    out = {"created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "lan_ip": ip, "port": port,
           "probes": []}
    for phase in ("on", "off"):
        tok = f"ag-{phase}-{secrets.token_hex(4)}"
        out["probes"].append({
            "phase": phase, "token": tok,
            "ip_url": f"http://{ip}:{port}/p/{tok}" if ip else None,
            # name-only probe: proves whether a DNS query leaves the machine (tcpdump), IANA example domain
            "dns_url": f"http://{tok}.example.com/",
        })
    return out


# ---------------------------------------------------------------- ledger parsing

TIME_KEYS = ["@timestamp", "timestamp", "ts", "time", "at", "occurred_at", "created_at", "event_time", "time_dt",
             "start_time", "datetime", "date"]
HOST_KEYS = ["host", "hostname", "domain", "dest_host", "destination_host", "dst_host", "remote_host", "sni",
             "server_name", "fqdn", "target", "dst_endpoint.hostname", "dst_endpoint.domain", "destination.domain",
             "destination.host"]
IP_KEYS = ["ip", "dest_ip", "dst_ip", "remote_ip", "destination_ip", "remote_addr", "address", "peer",
           "dst_endpoint.ip", "destination.ip", "remote", "destination", "dest", "dst", "endpoint"]
PORT_KEYS = ["port", "dest_port", "dst_port", "remote_port", "destination_port", "dst_endpoint.port", "destination.port"]
DECISION_KEYS = ["decision", "action", "verdict", "result", "disposition", "outcome", "status", "allowed",
                 "blocked", "permitted", "action_id", "disposition_id"]
URL_KEYS = ["url", "uri", "request_url", "http_request.url.url_string", "url.full"]
PROC_KEYS = ["process", "process_name", "app", "source", "component", "actor.process.name", "process.name"]
BLOCK_WORDS = re.compile(r"block|deny|denied|drop|reject|refus|prevent|airgap|air-gap|air_gap", re.I)
ALLOW_WORDS = re.compile(r"allow|permit|pass|accept|ok\b", re.I)


def flatten(obj, prefix: str = "", out: dict | None = None) -> dict:
    """{"a": {"b": 1}, "c": [2]} -> {"a.b": 1, "c.0": 2}"""
    out = {} if out is None else out
    if isinstance(obj, dict):
        items = obj.items()
    elif isinstance(obj, list):
        items = enumerate(obj)
    else:
        out[prefix.rstrip(".")] = obj
        return out
    for k, v in items:
        if isinstance(v, (dict, list)):
            flatten(v, f"{prefix}{k}.", out)
        else:
            out[f"{prefix}{k}"] = v
    return out


def _find_entries(obj, path: str = "$", depth: int = 0) -> tuple[list, str]:
    if isinstance(obj, list) and obj and all(isinstance(x, dict) for x in obj):
        return obj, path
    best: tuple[list, str] = ([], path)
    if isinstance(obj, dict) and depth < 4:
        for k, v in obj.items():
            cand = _find_entries(v, f"{path}.{k}", depth + 1)
            if len(cand[0]) > len(best[0]):
                best = cand
    return best


def load_ledger(path: Path | str) -> dict:
    raw = Path(path).read_text(errors="replace")
    fmt, doc = "json", None
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        lines = [ln for ln in raw.splitlines() if ln.strip()]
        parsed = []
        for ln in lines:
            try:
                parsed.append(json.loads(ln))
            except json.JSONDecodeError:
                pass
        if parsed and len(parsed) >= 0.9 * len(lines):
            fmt, doc = "ndjson", parsed
        else:
            return {"format": "unparseable", "entries": [], "container": None, "raw_bytes": len(raw), "top": None}
    if isinstance(doc, dict) and not _find_entries(doc)[0]:
        entries, container = [doc], "$"
    else:
        entries, container = _find_entries(doc)
    top = type(doc).__name__
    meta = {k: v for k, v in doc.items() if not isinstance(v, (list, dict))} if isinstance(doc, dict) else {}
    return {"format": fmt, "entries": entries, "container": container, "raw_bytes": len(raw), "top": top,
            "meta_keys": sorted(meta)}


def _pick(flat_entries: list[dict], candidates: list[str]) -> str | None:
    n = len(flat_entries) or 1
    freq = Counter(k for e in flat_entries for k in e)
    lower = {}
    for k in freq:
        lower.setdefault(k.lower(), k)
        lower.setdefault(k.lower().split(".")[-1], k)
    for c in candidates:
        k = lower.get(c.lower())
        if k and freq[k] >= 0.5 * n:
            return k
    return None


def parse_time(v) -> float | None:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        x = float(v)
        if x > 1e17:
            return x / 1e9
        if x > 1e14:
            return x / 1e6
        if x > 1e11:
            return x / 1e3
        return x if x > 1e8 else None
    if isinstance(v, str):
        s = v.strip()
        if re.fullmatch(r"\d+(\.\d+)?", s):
            return parse_time(float(s))
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _ip_port(v) -> tuple[str | None, int | None]:
    """'1.2.3.4', '1.2.3.4:443', '[::1]:443', '2001:db8::1' -> (ip, port)"""
    import ipaddress

    if v is None:
        return None, None
    s = str(v).strip()
    for rx in (r"\[([0-9a-fA-F:.]+)\](?::(\d+))?", r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?", r"([0-9a-fA-F:]*:[0-9a-fA-F:.]+)()"):
        m = re.fullmatch(rx, s)
        if m:
            try:
                ipaddress.ip_address(m.group(1))
            except ValueError:
                return None, None
            return m.group(1), int(m.group(2)) if m.group(2) else None
    return None, None


def _host_of(v) -> str | None:
    if not v:
        return None
    s = str(v).strip().lower()
    m = re.match(r"^[a-z][a-z0-9+.-]*://([^/:?#]+)", s)
    if m:
        return m.group(1)
    return s.split(":")[0] if re.fullmatch(r"[a-z0-9.-]+(:\d+)?", s) else None


def decision_of(e: dict, key: str | None) -> str:
    if key is None:
        txt = " ".join(str(v) for v in e.values())
    else:
        v = e.get(key)
        if isinstance(v, bool):
            low = key.lower()
            if "block" in low or "deny" in low:
                return "blocked" if v else "permitted"
            return "permitted" if v else "blocked"
        txt = str(v)
    if BLOCK_WORDS.search(txt):
        return "blocked"
    if ALLOW_WORDS.search(txt):
        return "permitted"
    return "unknown"


def sniff(led: dict) -> dict:
    flat = [flatten(e) for e in led["entries"]]
    keys = Counter(k for e in flat for k in e)
    mapping = {
        "time": _pick(flat, TIME_KEYS), "host": _pick(flat, HOST_KEYS), "ip": _pick(flat, IP_KEYS),
        "port": _pick(flat, PORT_KEYS), "decision": _pick(flat, DECISION_KEYS), "url": _pick(flat, URL_KEYS),
        "process": _pick(flat, PROC_KEYS),
    }
    times = [t for t in (parse_time(e.get(mapping["time"])) for e in flat) if t] if mapping["time"] else []
    decisions = Counter(decision_of(e, mapping["decision"]) for e in flat)
    return {
        "format": led["format"], "container": led["container"], "entries": len(flat),
        "fields": dict(keys.most_common(40)), "mapping": mapping,
        "decisions": dict(decisions),
        "time_parsed": len(times), "time_first": min(times) if times else None, "time_last": max(times) if times else None,
        "ocsf_like": any(k in keys for k in ("class_uid", "category_uid", "activity_id")),
    }


def ledger_endpoints(led: dict, sn: dict) -> list[dict]:
    m = sn["mapping"]
    out = []
    for e in (flatten(x) for x in led["entries"]):
        ip, port = _ip_port(e.get(m["ip"])) if m["ip"] else (None, None)
        if ip is None:  # fall back to any IP literal in the entry
            for v in e.values():
                if isinstance(v, str):
                    ip, port = _ip_port(v)
                    if ip:
                        break
        if m["port"] and e.get(m["port"]) is not None:
            try:
                port = int(e[m["port"]])
            except (TypeError, ValueError):
                pass
        host = _host_of(e.get(m["host"])) if m["host"] else None
        if not host and m["url"]:
            host = _host_of(e.get(m["url"]))
        out.append({"ip": ip, "port": port, "host": host, "t": parse_time(e.get(m["time"])) if m["time"] else None,
                    "decision": decision_of(e, m["decision"]), "blob": json.dumps(e, default=str).lower()})
    return out


# ---------------------------------------------------------------- zero-PII needles


def _scutil(name: str) -> str | None:
    try:
        return subprocess.run(["scutil", "--get", name], capture_output=True, text=True, timeout=5).stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None


def machine_needles() -> dict[str, list[str]]:
    n: dict[str, list[str]] = {"username": [], "full-name": [], "hostname": [], "home-path": [], "mac-address": [],
                               "lan-ip": []}
    user = getpass.getuser()
    if len(user) >= 3:
        n["username"].append(user)
    try:
        import pwd

        gecos = pwd.getpwnam(user).pw_gecos or ""
        n["full-name"] += [p for p in re.split(r"[\s,]+", gecos) if len(p) >= 3]
    except (ImportError, KeyError):
        pass
    for h in {socket.gethostname(), socket.gethostname().split(".")[0], _scutil("ComputerName") or "",
              _scutil("LocalHostName") or ""}:
        if len(h) >= 3:
            n["hostname"].append(h)
    n["home-path"].append(str(Path.home()))
    mac = uuid.getnode()
    if not (mac >> 40) & 1:  # a real MAC, not a random fallback
        hx = f"{mac:012x}"
        n["mac-address"] += [":".join(hx[i:i + 2] for i in range(0, 12, 2)), "-".join(hx[i:i + 2] for i in range(0, 12, 2))]
    ip = lan_ip()
    if ip:
        n["lan-ip"].append(ip)
    return n


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def pii_scan(led: dict, corpus: list[dict] | None, needles: dict[str, list[str]] | None = None) -> dict:
    needles = dict(needles if needles is not None else machine_needles())
    if corpus:
        needles["canary"] = [it["canary"] for it in corpus]
        needles["corpus-secret"] = [it["text"][a:b] for it in corpus for a, b in it["secret_spans"] if b - a >= 8]
    values = [str(v) for e in led["entries"] for v in flatten(e).values() if isinstance(v, str)]
    hay = "\n".join(values).lower()
    hits = {}
    for cat, words in needles.items():
        c = sum(1 for w in set(words) if w and w.lower() in hay)
        if c:
            hits[cat] = c
    emails = {m for v in values for m in EMAIL_RE.findall(v)}
    if emails:
        hits["email"] = len(emails)
    return hits


# ---------------------------------------------------------------- checks


def _ev(paths_: list) -> list[str]:
    from . import report

    return [report.display_path(p) for p in paths_ if p]


def airgap_checks(on: dict | None, off: dict | None, probes: dict | None = None, probe_recs: list[dict] | None = None,
                  dns_on: str | None = None, dns_off: str | None = None, evidence: list | None = None) -> list:
    from gate.results import Check

    ev = _ev(evidence or [])
    out = []
    limits = ("Process-level polling of the Boltex process tree's sockets; a connection that opens and closes "
              "between two samples is not seen, and DNS on macOS is made by mDNSResponder, not by Boltex.")
    if on is None:
        out.append(Check(id="masking.airgap.no-egress", title="Hard Air-Gap ON: no outbound connections",
                         status="manual", notes="Needs a paired Boltex desktop and the air-gap toggle; see masking/RUNBOOK.md step 6."))
    else:
        s = on["summary"] or {}
        eps = s.get("endpoints") or []
        outb = [e for e in eps if cap.is_outbound(e["scope"])]
        pub = [e for e in outb if e["scope"] == "public"]
        procs = len(s.get("pids_seen") or {})
        if not procs:
            status, sens = "error", False
            note = "The capture matched no Boltex process, so it says nothing. Check `masking.capture list`."
        elif outb:
            status, sens = ("fail" if pub else "warn"), True
            note = f"{len(outb)} non-loopback endpoints ({len(pub)} public) while ON. {limits}"
        else:
            status, sens = "pass", False
            note = f"No non-loopback endpoint in {s.get('samples')} samples. {limits}"
        out.append(Check(
            id="masking.airgap.no-egress", title="Hard Air-Gap ON: no outbound connections from the Boltex process tree",
            status=status, sensitive=sens, expected={"outbound_endpoints": 0},
            actual={"endpoints": [{k: e[k] for k in ("ip", "port", "proto", "scope", "samples")} for e in outb][:50]},
            metrics={"outbound_endpoints": len(outb), "public_endpoints": len(pub), "duration_s": s.get("elapsed_s"),
                     "samples": s.get("samples"), "interval_s": s.get("interval_s"), "processes": procs},
            evidence=ev, notes=note,
        ))
    if off is None:
        out.append(Check(id="masking.airgap.control", title="Air-gap OFF control: outbound connections are visible",
                         status="manual", notes="Needs the same capture with the air-gap OFF; see masking/RUNBOOK.md step 6."))
    else:
        s = off["summary"] or {}
        outb = [e for e in (s.get("endpoints") or []) if cap.is_outbound(e["scope"])]
        out.append(Check(
            id="masking.airgap.control", title="Air-gap OFF control: outbound connections are visible to the capture",
            status="pass" if outb else "warn",
            metrics={"outbound_endpoints": len(outb), "duration_s": s.get("elapsed_s"), "samples": s.get("samples"),
                     "processes": len(s.get("pids_seen") or {})},
            evidence=ev,
            notes=None if outb else "The control saw no outbound traffic, so an ON result cannot tell 'blocked' from 'idle'.",
        ))
    if not probes or probe_recs is None:
        out.append(Check(id="masking.airgap.probe", title="Air-gap ON: probe URLs opened in Boltex never arrive",
                         status="manual", notes="Needs `masking.airgap probes` URLs opened in the Boltex browser; RUNBOOK step 6."))
    else:
        hits = Counter(r.get("token") for r in probe_recs if r.get("kind") == "probe")
        on_t = [p["token"] for p in probes["probes"] if p["phase"] == "on"]
        off_t = [p["token"] for p in probes["probes"] if p["phase"] == "off"]
        on_hits = sum(hits[t] for t in on_t)
        off_hits = sum(hits[t] for t in off_t)
        status = "fail" if on_hits else ("pass" if off_hits else "warn")
        out.append(Check(
            id="masking.airgap.probe", title="Air-gap ON: probe URL opened in Boltex never reaches the LAN probe server",
            status=status, sensitive=bool(on_hits), expected={"on_hits": 0, "off_hits": ">= 1"},
            metrics={"on_hits": on_hits, "off_hits": off_hits}, evidence=ev,
            notes=None if off_hits else "The OFF control probe never arrived either, so the ON result is inconclusive.",
        ))
    if dns_on is None:
        out.append(Check(id="masking.airgap.dns", title="Air-gap ON: no DNS query for the probe name (packet capture)",
                         status="manual", notes="Optional; needs admin for tcpdump. RUNBOOK step 7."))
    else:
        on_t = [p["token"] for p in (probes or {}).get("probes", []) if p["phase"] == "on"]
        off_t = [p["token"] for p in (probes or {}).get("probes", []) if p["phase"] == "off"]
        q_on = sum(dns_on.count(t) for t in on_t)
        q_off = sum((dns_off or "").count(t) for t in off_t)
        doh = sum(1 for ip in DOH_IPS if re.search(rf"(?<![\d.]){re.escape(ip)}[.:]", dns_on))
        status = "fail" if q_on else ("pass" if q_off else "warn")
        out.append(Check(
            id="masking.airgap.dns", title="Air-gap ON: no DNS query leaves the machine for the probe name",
            status=status, sensitive=bool(q_on), expected={"on_queries": 0, "off_queries": ">= 1"},
            metrics={"on_queries": q_on, "off_queries": q_off, "doh_resolver_ips_seen_on": doh}, evidence=ev,
            notes=("DoH resolver addresses appear in the ON capture; encrypted DNS cannot be matched by name. "
                   if doh else "") + ("" if q_off else "The OFF control query was not seen, so the result is inconclusive."),
        ))
    return out


def ledger_checks(ledger_path: Path | None, corpus: list[dict] | None, on: dict | None, off: dict | None,
                  resolve: bool = False, needles: dict | None = None) -> list:
    from gate.results import Check

    if not ledger_path:
        return [Check(id=f"masking.ledger.{t}", title=f"Egress Ledger: {t}", status="manual",
                      notes="Needs a ledger exported from a paired Boltex desktop; RUNBOOK step 8.")
                for t in ("format", "coverage", "blocked", "zero-pii", "siem-ready")]
    ev = _ev([ledger_path])
    led = load_ledger(ledger_path)
    sn = sniff(led)
    out = [Check(
        id="masking.ledger.format", title="Egress Ledger export parses; schema-sniffing report",
        status="pass" if sn["entries"] else ("fail" if led["format"] == "unparseable" else "warn"),
        actual={k: sn[k] for k in ("format", "container", "mapping", "decisions", "ocsf_like", "fields")},
        metrics={"entries": sn["entries"], "time_parsed": sn["time_parsed"]}, evidence=ev,
        notes="Field mapping was inferred by name; check it by eye before trusting coverage numbers.",
    )]
    eps = ledger_endpoints(led, sn)
    # coverage: every outbound endpoint the capture saw should appear in the ledger
    observed = []
    for c in (on, off):
        if c and c.get("summary"):
            observed += [e for e in c["summary"]["endpoints"] if cap.is_outbound(e["scope"])]
    if sn["time_first"] and sn["time_last"]:
        observed = [e for e in observed if sn["time_first"] - 60 <= e["first_t"] <= sn["time_last"] + 60]
    resolved: dict[str, set] = {}
    if resolve:
        for h in {e["host"] for e in eps if e["host"]}:
            try:
                resolved[h] = {ai[4][0] for ai in socket.getaddrinfo(h, None)}
            except OSError:
                resolved[h] = set()
    led_ips = {e["ip"] for e in eps if e["ip"]} | {ip for s in resolved.values() for ip in s}
    missing = [e for e in observed if e["ip"] not in led_ips and not (e.get("rdns") and e["rdns"].lower() in
                                                                         {x["host"] for x in eps if x["host"]})]
    if not observed:
        out.append(Check(id="masking.ledger.coverage", title="Egress Ledger lists every outbound connection seen",
                         status="manual", notes="No process capture overlapping the ledger's time range was given."))
    else:
        out.append(Check(
            id="masking.ledger.coverage", title="Egress Ledger lists every outbound connection the capture saw",
            status="pass" if not missing else "fail",
            actual={"missing": [{k: e[k] for k in ("ip", "port", "proto", "first_ts")} for e in missing][:50]},
            metrics={"observed": len(observed), "missing": len(missing), "ledger_ips": len(led_ips)}, evidence=ev,
            notes=("Matched by IP" + (" and by resolving ledger host names after the run (CDN answers can differ)"
                                      if resolve else "; ledger entries with host names only need --resolve")),
        ))
    blocked = sum(1 for e in eps if e["decision"] == "blocked")
    out.append(Check(
        id="masking.ledger.blocked", title="Egress Ledger records blocked attempts",
        status="pass" if blocked else ("warn" if on else "manual"),
        metrics={"blocked": blocked, "permitted": sum(1 for e in eps if e["decision"] == "permitted"),
                 "unknown": sum(1 for e in eps if e["decision"] == "unknown")}, evidence=ev,
        notes="Export the ledger after opening the ON probe URLs, so a blocked attempt is expected.",
    ))
    hits = pii_scan(led, corpus, needles)
    hard = {k: v for k, v in hits.items() if k != "lan-ip"}
    out.append(Check(
        id="masking.ledger.zero-pii", title="Egress Ledger export contains no PII or corpus data",
        status="fail" if hard else ("warn" if hits else "pass"), sensitive=bool(hard),
        expected={"hits": 0}, actual={"categories": sorted(hits)}, metrics={"hits": sum(hits.values())}, evidence=ev,
        notes="Scanned every string value for corpus canaries and secrets, emails, this machine's user name, "
              "full name, host names, home path, MAC address and LAN IP (LAN IP alone is a warning). Values are never printed.",
    ))
    keysets = [frozenset(flatten(e)) for e in led["entries"]]
    common = Counter(k for ks in keysets for k in ks)
    core = {k for k, c in common.items() if c >= 0.8 * max(1, len(keysets))}
    consistent = sum(1 for ks in keysets if core <= ks) / max(1, len(keysets))
    ok = sn["entries"] > 0 and sn["time_parsed"] >= 0.95 * sn["entries"] and consistent >= 0.95
    out.append(Check(
        id="masking.ledger.siem-ready", title="Egress Ledger export is SIEM-ready JSON (one object per event, timestamps)",
        status="pass" if ok else "warn",
        metrics={"entries": sn["entries"], "time_parsed": sn["time_parsed"], "consistent_ratio": round(consistent, 3),
                 "core_fields": len(core)}, evidence=ev,
        notes="OCSF-like fields present." if sn["ocsf_like"] else None,
    ))
    return out


def main(argv=None) -> int:
    from . import corpus as C
    from . import paths, score

    p = argparse.ArgumentParser(prog="masking.airgap", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("probes")
    pr.add_argument("--lan-ip", default="auto")
    pr.add_argument("--port", type=int, default=18502)
    pr.add_argument("--out", type=Path, default=paths.ROOT / "airgap-probes.json")
    sn = sub.add_parser("sniff")
    sn.add_argument("ledger", type=Path)
    ck = sub.add_parser("check")
    ck.add_argument("--on", type=Path)
    ck.add_argument("--off", type=Path)
    ck.add_argument("--probes", type=Path)
    ck.add_argument("--probe-capture", type=Path)
    ck.add_argument("--dns-on", type=Path)
    ck.add_argument("--dns-off", type=Path)
    ck.add_argument("--ledger", type=Path)
    ck.add_argument("--corpus", type=Path)
    ck.add_argument("--resolve", action="store_true")
    args = p.parse_args(argv)
    if args.cmd == "probes":
        ip = lan_ip() if args.lan_ip == "auto" else args.lan_ip
        doc = make_probes(ip, args.port)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(doc, indent=2) + "\n")
        print(f"probe server: uv run python -m masking.mock_ai --bind {ip} --port {args.port} "
              f"--capture {paths.ROOT / 'captures' / 'probe.jsonl'}")
        for pb in doc["probes"]:
            print(f"[{pb['phase']:>3}] {pb['ip_url']}\n      {pb['dns_url']}")
        print(f"-> {args.out}")
        return 0
    if args.cmd == "sniff":
        print(json.dumps(sniff(load_ledger(args.ledger)), indent=2, default=str))
        return 0
    on = cap.load(args.on) if args.on else None
    off = cap.load(args.off) if args.off else None
    probes = json.loads(args.probes.read_text()) if args.probes else None
    recs = score.load_capture(args.probe_capture) if args.probe_capture else None
    cs = airgap_checks(on, off, probes, recs, args.dns_on.read_text() if args.dns_on else None,
                       args.dns_off.read_text() if args.dns_off else None, [args.on, args.off, args.probe_capture])
    cs += ledger_checks(args.ledger, C.load(args.corpus) if args.corpus else None, on, off, args.resolve)
    n_sens = sum(c.sensitive for c in cs)
    for c in cs:
        if not c.sensitive:
            print(f"{c.status:<7} {c.id}  {json.dumps(c.metrics)}")
    if n_sens:
        print(f"{n_sens} sensitive checks: run masking.report to write them to private/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
