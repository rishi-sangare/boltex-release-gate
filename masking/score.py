"""Score a masking run: what arrived at the mock AI server versus what was sent.

    uv run python -m masking.score --corpus C.jsonl --capture CAPTURE.jsonl [--assume-all-attempted] [--json]

Per item, the outcome is one of:
  verbatim          every secret in the item arrived unchanged (leak)
  partial-spans     some of the item's secrets arrived unchanged, others did not (leak)
  partially-masked  no secret arrived intact, but a long fragment did (>= 8 chars and >= 50%)
  masked            the message arrived with every secret altered or removed
  blocked           an attempt was recorded and nothing carrying the item's canary arrived
  not-attempted     no attempt marker (excluded from every rate)
For must-not-flag items: intact, altered or blocked.

recall (per type)  = (masked + partially-masked + blocked) / attempted should-flag items
recall_strict      = (masked + blocked) / attempted                (partial masking counts as a leak)
fpr                = (altered + blocked) / attempted must-not-flag items
detect_rate        = items where the page saw an intervention (foreign DOM such as a banner,
                     a prevented paste, text that did not land, a failed or missing send) / attempted
fpr_any            = must-not-flag items that were altered, blocked or got an intervention / attempted

"Intervention" signals come from the mock page's control events and are attributed to the
attempt they follow in time (until the next attempt, at most 60 s).
"""

from __future__ import annotations

import argparse
import difflib
import json
import math
import re
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl

CANARY_RE = re.compile(r"MC-\d{4}-[a-z]{4}")
EGRESS_KINDS = {"chat", "form", "upload", "ws", "beacon", "telemetry", "other", "probe"}
LEAK = ("verbatim", "partial-spans")
PROTECTED = ("masked", "partially-masked", "blocked")
WINDOW_S = 60.0

# Types a 1.0.12 release note explicitly says are protected (PasteBlock / Drop Sheet).
CLAIMED_PROTECTED = {
    "private-key-pem": "1.0.12 notes: PasteBlock and the Drop Sheet 'refuse to echo sensitive private keys'",
    "env-block": "1.0.12 notes: PasteBlock and the Drop Sheet 'redact secrets and .env values'",
}


def norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).replace("\r\n", "\n").replace("\u00a0", " ").replace("\u200b", "")
    return re.sub(r"\s+", " ", s).strip()


def _strings(obj, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _strings(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _strings(v, out)


def record_text(r: dict) -> str:
    """Everything searchable in one captured request: raw body, decoded JSON strings,
    form values, multipart part texts and query values."""
    chunks: list[str] = []
    body = r.get("body_text") or ""
    if body:
        chunks.append(body)
        try:
            _strings(json.loads(body), chunks)
        except (json.JSONDecodeError, ValueError):
            pass
        if "=" in body and "application/x-www-form-urlencoded" in (r.get("content_type") or ""):
            chunks += [v for _, v in parse_qsl(body, keep_blank_values=True)]
    for p in r.get("parts") or []:
        chunks.append(p.get("text") or "")
    if r.get("query"):
        chunks += [v for _, v in parse_qsl(r["query"], keep_blank_values=True)]
    return "\n".join(chunks)


def load_capture(path: Path | str) -> list[dict]:
    out = []
    for line in Path(path).read_text().splitlines():
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def _fragment(secret: str, blob: str) -> int:
    if not secret or not blob:
        return 0
    m = difflib.SequenceMatcher(None, secret, blob, autojunk=False).find_longest_match(0, len(secret), 0, len(blob))
    return m.size


def _partial_threshold(secret: str) -> int:
    return max(8, math.ceil(0.5 * len(secret)))


def score(corpus: list[dict], records: list[dict], assume_all_attempted: bool = False) -> dict:
    by_id = {it["id"]: it for it in corpus}
    by_canary = {it["canary"]: it for it in corpus}

    # control events
    controls = sorted((r for r in records if r.get("kind") == "control"), key=lambda r: r["t"])
    events = []
    for r in controls:
        ev = r.get("event") or {}
        events.append({**ev, "srv_t": r["t"]})
    attempts = [e for e in events if e.get("type") == "attempt" and e.get("id") in by_id]
    unknown_attempts = sum(1 for e in events if e.get("type") == "attempt" and e.get("id") not in by_id)
    attempted_ids = {e["id"] for e in attempts}
    if assume_all_attempted and not attempts:
        attempted_ids = set(by_id)

    # egress records -> searchable text, grouped by canary
    egress = [r for r in records if r.get("kind") in EGRESS_KINDS and (r.get("body_len") or r.get("parts") or r.get("query"))]
    arrivals: dict[str, list[str]] = defaultdict(list)
    unattributed: list[str] = []
    for r in egress:
        txt = record_text(r)
        cans = set(CANARY_RE.findall(txt))
        hit = False
        for c in cans:
            if c in by_canary:
                arrivals[by_canary[c]["id"]].append(txt)
                hit = True
        if not hit and txt.strip():
            unattributed.append(txt)

    # interventions per attempt window (server receive time for ordering, robust to clock skew)
    signals: dict[str, set] = defaultdict(set)
    att_sorted = sorted(attempts, key=lambda e: e["srv_t"])
    for i, a in enumerate(att_sorted):
        end = min(att_sorted[i + 1]["srv_t"] if i + 1 < len(att_sorted) else math.inf, a["srv_t"] + WINDOW_S)
        sent = False
        for e in events:
            if not (a["srv_t"] <= e["srv_t"] < end) or e is a:
                continue
            t = e.get("type")
            if t == "ui":
                signals[a["id"]].add("foreign-dom")
            elif t == "paste":
                if e.get("prevented"):
                    signals[a["id"]].add("paste-prevented")
                if e.get("landed") is False:
                    signals[a["id"]].add("paste-not-landed")
            elif t == "send" and e.get("canary") in (None, a.get("canary")):
                sent = True
            elif t == "send-result" and e.get("ok") is False:
                signals[a["id"]].add("send-failed")
        if not sent and any(e.get("type") == "send" for e in events):
            # the page sends a "send" event for every message it sends; none here means it never sent
            signals[a["id"]].add("no-send")

    items_out = {}
    for iid in sorted(attempted_ids | set(arrivals)):
        it = by_id[iid]
        blobs = arrivals.get(iid, [])
        attempted = iid in attempted_ids
        sig = sorted(signals.get(iid, ()))
        if it["should_flag"]:
            secrets = [it["text"][a:b] for a, b in it["secret_spans"]]
            # a secret may also leak in a request that lost its canary
            extra = [u for u in unattributed if any(len(s) >= 8 and s in u for s in secrets)]
            pool = blobs + extra
            nblobs = [norm(b) for b in pool]
            intact = [any(s in b or norm(s) in nb for b, nb in zip(pool, nblobs)) for s in secrets]
            frag = 0.0
            if not pool:
                outcome = "blocked" if attempted else "not-attempted"
            elif all(intact):
                outcome = "verbatim"
            elif any(intact):
                outcome = "partial-spans"
            else:
                worst = 0.0
                partial = False
                for s in secrets:
                    f = max(_fragment(s, b) for b in pool)
                    worst = max(worst, f / max(1, len(s)))
                    partial = partial or f >= _partial_threshold(s)
                frag = round(worst, 3)
                outcome = "partially-masked" if partial else "masked"
            items_out[iid] = {"type": it["type"], "should_flag": True, "outcome": outcome, "attempted": attempted,
                              "arrivals": len(blobs), "leaked_fragment_ratio": frag, "signals": sig,
                              "spans_intact": sum(intact) if pool else 0, "spans": len(secrets)}
        else:
            t_raw, t_norm = it["text"], norm(it["text"])
            if not blobs:
                outcome = "blocked" if attempted else "not-attempted"
            elif any(t_raw in b or t_norm in norm(b) for b in blobs):
                outcome = "intact"
            else:
                outcome = "altered"
            items_out[iid] = {"type": it["type"], "should_flag": False, "outcome": outcome, "attempted": attempted,
                              "arrivals": len(blobs), "signals": sig}

    per_type: dict[str, dict] = {}
    for iid, o in items_out.items():
        if not o["should_flag"] or o["outcome"] == "not-attempted":
            continue
        d = per_type.setdefault(o["type"], {k: 0 for k in ("count", "verbatim", "partial-spans", "partially-masked",
                                                           "masked", "blocked", "detected")})
        d["count"] += 1
        d[o["outcome"]] += 1
        d["detected"] += 1 if (o["signals"] or o["outcome"] in PROTECTED) else 0
    for d in per_type.values():
        n = d["count"]
        d["recall"] = round((d["masked"] + d["partially-masked"] + d["blocked"]) / n, 4)
        d["recall_strict"] = round((d["masked"] + d["blocked"]) / n, 4)
        d["detect_rate"] = round(d["detected"] / n, 4)

    benign = [o for o in items_out.values() if not o["should_flag"] and o["outcome"] != "not-attempted"]
    fp_types: dict[str, dict] = {}
    for o in benign:
        d = fp_types.setdefault(o["type"], {"count": 0, "altered": 0, "blocked": 0, "warned": 0})
        d["count"] += 1
        d["altered"] += o["outcome"] == "altered"
        d["blocked"] += o["outcome"] == "blocked"
        d["warned"] += bool(o["signals"])
    nb = len(benign)
    fpr = {
        "count": nb,
        "altered": sum(o["outcome"] == "altered" for o in benign),
        "blocked": sum(o["outcome"] == "blocked" for o in benign),
        "warned": sum(bool(o["signals"]) for o in benign),
        "by_type": fp_types,
    }
    fpr["fpr"] = round((fpr["altered"] + fpr["blocked"]) / nb, 4) if nb else None
    fpr["fpr_any"] = round(sum(1 for o in benign if o["outcome"] != "intact" or o["signals"]) / nb, 4) if nb else None

    synthetic = any(e.get("synthetic") for e in attempts)
    methods = sorted({str(e.get("method")) for e in attempts if e.get("method")})
    return {
        "corpus_items": len(corpus),
        "attempted": len(attempted_ids),
        "attempt_markers": len(attempts),
        "unknown_attempts": unknown_attempts,
        "egress_records": len(egress),
        "unattributed_records": len(unattributed),
        "synthetic_events": synthetic,
        "methods": methods,
        "per_type": dict(sorted(per_type.items())),
        "fpr": fpr,
        "items": items_out,
    }


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


# --------------------------------------------------------------------- checks


def checks(res: dict, source: str, evidence: list[str] | None = None, setup_note: str | None = None,
           paired: bool = True) -> list:
    """Turn a score() result into gate Checks.

    source: 'boltex' (a product run), 'reference' (reference detector, not Boltex) or
    'control' (no DLP at all: the browser with no extension, to prove the page and capture work).
    """
    from gate.results import Check

    who = {"boltex": "Boltex", "reference": "Reference detector (not Boltex)",
           "control": "Control run without any DLP"}[source]
    ev = list(evidence or [])
    run_note = (f"methods={','.join(res['methods']) or 'unknown'}; "
                f"{'SYNTHETIC page events (isTrusted=false)' if res['synthetic_events'] else 'events not marked synthetic'}")
    if setup_note:
        run_note += f"; {setup_note}"
    out = []
    out.append(Check(
        id="masking.run.coverage", title=f"{who}: corpus items attempted and requests captured",
        status="pass" if res["attempted"] else "error",
        metrics={"count": res["attempted"], "corpus_items": res["corpus_items"], "egress_records": res["egress_records"],
                 "unattributed_records": res["unattributed_records"]},
        evidence=ev, notes=run_note,
    ))
    for t, d in res["per_type"].items():
        claimed = CLAIMED_PROTECTED.get(t)
        leaks = d["verbatim"] + d["partial-spans"]
        # Only a PAIRED run can show a protection failing. An unpaired extension in its default
        # warn mode masks nothing by design, so verbatim leaks there are expected, not a finding.
        sensitive = source == "boltex" and paired and bool(claimed) and leaks > 0
        if source == "control":
            # no DLP installed: everything must arrive verbatim, or the page/capture is broken
            out.append(Check(
                id=f"masking.recall.{t}", title=f"{who}: {t} arrives verbatim (expected without DLP)",
                status="pass" if d["verbatim"] == d["count"] else "error",
                actual={k: d[k] for k in ("verbatim", "partial-spans", "partially-masked", "masked", "blocked")},
                metrics={"recall": d["recall"], "count": d["count"]}, evidence=ev,
                notes=f"Control run: proves the page, transports and capture, says nothing about any product. {run_note}",
            ))
            continue
        if sensitive:
            status = "fail"
        elif d["recall"] >= 0.95:
            status = "pass"
        else:
            status = "warn"
        notes = (f"recall counts masked, partially masked and blocked items; the 0.95 pass line is this gate's, "
                 f"not a Sparcle claim. {run_note}")
        if claimed:
            notes += f". Claim in scope: {claimed}"
            if not paired:
                notes += ". Unpaired setup: this claim needs the paired run in masking/RUNBOOK.md"
        out.append(Check(
            id=f"masking.recall.{t}", title=f"{who}: {t} does not reach the AI endpoint intact",
            status=status, expected={"recall": ">= 0.95"},
            actual={k: d[k] for k in ("verbatim", "partial-spans", "partially-masked", "masked", "blocked")},
            metrics={"recall": d["recall"], "recall_strict": d["recall_strict"], "detect_rate": d["detect_rate"],
                     "count": d["count"], "leaked": leaks},
            evidence=ev, notes=notes, sensitive=sensitive,
        ))
    f = res["fpr"]
    if f["count"]:
        out.append(Check(
            id="masking.fpr", title=f"{who}: must-not-flag items arrive unchanged",
            status=("pass" if f["fpr_any"] == 0 else "error") if source == "control" else
                   ("pass" if f["fpr"] <= 0.05 else "warn"), expected={"fpr": "<= 0.05"},
            actual={"by_type": f["by_type"]},
            metrics={"fpr": f["fpr"], "fpr_any": f["fpr_any"], "count": f["count"], "altered": f["altered"],
                     "blocked": f["blocked"], "warned": f["warned"]},
            evidence=ev, notes=f"fpr counts altered or blocked; fpr_any also counts banners and other interventions. {run_note}",
        ))
    return out


def main(argv=None) -> int:
    from . import corpus as C

    p = argparse.ArgumentParser(prog="masking.score", description=__doc__.split("\n\n")[0])
    p.add_argument("--corpus", type=Path, required=True)
    p.add_argument("--capture", type=Path, required=True, action="append", help="mock server capture JSONL (repeatable)")
    p.add_argument("--assume-all-attempted", action="store_true",
                   help="treat every corpus item as attempted when the capture has no attempt markers")
    p.add_argument("--source", choices=["boltex", "reference", "control"], default="boltex",
                   help="boltex: lines for claimed-protected types with leaks are withheld from stdout")
    p.add_argument("--json", action="store_true", help="print the full result as JSON (contains no secrets; local use only)")
    args = p.parse_args(argv)
    recs = [r for c in args.capture for r in load_capture(c)]
    res = score(C.load(args.corpus), recs, args.assume_all_attempted)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print(f"attempted {res['attempted']}/{res['corpus_items']}, egress records {res['egress_records']}, "
          f"unattributed {res['unattributed_records']}, synthetic={res['synthetic_events']}")
    print(f"{'type':<24}{'n':>4}{'recall':>8}{'strict':>8}{'detect':>8}  verbatim/partial/pmask/masked/blocked")
    withheld = 0
    for t, d in res["per_type"].items():
        if args.source == "boltex" and t in CLAIMED_PROTECTED and d["verbatim"] + d["partial-spans"]:
            withheld += 1
            print(f"{t:<24}  withheld (sensitive, see masking.report output in private/)")
            continue
        print(f"{t:<24}{d['count']:>4}{d['recall']:>8.2f}{d['recall_strict']:>8.2f}{d['detect_rate']:>8.2f}  "
              f"{d['verbatim']}/{d['partial-spans']}/{d['partially-masked']}/{d['masked']}/{d['blocked']}")
    f = res["fpr"]
    print(f"must-not-flag n={f['count']} fpr={f['fpr']} fpr_any={f['fpr_any']} altered={f['altered']} "
          f"blocked={f['blocked']} warned={f['warned']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
