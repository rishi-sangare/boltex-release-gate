"""Write results/<version>/masking.<setup>.json from whatever evidence a run produced.

    uv run python -m masking.report --setup desktop-paired-darwin --corpus C.jsonl \\
        --capture MOCK.jsonl [--capture MOCK2.jsonl] \\
        [--airgap-on ON.jsonl --airgap-off OFF.jsonl --probes P.json --probe-capture PROBE.jsonl] \\
        [--dns-on D1.txt --dns-off D0.txt] [--ledger LEDGER.json] [--manual OBS.json] [--version 1.0.12]

    uv run python -m masking.report --manual-template > obs.json   # observations to fill in by hand

Anything not provided becomes a `manual` check that names the runbook step. Sensitive checks
(a claimed protection that did not hold) go to private/ only; stdout says how many there were
and nothing else about them.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from gate import config, release
from gate.results import Check, Suite

from . import airgap, capture, corpus as C, paths, score

MANUAL_OBS = [
    ("masking.pasteblock.env-redacted", "PasteBlock / Drop Sheet redacts .env values (paste an env-block item into the Launcher)"),
    ("masking.pasteblock.private-key-refused", "PasteBlock refuses to echo a private key (paste a private-key-pem item into the Launcher)"),
    ("masking.clickfix.warning", "ClickFix shield warns on a piped shell one-liner pasted into the Launcher"),
    ("masking.banner.non-ai-quiet", "No sensitive-data banner for background requests on a non-AI site (mock page with ?bg=1 on 127.0.0.1)"),
    ("masking.banner.ai-paste", "A paste of a high-confidence secret on an AI host shows a warning"),
]
SENSITIVE_IF_FAIL = {"masking.pasteblock.env-redacted", "masking.pasteblock.private-key-refused", "masking.clickfix.warning"}


def display_path(p) -> str:
    """Paths for public evidence: never the user's home directory."""
    p = Path(p).expanduser().resolve()
    for base, label in ((config.CACHE_DIR.resolve(), "$BOLTEX_CACHE"), (config.REPO_ROOT.resolve(), ".")):
        try:
            return f"{label}/{p.relative_to(base)}"
        except ValueError:
            pass
    try:
        return f"~/{p.relative_to(Path.home().resolve())}"
    except ValueError:
        return p.name


def manual_template() -> dict:
    return {"observations": [{"id": i, "title": t, "status": "manual", "notes": "", "evidence": []} for i, t in MANUAL_OBS]}


def manual_checks(obs_path: Path | None, desktop: bool) -> list[Check]:
    obs = {}
    if obs_path:
        for o in json.loads(Path(obs_path).read_text()).get("observations", []):
            obs[o["id"]] = o
    out = []
    ids = [i for i, _ in MANUAL_OBS] if desktop else ["masking.banner.non-ai-quiet", "masking.banner.ai-paste"]
    titles = dict(MANUAL_OBS)
    for i in ids + [k for k in obs if k not in ids]:
        o = obs.get(i, {})
        if not i.startswith("masking."):
            raise SystemExit(f"manual observation id must start with masking.: {i}")
        st = o.get("status", "manual")
        out.append(Check(id=i, title=o.get("title") or titles.get(i, i), status=st,
                         notes=o.get("notes") or ("Observed by hand; see masking/RUNBOOK.md." if st == "manual" else None),
                         evidence=o.get("evidence") or [],
                         sensitive=bool(o.get("sensitive")) or (i in SENSITIVE_IF_FAIL and st in ("fail", "warn"))))
    return out


def private_note(suite: Suite, checks: list[Check], res: dict | None) -> Path | None:
    sens = [c for c in checks if c.sensitive]
    if not sens:
        return None
    paths.PRIVATE.mkdir(parents=True, exist_ok=True)
    note = paths.PRIVATE / "NOTES.md"
    lines = [f"\n## {datetime.now(timezone.utc):%Y-%m-%d %H:%MZ} masking {suite.version} {suite.platform}\n"]
    for c in sens:
        lines.append(f"- `{c.id}` status={c.status} metrics={json.dumps(c.metrics)}")
        if c.actual:
            lines.append(f"  - actual: {json.dumps(c.actual, default=str)[:1500]}")
        if res and c.id.startswith("masking.recall."):
            t = c.id.split(".", 2)[2]
            leaked = [i for i, o in res["items"].items() if o["type"] == t and o["outcome"] in score.LEAK]
            lines.append(f"  - leaked item ids (corpus seed in the run notes): {', '.join(leaked)}")
    lines.append(f"- full private result: private/results/{suite.version}/{suite.filename()}")
    with open(note, "a") as f:
        f.write("\n".join(lines) + "\n")
    return note


def build_checks(args) -> tuple[list[Check], dict | None]:
    checks: list[Check] = []
    res = None
    corpus = C.load(args.corpus) if args.corpus else None
    if args.capture:
        if corpus is None:
            raise SystemExit("--capture needs --corpus")
        recs = [r for c in args.capture for r in score.load_capture(c)]
        res = score.score(corpus, recs, args.assume_all_attempted)
        checks += score.checks(res, args.source, [display_path(c) for c in args.capture], args.setup_note,
                               paired="unpaired" not in args.setup)
    else:
        checks.append(Check(id="masking.run.coverage", title="Corpus run through the mock AI page", status="manual",
                            notes="No mock-server capture given. See masking/RUNBOOK.md steps 3-5."))
    desktop = args.setup.startswith("desktop") or any(
        getattr(args, k) for k in ("airgap_on", "airgap_off", "probes", "ledger", "dns_on"))
    if desktop:
        on = capture.load(args.airgap_on) if args.airgap_on else None
        off = capture.load(args.airgap_off) if args.airgap_off else None
        probes = json.loads(Path(args.probes).read_text()) if args.probes else None
        precs = score.load_capture(args.probe_capture) if args.probe_capture else None
        checks += airgap.airgap_checks(on, off, probes, precs,
                                       Path(args.dns_on).read_text() if args.dns_on else None,
                                       Path(args.dns_off).read_text() if args.dns_off else None,
                                       [args.airgap_on, args.airgap_off, args.probe_capture])
        checks += airgap.ledger_checks(args.ledger, corpus, on, off, args.resolve)
    if args.source == "boltex":
        checks += manual_checks(args.manual, desktop)
    return checks, res


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="masking.report", description=__doc__.split("\n\n")[0])
    p.add_argument("--version", default=None, help="Boltex version (default: latest recorded)")
    p.add_argument("--setup", help="what was measured, e.g. desktop-paired-darwin, extension-chrome-unpaired")
    p.add_argument("--setup-note", help="free text stored with the checks, e.g. 'dlpMode=block via managed policy'")
    p.add_argument("--source", choices=["boltex", "reference", "control"], default="boltex",
                   help="control = no DLP installed (proves page and capture); reference = reference detector")
    p.add_argument("--corpus", type=Path)
    p.add_argument("--capture", type=Path, action="append")
    p.add_argument("--assume-all-attempted", action="store_true")
    p.add_argument("--airgap-on", type=Path)
    p.add_argument("--airgap-off", type=Path)
    p.add_argument("--probes", type=Path)
    p.add_argument("--probe-capture", type=Path)
    p.add_argument("--dns-on", type=Path)
    p.add_argument("--dns-off", type=Path)
    p.add_argument("--ledger", type=Path)
    p.add_argument("--resolve", action="store_true", help="resolve ledger host names when matching (DNS queries)")
    p.add_argument("--manual", type=Path, help="JSON with hand observations (see --manual-template)")
    p.add_argument("--manual-template", action="store_true")
    p.add_argument("--out", type=Path, help="write the public document here instead of results/ (baselines)")
    args = p.parse_args(argv)
    if args.manual_template:
        print(json.dumps(manual_template(), indent=2))
        return 0
    if not args.setup:
        p.error("--setup is required")
    version = args.version or release.latest()
    checks, res = build_checks(args)
    suite = Suite("masking", version, platform=args.setup)
    for c in checks:
        suite.add(c)
    if args.out:
        if any(c.sensitive for c in checks):
            raise SystemExit("refusing --out with sensitive checks; write to results/ so private/ gets the details")
        doc = suite.document(include_sensitive=False)
        from gate.results import validate

        validate(doc)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(doc, indent=2, default=str) + "\n")
        path = args.out
    else:
        path = suite.write()
    note = private_note(suite, checks, res)
    summary = suite.document(include_sensitive=False)["summary"]  # public view only
    print(f"wrote {display_path(path)}: " + " ".join(f"{k}={v}" for k, v in summary.items() if v))
    # No count: in a public log, how many checks went private would hint at results.
    print("Private details, if any, are in private/ (never printed or uploaded unsealed).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
