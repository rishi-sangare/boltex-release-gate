"""Last line of defence before results are committed: drop any check marked sensitive (or always private by id) from
results/*/*.json (Suite.write already leaves them out; this also covers files assembled elsewhere)."""

from __future__ import annotations

import json
import re

from . import config, results


# Always private whatever their status, so that their presence or absence leaks nothing.
ALWAYS_PRIVATE = re.compile(r"^matrix\.uninstall\.(trust-store|self-report)\.|^extension\.upload-guard\.")


def private(c: dict) -> bool:
    return bool(c.get("sensitive")) or bool(ALWAYS_PRIVATE.match(c.get("id", "")))


def main() -> int:
    changed = 0
    for p in sorted(config.RESULTS_DIR.glob("*/*.json")):
        d = json.loads(p.read_text())
        if "checks" not in d:
            continue
        keep = [c for c in d["checks"] if not private(c)]
        if len(keep) != len(d["checks"]):
            d["checks"] = keep
            d["summary"] = {s: sum(1 for c in keep if c["status"] == s) for s in results.STATUSES}
            p.write_text(json.dumps(d, indent=2) + "\n")
            changed += 1
    print(f"scrubbed {changed} file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
