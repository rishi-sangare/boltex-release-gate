"""`python -m matrix ...`

  run     --version V [--previous P] [--platform X] [--formats deb,AppImage] [--skip-cli]
          the whole cycle for each format, then the standalone CLI; state in $MATRIX_WORK
  report  --version V [--platform X]     state -> results/<V>/matrix.<platform>.json
  stage   --version V [--platform X] --out DIR
          copy the public result file (as results/<V>/...) and the installer logs for upload

Printed output is summaries only. Sensitive details stay in private/ on the runner.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

from gate import release

from . import assets, config, cycle
from .installers import Sh
from .state import State


def _state() -> State:
    return State(config.work_dir() / "state.json")


def _uninstall_sh(version: str) -> str | None:
    doc = release.load(version)
    a = release.asset(doc, "uninstall.sh")
    if not a:
        return None
    r = assets.fetch(version, a)
    return r["path"] if r["ok"] else None


def cmd_run(args) -> int:
    platform = args.platform or config.host_platform()
    version = args.version
    previous = args.previous if args.previous is not None else release.load(version).get("previous")
    fam = config.os_family(platform)
    formats = args.formats.split(",") if args.formats else list(config.FORMATS[fam])
    st = _state()
    sh = Sh(config.work_dir() / "logs")
    st.put("run", {"ok": True, "version": version, "previous": previous, "platform": platform,
                   "formats": formats, "idle_seconds": config.IDLE_SECONDS,
                   "runner_label": os.environ.get("MATRIX_RUNNER_LABEL"),
                   "image_os": os.environ.get("ImageOS"),
                   "secret_service": os.environ.get("MATRIX_SECRET_SERVICE"), "image_version": os.environ.get("ImageVersion")})
    un_sh = None
    if fam in ("linux", "darwin"):
        un_sh = st.step("download.uninstall-sh", lambda: {"ok": True, "path": _uninstall_sh(version)}).get("path")
    if not args.skip_cli:
        cycle.run_cli(st, platform, version)
    for i, fmt in enumerate(formats):
        try:
            cycle.run_format(st, platform, fmt, version, previous, primary=(i == 0), sh=sh, uninstall_sh=un_sh)
        except Exception as e:  # keep going with the next format
            st.put(f"cycle.{config.fmt_id(fmt)}", {"ok": False, "gate_error": f"{type(e).__name__}: {e}"[:500]})
            print(f"[matrix] {fmt}: cycle crashed ({type(e).__name__}); continuing", flush=True)
    return 0


def cmd_report(args) -> int:
    from . import report

    platform = args.platform or config.host_platform()
    path, info = report.write(_state(), args.version, platform)
    s = info["summary"]
    print(f"[matrix] wrote {path}: " + " ".join(f"{k}={v}" for k, v in s.items() if v), flush=True)
    # No count: in a public log, how many checks went private would hint at results.
    print("[matrix] Private details, if any, are in private/ (never printed or uploaded unsealed).", flush=True)
    return 0


def cmd_stage(args) -> int:
    platform = args.platform or config.host_platform()
    out = Path(args.out)
    from gate import config as gconfig

    src = gconfig.RESULTS_DIR / args.version / f"matrix.{platform}.json"
    res_dir = out / "results" / args.version
    res_dir.mkdir(parents=True, exist_ok=True)
    if src.exists():
        shutil.copy2(src, res_dir / src.name)
    logs = config.work_dir() / "logs" / "installer"
    if args.logs_out and logs.is_dir():
        dst = Path(args.logs_out) / "installer"
        dst.mkdir(parents=True, exist_ok=True)
        for p in logs.iterdir():
            if p.is_file() and p.stat().st_size < 50 * 1024 * 1024:
                shutil.copy2(p, dst / p.name)
    print(f"[matrix] staged {src.name if src.exists() else 'no result file'}", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m matrix")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--version", required=True)
    r.add_argument("--previous")
    r.add_argument("--platform")
    r.add_argument("--formats")
    r.add_argument("--skip-cli", action="store_true")
    rp = sub.add_parser("report")
    rp.add_argument("--version", required=True)
    rp.add_argument("--platform")
    sg = sub.add_parser("stage")
    sg.add_argument("--version", required=True)
    sg.add_argument("--platform")
    sg.add_argument("--out", required=True)
    sg.add_argument("--logs-out")
    a = p.parse_args(argv)
    return {"run": cmd_run, "report": cmd_report, "stage": cmd_stage}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
