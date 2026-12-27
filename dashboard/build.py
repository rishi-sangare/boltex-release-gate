"""Build the static results site.

    uv run python -m dashboard.build                       # real site: releases/ + results/ -> dashboard/dist/
    uv run python -m dashboard.build --results DIR --fixtures --out DIR   # fixture preview (never published)

A real build refuses anything under tests/ or private/, and any result document marked as a
fixture. A fixture build must write somewhere other than dashboard/dist/, and every page it
writes carries a "fixture preview" banner.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from gate import config

from . import model
from .render import Site

HERE = Path(__file__).resolve().parent
DEFAULT_OUT = HERE / "dist"
DEFAULT_REPO_URL = "https://github.com/rishi-sangare/boltex-release-gate/blob/main/"


def gate_commit() -> str | None:
    if os.environ.get("GITHUB_SHA"):
        return os.environ["GITHUB_SHA"]
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=config.REPO_ROOT, capture_output=True, text=True, timeout=5
        ).stdout.strip()
        return out or None
    except Exception:  # noqa: BLE001
        return None


def build(
    *,
    releases_dir: Path,
    results_dir: Path,
    out: Path,
    fixtures: bool = False,
    repo_url: str = DEFAULT_REPO_URL,
    now: datetime | None = None,
    commit: str | None = None,
) -> dict:
    """Write the site. Returns a small report dict. Raises model.UnsafeSource on unpublishable input."""
    out = out.resolve()
    if fixtures and model._under(out, DEFAULT_OUT):
        raise model.UnsafeSource(f"a fixture build may not write to {DEFAULT_OUT}; pass --out somewhere else")
    if not fixtures and model._under(out, config.REPO_ROOT / "tests"):
        raise model.UnsafeSource("refusing to write the real site under tests/")

    releases = model.load_releases(releases_dir)
    if not releases:
        raise SystemExit(f"no releases/*/release.json under {releases_dir}")
    files, warnings = model.load_results(results_dir, allow_fixtures=fixtures)
    views, w2 = model.assemble(releases, files)
    warnings += w2

    site = Site(
        views,
        repo_url=repo_url,
        gate_commit=commit if commit is not None else gate_commit(),
        generated_at=now or datetime.now(timezone.utc),
        fixtures=fixtures,
    )
    if out.exists():
        shutil.rmtree(out)
    (out / "release").mkdir(parents=True)
    (out / "index.html").write_text(site.index())
    for i, rv in enumerate(views):
        newer = views[i - 1].version if i > 0 else None
        older = views[i + 1].version if i + 1 < len(views) else None
        (out / "release" / f"{rv.version}.html").write_text(site.release_page(rv, newer, older))
    for name in ("style.css", "app.js"):
        shutil.copyfile(HERE / "static" / name, out / name)
    (out / ".nojekyll").write_text("")
    return {"out": str(out), "releases": len(views), "result_files": len(files), "warnings": warnings}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m dashboard.build", description=__doc__.splitlines()[0])
    p.add_argument("--releases", type=Path, default=config.RELEASES_DIR, help="releases dir (default: releases/)")
    p.add_argument("--results", type=Path, default=config.RESULTS_DIR, help="results dir (default: results/)")
    p.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output dir (default: dashboard/dist/)")
    p.add_argument("--fixtures", action="store_true", help="allow fixture data (tests/); never for the published site")
    p.add_argument(
        "--repo-url",
        default=os.environ.get("DASHBOARD_REPO_URL", DEFAULT_REPO_URL),
        help="base URL for evidence and source links (default: %(default)s)",
    )
    args = p.parse_args(argv)
    try:
        rep = build(
            releases_dir=args.releases, results_dir=args.results, out=args.out,
            fixtures=args.fixtures, repo_url=args.repo_url,
        )
    except model.UnsafeSource as e:
        print(f"refusing to build: {e}", file=sys.stderr)
        return 2
    for w in rep["warnings"]:
        print(f"warning: {w}", file=sys.stderr)
    kind = "FIXTURE preview" if args.fixtures else "site"
    print(f"built {kind}: {rep['releases']} releases, {rep['result_files']} result files -> {rep['out']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
