"""`gate` command line.

  gate watch [--force] [--rebuild]     poll GitHub (30 min floor), record new releases
  gate latest                          print the newest recorded version
  gate previous <version>              print the version before it
  gate assets <version> [--kind K] [--platform P]   list assets (TSV)
  gate validate                        validate every results/*/*.json and releases/*/release.json
  gate summary                         one line per (version, suite, platform)
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import config, release, results, watcher


def _gh_output(**kv) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            for k, v in kv.items():
                f.write(f"{k}={v}\n")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gate")
    sub = p.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("watch")
    w.add_argument("--force", action="store_true", help="ignore the 30 minute floor (manual use only)")
    w.add_argument("--rebuild", action="store_true", help="rewrite release.json for every tracked release")
    sub.add_parser("latest")
    pv = sub.add_parser("previous")
    pv.add_argument("version")
    a = sub.add_parser("assets")
    a.add_argument("version")
    a.add_argument("--kind")
    a.add_argument("--platform")
    sub.add_parser("validate")
    sub.add_parser("summary")
    sub.add_parser("seal-keygen")
    se = sub.add_parser("seal")
    se.add_argument("--in", dest="src", required=True)
    se.add_argument("--out", required=True)
    us = sub.add_parser("unseal")
    us.add_argument("--in", dest="src", required=True)
    us.add_argument("--out", default=str(config.PRIVATE_DIR / "sealed"))
    args = p.parse_args(argv)

    if args.cmd in ("seal-keygen", "seal", "unseal"):
        from pathlib import Path

        from . import seal

        if args.cmd == "seal-keygen":
            print(seal.keygen())
        elif args.cmd == "seal":
            # Prints only a count, never file names or contents.
            seal.seal_dir(Path(args.src), Path(args.out))
            print("sealed private/ into one padded blob (contents not listed)")
        else:
            print(f"unsealed {seal.unseal_dir(Path(args.src), Path(args.out))} file(s) into {args.out}")
        return 0

    if args.cmd == "watch":
        res = watcher.watch(force=args.force, rebuild=args.rebuild)
        print(json.dumps(res, indent=2))
        _gh_output(new=json.dumps(res.get("new", [])), latest=res.get("latest") or release.latest() or "")
        return 0
    if args.cmd == "latest":
        print(release.latest() or "")
        return 0
    if args.cmd == "previous":
        print(release.load(args.version).get("previous") or "")
        return 0
    if args.cmd == "assets":
        doc = release.load(args.version)
        for x in doc["assets"]:
            if args.kind and x["kind"] != args.kind:
                continue
            if args.platform and x["platform"] != args.platform:
                continue
            print("\t".join(str(x[k]) for k in ("name", "kind", "platform", "size", "url")))
        return 0
    if args.cmd == "validate":
        import jsonschema

        rs = json.loads((config.SCHEMAS_DIR / "release.schema.json").read_text())
        bad = 0
        for v in release.known_versions():
            try:
                jsonschema.validate(release.load(v), rs)
            except jsonschema.ValidationError as e:
                bad += 1
                print(f"releases/{v}/release.json: {e.message}")
        for path in sorted(config.RESULTS_DIR.glob("*/*.json")):
            doc = json.loads(path.read_text())
            if results.is_other_document(doc):
                continue  # e.g. results/<v>/sbom-diff.json (boltex-gate/sbom-diff@1)
            try:
                results.validate(doc)
            except jsonschema.ValidationError as e:
                bad += 1
                print(f"{path.relative_to(config.REPO_ROOT)}: {e.message}")
        print("ok" if not bad else f"{bad} invalid")
        return 1 if bad else 0
    if args.cmd == "summary":
        for doc in results.load_all():
            s = doc["summary"]
            print(
                f"{doc['version']:<8} {doc['suite']:<14} {doc['platform']:<16} "
                + " ".join(f"{k}={s[k]}" for k in results.STATUSES if s[k])
            )
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
