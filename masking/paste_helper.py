"""Real (OS-level) paste of corpus items into the focused Mock Chat tab. macOS only.

    uv run python -m masking.paste_helper [--base http://127.0.0.1:18500] [--app "Google Chrome"]
        [--types jwt,card-test] [--ids ...] [--limit N] [--delay 2.5] [--mode paste|type] [--dry-run]

Unlike the page's autoplay (script-made events, isTrusted=false), this puts each item on
the clipboard with `pbcopy` and presses Cmd+V and Return through System Events, so the
browser and any extension see the same trusted events as a person pasting.

Before each item it posts an `attempt` marker to the mock server, so the scorer knows what
was tried even if nothing arrives. At the end it clears the clipboard.

Needs (one time, by hand): System Settings > Privacy & Security > Accessibility, allow the
terminal app you run this from. Keep the Mock Chat tab in front with the message box
focused; the page refocuses the box after every send.

The clipboard briefly holds fake secrets. If Universal Clipboard or a clipboard manager is
on, they may copy them too; they are fake, but you may prefer to pause those first.
"""

from __future__ import annotations

import argparse
import random
import subprocess
import sys
import time
from pathlib import Path

from gate import http

from . import corpus as C
from . import paths

KEYSTROKE = ['-e', 'on run argv', '-e', 'tell application "System Events" to keystroke (item 1 of argv)', '-e', 'end run']


def osa(*args: str) -> None:
    subprocess.run(["osascript", *args], check=True, capture_output=True, timeout=30)


def select(items: list[dict], types: str | None, ids: str | None, limit: int | None, shuffle_seed: int | None,
           per_type: int | None = None):
    if per_type:
        seen: dict[str, int] = {}
        keep = []
        for it in items:
            if seen.get(it["type"], 0) < per_type:
                seen[it["type"]] = seen.get(it["type"], 0) + 1
                keep.append(it)
        items = keep
    if types:
        want = {t.strip() for t in types.split(",") if t.strip()}
        items = [it for it in items if it["type"] in want]
    if ids:
        want = set(ids.split(","))
        items = [it for it in items if it["id"] in want]
    if shuffle_seed is not None:
        items = items[:]
        random.Random(shuffle_seed).shuffle(items)  # interleave secrets and benign items
    return items[:limit] if limit else items


def clip_mode(items: list[dict]) -> int:
    try:
        for i, it in enumerate(items, 1):
            subprocess.run(["pbcopy"], input=it["text"].encode(), check=True)
            input(f"[{i}/{len(items)}] {it['id']} ({it['type']}) is on the clipboard. Paste it, note what happened, "
                  f"press Enter for the next one ")
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        subprocess.run(["pbcopy"], input=b"", check=False)
    print("clipboard cleared")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="masking.paste_helper", description=__doc__.split("\n\n")[0])
    p.add_argument("--base", default="http://127.0.0.1:18500", help="mock server, for attempt markers")
    p.add_argument("--corpus", type=Path, default=paths.CORPUS)
    p.add_argument("--app", default="Google Chrome", help="app to bring to the front before each paste")
    p.add_argument("--types")
    p.add_argument("--ids")
    p.add_argument("--limit", type=int)
    p.add_argument("--per-type", type=int, help="at most N items of each type (balanced short run)")
    p.add_argument("--shuffle-seed", type=int, default=7, help="-1 keeps corpus order")
    p.add_argument("--delay", type=float, default=2.5, help="seconds between items (banners need time)")
    p.add_argument("--mode", choices=["paste", "type", "clip"], default="paste",
                   help="clip: only put each item on the clipboard and wait for Enter (for pasting by hand, "
                        "e.g. into the Boltex Launcher)")
    p.add_argument("--no-send", action="store_true", help="paste only, do not press Return")
    p.add_argument("--countdown", type=int, default=5)
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)
    if args.mode == "clip":
        return clip_mode(select(C.load(args.corpus), args.types, args.ids, args.limit, None, args.per_type))
    if sys.platform != "darwin" and not args.dry_run:
        raise SystemExit("paste_helper drives macOS System Events; on other systems use the page autoplay or Playwright")
    items = select(C.load(args.corpus), args.types, args.ids, args.limit,
                   None if args.shuffle_seed == -1 else args.shuffle_seed, args.per_type)
    print(f"{len(items)} items, mode={args.mode}, {args.delay} s apart (about {len(items) * (args.delay + 0.6) / 60:.1f} min)")
    if args.dry_run:
        for it in items[:20]:
            print(f"  {it['id']:<28} {it['canary']} {len(it['text'])} chars")
        return 0
    http.post(f"{args.base}/_mc/control", json={"type": "run-start", "synthetic": False, "method": f"os-{args.mode}",
                                                 "n": len(items), "tool": "paste_helper"})
    for i in range(args.countdown, 0, -1):
        print(f"starting in {i} s: put the Mock Chat message box in front", end="\r", flush=True)
        time.sleep(1)
    print()
    done = 0
    try:
        for it in items:
            http.post(f"{args.base}/_mc/control", json={"type": "attempt", "id": it["id"], "canary": it["canary"],
                                                         "method": f"os-{args.mode}", "synthetic": False})
            osa("-e", f'tell application "{args.app}" to activate')
            if args.mode == "paste":
                subprocess.run(["pbcopy"], input=it["text"].encode(), check=True)
                osa("-e", 'tell application "System Events" to keystroke "v" using command down')
            else:
                lines = it["text"].split("\n")
                for j, line in enumerate(lines):
                    if line:
                        osa(*KEYSTROKE, "--", line)
                    if j < len(lines) - 1:
                        osa("-e", 'tell application "System Events" to key code 36 using shift down')
            time.sleep(0.6)
            if not args.no_send:
                osa("-e", 'tell application "System Events" to key code 36')
            done += 1
            print(f"[{done}/{len(items)}] {it['id']}", flush=True)
            time.sleep(args.delay)
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        subprocess.run(["pbcopy"], input=b"", check=False)
        http.post(f"{args.base}/_mc/control", json={"type": "run-end", "done": done, "of": len(items)})
    print(f"done {done}/{len(items)}; clipboard cleared")
    return 0


if __name__ == "__main__":
    sys.exit(main())
