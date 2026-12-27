"""The standalone `bolt-cli` asset and the app binary's own documented subcommands.

Only read-only commands are run: --version, --help, and help-listed subcommands from a
fixed allowlist of names that only report (status, doctor, ...). `bolt-cli connect`
needs a pairing token from a signed-in account, so it is manual (README).
Command output is not stored in results (a status line can name a server or a token
path); only exit codes, timing, line counts and whether a version was printed.
"""

from __future__ import annotations

import os
import re
import subprocess
import time

from . import vercheck

READ_ONLY_SUBCOMMANDS = ("status", "doctor", "version", "whoami", "info")


def parse_subcommands(help_text: str) -> list[str]:
    """Subcommand names from clap-style help ("Commands:" / "SUBCOMMANDS:" sections)."""
    out, in_section = [], False
    for ln in help_text.splitlines():
        if re.match(r"^\s*(Commands|SUBCOMMANDS|Subcommands|Available commands)\s*:", ln):
            in_section = True
            continue
        if in_section:
            if not ln.strip():
                continue
            if not ln.startswith((" ", "\t")):
                in_section = False
                continue
            m = re.match(r"^\s{1,8}([a-z][a-z0-9-]*)(,\s*[a-z][a-z0-9-]*)*(\s{2,}|\s*$)", ln)
            if m and m.group(1) != "help":
                out.append(m.group(1))
    return out


def run_cmd(argv: list[str], timeout: float = 30, env: dict | None = None) -> dict:
    t0 = time.monotonic()
    try:
        r = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout,
                           stdin=subprocess.DEVNULL, env=env)
        out = (r.stdout or "") + (r.stderr or "")
        rc, timed_out = r.returncode, False
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        rc, timed_out = None, True
    except OSError as e:
        return {"rc": None, "error": str(e)[:200], "ms": 0, "lines": 0, "timed_out": False, "_out": ""}
    return {"rc": rc, "timed_out": timed_out, "ms": int((time.monotonic() - t0) * 1000),
            "lines": len(out.splitlines()), "_out": out}


def check_standalone(cli_path: str, expected_version: str) -> dict:
    """--version, --help, then allowlisted read-only subcommands that --help lists."""
    if os.name != "nt":
        os.chmod(cli_path, 0o755)
    env = dict(os.environ)
    env.pop("DISPLAY", None)
    res: dict = {}
    v = run_cmd([cli_path, "--version"])
    v["version_printed"] = vercheck.normalize(v["_out"])
    # The --version line is public product output (no secrets); keep it as evidence, capped.
    v["version_line"] = (v["_out"].strip().splitlines() or [""])[0][:120]
    v["ok"] = v["rc"] == 0 and v["version_printed"] == vercheck.normalize(expected_version)
    res["version"] = v
    h = run_cmd([cli_path, "--help"])
    subs = parse_subcommands(h["_out"])
    h["ok"] = h["rc"] == 0 and h["lines"] > 0
    h["subcommands"] = subs
    res["help"] = h
    for sub in [s for s in subs if s in READ_ONLY_SUBCOMMANDS]:
        r = run_cmd([cli_path, sub], timeout=30, env=env)
        # Any clean exit (including "not connected") is fine; a hang or crash is not.
        r["ok"] = not r["timed_out"] and r["rc"] is not None and r["rc"] >= 0
        res[sub] = r
    for r in res.values():
        r.pop("_out", None)
    return res


def check_app_subcommands(exe: str, env: dict) -> dict:
    """Read-only subcommands of the app binary that Sparcle documents.

    - `bolt uninstall --dry-run`: uninstall.sh runs it to list what would be removed.
    - `bolt-mcp --print-client-config`: 1.0.8 release notes (only if the binary ships).
    """
    res = {}
    r = run_cmd([exe, "uninstall", "--dry-run"], timeout=60, env=env)
    r["ok"] = r["rc"] == 0
    r.pop("_out", None)
    res["app-uninstall-dry-run"] = r
    mcp = os.path.join(os.path.dirname(exe), "bolt-mcp" + (".exe" if os.name == "nt" else ""))
    if os.path.exists(mcp):
        r = run_cmd([mcp, "--print-client-config"], timeout=30, env=env)
        out = r.pop("_out", "")
        r["prints_json"] = out.strip().startswith(("{", "["))
        r["ok"] = r["rc"] == 0
        res["bolt-mcp-print-client-config"] = r
    else:
        res["bolt-mcp-print-client-config"] = {"skipped": f"no bolt-mcp next to {os.path.basename(exe)}"}
    return res
