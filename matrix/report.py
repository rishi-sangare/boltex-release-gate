"""Turn the cycle's State into checks and write results/<v>/matrix.<platform>.json.

Check ids (stable across releases; <f> is the format in lowercase: deb, appimage, dmg,
pkg, msi, exe):

  matrix.install.<f>                 fresh install of N-1 with the native package
  matrix.upgrade.install.<f>         in-place upgrade to N with the same package type
  matrix.cold-start.first-run.<f>    N-1 first launch to first healthy answer (first run)
  matrix.cold-start.<f>              N launch after the upgrade to first healthy answer
  matrix.version.previous.<f>        N-1 reports N-1 (two or more sources)
  matrix.version.<f>                 N reports N after the upgrade
  matrix.upgrade.data-survives.<f>   N-1's data folder and files are still there under N
  matrix.upgrade.user-content        manual: no documented black-box way to seed content
  matrix.uninstall.<f>               the official uninstall route ran and exited cleanly
  matrix.uninstall.leftovers.<f>     files, units, agents, keys, handlers left behind
  matrix.uninstall.trust-store.<f>   root certificates / keychain items left behind (sensitive)
  matrix.uninstall.processes.<f>     app processes still running after uninstall
  matrix.idle.ram, matrix.idle.cpu   N idle for IDLE_SECONDS, primary format
  matrix.disk                        install + data size after first start of N, primary format
  matrix.cli.<cmd>                   standalone bolt-cli and the app binary's documented subcommands
  matrix.daemon.<thing>              Linux: --headless without a display (1.0.9)
"""

from __future__ import annotations

import os

from gate.results import Check, Suite

from . import config, snapshot
from .state import State

MAX_LIST = 60


def _status_of(rec: dict | None, missing: str = "error") -> str:
    if rec is None:
        return missing
    if "gate_error" in rec:
        return "error"
    if rec.get("skipped"):
        return "skip"
    return "pass" if rec.get("ok") else "fail"


def _notes(rec: dict | None, default: str | None = None) -> str | None:
    if rec is None:
        return "step did not run (an earlier step failed or the job stopped)"
    if "gate_error" in rec:
        return f"gate error: {rec['gate_error']}"
    if rec.get("skipped"):
        return rec["skipped"]
    return default


def _logs(platform: str, *names) -> list[str]:
    return [f"artifact logs-matrix-{platform}: installer/{n}" for n in names if n]


def _strip(rec: dict | None, drop=("trace", "path", "launched_at_epoch")) -> dict | None:
    if rec is None:
        return None
    return {k: v for k, v in rec.items() if k not in drop}


def install_check(cid: str, title: str, st: State, f: str, which: str, platform: str) -> Check:
    dl = st.get(f"download.{f}.{which}")
    rec = st.get(f"install.{f}.{which}")
    if dl is not None and not dl.get("ok") and "gate_error" not in dl and dl.get("sha256"):
        # The bytes did not match the published digest. Integrity finding: keep private.
        return Check(id=cid, title=title, status="fail", sensitive=True, asset=dl.get("asset"),
                     expected={"sha256": dl.get("sha256_expected"), "source": dl.get("sha256_source")},
                     actual={"sha256": dl.get("sha256"), "size": dl.get("size")},
                     notes="Downloaded asset does not match its published sha256; nothing was installed.")
    status = _status_of(rec)
    if dl is not None and "gate_error" in dl:
        status, rec = "error", dl
    logs = []
    if rec:
        for k in ("log", "msi_log"):
            logs.append(rec.get(k))
        for sub in ("attach", "copy", "detach"):
            if isinstance(rec.get(sub), dict):
                logs.append(rec[sub].get("log"))
    return Check(
        id=cid, title=title, status=status, asset=(dl or {}).get("asset"),
        expected={"exit_code": 0, "sha256_verified_before_install": True},
        actual={"route": (rec or {}).get("route"), "exit_code": (rec or {}).get("rc"),
                "timed_out": (rec or {}).get("timed_out"),
                "sha256_source": (dl or {}).get("sha256_source"), "sha256_ok": (dl or {}).get("ok"),
                "details": _strip(rec, ("trace", "path", "cmd", "attach", "copy", "detach"))},
        metrics={"install_ms": (rec or {}).get("ms"), "download_ms": (dl or {}).get("download_ms")},
        evidence=_logs(platform, *logs), notes=_notes(rec),
    )


def launch_check(cid: str, title: str, st: State, f: str, which: str, platform: str) -> Check:
    rec = st.get(f"launch.{f}.{which}")
    return Check(
        id=cid, title=title, status=_status_of(rec, "skip" if not st.ok(f"install.{f}.{which}") else "error"),
        expected=f"a 2xx from /health or /api/health on 127.0.0.1:{config.PORT_BASE}-"
                 f"{config.PORT_BASE + config.PORT_RANGE - 1} (http or https) within {(rec or {}).get('timeout_s')} s",
        actual=_strip(rec), metrics={"cold_start_ms": (rec or {}).get("cold_start_ms")},
        notes=_notes(rec, "Measured from the launch call to the first healthy answer."
                     + (" First run after a fresh install: includes the app's own first-run setup."
                        if which == "previous" else "")),
    )


def version_check(cid: str, title: str, st: State, f: str, which: str) -> Check:
    rec = st.get(f"version.{f}.{which}")
    status = rec.get("status") if rec and "gate_error" not in rec else _status_of(rec, "skip")
    return Check(id=cid, title=title, status=status, expected=(rec or {}).get("expected"),
                 actual=_strip(rec, ("trace", "ok", "status")),
                 notes=_notes(rec, "pass needs two or more sources agreeing and none disagreeing; "
                                   "warn means fewer than two sources could be read"))


def leftover_checks(st: State, f: str, fmt: str, platform: str) -> list[Check]:
    b, a, i = (st.get(f"snapshot.{f}.{x}") for x in ("before", "after", "installed"))
    out = []
    if not (b and a and b.get("path") and a.get("path") and os.path.exists(b["path"]) and os.path.exists(a["path"])):
        for cid in (f"matrix.uninstall.leftovers.{f}", f"matrix.uninstall.trust-store.{f}"):
            out.append(Check(id=cid, title=f"Leftovers after uninstall ({fmt})", status="error",
                             notes="before/after snapshots missing"))
        return out
    before, after = snapshot.load(b["path"]), snapshot.load(a["path"])
    left = snapshot.diff(before, after)
    plain, sens = snapshot.split_sensitive(left)
    added_during = {}
    if i and i.get("path") and os.path.exists(i["path"]):
        added_during = snapshot.counts(snapshot.diff(before, snapshot.load(i["path"])))
    plain_list = {k: [_public_item(x) for x in v[:MAX_LIST]] for k, v in plain.items()}
    out.append(Check(
        id=f"matrix.uninstall.leftovers.{f}", title=f"Nothing of Boltex is left after uninstall ({fmt})",
        status="pass" if not plain else "warn",
        expected="no files, units, launch agents, services, tasks, registry entries or URL handlers that "
                 "were not there before the first install",
        actual={"leftovers": plain_list, "counts": snapshot.counts(plain),
                "added_while_installed": {k: v for k, v in added_during.items()
                                          if k not in snapshot.SENSITIVE_CATEGORIES}},
        metrics={"count": sum(len(v) for v in plain.values())},
        notes=f"Route: {(st.get(f'uninstall.{f}') or {}).get('route')}. Leftovers are ordinary findings "
              "(user data kept on purpose is listed too).",
    ))
    trust_added = {k: v for k, v in added_during.items() if k in snapshot.SENSITIVE_CATEGORIES}
    stores = sorted(set(before) & set(snapshot.SENSITIVE_CATEGORIES))
    if sens:
        out.append(Check(
            id=f"matrix.uninstall.trust-store.{f}", title=f"Trust store is clean after uninstall ({fmt})",
            status="fail", sensitive=True,
            expected="no root certificates or keychain items left that were not there before",
            actual={"left": sens, "added_while_installed": trust_added}, metrics={"count": sum(map(len, sens.values()))},
            notes="A trusted root CA or credential item outlived the uninstall."))
    else:
        out.append(Check(
            id=f"matrix.uninstall.trust-store.{f}", title=f"Trust store is clean after uninstall ({fmt})",
            status="pass", sensitive=True,
            expected="no root certificates or keychain items left that were not there before",
            actual={"stores_checked": stores, "added_while_installed_counts": trust_added},
            metrics={"count": 0},
            notes="Root stores are compared in full (every certificate), not by name."
                  + ("" if trust_added else " The app added no root certificate or keychain item during this "
                     "run, so this shows only that none was left, not that removal works.")))
    return out


def _public_item(x: dict) -> dict:
    return {k: v for k, v in x.items() if k in ("key", "type", "files", "bytes", "scheme", "capped")}


def build(st: State, platform: str) -> list[Check]:
    checks: list[Check] = []
    fmts = [(k.split(".", 1)[1], v) for k, v in st.data.items() if k.startswith("format.")]
    for f, meta in fmts:
        fmt = meta["format"]
        checks.append(install_check(f"matrix.install.{f}", f"Fresh install of {meta.get('previous')} ({fmt})",
                                    st, f, "previous", platform))
        checks.append(install_check(f"matrix.upgrade.install.{f}",
                                    f"In-place upgrade {meta.get('previous')} -> {meta['version']} ({fmt})",
                                    st, f, "current", platform))
        checks.append(launch_check(f"matrix.cold-start.first-run.{f}", f"First launch after install ({fmt})",
                                   st, f, "previous", platform))
        checks.append(launch_check(f"matrix.cold-start.{f}", f"Launch of {meta['version']} after upgrade ({fmt})",
                                   st, f, "current", platform))
        checks.append(version_check(f"matrix.version.previous.{f}", f"Installed N-1 reports {meta.get('previous')} ({fmt})",
                                    st, f, "previous"))
        checks.append(version_check(f"matrix.version.{f}", f"Upgraded app reports {meta['version']} ({fmt})",
                                    st, f, "current"))
        rec = st.get(f"upgrade.{f}.data")
        checks.append(Check(
            id=f"matrix.upgrade.data-survives.{f}", title=f"N-1 data folder survives the upgrade ({fmt})",
            status=rec["status"] if rec and "status" in rec else _status_of(rec, "skip"),
            expected="data folder still there, >= 90% of non-volatile files kept, no top-level entries lost",
            actual=_strip(rec, ("trace", "ok", "status")),
            notes=_notes(rec, "File inventory of the data folder after N-1's first start vs after N's start. "
                              "Content seeding is manual (matrix.upgrade.user-content).")))
        un = st.get(f"uninstall.{f}")
        checks.append(Check(
            id=f"matrix.uninstall.{f}", title=f"Official uninstall route runs cleanly ({fmt})", status=_status_of(un),
            # self_report goes only into its own check below. Trust-store and self-report checks are always
            # private, pass or fail, so which of them appear publicly says nothing about the result.
            actual=_strip(un, ("trace", "self_report")), notes=_notes(un, (un or {}).get("route"))))
        sr = (un or {}).get("self_report")
        if isinstance(sr, dict):
            bad = sr.get("says_root_ca_still_installed") or sr.get("keychain_lines_with_failure")
            checks.append(Check(
                id=f"matrix.uninstall.self-report.{f}", title=f"App's own uninstaller reports nothing left ({fmt})",
                status="fail" if bad else "pass", sensitive=True, actual=sr,
                notes="Flags read from the output of `bolt uninstall --yes`; the output itself is not kept."))
        checks.extend(leftover_checks(st, f, fmt, platform))
        pr = st.get(f"processes.{f}.after-uninstall")
        checks.append(Check(id=f"matrix.uninstall.processes.{f}", title=f"No app process survives uninstall ({fmt})",
                            status=_status_of(pr), actual=pr))

    run = st.get("run") or {}
    checks.append(Check(
        id="matrix.runner.image", title="Runner label and image this run used", status="pass" if run else "error",
        actual={k: run.get(k) for k in ("runner_label", "image_os", "image_version", "formats", "idle_seconds",
                                    "secret_service")},
        notes="Recorded so numbers can be compared across runner image updates."))
    checks.append(Check(
        id="matrix.upgrade.user-content", title="User content created in N-1 is readable in N", status="manual",
        notes="No release note or published script documents a CLI command or local API call that creates "
              "user content, and the gate does not send writes to undocumented endpoints. Runbook: "
              "matrix/README.md, 'Manual: user content across an upgrade'."))

    idle = st.get("idle")
    m = idle or {}
    common = dict(actual={"per_process": m.get("per_process"), "process_names": m.get("process_names"),
                          "samples": m.get("samples"), "cpu_count": m.get("cpu_count"),
                          "settle_s": m.get("settle_s")},
                  notes=_notes(idle, f"{m.get('seconds')} s at {m.get('interval_s')} s intervals, summed over "
                                     "the app's process tree. RSS double-counts shared pages. CPU 100 = one core."))
    checks.append(Check(id="matrix.idle.ram", title="Idle memory of the whole process tree", status=_status_of(idle, "skip"),
                        metrics={"idle_rss_mb_mean": m.get("idle_rss_mb_mean"),
                                 "idle_rss_mb_p95": m.get("idle_rss_mb_p95"),
                                 "idle_rss_mb_max": m.get("idle_rss_mb_max")}, **common))
    checks.append(Check(id="matrix.idle.cpu", title="Idle CPU of the whole process tree", status=_status_of(idle, "skip"),
                        metrics={"idle_cpu_pct_mean": m.get("idle_cpu_pct_mean"),
                                 "idle_cpu_pct_p95": m.get("idle_cpu_pct_p95")}, **common))
    d = st.get("disk")
    checks.append(Check(id="matrix.disk", title="Disk footprint after first start (install + data)",
                        status=_status_of(d, "skip"),
                        metrics={"disk_mb": (d or {}).get("disk_mb"), "install_mb": (d or {}).get("install_mb"),
                                 "data_mb": (d or {}).get("data_mb")},
                        actual=_strip(d, ("trace", "ok")), notes=_notes(d)))

    cli = st.get("cli.standalone")
    if cli is None or "gate_error" in cli or not cli.get("ok"):
        checks.append(Check(id="matrix.cli.download", title="Standalone bolt-cli downloads and verifies",
                            status=_status_of(cli), actual=_strip(cli), notes=_notes(cli)))
    else:
        for name, r in cli.items():
            if not isinstance(r, dict) or name == "download":
                continue
            cmd = {"version": "--version", "help": "--help"}.get(name, name)
            checks.append(Check(id=f"matrix.cli.{name}", title=f"bolt-cli {cmd}",
                                status="pass" if r.get("ok") else ("warn" if name not in ("version", "help") else "fail"),
                                asset=cli["download"]["asset"], actual=r,
                                metrics={"duration_ms": r.get("ms")}))
    checks.append(Check(id="matrix.cli.connect", title="bolt-cli connect --token pairs with an account",
                        status="manual", notes="Needs a pairing token from a signed-in account."))
    app = st.get("cli.app")
    if app and "gate_error" not in app:
        for name, r in app.items():
            if not isinstance(r, dict):
                continue
            checks.append(Check(id=f"matrix.cli.{name}", title=f"App binary: {name.replace('-', ' ')}",
                                status="skip" if r.get("skipped") else ("pass" if r.get("ok") else "warn"),
                                actual=r, notes=r.get("skipped")))

    if config.os_family(platform) == "linux":
        dm = st.get("daemon")
        att = (dm or {}).get("attempts", {})
        used = (dm or {}).get("used_flag") or (list(att)[0] if att else None)
        a = att.get(used, {}) if used else {}
        base = _status_of(dm, "skip")
        checks.append(Check(id="matrix.daemon.starts", title="Headless daemon starts and stays up with no display",
                            status=("pass" if a.get("alive_after_wait") else "fail") if a else base,
                            actual={"attempts": att}, notes=_notes(dm, f"flags tried: {list(att)}")))
        if a and not a.get("healthy"):
            hstatus = "warn" if a.get("alive_after_wait") else "fail"
        else:
            hstatus = base
        checks.append(Check(id="matrix.daemon.health", title="Headless daemon answers the local health endpoint",
                            status=hstatus, metrics={"cold_start_ms": a.get("health_ms")},
                            actual={k: a.get(k) for k in ("healthy", "waited_ms", "listening_ports",
                                                          "health_outside_documented_range", "process_names")},
                            notes=_notes(dm, f"flag: {used}. warn = the daemon stayed up but nothing answered "
                                             f"/health or /api/health on 13018-13027 within the wait.")))
        stops = a.get("stopped_on_sigterm") and a.get("tree_gone") and a.get("ports_free_after")
        checks.append(Check(id="matrix.daemon.stops", title="Headless daemon stops cleanly on SIGTERM",
                            status=("pass" if stops else "fail") if a else base,
                            actual={k: a.get(k) for k in ("stopped_on_sigterm", "exit_code", "tree_gone",
                                                          "ports_free_after", "stop_ms")},
                            metrics={"duration_ms": a.get("stop_ms")}))
    return checks


def write(st: State, version: str, platform: str, root=None) -> tuple[str, dict]:
    with Suite("matrix", version, platform, root=root) as s:
        for c in build(st, platform):
            s.add(c)
    public = s.document(include_sensitive=False)
    return str(s.path), {"summary": public["summary"], "sensitive": sum(1 for c in s.checks if c.sensitive)}
