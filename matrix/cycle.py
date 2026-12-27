"""One install -> launch -> upgrade -> measure -> uninstall cycle for one package format.

Every step stores a record in State and never raises, so a failure in one step turns
into a failing (or error) check instead of a lost run. Steps that depend on an earlier
one are skipped with a reason when it did not succeed.

Printed output is a one-line summary per step. Snapshot contents (which can name
certificates) and app output are never printed.
"""

from __future__ import annotations

import signal
import sys
import time
from pathlib import Path

from . import assets, clitool, config, disk, health, installers, inventory, proctree, snapshot, vercheck
from .state import State


def say(msg: str) -> None:
    print(f"[matrix] {msg}", flush=True)


def _ports_busy() -> str | None:
    return health.probe_once(health.candidate_urls()).url


def launch_and_wait(ad: installers.Adapter, label: str, timeout_s: float) -> dict:
    busy = _ports_busy()
    if busy:
        ad.stop()
        time.sleep(2)
        busy = _ports_busy()
    if busy:
        return {"ok": False, "error": "a health endpoint was already answering before launch", "busy_url": busy}
    popen, t0, wall = ad.launch(label)
    probe = health.wait_ready(timeout_s, t0=t0)
    procs = installers.app_processes(ad.loc.get("install_paths", ()), since=wall - 1)
    return {
        "ok": probe.ok,
        "cold_start_ms": probe.elapsed_ms if probe.ok else None,
        "waited_ms": probe.elapsed_ms,
        "timeout_s": timeout_s,
        "health_url": probe.url,
        "health_status": probe.status,
        "health_body_shape": health.body_shape(probe.body) if probe.ok else None,
        "health_version": health.body_version(probe.body) if probe.ok else None,
        "processes_alive": len(procs),
        "process_names": sorted({proctree._safe(p.name, "?") for p in procs}),
        "launcher_exit": popen.poll() if popen else None,
        "launched_at_epoch": wall,
        "env_mode": "APPIMAGE_EXTRACT_AND_RUN" if ad.ctx.get("extract_and_run") else None,
    }


def version_check(ad: installers.Adapter, expected: str, launch_rec: dict) -> dict:
    sources = dict(ad.version_sources())
    sources["health response"] = (launch_rec or {}).get("health_version")
    try:
        sources["app --version"] = vercheck.normalize(ad.exe_version_output())
    except Exception:
        sources["app --version"] = None
    out = vercheck.judge(expected, sources)
    out["app_version_exit_code"] = ad.ctx.get("exe_version_rc")
    out["ok"] = out["status"] == "pass"
    return out


def _no_display_env(ad) -> dict:
    env = dict(ad.launch_env())
    env.pop("DISPLAY", None)
    env.pop("WAYLAND_DISPLAY", None)
    return env


def _snap(st: State, platform: str, f: str, label: str, ad) -> None:
    s = snapshot.collect(platform, packages=ad.packages())
    st.put(f"snapshot.{f}.{label}", {"ok": True, "path": str(snapshot.save(s, f"{f}-{label}")),
                                      "counts": snapshot.counts(s)})


def run_format(st: State, platform: str, fmt: str, version: str, previous: str | None, primary: bool,
               sh: installers.Sh, uninstall_sh: str | None = None, adapter=None) -> None:
    f = config.fmt_id(fmt)
    ctx: dict = {}
    if uninstall_sh:
        ctx["uninstall_sh"] = uninstall_sh
    ad = adapter or installers.adapter_for(platform, fmt, sh, ctx)
    ctx = ad.ctx
    if uninstall_sh:
        ctx["uninstall_sh"] = uninstall_sh
    cur_doc = assets.load_release(version)
    prev_doc = assets.load_release(previous) if previous else None
    st.put(f"format.{f}", {"ok": True, "format": fmt, "primary": primary, "version": version, "previous": previous})

    def fetch(doc, which):
        a = assets.pick(doc, platform, fmt)
        r = assets.fetch(doc["version"], a)
        if fmt == "AppImage":  # install.sh copies the .sig next to the AppImage
            sig = next((x for x in doc["assets"] if x["name"] == a["name"] + ".sig"), None)
            if sig:
                ctx[f"sig_path_{which}"] = assets.fetch(doc["version"], sig)["path"]
        return r

    say(f"{fmt}: downloading {previous} and {version}")
    if prev_doc:
        dl_prev = st.step(f"download.{f}.previous", fetch, prev_doc, "previous")
    else:
        dl_prev = st.put(f"download.{f}.previous", {"ok": False, "skipped": "no previous release recorded"})
    dl_cur = st.step(f"download.{f}.current", fetch, cur_doc, "current")
    ctx["current_path"] = dl_cur.get("path")
    say(f"{fmt}: downloads verified: previous={dl_prev.get('ok')} current={dl_cur.get('ok')}")

    st.step(f"snapshot-step.{f}.before", _snap, st, platform, f, "before", ad)

    fresh = "previous" if dl_prev.get("ok") else "current"
    fresh_dl = dl_prev if fresh == "previous" else dl_cur
    if not fresh_dl.get("ok"):
        st.put(f"install.{f}.previous", {"ok": False, "skipped": "no verified download"})
        say(f"{fmt}: no verified download, nothing installed")
        return

    # 1. fresh install of N-1 (or of N when N-1 is not available)
    say(f"{fmt}: installing {fresh}")
    ins = st.step(f"install.{f}.{fresh}", ad.install, fresh_dl["path"], fresh)
    loc = st.step(f"locate.{f}.{fresh}", ad.locate)
    say(f"{fmt}: install rc={ins.get('rc')} ok={ins.get('ok')} exe_found={bool(loc.get('exe'))}")
    if ins.get("ok") and loc.get("exe"):
        first = st.step(f"launch.{f}.{fresh}", launch_and_wait, ad, f"{fresh}-first",
                        config.HEALTH_TIMEOUT_FIRST_RUN_S)
        say(f"{fmt}: first launch healthy={first.get('ok')} after {first.get('waited_ms')} ms")
        st.step(f"version.{f}.{fresh}", version_check, ad, previous if fresh == "previous" else version, first)
        if first.get("ok"):
            time.sleep(5)
        inv_before = inventory.inventory([config.primary_data_dir(platform)])
        st.step(f"stop.{f}.{fresh}", ad.stop)

        # 2. upgrade in place to N with the same package type
        if fresh == "previous":
            if dl_cur.get("ok"):
                say(f"{fmt}: upgrading in place to {version}")
                up = st.step(f"install.{f}.current", ad.install, dl_cur["path"], "current")
                st.step(f"locate.{f}.current", ad.locate)
                say(f"{fmt}: upgrade rc={up.get('rc')} ok={up.get('ok')}")
            else:
                st.put(f"install.{f}.current", {"ok": False, "skipped": "no verified download of N"})
        if st.ok(f"install.{f}.current") and ad.loc.get("exe"):
            lr = st.step(f"launch.{f}.current", launch_and_wait, ad, "current", config.HEALTH_TIMEOUT_S)
            say(f"{fmt}: launch of {version} healthy={lr.get('ok')} after {lr.get('waited_ms')} ms")
            st.step(f"version.{f}.current", version_check, ad, version, lr)
            if fresh == "previous":
                if lr.get("ok"):
                    time.sleep(5)
                inv_after = inventory.inventory([config.primary_data_dir(platform)])
                st.step(f"upgrade.{f}.data", _compare, inv_before, inv_after)
            if primary and lr.get("ok"):
                _measure(st, platform, ad, lr)
                st.step("cli.app", clitool.check_app_subcommands, ad.loc["exe"], _no_display_env(ad))
            st.step(f"snapshot-step.{f}.installed", _snap, st, platform, f, "installed", ad)
            st.step(f"stop.{f}.current", ad.stop)
            if primary and config.os_family(platform) == "linux":
                say("daemon: trying --headless without a display")
                d = st.step("daemon", run_daemon, ad)
                say(f"daemon: healthy={d.get('ok')} flag={d.get('used_flag')}")

    # 3. uninstall by the official route, then look for leftovers
    say(f"{fmt}: uninstalling")
    un = st.step(f"uninstall.{f}", ad.uninstall)
    say(f"{fmt}: uninstall ok={un.get('ok')}")
    time.sleep(3)
    left = installers.app_processes(ad.loc.get("install_paths", ()))
    st.put(f"processes.{f}.after-uninstall", {"ok": not left,
                                              "names": sorted({proctree._safe(p.name, "?") for p in left})})
    st.step(f"snapshot-step.{f}.after", _snap, st, platform, f, "after", ad)
    if left:
        installers.stop_processes(ad.loc.get("install_paths", ()))
    st.step(f"cleanup.{f}", ad.cleanup)

    def reset():
        b, a = st.get(f"snapshot.{f}.before"), st.get(f"snapshot.{f}.after")
        gone = snapshot.reset_home_leftovers(snapshot.diff(snapshot.load(b["path"]), snapshot.load(a["path"])),
                                             config.home())
        return {"ok": True, "removed_count": len(gone)}

    # So the next format's first run is a real first run (results already recorded above).
    st.step(f"reset.{f}", reset)
    say(f"{fmt}: done")


def _compare(before, after):
    out = inventory.compare(before, after)
    out["ok"] = out["status"] == "pass"
    return out


def _measure(st: State, platform: str, ad: installers.Adapter, lr: dict) -> None:
    since = lr["launched_at_epoch"] - 1
    paths = ad.loc.get("install_paths", ())
    say(f"idle: settling {config.IDLE_SETTLE_S} s, then sampling every {config.IDLE_INTERVAL_S} s "
        f"for {config.IDLE_SECONDS} s")
    time.sleep(config.IDLE_SETTLE_S)

    def finder():
        return installers.app_processes(paths, since=since)

    def idle():
        r = proctree.sample(finder, config.IDLE_SECONDS, config.IDLE_INTERVAL_S)
        r["ok"] = r["samples_with_processes"] > 0
        r["settle_s"] = config.IDLE_SETTLE_S
        return r

    r = st.step("idle", idle)
    say(f"idle: rss mean {r.get('idle_rss_mb_mean')} MB, p95 {r.get('idle_rss_mb_p95')} MB, "
        f"cpu mean {r.get('idle_cpu_pct_mean')} %, processes {r.get('process_names')}")

    def footprint():
        d = disk.footprint([Path(p) for p in paths], ad.loc.get("file_list"), config.data_dirs(platform))
        d["ok"] = d["install_mb"] > 0
        return d

    d = st.step("disk", footprint)
    say(f"disk: install {d.get('install_mb')} MB + data {d.get('data_mb')} MB")


def _listen_ports(procs) -> list[int]:
    ports = set()
    for p in procs:
        conns = proctree._safe(lambda: p.net_connections(kind="inet"), None)
        if conns is None:
            conns = proctree._safe(lambda: p.connections(kind="inet"), []) or []
        for c in conns:
            if getattr(c, "status", "") == "LISTEN" and c.laddr:
                ports.add(c.laddr.port)
    return sorted(ports)


def run_daemon(ad: installers.Adapter) -> dict:
    """1.0.9 notes: same-binary `--headless` / `--daemon` mode. Started with no display.

    Health is first probed on the documented range; if nothing answers there, the ports the
    daemon's own processes listen on are looked up and GET /health, /api/health is tried on
    those too (read-only, loopback only)."""
    env = _no_display_env(ad)
    res: dict = {"ok": False, "attempts": {}}
    for flag in ("--headless", "--daemon"):
        if _ports_busy():
            ad.stop()
            time.sleep(2)
        wall = time.time()
        t0 = time.monotonic()
        p = ad.sh.spawn([ad.loc["exe"], flag], f"daemon{flag}.log", env=env)
        probe = health.wait_ready(config.DAEMON_TIMEOUT_S, t0=t0)
        procs = installers.app_processes(ad.loc.get("install_paths", ()), since=wall - 1)
        ports = _listen_ports(procs)
        other = None
        if not probe.ok and ports:
            urls = [f"{sc}://127.0.0.1:{pt}{pa}" for pt in ports for pa in config.HEALTH_PATHS for sc in config.SCHEMES]
            q = health.probe_once(urls)
            other = q.url
        rec = {"healthy": probe.ok, "health_ms": probe.elapsed_ms if probe.ok else None,
               "waited_ms": probe.elapsed_ms, "alive_after_wait": p.poll() is None,
               "process_names": sorted({proctree._safe(x.name, "?") for x in procs}),
               "listening_ports": ports, "health_outside_documented_range": other}
        t1 = time.monotonic()
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(timeout=30)
            except Exception:
                pass
        exited = p.poll() is not None
        gone = installers.wait_gone(ad.loc.get("install_paths", ()), timeout_s=30)
        rec.update(stopped_on_sigterm=exited, exit_code=p.poll(), tree_gone=gone,
                   stop_ms=int((time.monotonic() - t1) * 1000), ports_free_after=_ports_busy() is None)
        if not gone:
            installers.stop_processes(ad.loc.get("install_paths", ()))
        if not exited:
            p.kill()
        res["attempts"][flag] = rec
        if probe.ok:
            res.update(ok=True, used_flag=flag)
            break
    return res


def run_cli(st: State, platform: str, version: str) -> None:
    doc = assets.load_release(version)

    def go():
        fmt = "exe" if platform.startswith("windows") else "bin"
        a = assets.pick(doc, platform, fmt, kind="cli")
        dl = assets.fetch(version, a)
        if not dl["ok"]:
            return {"ok": False, "download": dl}
        res = clitool.check_standalone(dl["path"], version)
        res["download"] = {k: dl[k] for k in ("asset", "sha256_source", "ok")}
        res["ok"] = True
        return res

    r = st.step("cli.standalone", go)
    say(f"cli: --version ok={r.get('version', {}).get('ok')} --help ok={r.get('help', {}).get('ok')} "
        f"subcommands={r.get('help', {}).get('subcommands')}")
