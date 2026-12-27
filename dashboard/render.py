"""HTML for the index page and the per-release pages. Plain strings, everything escaped."""

from __future__ import annotations

import json
from datetime import datetime
from html import escape

from . import charts, model
from .model import BROWSERS, PLATFORMS, ReleaseView

GLYPH = {
    "pass": "\u2713",  # check mark
    "fail": "\u2717",  # ballot x
    "warn": "!",
    "manual": "\u25d0",  # half circle
    "skip": "\u2013",  # en dash
    "error": "\u26a0\ufe0e",  # warning sign, text presentation
    "withheld": "\u25a0",  # black square
}
WORD = {
    "pass": "pass",
    "fail": "fail",
    "warn": "warn",
    "manual": "manual",
    "skip": "skipped",
    "error": "gate error",
    "withheld": "withheld",
}
STATUS_HELP = {
    "pass": "ran and met the expectation",
    "fail": "ran and did not meet it",
    "warn": "ran; worth a human look",
    "manual": "needs a person (pairing, admin password, sign-in)",
    "skip": "not applicable to this release or platform",
    "error": "the gate itself broke; says nothing about the release",
    "withheld": "security-relevant; withheld pending coordinated disclosure",
}

OS_ICON = {
    "linux-x86_64": '<svg class="os-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.5c-1.6 0-2.6 1.3-2.6 3 0 .9.2 1.5-.4 2.4C4.2 8.1 3 9.6 3 11.6c0 .6.1 1.1.3 1.6-.5.3-.9.6-.9 1 0 .6 1.2.8 2.4.8.6 0 1.1-.2 1.5-.4.5.2 1.1.3 1.7.3s1.2-.1 1.7-.3c.4.2.9.4 1.5.4 1.2 0 2.4-.2 2.4-.8 0-.4-.4-.7-.9-1 .2-.5.3-1 .3-1.6 0-2-1.2-3.5-2-4.7-.6-.9-.4-1.5-.4-2.4 0-1.7-1-3-2.6-3z"/></svg>',
    "darwin-aarch64": '<svg class="os-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M11.2 8.4c0-1.6 1.3-2.3 1.3-2.4-.7-1-1.8-1.2-2.2-1.2-.9-.1-1.8.6-2.3.6-.5 0-1.2-.5-2-.5-1 0-2 .6-2.5 1.6-1.1 1.9-.3 4.7.8 6.2.5.7 1.1 1.6 1.9 1.5.8 0 1.1-.5 2-.5s1.2.5 2 .5c.8 0 1.3-.8 1.8-1.5.6-.8.8-1.6.8-1.7 0 0-1.6-.6-1.6-2.6zM9.7 3.7c.4-.5.7-1.2.6-1.9-.6 0-1.3.4-1.8.9-.4.4-.7 1.1-.6 1.8.7.1 1.3-.3 1.8-.8z"/></svg>',
    "windows-x86_64": '<svg class="os-icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M2 3.2l5-.7v5H2zM8 2.4l6-.9v6H8zM2 8.5h5v5l-5-.7zM8 8.5h6v6l-6-.9z"/></svg>',
}
OS_NAME = {p: name for p, name, _ in PLATFORMS} | {"any": "Platform-independent"}


def esc(s) -> str:
    return escape(str(s), quote=True)


def chip(status: str | None, title: str | None = None, small: bool = False, label: str | None = None) -> str:
    if status is None:
        return notrun()
    t = f' title="{esc(title)}"' if title else ""
    cls = "chip sm" if small else "chip"
    return (
        f'<span class="{cls} st-{status}"{t}><span class="g" aria-hidden="true">{GLYPH[status]}</span>'
        f"{esc(label or WORD[status])}</span>"
    )


def notrun(text: str = "not run") -> str:
    return f'<span class="notrun">{esc(text)}</span>'


def gb(n: int) -> str:
    return f"{n / 1e9:.2f} GB"


def date_of(ts: str | None) -> str:
    if not ts:
        return notrun("unknown")
    return f'<time datetime="{esc(ts)}">{esc(ts[:10])}</time>'


def pct(v: float | None, dp: int = 1) -> str:
    return "n/a" if v is None else f"{v * 100:.{dp}f}%"


def link(href: str, text: str, cls: str = "") -> str:
    c = f' class="{cls}"' if cls else ""
    return f'<a href="{esc(href)}"{c}>{esc(text)}</a>'


def json_script(data, el_id: str) -> str:
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True, default=str)
    raw = raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    return f'<script type="application/json" id="{el_id}">{raw}</script>'


class Site:
    def __init__(self, views: list[ReleaseView], *, repo_url: str, gate_commit: str | None, generated_at: datetime, fixtures: bool):
        self.views = views  # newest first
        self.repo_url = repo_url if repo_url.endswith("/") else repo_url + "/"
        self.gate_commit = gate_commit
        self.generated_at = generated_at
        self.fixtures = fixtures

    # ------------------------------------------------------------ shared chrome

    def repo(self, path: str) -> str:
        return self.repo_url + path.lstrip("/")

    def page(self, title: str, body: str, root: str, data: dict, page_cls: str) -> str:
        banner = ""
        if self.fixtures:
            banner = (
                '<div class="fixture-banner" role="note"><strong>Fixture preview.</strong> '
                "Every result on this page is made-up test data from tests/dashboard/fixtures. "
                "None of it comes from a real run. Release metadata is real.</div>"
            )
        commit = self.gate_commit[:12] if self.gate_commit else "unknown"
        gen = self.generated_at.strftime("%Y-%m-%d %H:%M UTC")
        footer = (
            '<footer class="site-footer"><p>Independent project, not affiliated with Sparcle. Built with Claude Code.</p>'
            f'<p class="meta">Gate commit <code>{esc(commit)}</code> &middot; generated {esc(gen)} &middot; '
            f"{link(self.repo('docs/METHOD.md'), 'Method')} &middot; {link(self.repo(''), 'Source')}</p></footer>"
        )
        robots = '<meta name="robots" content="noindex">' if self.fixtures else ""
        return (
            "<!DOCTYPE html>\n"
            '<html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            '<meta name="color-scheme" content="light dark">'
            f"<title>{esc(title)}</title>{robots}"
            f'<link rel="stylesheet" href="{root}style.css">'
            f'<script src="{root}app.js" defer></script></head>'
            f'<body class="{page_cls}">{banner}<div class="wrap">{body}{footer}</div>'
            f"{json_script(data, 'gate-data')}</body></html>\n"
        )

    def method_line(self) -> str:
        return (
            '<p class="method">Black-box checks of Boltex 1.0.x releases: published signatures, hashes, SBOMs '
            "and extension manifests are verified for every release; new releases are also installed, upgraded, "
            "measured and uninstalled on fresh GitHub-hosted Linux, macOS and Windows runners. Only numbers from "
            "recorded runs appear here. "
            f"{link(self.repo('docs/METHOD.md'), 'Read the method')}</p>"
        )

    # ------------------------------------------------------------ index

    def index(self) -> str:
        oldest_first = list(reversed(self.views))
        labels = [v.version for v in oldest_first]
        latest = self.views[0] if self.views else None
        n_files = sum(len(v.files) for v in self.views)
        n_checks = sum(model.overall(v)["total"] for v in self.views)
        n_withheld = sum(v.withheld() for v in self.views)
        ran = sum(1 for v in self.views if v.files)

        stats = [
            ("Releases recorded", f"{len(self.views)}", f"1.0.0 to {latest.version}" if latest else ""),
            ("Latest", latest.version if latest else "none", (latest.release.get("published_at") or "")[:10] if latest else ""),
            ("Releases with results", f"{ran}", f"of {len(self.views)}"),
            ("Checks recorded", f"{n_checks:,}", f"in {n_files} result files"),
        ]
        stat_html = "".join(
            f'<div class="stat"><dt>{esc(a)}</dt><dd><span class="stat-v">{esc(b)}</span>'
            f'<span class="stat-sub">{esc(c)}</span></dd></div>'
            for a, b, c in stats
        )

        head = (
            '<header class="masthead"><p class="eyebrow">Independent release QA</p>'
            "<h1>Boltex release gate</h1>"
            f"{self.method_line()}<dl class=\"stats\">{stat_html}</dl></header>"
        )
        table = self.release_table()
        legend = self.status_legend()
        trends = self.trends(oldest_first, labels)
        body = (
            head
            + '<section aria-labelledby="h-releases"><div class="section-head"><h2 id="h-releases">Releases</h2>'
            '<p class="section-note">Newest first. Per-OS values come from one run each on GitHub-hosted runners. '
            '"not run" means no result exists yet; nothing is estimated.</p></div>'
            f"{table}{legend}</section>"
            + '<section aria-labelledby="h-trends"><div class="section-head"><h2 id="h-trends">Trends across 1.0.x</h2>'
            '<p class="section-note">Gaps are releases without a result. Hover a chart for values, '
            "or open its data table.</p></div>"
            f'<div class="chart-grid">{trends}</div></section>'
        )
        data = {
            "fixture": self.fixtures,
            "gate_commit": self.gate_commit,
            "generated_at": self.generated_at.isoformat(),
            "releases": [self.release_data(v) for v in self.views],
        }
        return self.page("Boltex release gate", body, "", data, "index")

    def status_legend(self) -> str:
        items = "".join(
            f"<li>{chip(s, small=True)}<span>{esc(STATUS_HELP[s])}</span></li>"
            for s in ("pass", "fail", "warn", "manual", "skip", "error", "withheld")
        )
        return f'<ul class="status-legend" aria-label="Status key">{items}<li>{notrun()}<span>no result recorded</span></li></ul>'

    def release_table(self) -> str:
        head = (
            "<thead><tr>"
            '<th scope="col" class="c-ver">Release</th>'
            '<th scope="col">Published</th>'
            '<th scope="col">Assets</th>'
            '<th scope="col">Integrity</th>'
            '<th scope="col" class="c-os">OS</th>'
            '<th scope="col">Install</th>'
            '<th scope="col">Upgrade<span class="th-sub">data survives</span></th>'
            '<th scope="col" class="num">Cold start<span class="th-sub">ms</span></th>'
            '<th scope="col" class="num">Idle RAM<span class="th-sub">MB, mean</span></th>'
            '<th scope="col" class="num">Idle CPU<span class="th-sub">%, mean</span></th>'
            '<th scope="col">Masking<span class="th-sub">weakest recall, FPR</span></th>'
            '<th scope="col">Extension</th>'
            '<th scope="col">Claims</th>'
            "</tr></thead>"
        )
        bodies = "".join(self.release_rows(v) for v in self.views)
        return f'<div class="table-wrap"><table class="releases">{head}{bodies}</table></div>'

    def release_rows(self, rv: ReleaseView) -> str:
        r = rv.release
        rs = 'rowspan="3" ' if model.has_matrix(rv) else ""
        ver = (
            f'<th scope="rowgroup" {rs}class="c-ver">'
            f'{link(f"release/{rv.version}.html", rv.version, "ver")}'
            + ('<span class="latest-tag">latest</span>' if rv is self.views[0] else "")
            + "</th>"
        )
        lead = (
            ver
            + f'<td {rs}class="nw">{date_of(r.get("published_at"))}</td>'
            + f'<td {rs}class="assets"><span>{r.get("asset_count", len(r["assets"]))} files</span>'
            f'<span class="sub">{gb(r.get("total_bytes", 0))}</span></td>'
            + f"<td {rs}>{self.integrity_cell(rv)}</td>"
        )
        tail = f"<td {rs}>{self.masking_cell(rv)}</td><td {rs}>{self.extension_cell(rv)}</td><td {rs}>{self.claims_cell(rv)}</td>"
        if not model.has_matrix(rv):
            mid = '<td colspan="6" class="span-notrun">' + notrun("not run on any OS") + "</td>"
            return f'<tbody class="rel"><tr>{lead}{mid}{tail}</tr></tbody>'
        install = model.per_os_status(rv, "matrix.install")
        upgrade = model.per_os_status(rv, "matrix.upgrade")
        cold = model.per_os_metric(rv, "matrix.cold-start", "cold_start_ms")
        ram = model.per_os_metric(rv, "matrix.idle.ram", "idle_rss_mb_mean")
        cpu = model.per_os_metric(rv, "matrix.idle.cpu", "idle_cpu_pct_mean")
        rows = []
        for i, (p, name, _) in enumerate(PLATFORMS):
            ran = rv.platform_file("matrix", p) is not None
            cells = f'<td class="c-os">{OS_ICON[p]}<span>{esc(name)}</span></td>'
            if not ran:
                cells += '<td colspan="5" class="os-notrun">' + notrun() + "</td>"
            else:
                cells += f"<td>{self.os_status_cell(install[p], name, 'install')}</td>"
                cells += f"<td>{self.os_status_cell(upgrade[p], name, 'upgrade')}</td>"
                cells += f'<td class="num">{self.metric_cell(cold[p], "int")}</td>'
                cells += f'<td class="num">{self.metric_cell(ram[p], "int")}</td>'
                cells += f'<td class="num">{self.metric_cell(cpu[p], "1dp")}</td>'
            rows.append(f"<tr>{lead + cells + tail if i == 0 else cells}</tr>")
        return f'<tbody class="rel">{"".join(rows)}</tbody>'

    def os_status_cell(self, s: dict | None, os_name: str, what: str) -> str:
        if s is None:
            return notrun()
        detail = ", ".join(f"{cid.rsplit('.', 1)[-1]} {WORD[st]}" for cid, st in s["items"])
        out = chip(s["worst"], title=f"{os_name} {what}: {detail}", small=True)
        n_ok = sum(1 for _, st in s["items"] if st == "pass")
        if len(s["items"]) > 1 and n_ok < len(s["items"]):
            out += f' <span class="frac" title="{n_ok} of {len(s["items"])} passed: {esc(detail)}">{n_ok}/{len(s["items"])} ok</span>'
        return f'<span class="nw">{out}</span>'


    def metric_cell(self, m: dict | None, style: str) -> str:
        if m is None:
            return notrun()
        if m["value"] is None:
            return chip(m["status"], small=True)
        v = esc(charts.fmt(m["value"], style))
        if m["status"] in ("fail", "warn", "error"):
            return f'<span class="flag st-{m["status"]}" title="{esc(WORD[m["status"]])}">{v}<span class="g">{GLYPH[m["status"]]}</span><span class="vh"> ({esc(WORD[m["status"]])})</span></span>'
        return v

    def integrity_cell(self, rv: ReleaseView) -> str:
        s = model.suite_summary(rv, "integrity")
        if s is None:
            return notrun()
        c = s["counts"]
        bits = [f"{c['pass']} pass"] + [f"{c[k]} {WORD[k]}" for k in ("fail", "warn", "error", "manual", "skip") if c[k]]
        if s["withheld"]:
            bits.append(f"{s['withheld']} withheld")
        head = chip(s["worst"], small=True) if s["worst"] else chip("withheld", small=True) if s["withheld"] else notrun("no checks")
        return f'<div class="stack">{head}<span class="sub">{esc(", ".join(bits))}</span></div>'

    def masking_cell(self, rv: ReleaseView) -> str:
        m = model.masking_summary(rv)
        if m is None:
            return notrun()
        if m["manual"]:
            return chip("manual", small=True, title="Masking needs a person for this release; see the masking runbook")
        lines = []
        if m["setups"]:
            lines.append(f'<span class="sub">{esc(", ".join(m["setups"]))}</span>')
        if m["detect_rate"] is not None and m["recall_min"] == 0 and any("unpaired" in x for x in m["setups"]):
            # Default warn mode warns but never masks, so recall 0 is by design here; show what it did.
            lines.append(f'<span title="Share of public secret items that drew a warning; warn mode masks nothing">'
                         f"warned on {pct(m['detect_rate'])}</span>")
        elif m["recall_min"] is not None:
            lines.append(
                f'<span title="Weakest of {m["recall_types"]} secret types: {esc(m["recall_min_type"])}">'
                f"recall {pct(m['recall_min'])}</span>"
            )
        else:
            lines.append(notrun("recall not run"))
        if m["fpr"] is not None:
            lines.append(f"<span>FPR {pct(m['fpr'], 2)}</span>")
        elif m["fpr_status"]:
            lines.append(f"<span>FPR {chip(m['fpr_status'], small=True)}</span>")
        else:
            lines.append(notrun("FPR not run"))
        head = chip(m["worst"], small=True) if m["worst"] else ""
        if m["withheld"]:
            lines.append(f'<span class="sub">{m["withheld"]} withheld</span>')
        return f'<div class="stack">{head}{"".join(lines)}</div>'

    def extension_cell(self, rv: ReleaseView) -> str:
        e = model.extension_summary(rv)
        if e is None:
            return notrun()
        lines = []
        for b, name in BROWSERS:
            s = e["browsers"][b]
            if s is None:
                lines.append(f'<span class="kv"><span class="k">{name}</span>{notrun()}</span>')
            else:
                c = s["counts"]
                tip = f"{name}: " + ", ".join(f"{c[k]} {WORD[k]}" for k in c if c[k])
                lines.append(f'<span class="kv"><span class="k">{name}</span>{chip(s["worst"], title=tip, small=True)}</span>')
        if e["withheld"]:
            lines.append(f'<span class="sub">{e["withheld"]} withheld</span>')
        return f'<div class="stack">{"".join(lines)}</div>'

    def claims_cell(self, rv: ReleaseView) -> str:
        c = model.claims_summary(rv)
        if c is None:
            return notrun()
        lines = [
            f'<span class="kv"><span class="k">verified</span><span class="n">{c["verified"]}</span></span>',
            f'<span class="kv"><span class="k">failed</span><span class="n{" bad" if c["failed"] else ""}">{c["failed"]}</span></span>',
            f'<span class="kv"><span class="k">untestable</span><span class="n">{c["untestable"]}</span></span>',
        ]
        for k in ("unclear", "gate error", "withheld"):
            if c[k]:
                lines.append(f'<span class="kv"><span class="k">{k}</span><span class="n">{c[k]}</span></span>')
        return f'<div class="stack claims">{"".join(lines)}</div>'

    def trends(self, oldest_first: list[ReleaseView], labels: list[str]) -> str:
        out = []
        for key, title, unit, cid, metric, style in model.OS_TRENDS:
            tr = model.os_trend(oldest_first, cid, metric)
            series = [(name, f"s{i + 1}", tr[p]) for i, (p, name, _) in enumerate(PLATFORMS)]
            out.append(charts.line_chart(f"ch-{key}", title, unit, labels, series, style))
        sbom = [model.sbom_components(v) for v in oldest_first]
        out.append(charts.column_chart("ch-sbom", "SBOM components", "count", labels, sbom, "int",
                                       note="Components listed in the release's CycloneDX SBOM (integrity.sbom.diff)."))
        out.append(charts.column_chart("ch-assets", "Release assets", "files", labels,
                                       [float(v.release.get("asset_count", len(v.release["assets"]))) for v in oldest_first], "int",
                                       note="From the recorded GitHub release metadata (releases/<v>/release.json)."))
        out.append(charts.column_chart("ch-size", "Total release size", "GB", labels,
                                       [v.release.get("total_bytes", 0) / 1e9 for v in oldest_first], "2dp",
                                       note="Sum of every asset's size as GitHub reports it. 1 GB = 10\u2079 bytes."))
        return "".join(out)

    def release_data(self, rv: ReleaseView) -> dict:
        r = rv.release
        return {
            "version": rv.version,
            "published_at": r.get("published_at"),
            "asset_count": r.get("asset_count"),
            "total_bytes": r.get("total_bytes"),
            "suites": {s: model.suite_summary(rv, s) for s in rv.suites},
            "masking": model.masking_summary(rv),
            "claims": model.claims_summary(rv),
            "metrics": {
                key: {p: model.per_os_metric(rv, cid, metric)[p] for p in model.PLATFORM_IDS}
                for key, _, _, cid, metric, _ in model.OS_TRENDS
            },
            "sbom_components": model.sbom_components(rv),
            "withheld": rv.withheld(),
        }

    # ------------------------------------------------------------ release page

    def release_page(self, rv: ReleaseView, newer: str | None, older: str | None) -> str:
        r = rv.release
        ext = ", ".join(f"{b} {v}" for b, v in sorted((r.get("extension_versions") or {}).items())) or "none listed"
        prev = r.get("previous")
        nav = '<nav class="crumbs"><a href="../index.html">All releases</a>'
        if older:
            nav += f' <span aria-hidden="true">&middot;</span> {link(f"{older}.html", "Older: " + older)}'
        if newer:
            nav += f' <span aria-hidden="true">&middot;</span> {link(f"{newer}.html", "Newer: " + newer)}'
        nav += "</nav>"
        meta = [
            ("Published", date_of(r.get("published_at"))),
            ("Previous", link(f"{prev}.html", prev) if prev else "none"),
            ("Assets", f"{r.get('asset_count', len(r['assets']))} files, {gb(r.get('total_bytes', 0))}"),
            ("Extensions", esc(ext)),
            ("Sources", link(r.get("html_url", ""), "GitHub release") + " &middot; "
             + link(self.repo(f"releases/{rv.version}/release.json"), "release.json") + " &middot; "
             + link(self.repo(f"releases/{rv.version}/NOTES.md"), "release notes")),
        ]
        meta_html = "".join(f"<div><dt>{esc(k)}</dt><dd>{v}</dd></div>" for k, v in meta)
        o = model.overall(rv)
        summary = "".join(
            f"<li>{chip(s, small=True)}<span class=\"n\">{o['counts'][s]}</span></li>"
            for s in ("pass", "fail", "warn", "manual", "skip", "error") if o["counts"][s]
        )
        if o["withheld"]:
            summary += f'<li>{chip("withheld", small=True)}<span class="n">{o["withheld"]}</span></li>'
        missing = [s for s in model.KNOWN_SUITES if s not in rv.suites]
        missing_html = ""
        if missing and rv.files:
            missing_html = f'<p class="missing">Not run for this release: {esc(", ".join(missing))}.</p>'
        if not rv.files:
            summary_html = '<p class="empty-state">No suite has run against this release yet. Release metadata above is real; there are no results to show.</p>'
        else:
            summary_html = (
                f'<ul class="summary-chips" aria-label="All checks by status">{summary}</ul>'
                '<label class="filter" hidden><input type="checkbox" id="only-attention"> '
                "Show only checks that need attention (fail, warn, error, manual)</label>"
            )
        head = (
            f'{nav}<header class="masthead small"><p class="eyebrow">Release report</p>'
            f"<h1>Boltex {esc(rv.version)}</h1>{self.method_line()}"
            f'<dl class="meta-grid">{meta_html}</dl>{summary_html}{missing_html}</header>'
        )
        toc = ""
        if rv.suites:
            toc = '<nav class="toc" aria-label="Suites"><ul>' + "".join(
                f'<li><a href="#suite-{esc(s)}">{esc(s)}</a></li>' for s in rv.suites
            ) + "</ul></nav>"
        sections = "".join(self.suite_section(rv, s) for s in rv.suites) + self.assets_section(rv)
        data = {
            "fixture": self.fixtures,
            "release": self.release_data(rv),
            "files": [
                {"suite": f.suite, "platform": f.platform, "path": f.path, "checks": f.entries,
                 "runner": f.runner, "gate_commit": f.doc.get("gate_commit"),
                 "started_at": f.doc.get("started_at"), "finished_at": f.doc.get("finished_at")}
                for f in rv.files
            ],
        }
        return self.page(f"Boltex {rv.version}: release gate report", head + toc + sections, "../", data, "release")

    def assets_section(self, rv: ReleaseView) -> str:
        r = rv.release
        rows = []
        for a in r["assets"]:
            listed = "listed" if a.get("sha256_published") else '<span class="muted">not listed</span>'
            sig = f"<code>{esc(a['signature_asset'])}</code>" if a.get("signature_asset") else '<span class="muted">none</span>'
            rows.append(
                f"<tr><td><code>{esc(a['name'])}</code></td><td>{esc(a['kind'])}</td><td>{esc(a['platform'])}</td>"
                f'<td class="num">{a["size"]:,}</td><td>{listed}</td><td>{sig}</td></tr>'
            )
        open_attr = "" if rv.files else " open"
        return (
            '<section class="suite" id="assets"><h2>Published assets</h2>'
            f'<details class="assets-list"{open_attr}><summary>{len(r["assets"])} assets, {gb(r.get("total_bytes", 0))}, '
            "as recorded from the GitHub release</summary>"
            '<div class="table-wrap"><table class="checks assets-table"><thead><tr><th scope="col">Asset</th>'
            '<th scope="col">Kind</th><th scope="col">Platform</th><th scope="col" class="num">Bytes</th>'
            '<th scope="col">In SHA256SUMS</th><th scope="col">Signature asset</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div></details></section>'
        )

    def suite_section(self, rv: ReleaseView, suite: str) -> str:
        parts = [f'<section class="suite" id="suite-{esc(suite)}"><h2>{esc(suite.capitalize())}</h2>']
        for f in rv.suite_files(suite):
            parts.append(self.file_block(f))
        parts.append("</section>")
        return "".join(parts)

    def file_block(self, f: model.ResultFile) -> str:
        r = f.runner
        plat = f.platform
        name = OS_NAME.get(plat, plat)
        icon = OS_ICON.get(plat, "")
        runner_bits = [" ".join(x for x in (r.get("os"), r.get("os_release"), r.get("arch")) if x)]
        runner_bits.append("GitHub Actions" if r.get("ci") else "local run")
        if r.get("runner_name"):
            runner_bits.append(str(r["runner_name"]))
        run = link(r["run_url"], "run log") if (r.get("run_url") or "").startswith("https://") else ""
        doc = f.doc
        when = (doc.get("finished_at") or "")[:16].replace("T", " ")
        commit = (doc.get("gate_commit") or "unknown")[:12]
        dur = f"{doc['duration_s']:,.0f} s" if isinstance(doc.get("duration_s"), (int, float)) else ""
        meta = " &middot; ".join(
            x for x in [
                esc(", ".join(b for b in runner_bits if b)),
                run,
                f"gate <code>{esc(commit)}</code>",
                esc(when + " UTC") if when else "",
                esc(dur),
                link(self.repo(f.path), f.path),
            ] if x
        )
        rows = "".join(self.check_row(c) for c in f.entries) or (
            '<tr><td colspan="5">' + notrun("this result file has no checks") + "</td></tr>"
        )
        return (
            f'<div class="file" id="{esc(f.suite)}-{esc(plat)}"><h3>{icon}<span>{esc(name)}</span>'
            f'{"" if name == plat else f" <code class=plat>{esc(plat)}</code>"}</h3>'
            f'<p class="file-meta">{meta}</p>'
            '<div class="table-wrap"><table class="checks"><colgroup><col class="w-st"><col class="w-check">'
            '<col class="w-ea"><col class="w-m"><col class="w-ev"></colgroup><thead><tr>'
            '<th scope="col" class="c-st">Status</th><th scope="col">Check</th>'
            '<th scope="col">Expected / actual</th><th scope="col">Metrics</th>'
            '<th scope="col">Evidence and notes</th></tr></thead>'
            f"<tbody>{rows}</tbody></table></div>"
            '<p class="all-clear" hidden>Every check in this file passed or was skipped.</p></div>'
        )

    def check_row(self, c: dict) -> str:
        if c.get("withheld"):
            return (
                f'<tr class="row-withheld"><td class="c-st">{chip("withheld", small=True)}</td>'
                f'<td colspan="4" class="withheld">{esc(model.WITHHELD_TEXT)}</td></tr>'
            )
        st = c["status"]
        check = f'<div class="ct">{esc(c["title"])}</div><code class="cid">{esc(c["id"])}</code>'
        if c.get("asset"):
            check += f'<div class="sub">asset <code>{esc(c["asset"])}</code></div>'
        if isinstance(c.get("duration_ms"), int):
            check += f'<div class="sub">{c["duration_ms"] / 1000:,.1f} s</div>'
        ea = []
        if c.get("expected") is not None:
            ea.append(f'<div class="ea"><span class="k">expected</span>{value_html(c["expected"])}</div>')
        if c.get("actual") is not None:
            ea.append(f'<div class="ea"><span class="k">actual</span>{value_html(c["actual"])}</div>')
        ea_html = "".join(ea) or '<span class="muted">not recorded</span>'
        metrics = c.get("metrics") or {}
        m_html = (
            '<dl class="metrics">' + "".join(f"<div><dt>{esc(k)}</dt><dd>{esc(num(v))}</dd></div>" for k, v in metrics.items()) + "</dl>"
            if metrics else '<span class="muted">none</span>'
        )
        ev = [self.evidence_html(e) for e in (c.get("evidence") or [])]
        en = ('<ul class="evidence">' + "".join(f"<li>{e}</li>" for e in ev) + "</ul>") if ev else ""
        if c.get("notes"):
            en += f'<p class="notes">{esc(c["notes"])}</p>'
        en = en or '<span class="muted">none</span>'
        return (
            f'<tr class="row-{esc(st)}"><td class="c-st">{chip(st, small=True)}</td><td>{check}</td>'
            f"<td>{ea_html}</td><td>{m_html}</td><td>{en}</td></tr>"
        )

    def evidence_html(self, e: str) -> str:
        e = str(e)
        if e.startswith("https://") or e.startswith("http://"):
            return f'<a href="{esc(e)}" rel="noopener nofollow">{esc(e)}</a>'
        looks_like_path = " " not in e and "/" in e and ":" not in e and not e.startswith("/") and ".." not in e
        if looks_like_path:
            return f'<a href="{esc(self.repo(e))}"><code>{esc(e)}</code></a>'
        return esc(e)


def num(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, int) or (isinstance(v, float) and v.is_integer() and abs(v) >= 100):
        return f"{v:,.0f}"
    if isinstance(v, float):
        return f"{v:,.4g}" if abs(v) < 1000 else f"{v:,.1f}"
    return str(v)


def value_html(v) -> str:
    if isinstance(v, (str, int, float, bool)):
        s = num(v) if not isinstance(v, str) else v
        if len(s) > 200:
            return f'<details class="long"><summary><code>{esc(s[:80])}&hellip;</code></summary><pre>{esc(s)}</pre></details>'
        return f"<code>{esc(s)}</code>"
    compact = json.dumps(v, separators=(", ", ": "), default=str)
    if len(compact) <= 140:
        return f"<code>{esc(compact)}</code>"
    pretty = json.dumps(v, indent=2, default=str)
    return f'<details class="long"><summary><code>{esc(compact[:80])}&hellip;</code></summary><pre>{esc(pretty)}</pre></details>'
