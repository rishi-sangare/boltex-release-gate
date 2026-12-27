"""Inline SVG charts, drawn by hand. No chart library, no JavaScript needed to read them.

Each chart comes with an accessible <title>/<desc>, native <title> tooltips on every mark,
a hit column per release for the optional JS crosshair tooltip, and an HTML data table.
Missing values are gaps, never zeros. A chart with no data at all says so in the plot.
Colours are CSS variables (style.css), so light and dark both work.
"""

from __future__ import annotations

import math
from html import escape

W, H = 600, 230
ML, MR, MT, MB = 58, 18, 26, 44  # margins: left, right, top, bottom
PW, PH = W - ML - MR, H - MT - MB


def esc(s) -> str:
    return escape(str(s), quote=True)


def fmt(v: float | None, style: str) -> str:
    if v is None:
        return "not run"
    if style == "1dp":
        return f"{v:,.1f}"
    if style == "2dp":
        return f"{v:,.2f}"
    return f"{round(v):,}"


def nice_ticks(vmax: float, n: int = 4) -> list[float]:
    if vmax <= 0:
        return [0.0, 1.0]
    raw = vmax / n
    mag = 10 ** math.floor(math.log10(raw))
    step = next(m * mag for m in (1, 2, 2.5, 5, 10) if m * mag >= raw)
    top = step * math.ceil(vmax / step - 1e-9)
    ticks, t = [], 0.0
    while t <= top + step / 1000:
        ticks.append(round(t, 10))
        t += step
    return ticks


def _tick_label(t: float) -> str:
    if abs(t) >= 10000:
        return f"{t / 1000:g}K"
    return f"{t:,.0f}" if float(t).is_integer() else f"{t:g}"


def _x(i: int, n: int) -> float:
    if n == 1:
        return ML + PW / 2
    return ML + PW * i / (n - 1)


def _slot_x(i: int, n: int) -> float:
    """Band centre for column charts."""
    return ML + PW * (i + 0.5) / n


def _frame(cid: str, title: str, desc: str, unit: str, labels: list[str], ticks: list[float] | None, xs: list[float]) -> list[str]:
    out = [
        f'<svg class="chart" viewBox="0 0 {W} {H}" role="img" aria-labelledby="{cid}-t {cid}-d" '
        f'preserveAspectRatio="xMidYMid meet" xmlns="http://www.w3.org/2000/svg">',
        f'<title id="{cid}-t">{esc(title)}</title>',
        f'<desc id="{cid}-d">{esc(desc)}</desc>',
    ]
    if ticks:
        top = ticks[-1]
        for t in ticks:
            y = MT + PH - PH * t / top
            cls = "axis" if t == 0 else "grid"
            out.append(f'<line class="{cls}" x1="{ML}" x2="{W - MR}" y1="{y:.1f}" y2="{y:.1f}"/>')
            out.append(f'<text class="tick" x="{ML - 8}" y="{y + 4:.1f}" text-anchor="end">{esc(_tick_label(t))}</text>')
    else:
        out.append(f'<line class="axis" x1="{ML}" x2="{W - MR}" y1="{MT + PH}" y2="{MT + PH}"/>')
    out.append(f'<text class="unit" x="{ML - 8}" y="{MT - 12}" text-anchor="end">{esc(unit)}</text>')
    for x, lab in zip(xs, labels):
        out.append(f'<text class="tick" x="{x:.1f}" y="{MT + PH + 18}" text-anchor="middle">{esc(lab)}</text>')
    out.append(f'<text class="axis-title" x="{ML + PW / 2:.1f}" y="{H - 6}" text-anchor="middle">Boltex release</text>')
    return out


def _empty_note(out: list[str], text: str) -> None:
    out.append(f'<text class="empty" x="{ML + PW / 2:.1f}" y="{MT + PH / 2:.1f}" text-anchor="middle">{esc(text)}</text>')


def _hits(out: list[str], xs: list[float], tips: list[str], width: float) -> None:
    for i, (x, tip) in enumerate(zip(xs, tips)):
        out.append(
            f'<rect class="hit" x="{x - width / 2:.1f}" y="{MT}" width="{width:.1f}" height="{PH}" '
            f'data-i="{i}" data-x="{x:.1f}" data-tip="{esc(tip)}"/>'
        )


def _table(cid: str, caption: str, labels: list[str], series: list[tuple[str, list[float | None]]], style: str, unit: str) -> str:
    head = "".join(f'<th scope="col">{esc(name)} ({esc(unit)})</th>' for name, _ in series)
    rows = []
    for i in reversed(range(len(labels))):
        cells = "".join(f'<td class="num">{esc(fmt(vals[i], style))}</td>' for _, vals in series)
        rows.append(f'<tr><th scope="row">{esc(labels[i])}</th>{cells}</tr>')
    return (
        f'<details class="datatable"><summary>Data table</summary>'
        f'<table id="{cid}-table"><caption class="vh">{esc(caption)}</caption>'
        f'<thead><tr><th scope="col">Release</th>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></details>'
    )


def line_chart(
    cid: str,
    title: str,
    unit: str,
    labels: list[str],
    series: list[tuple[str, str, list[float | None]]],  # (name, css class, values)
    style: str = "int",
    empty_text: str = "Not run yet: no results for any release",
) -> str:
    n = len(labels)
    xs = [_x(i, n) for i in range(n)]
    present = [v for _, _, vals in series for v in vals if v is not None]
    ticks = nice_ticks(max(present)) if present else None
    runs = sum(1 for i in range(n) if any(vals[i] is not None for _, _, vals in series))
    desc = (
        f"{title} in {unit} per release, one line per operating system. "
        + (f"{runs} of {n} releases have data; gaps mean not run." if present else "No release has data yet.")
    )
    out = _frame(cid, title, desc, unit, labels, ticks, xs)
    if not present:
        _empty_note(out, empty_text)
    else:
        top = ticks[-1]

        def y(v: float) -> float:
            return MT + PH - PH * v / top

        for name, cls, vals in series:
            seg: list[str] = []
            paths = []
            for i, v in enumerate(vals):
                if v is None:
                    if len(seg) > 1:
                        paths.append(seg)
                    seg = []
                    continue
                seg.append(f"{xs[i]:.1f},{y(v):.1f}")
            if len(seg) > 1:
                paths.append(seg)
            for p in paths:
                out.append(f'<polyline class="line {cls}" points="{" ".join(p)}"/>')
            for i, v in enumerate(vals):
                if v is None:
                    continue
                out.append(
                    f'<circle class="dot {cls}" cx="{xs[i]:.1f}" cy="{y(v):.1f}" r="4">'
                    f"<title>{esc(name)}, {esc(labels[i])}: {esc(fmt(v, style))} {esc(unit)}</title></circle>"
                )
    tips = []
    for i in range(n):
        parts = [labels[i]] + [f"{name}: {fmt(vals[i], style)}{'' if vals[i] is None else ' ' + unit}" for name, _, vals in series]
        tips.append("|".join(parts))
    out.append(f'<line class="crosshair" x1="0" x2="0" y1="{MT}" y2="{MT + PH}" visibility="hidden"/>')
    _hits(out, xs, tips, PW / max(n - 1, 1))
    out.append("</svg>")
    if not present:
        return _figure(cid, title, unit, "".join(out), "")
    legend = "".join(f'<li><span class="key {cls}" aria-hidden="true"></span>{esc(name)}</li>' for name, cls, _ in series)
    table = _table(cid, f"{title} ({unit})", labels, [(name, vals) for name, _, vals in series], style, unit)
    return _figure(cid, title, unit, f'<ul class="legend">{legend}</ul>' + "".join(out), table)


def column_chart(
    cid: str,
    title: str,
    unit: str,
    labels: list[str],
    values: list[float | None],
    style: str = "int",
    note: str = "",
    empty_text: str = "Not run yet: no results for any release",
) -> str:
    n = len(labels)
    xs = [_slot_x(i, n) for i in range(n)]
    present = [v for v in values if v is not None]
    ticks = nice_ticks(max(present)) if present else None
    desc = f"{title} in {unit} per release, one column per release." + ("" if present else " No release has data yet.")
    out = _frame(cid, title, desc, unit, labels, ticks, xs)
    if not present:
        _empty_note(out, empty_text)
    else:
        top = ticks[-1]
        bw = min(24.0, PW / n * 0.56)
        base = MT + PH
        last = max(i for i, v in enumerate(values) if v is not None)
        for i, v in enumerate(values):
            if v is None:
                continue
            h = PH * v / top
            x0, x1, yt = xs[i] - bw / 2, xs[i] + bw / 2, base - h
            r = min(4.0, h, bw / 2)
            d = f"M{x0:.1f},{base:.1f} V{yt + r:.1f} Q{x0:.1f},{yt:.1f} {x0 + r:.1f},{yt:.1f} H{x1 - r:.1f} Q{x1:.1f},{yt:.1f} {x1:.1f},{yt + r:.1f} V{base:.1f} Z"
            out.append(f'<path class="bar s1" d="{d}"><title>{esc(labels[i])}: {esc(fmt(v, style))} {esc(unit)}</title></path>')
            if i == last:
                out.append(f'<text class="value" x="{xs[i]:.1f}" y="{yt - 6:.1f}" text-anchor="middle">{esc(fmt(v, style))}</text>')
    tips = [f"{labels[i]}|{fmt(values[i], style)}{'' if values[i] is None else ' ' + unit}" for i in range(n)]
    out.append(f'<line class="crosshair" x1="0" x2="0" y1="{MT}" y2="{MT + PH}" visibility="hidden"/>')
    _hits(out, xs, tips, PW / n)
    out.append("</svg>")
    table = _table(cid, f"{title} ({unit})", labels, [(title, values)], style, unit) if present else ""
    extra = f'<p class="chart-note">{esc(note)}</p>' if note else ""
    return _figure(cid, title, unit, "".join(out), extra + table)


def _figure(cid: str, title: str, unit: str, body: str, after: str) -> str:
    return (
        f'<figure class="chart-card" id="{cid}"><figcaption><h3>{esc(title)}'
        f' <span class="unit-label">{esc(unit)}</span></h3></figcaption>'
        f'<div class="plot">{body}<div class="tip" hidden></div></div>{after}</figure>'
    )
