# dashboard

Static results site. No framework, no chart library: Python writes HTML, CSS and inline SVG.

```sh
uv run python -m dashboard.build                 # real site: releases/ + results/ -> dashboard/dist/
uv run python -m dashboard.build --repo-url URL  # base for evidence/source links (default: .../blob/main/)
python3 -m http.server 18540 --directory dashboard/dist   # look at it

# fixture preview, never published (made-up data, banner on every page)
uv run python -m dashboard.build --results tests/dashboard/fixtures/results --fixtures --out /tmp/site-fixtures
uv run pytest -q tests/dashboard
```

- `model.py` loads and summarises, and enforces the safety rules: a real build refuses
  anything under `tests/` or `private/`, refuses result files marked as fixtures, and stops if a
  sensitive check still carries details. Public results no longer contain sensitive checks; an
  old-style placeholder, if one ever appears, is reduced to "withheld" before rendering, so no id,
  title or status reaches the page.
- `charts.py` draws the trend charts (accessible titles, data tables, gaps for missing runs).
- `render.py` writes `index.html` and `release/<version>.html`.
- `static/` has the stylesheet and the small optional script (chart tooltips, filter).

Metric and id conventions it reads: see `docs/METHOD.md` and the shared conventions in
`docs/ARCHITECTURE.md`. Fixtures are regenerated with `uv run python tests/dashboard/make_fixtures.py`.
