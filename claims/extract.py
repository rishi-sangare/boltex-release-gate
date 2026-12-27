"""Rule-based claim extraction from releases/<v>/NOTES.md.

No model, no network: the same NOTES.md always gives the same claims, so this runs in CI.

What counts as a claim candidate
- every top-level bullet under a `##` or `###` heading,
- every nested bullet (a child claim of the bullet above it),
- a plain paragraph under a heading (rare; 1.0.0 and 1.0.7 have one each).

What does not
- the intro paragraph before the first heading (kept as `summary`),
- bullets in an acknowledgements / credits section,
- forward-looking bullets ("Coming next", "Planned", "Roadmap"): kept with is_claim=false.

Slugs
- from the bold lead-in when the bullet starts with one (`**Lower idle CPU.**` -> `lower-idle-cpu`),
- otherwise from the first words of the text, with versions and inline code dropped,
- nested bullets: from their own first words; `parent` links them to the bullet above,
- `Upgrading` bullets get fixed slugs (`upgrade-in-place`, `bundled-extension-version`) so the
  same promise has the same id in every release,
- a slug that would repeat inside one release gets `-2`, `-3`, ... in document order.

CLI
  uv run python -m claims.extract --version 1.0.12        print one release as JSON
  uv run python -m claims.extract --sync                  write claims/auto/<v>.json for every recorded release
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from pathlib import Path

from gate import config, release, versions

CLAIMS_DIR = Path(__file__).resolve().parent
AUTO_DIR = CLAIMS_DIR / "auto"
EXTRACTOR_VERSION = 1

MAX_SLUG = 60
FALLBACK_MAX = 48
FALLBACK_WORDS = 7
_TRAILING_STOP = {"and", "or", "the", "a", "an", "of", "in", "to", "with", "for", "across", "on", "from", "by", "so", "at"}

_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_BULLET = re.compile(r"^(\s*)[-*+]\s+(.*)$")
_LEAD = re.compile(r"^\*\*(.+?)\*\*\s*:?\s*(.*)$")
_SKIP_SECTION = re.compile(r"acknowledg|credits|thank", re.I)
_ROADMAP = re.compile(r"^(coming next|coming soon|planned|roadmap|next up)\b", re.I)
_VERSIONISH = re.compile(r"`[^`]*`|\b\d+(?:\.\d+)+\b")


def slugify(text: str, max_len: int = MAX_SLUG) -> str:
    t = unicodedata.normalize("NFKD", text.replace("’", "'"))
    t = t.encode("ascii", "ignore").decode()
    t = re.sub(r"(?<=[A-Za-z])'(?=[A-Za-z])", "", t)  # you're -> youre
    t = t.replace("&", " and ").replace("+", " plus ")
    t = t.lower()
    t = re.sub(r"[^a-z0-9]+", "-", t).strip("-")
    if len(t) > max_len:
        cut = t[: max_len + 1]
        t = (cut[: cut.rfind("-")] if "-" in cut else cut[:max_len]).strip("-")
        words = t.split("-")
        while len(words) > 1 and words[-1] in _TRAILING_STOP:
            words.pop()
        t = "-".join(words)
    return t


def _fallback_slug(text: str) -> str:
    plain = _VERSIONISH.sub(" ", text)
    plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", plain)  # markdown links -> text
    plain = re.sub(r"[*_]", "", plain)
    words = re.findall(r"[A-Za-z0-9][A-Za-z0-9'’-]*", plain)[:FALLBACK_WORDS]
    while len(words) > 1 and words[-1].lower() in _TRAILING_STOP:
        words.pop()
    return slugify(" ".join(words), FALLBACK_MAX)


def _upgrading_slug(text: str) -> str | None:
    low = text.lower()
    if low.startswith("update in place"):
        return "upgrade-in-place"
    if low.startswith("the bundled browser extension"):
        return "bundled-extension-version"
    return None


def split_sentences(text: str) -> list[str]:
    """Split on sentence ends that are followed by a capital, a quote, bold, or code.

    Dots inside inline code and version numbers are not followed by a space + capital, so
    `1.0.11` and `Cmd+Shift+.` stay whole.
    """
    parts = re.split(r"(?<=[.!?])\s+(?=[A-Z\"“`*(])", text.strip())
    return [p.strip() for p in parts if p.strip()]


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def parse(notes: str, version: str) -> dict:
    """NOTES.md text -> {"summary", "sections", "claims"}. Pure function."""
    lines = notes.splitlines()
    h2: str | None = None
    h3: str | None = None
    summary_parts: list[str] = []
    sections: list[str] = []
    items: list[dict] = []  # raw bullets/paragraphs in order
    cur: dict | None = None
    para: dict | None = None

    def flush_para():
        nonlocal para
        if para is not None:
            para["text"] = _clean(para["text"])
            if h2 is None and h3 is None:
                summary_parts.append(para["text"])
            else:
                items.append(para)
            para = None

    for n, raw in enumerate(lines, start=1):
        if not raw.strip():
            flush_para()
            cur = None
            continue
        m = _HEADING.match(raw)
        if m:
            flush_para()
            cur = None
            level, title = len(m.group(1)), _clean(m.group(2))
            if level <= 2:
                h2, h3 = title, None
            else:
                h3 = title
            sections.append(" > ".join(x for x in (h2, h3) if x))
            continue
        b = _BULLET.match(raw)
        if b:
            flush_para()
            indent = len(b.group(1).expandtabs(4))
            cur = {"kind": "bullet", "indent": indent, "text": b.group(2), "line": n, "h2": h2, "h3": h3}
            items.append(cur)
            continue
        if cur is not None:  # continuation line of the bullet above
            cur["text"] += " " + raw.strip()
            continue
        if para is None:
            para = {"kind": "paragraph", "indent": 0, "text": raw.strip(), "line": n, "h2": h2, "h3": h3}
        else:
            para["text"] += " " + raw.strip()
    flush_para()

    claims: list[dict] = []
    seen: dict[str, int] = {}
    parent_stack: list[tuple[int, dict]] = []
    for it in items:
        text = _clean(it["text"])
        section = it["h2"]
        if section and _SKIP_SECTION.search(section):
            continue
        lead = None
        body = text
        lm = _LEAD.match(text)
        if lm:
            lead = lm.group(1).strip().rstrip(".:").strip()
            body = lm.group(2).strip()
        # parent for nested bullets
        while parent_stack and parent_stack[-1][0] >= it["indent"]:
            parent_stack.pop()
        parent = parent_stack[-1][1] if (it["kind"] == "bullet" and parent_stack) else None

        base = None
        if section and section.lower().startswith("upgrading") and parent is None:
            base = _upgrading_slug(text)
        if base is None:
            base = slugify(lead) if lead else _fallback_slug(text)
        if not base:
            base = "claim"
        k = seen.get(base, 0) + 1
        seen[base] = k
        slug = base if k == 1 else f"{base}-{k}"

        is_claim = not (lead and _ROADMAP.match(lead)) and not _ROADMAP.match(text)
        c = {
            "slug": slug,
            "release": version,
            "section": section,
            "subsection": it["h3"],
            "kind": "sub-bullet" if parent is not None else it["kind"],
            "parent": parent["slug"] if parent is not None else None,
            "lead_in": lead,
            "text": body if lead else text,
            "quote": text,
            "sentences": split_sentences(body if lead else text),
            "line": it["line"],
            "is_claim": is_claim,
        }
        claims.append(c)
        if it["kind"] == "bullet":
            parent_stack.append((it["indent"], c))
    for c in claims:
        c["children"] = [x["slug"] for x in claims if x["parent"] == c["slug"]]
    return {"summary": " ".join(summary_parts) or None, "sections": sections, "claims": claims}


def extract(version: str) -> dict:
    v = version.lstrip("v")
    notes_path = release.release_dir(v) / "NOTES.md"
    notes = notes_path.read_text()
    doc = parse(notes, v)
    return {
        "schema": "boltex-gate/claims-auto@1",
        "release": v,
        "notes_path": str(notes_path.relative_to(config.REPO_ROOT)),
        "notes_sha256": hashlib.sha256(notes.encode()).hexdigest(),
        "extractor_version": EXTRACTOR_VERSION,
        **doc,
    }


def with_curation(doc: dict, registry: dict | None = None) -> dict:
    """Add curated / needs_curation flags by comparing with claims/registry.yaml."""
    from . import registry as reg

    entries = (registry or reg.load()).get(doc["release"], {})
    slugs = [c["slug"] for c in doc["claims"] if c["is_claim"]]
    missing = [s for s in slugs if s not in entries]
    stale = sorted(set(entries) - set(slugs))
    out = dict(doc)
    out["curated"] = bool(entries)
    out["needs_curation"] = bool(missing) or not entries
    out["uncurated_slugs"] = missing
    out["registry_slugs_not_in_notes"] = stale
    out["counts"] = {
        "claims": len(slugs),
        "top_level": sum(1 for c in doc["claims"] if c["is_claim"] and c["parent"] is None),
        "sub_bullets": sum(1 for c in doc["claims"] if c["is_claim"] and c["parent"] is not None),
        "not_claims": sum(1 for c in doc["claims"] if not c["is_claim"]),
        "curated": len(slugs) - len(missing),
    }
    return out


def write_auto(version: str) -> Path:
    doc = with_curation(extract(version))
    AUTO_DIR.mkdir(parents=True, exist_ok=True)
    p = AUTO_DIR / f"{doc['release']}.json"
    p.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    return p


def sync() -> list[Path]:
    """Extract every recorded release. Safe to run after every `gate watch`."""
    return [write_auto(v) for v in release.known_versions() if (release.release_dir(v) / "NOTES.md").exists()]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="claims.extract")
    p.add_argument("--version")
    p.add_argument("--sync", action="store_true", help="write claims/auto/<v>.json for every recorded release")
    a = p.parse_args(argv)
    if a.sync:
        for path in sync():
            d = json.loads(path.read_text())
            flag = "needs curation" if d["needs_curation"] else "curated"
            print(f"{d['release']:<8} {d['counts']['claims']:>3} claims  {flag}  {path.relative_to(config.REPO_ROOT)}")
        return 0
    if a.version:
        print(json.dumps(with_curation(extract(a.version)), indent=2, ensure_ascii=False))
        return 0
    p.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
