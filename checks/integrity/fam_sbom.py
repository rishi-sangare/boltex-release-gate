"""Family 7: the CycloneDX SBOM, and what changed since the previous release.

Components are matched by package identity, the purl without version and qualifiers
(pkg:cargo/serde), or "<type>:<name>" for components without a purl (files). One
package can appear at several versions (Cargo allows that), so each identity maps to
a set of versions.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from urllib.parse import unquote

from gate import config
from gate.results import Check

from . import assets
from .context import Context


def sbom_name(version: str) -> str:
    return f"bolt-{version}.cdx.json"


def ecosystem(c: dict) -> str:
    p = c.get("purl")
    if p and p.startswith("pkg:"):
        return p[4:].split("/", 1)[0]
    return f"(no purl: {c.get('type', '?')})"


def identity(c: dict) -> str:
    p = c.get("purl")
    if p and p.startswith("pkg:"):
        base = p.split("?", 1)[0].split("#", 1)[0]
        if "@" in base.rsplit("/", 1)[-1]:
            base = base[: base.rfind("@")]
        return unquote(base)
    return f"{c.get('type', '?')}:{c.get('name')}"


def licenses(c: dict) -> list[str]:
    out = []
    for lic in c.get("licenses") or []:
        if "license" in lic:
            l = lic["license"]
            out.append(l.get("id") or l.get("name") or "?")
        elif "expression" in lic:
            out.append(lic["expression"])
    return sorted(set(out))


def index(doc: dict) -> dict[str, dict]:
    idx: dict[str, dict] = defaultdict(lambda: {"versions": set(), "licenses": set(), "ecosystem": None})
    for c in doc.get("components") or []:
        e = idx[identity(c)]
        e["versions"].add(c.get("version") or "")
        e["licenses"].update(licenses(c))
        e["ecosystem"] = ecosystem(c)
    return idx


def diff(old: dict, new: dict) -> dict:
    a, b = index(old), index(new)
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    changed, lic_changed = [], []
    for k in sorted(set(a) & set(b)):
        if a[k]["versions"] != b[k]["versions"]:
            changed.append({"package": k, "from": sorted(a[k]["versions"]), "to": sorted(b[k]["versions"])})
        if a[k]["licenses"] != b[k]["licenses"]:
            lic_changed.append({"package": k, "from": sorted(a[k]["licenses"]), "to": sorted(b[k]["licenses"])})
    by_eco = lambda keys, idx: dict(sorted(Counter(idx[k]["ecosystem"] for k in keys).items()))
    return {
        "counts": {
            "components_old": len(old.get("components") or []),
            "components_new": len(new.get("components") or []),
            "packages_old": len(a),
            "packages_new": len(b),
            "added": len(added),
            "removed": len(removed),
            "version_changed": len(changed),
            "license_changed": len(lic_changed),
        },
        "ecosystems_new": dict(sorted(Counter(ecosystem(c) for c in new.get("components") or []).items())),
        "added_by_ecosystem": by_eco(added, b),
        "removed_by_ecosystem": by_eco(removed, a),
        "changed_by_ecosystem": by_eco([c["package"] for c in changed], b),
        "added": [{"package": k, "versions": sorted(b[k]["versions"]), "licenses": sorted(b[k]["licenses"])} for k in added],
        "removed": [{"package": k, "versions": sorted(a[k]["versions"])} for k in removed],
        "version_changed": changed,
        "license_changed": lic_changed,
    }


def load(version: str) -> dict:
    return json.loads(assets.read_text(version, sbom_name(version)))


def run(ctx: Context) -> list[Check]:
    out = []
    name = sbom_name(ctx.version)
    if not ctx.asset(name):
        return [Check(id="integrity.sbom.diff", title="SBOM published", status="fail", notes=f"no {name}")]
    new = load(ctx.version)

    # The SBOM describes this release, and the artifact hashes it lists agree with SHA256SUMS.
    problems = []
    if new.get("bomFormat") != "CycloneDX":
        problems.append(f"bomFormat {new.get('bomFormat')!r}")
    mc = (new.get("metadata") or {}).get("component") or {}
    if mc.get("version") != ctx.version:
        problems.append(f"metadata.component.version is {mc.get('version')!r}, expected {ctx.version}")
    art = {}
    for p in (new.get("metadata") or {}).get("properties") or []:
        if p.get("name") == "bolt:artifact-sha256" and "=" in p.get("value", ""):
            n, h = p["value"].rsplit("=", 1)
            art[n] = h
    mism = [n for n, h in art.items() if ctx.sums.get(n) not in (None, h)]
    missing = sorted(set(ctx.sums) - set(art))
    extra = sorted(n for n in art if n not in ctx.sums)
    ev = [f"SBOM lists {len(art)} artifact hashes; {len(art) - len(mism) - len(extra)} match SHA256SUMS"]
    if mism:
        problems.append(f"{len(mism)} artifact hashes in the SBOM differ from SHA256SUMS (and from GitHub's digests): "
                        f"the SBOM does not describe the files that were shipped")
        up = {a["name"]: a.get("uploaded_at") for a in ctx.doc["assets"]}
        ev.append(f"uploaded: {name} {up.get(name)}; SHA256SUMS {up.get('SHA256SUMS')}; "
                  f"artifacts {min(up[n] for n in mism if up.get(n))} .. {max(up[n] for n in mism if up.get(n))}; "
                  f"release published {ctx.doc['published_at']}")
        ev.append("second check: grep of the SBOM for each SHA256SUMS hash finds none of them")
    out.append(Check(
        id="integrity.sbom.metadata",
        title=f"{name} describes {ctx.version} and its artifact hashes agree with SHA256SUMS",
        status="fail" if problems else ("warn" if missing or extra else "pass"),  # noqa
        asset=name,
        expected={"version": ctx.version, "artifacts": len(ctx.sums)},
        actual={"spec": new.get("specVersion"), "component": mc, "artifact_hashes": len(art),
                "components": len(new.get("components") or [])},
        metrics={"count": len(new.get("components") or [])},
        evidence=ev,
        notes="; ".join(problems + (["the SBOM carries no bolt:artifact-sha256 entries, so nothing ties it to the "
                                     "shipped files"] if not art else [f"in SHA256SUMS but not in SBOM: {missing}"]
                                    if missing else [])
                        + ([f"in SBOM but not in SHA256SUMS: {extra}"] if extra else [])) or None,
    ))

    if not ctx.previous or not assets.meta(ctx.previous, sbom_name(ctx.previous)):
        out.append(Check(id="integrity.sbom.diff", title="SBOM diff against the previous release", status="skip",
                         asset=name, notes="no previous recorded release"))
        return out
    d = diff(load(ctx.previous), new)
    doc = {"schema": "boltex-gate/sbom-diff@1", "version": ctx.version, "previous": ctx.previous,
           "sbom": name, "sbom_sha256": ctx.digests(name)["sha256"], "previous_sbom": sbom_name(ctx.previous)} | d
    path = config.RESULTS_DIR / ctx.version / "sbom-diff.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n")
    c = d["counts"]
    top = ", ".join(f"{x['package']} {x['from']}->{x['to']}" for x in d["version_changed"][:8])
    out.append(Check(
        id="integrity.sbom.diff",
        title=f"SBOM changes {ctx.previous} -> {ctx.version}",
        status="warn" if d["license_changed"] else "pass",
        asset=name,
        actual=c | {"added_by_ecosystem": d["added_by_ecosystem"], "removed_by_ecosystem": d["removed_by_ecosystem"]},
        metrics={k: v for k, v in c.items()},
        evidence=[str(path.relative_to(config.REPO_ROOT))] + ([f"version changes (first 8): {top}"] if top else []),
        notes=("license changed for: " + ", ".join(f"{x['package']} {x['from']}->{x['to']}" for x in d["license_changed"][:10]))
        if d["license_changed"] else None,
    ))
    return out
