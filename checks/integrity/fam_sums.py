"""Family 3: SHA256SUMS, its minisign signature, our own hashes, and GitHub's digests."""

from __future__ import annotations

from collections import defaultdict

from gate.results import Check

from . import assets
from . import minisign as ms
from .context import Context, Timer


def run(ctx: Context) -> list[Check]:
    out = [_sums_minisig(ctx)]
    out += _sha256(ctx)
    out += _github_digest(ctx)
    out.append(_coverage(ctx))
    if "script" in (out[-1].actual or {}).get("not_covered", {}):
        out.append(Check(
            id="integrity.sums.coverage.installer-scripts",
            title="The installer scripts are covered by a release signature",
            status="warn", asset="install.sh", sensitive=True,
            actual=out[-1].actual["not_covered"]["script"]["assets"],
            notes="install.sh is what `curl | sh` runs and it is the file that pins the keys; nothing in the release "
                  "signs it, so its only protection is HTTPS to GitHub",
        ))
    if ctx.asset("VIRUSTOTAL.md"):
        out.append(_virustotal(ctx))
    return out


def _virustotal(ctx: Context) -> Check:
    from .fam_macos import virustotal_outer

    listed = virustotal_outer(assets.read_text(ctx.version, "VIRUSTOTAL.md"))
    mism = sorted(n for n, h in listed.items() if ctx.sums.get(n) not in (None, h))
    unknown = sorted(n for n in listed if n not in ctx.sums)
    not_scanned = sorted(n for n in ctx.sums if n not in listed)
    return Check(
        id="integrity.virustotal.hashes",
        title="The installer hashes VIRUSTOTAL.md links to are the ones in SHA256SUMS",
        status="fail" if mism else ("warn" if unknown else "pass"),
        asset="VIRUSTOTAL.md",
        expected=len(ctx.sums),
        actual={"listed": len(listed), "mismatched": mism, "not_in_sha256sums": unknown,
                "in_sha256sums_but_not_listed": not_scanned},
        metrics={"count": len(listed)},
        notes=(f"{len(not_scanned)} files in SHA256SUMS have no VirusTotal link: {', '.join(not_scanned)}"
               if not_scanned else None),
    )


def _sums_minisig(ctx: Context) -> Check:
    cid = "integrity.sums.minisig"
    if not ctx.asset("SHA256SUMS.minisig"):
        return Check(id=cid, title="SHA256SUMS.minisig verifies", status="fail", asset="SHA256SUMS",
                     notes="release publishes no SHA256SUMS.minisig")
    pk = ms.PublicKey.parse(ctx.keys.release_sums)
    sig = ms.Signature.parse(assets.read_text(ctx.version, "SHA256SUMS.minisig"))
    v = ms.verify(pk, sig, data=assets.read_bytes(ctx.version, "SHA256SUMS"))
    status = "pass" if v.ok else "fail"
    notes = None if v.ok else v.reason
    if v.ok and "SHA256SUMS" not in v.trusted_comment:
        status, notes = "warn", "signature is good but the trusted comment does not name SHA256SUMS"
    return Check(
        id=cid,
        title="SHA256SUMS.minisig verifies with the release-sums key from this release's install.sh",
        status=status,
        asset="SHA256SUMS",
        expected=f"Ed25519 signature by key {pk.key_id_hex}, file and trusted comment both valid",
        actual=v.summary(),
        evidence=[f"trusted comment: {v.trusted_comment}", "verifier: checks/integrity/minisign.py (PyNaCl)"],
        notes=notes,
        sensitive=not v.ok,
    )


def _sha256(ctx: Context) -> list[Check]:
    out = []
    for name, published in sorted(ctx.sums.items()):
        cid = f"integrity.sha256.{name.lower()}"
        a = ctx.asset(name)
        if a is None:
            out.append(Check(id=cid, title=f"{name} listed in SHA256SUMS exists", status="fail", asset=name,
                             notes="SHA256SUMS lists a file the release does not publish"))
            continue
        with Timer() as t:
            d = ctx.digests(name)
        if d is None:
            out.append(Check(id=cid, title=f"sha256 of {name} matches SHA256SUMS", status="skip", asset=name,
                             notes="metadata-only run: big asset not downloaded (full runs cover the latest two releases)"))
            continue
        ok = d["sha256"] == published and d["size"] == a["size"]
        out.append(
            Check(
                id=cid,
                title=f"sha256 of {name} matches SHA256SUMS",
                status="pass" if ok else "fail",
                asset=name,
                expected=published,
                actual=d["sha256"],
                metrics={"bytes": d["size"], "download_s": d.get("seconds")},
                evidence=[f"hashed from {d['source']} ({'streamed, not kept' if d['source'] == 'stream' else 'shared cache'})"],
                duration_ms=t.ms,
                sensitive=not ok,
            )
        )
    return out


def _github_digest(ctx: Context) -> list[Check]:
    out = []
    for a in ctx.doc["assets"]:
        name = a["name"]
        cid = f"integrity.github-digest.{name.lower()}"
        gh = a.get("sha256_github")
        listed = ctx.sums.get(name)
        if gh is None:
            out.append(Check(id=cid, title=f"GitHub digest of {name}", status="warn", asset=name,
                             notes="GitHub reports no digest for this asset"))
            continue
        d = ctx.digests(name)
        compared, bad = [], []
        if listed is not None:
            compared.append("SHA256SUMS")
            if listed != gh:
                bad.append(f"SHA256SUMS says {listed}")
        if a.get("sha256_published") and a["sha256_published"] != listed:
            bad.append(f"release.json recorded SHA256SUMS line {a['sha256_published']}, cached SHA256SUMS says {listed}")
        if d is not None:
            compared.append(f"own hash ({d['source']})")
            if d["sha256"] != gh:
                bad.append(f"own hash is {d['sha256']}")
        if not compared:
            out.append(Check(id=cid, title=f"GitHub digest of {name} matches SHA256SUMS and our hash", status="skip",
                             asset=name, actual=gh,
                             notes="not listed in SHA256SUMS and not hashed in this run (metadata-only)"))
            continue
        out.append(
            Check(
                id=cid,
                title=f"GitHub digest of {name} matches " + " and ".join(compared),
                status="fail" if bad else "pass",
                asset=name,
                expected=gh,
                actual=d["sha256"] if d else listed,
                evidence=[f"compared with: {', '.join(compared)}"],
                notes="; ".join(bad) or None,
                sensitive=bool(bad),
            )
        )
    return out


# What covers an asset if SHA256SUMS does not. Decided per kind, with the reason.
_COVERED_ELSEWHERE = {
    "updater-bundle": "its Tauri updater .sig (minisign, updater key), also embedded in the updater manifest",
    "tauri-sig": "is itself a signature",
    "minisig": "is itself a signature",
    "sigstore-bundle": "is itself a signature",
    "checksums": "is the list; signed by SHA256SUMS.minisig and the Sigstore bundle",
    "extension": "its own .minisig",
}
_NOT_COVERED = {
    "updater-manifest": "the JSON is unsigned, but the signature inside it is what the updater checks",
    "sbom": "unsigned public metadata",
    "extension-compat": "unsigned compatibility metadata",
    "firefox-update-manifest": "unsigned, but each entry carries an update_hash that Firefox checks",
    "allowlist": "unsigned",
    "doc": "unsigned documentation",
    "other": "unclassified asset",
}


def _coverage(ctx: Context) -> Check:
    by_kind = defaultdict(list)
    for a in ctx.doc["assets"]:
        if a["name"] not in ctx.sums:
            by_kind[a["kind"]].append(a["name"])
    covered_elsewhere, uncovered = {}, {}
    for kind, names in sorted(by_kind.items()):
        if kind in _COVERED_ELSEWHERE:
            if kind == "extension":
                unsigned = [n for n in names if not ctx.asset(n + ".minisig")]
                if unsigned:
                    uncovered["extension"] = {"assets": unsigned, "why": "no .minisig published for this file name"}
                names = [n for n in names if n not in unsigned]
                if not names:
                    continue
            covered_elsewhere[kind] = {"assets": names, "by": _COVERED_ELSEWHERE[kind]}
        elif kind == "script":
            continue  # assessed by its own check (integrity.sums.coverage.installer-scripts)
        else:
            uncovered[kind] = {"assets": names, "why": _NOT_COVERED.get(kind, "unknown")}
    listed_kinds = sorted({ctx.asset(n)["kind"] for n in ctx.sums if ctx.asset(n)})
    matters = [k for k in uncovered if k in ("script", "extension")]
    return Check(
        id="integrity.sums.coverage",
        title="Which assets SHA256SUMS does not cover, and whether something else does",
        status="warn" if matters else "pass",
        asset="SHA256SUMS",
        expected="every executable or installable asset is covered by a signature",
        actual={"listed_in_sha256sums": len(ctx.sums), "listed_kinds": listed_kinds,
                "covered_elsewhere": covered_elsewhere, "not_covered": uncovered},
        metrics={"count": len(ctx.sums)},
        notes=(
            "Not covered by any release signature: "
            + "; ".join(f"{k} ({len(v['assets'])}): {v['why']}" for k, v in uncovered.items())
            + ". The unversioned bolt-firefox.xpi "
            "has no .minisig of its own; integrity.extension.firefox-alias checks it is byte-identical to the signed one."
            if matters
            else None
        ),
    )
