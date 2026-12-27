"""Family 1: the public keys the installers pin, per release and across releases."""

from __future__ import annotations

from gate.results import Check

from . import assets, keys
from .context import Context


def run(ctx: Context) -> list[Check]:
    out = []
    ref = ctx.keys
    ids = {
        "updater_current": keys.key_id(ref.updater_current) if ref.updater_current else None,
        "release_sums": keys.key_id(ref.release_sums) if ref.release_sums else None,
        "ladder": [f"{keys.key_id(r.key)} {r.first}..{r.last or '(open)'}{' forgeable' if r.forgeable else ''}"
                   for r in ref.ladder],
    }

    # 1a. The four installer scripts of this release carry the same keys.
    problems = []
    for name, sk in ctx.script_keys.items():
        problems += [f"{name}: {e}" for e in sk.errors]
        if name == "install.sh":
            continue
        for fld in ("updater_current", "release_sums"):
            if getattr(sk, fld) != getattr(ref, fld):
                problems.append(f"{name}: {fld} differs from install.sh")
        if [(r.key, r.first, r.last, r.forgeable) for r in sk.ladder] != [
            (r.key, r.first, r.last, r.forgeable) for r in ref.ladder
        ]:
            problems.append(f"{name}: key ladder differs from install.sh")
    if ref.ladder and ref.updater_current != ref.ladder[0].key:
        problems.append("install.sh: BOLT_MINISIGN_PUBKEY is not the top ladder row (the script says it MUST be)")
    if ref.ladder and ref.ladder[0].last:
        problems.append("install.sh: top ladder row has a ceiling, so no key is current")
    claimed = keys.claimed_key_ids(assets.read_text(ctx.version, "install.sh"))
    computed = {ids["updater_current"], ids["release_sums"], *(keys.key_id(r.key) for r in ref.ladder)} - {None}
    unclaimed = sorted(computed - claimed)
    if unclaimed:
        problems.append(f"install.sh comments do not name key ids {unclaimed}")
    covering = keys.updater_keys_for(ref, ctx.version)
    if not covering:
        problems.append(f"no ladder row covers version {ctx.version}")
    out.append(
        Check(
            id="integrity.keys.agree",
            title="install.sh, install.ps1, install-cli.sh and install-cli.ps1 pin the same keys",
            status="fail" if problems else "pass",
            asset="install.sh",
            expected="identical updater key, key ladder and release-sums key in all installer scripts",
            actual=ids,
            evidence=[f"scripts read: {', '.join(ctx.script_keys)}",
                      f"key ids named in install.sh comments: {sorted(claimed & computed)}",
                      f"ladder rows covering {ctx.version}: {[keys.key_id(r.key) for r in covering]}"],
            notes="; ".join(problems) or None,
        )
    )

    # 1b. Pinned first-seen values, and the previous release.
    pinned = keys.load_pinned()
    created = False
    if pinned is None:
        pinned = keys.save_pinned(ctx.version, ref)
        created = True
    changes = keys.diff_against_pinned(pinned, ref)
    prev_changes = []
    if ctx.previous and assets.meta(ctx.previous, "install.sh"):
        prev = keys.parse_sh(assets.read_text(ctx.previous, "install.sh"))
        prev_changes = keys.diff_against_pinned(
            {"updater_current": prev.updater_current, "release_sums": prev.release_sums,
             "updater_current_key_id": keys.key_id(prev.updater_current),
             "release_sums_key_id": keys.key_id(prev.release_sums),
             "ladder": [{"key": r.key, "first": r.first, "last": r.last, "forgeable": r.forgeable} for r in prev.ladder]},
            ref,
        )
    status = "warn" if (changes or prev_changes) else "pass"
    out.append(
        Check(
            id="integrity.keys.pinned",
            title="Installer keys match the values pinned when first seen",
            status=status,
            asset="install.sh",
            expected={"pinned_in": pinned["first_seen_version"], "updater_current": pinned["updater_current_key_id"],
                      "release_sums": pinned["release_sums_key_id"]},
            actual={"updater_current": ids["updater_current"], "release_sums": ids["release_sums"]},
            evidence=["checks/integrity/pinned_keys.json"]
            + [f"vs pinned: {c}" for c in changes]
            + [f"vs {ctx.previous}: {c}" for c in prev_changes],
            notes=("pinned file created from this release" if created else None)
            if status == "pass"
            else "A key changed. That can be a planned rotation; confirm it against Sparcle's announcement.",
        )
    )
    return out
