"""Family 6: Tauri updater manifests latest-enterprise-<platform>.json."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from gate import config
from gate import release as rel
from gate.results import Check

from . import assets, keys
from . import minisign as ms
from .context import Context


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def run(ctx: Context) -> list[Check]:
    out = []
    base = f"{config.DOWNLOAD_BASE}/{ctx.doc['tag']}/"
    covering = {ms.PublicKey.parse(r.key).key_id: r for r in keys.updater_keys_for(ctx.keys, ctx.version)}
    prev_pub = rel.load(ctx.previous)["published_at"] if ctx.previous else None
    now = datetime.now(timezone.utc)
    for m in ctx.of_kind("updater-manifest"):
        cid = f"integrity.updater-manifest.{m['platform']}"
        problems, ev = [], []
        try:
            j = json.loads(assets.read_text(ctx.version, m["name"]))
        except json.JSONDecodeError as e:
            out.append(Check(id=cid, title=f"{m['name']} is valid JSON", status="fail", asset=m["name"], notes=str(e)))
            continue
        if j.get("version") != ctx.version:
            problems.append(f"version is {j.get('version')!r}, expected {ctx.version}")
        pd = j.get("pub_date")
        try:
            pdt = _ts(pd)
            ev.append(f"pub_date {pd}; release published {ctx.doc['published_at']}; previous release {prev_pub}")
            if prev_pub and pdt <= _ts(prev_pub):
                problems.append(f"pub_date {pd} is not after the previous release ({prev_pub})")
            if pdt > now + timedelta(minutes=5):
                problems.append(f"pub_date {pd} is in the future")
            up = m.get("uploaded_at")
            if up and pdt > _ts(up) + timedelta(minutes=5):
                problems.append(f"pub_date {pd} is after the manifest itself was uploaded ({up})")
        except (TypeError, ValueError):
            problems.append(f"pub_date {pd!r} is not an ISO-8601 time")
        plats = j.get("platforms") or {}
        if not plats:
            problems.append("no platforms")
        for key, entry in sorted(plats.items()):
            url = entry.get("url", "")
            name = url[len(base):] if url.startswith(base) else None
            if name is None:
                problems.append(f"{key}: url {url} is not under this release ({base})")
                continue
            a = ctx.asset(name)
            if a is None:
                problems.append(f"{key}: {name} is not an asset of this release")
                continue
            if a["platform"] != m["platform"]:
                problems.append(f"{key}: {name} is a {a['platform']} asset in the {m['platform']} manifest")
            sig_name = name + ".sig"
            published = assets.read_text(ctx.version, sig_name).strip() if ctx.asset(sig_name) else None
            if published is None:
                problems.append(f"{key}: no {sig_name} published to compare with")
            elif entry.get("signature", "").strip() != published:
                problems.append(f"{key}: manifest signature differs from {sig_name}")
            try:
                sig = ms.Signature.parse_tauri(entry.get("signature", ""))
            except ms.MinisignFormatError as e:
                problems.append(f"{key}: signature does not parse: {e}")
                continue
            row = covering.get(sig.key_id)
            if row is None:
                problems.append(f"{key}: signed by key {sig.key_id_hex}, not a ladder key for {ctx.version}")
                continue
            pk = ms.PublicKey.parse(row.key)
            d = ctx.digests(name)
            if d is not None:
                v = ms.verify(pk, sig, blake2b512=bytes.fromhex(d["blake2b512"]))
                ev.append(f"{key}: {name}, signature {'verifies' if v.ok else 'FAILS'} ({sig.key_id_hex}), "
                          f"trusted comment '{sig.trusted_comment}'")
                if not v.ok:
                    problems.append(f"{key}: {v.reason}")
            else:
                ev.append(f"{key}: {name}, key id {sig.key_id_hex}, file signature not checked (metadata-only run)")
        status = "fail" if problems else "pass"
        out.append(Check(
            id=cid,
            title=f"{m['name']}: version, URL, asset, signature and pub_date are right",
            status=status,
            asset=m["name"],
            expected={"version": ctx.version, "url_prefix": base},
            actual={"version": j.get("version"), "pub_date": pd, "platform_keys": sorted(plats)},
            metrics={"count": len(plats)},
            evidence=ev,
            notes="; ".join(problems) or None,
            sensitive=any("signature" in p and ("FAIL" in p or "does not" in p or "differs" in p) for p in problems),
        ))
    return out
