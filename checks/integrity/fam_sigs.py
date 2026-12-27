"""Family 4: Tauri updater .sig files and the extensions' .minisig files."""

from __future__ import annotations

from gate.results import Check

from . import assets, keys
from . import minisign as ms
from .context import Context, Timer


def _tc_only(pk: ms.PublicKey, sig: ms.Signature) -> bool:
    """The trusted-comment (global) signature needs no file bytes, so it can always be checked."""
    return ms._ed25519_ok(pk.key, sig.signature + sig.trusted_comment.encode(), sig.global_signature)


def run(ctx: Context) -> list[Check]:
    return _tauri(ctx) + _ext_minisig(ctx)


def _tauri(ctx: Context) -> list[Check]:
    out = []
    covering = keys.updater_keys_for(ctx.keys, ctx.version)
    named = keys.all_named_keys(ctx.keys)
    for s in ctx.of_kind("tauri-sig"):
        target = s["signature_of"]
        cid = f"integrity.tauri-sig.{target.lower()}"
        sig = ms.Signature.parse_tauri(assets.read_text(ctx.version, s["name"]))
        signer = ms.find_key(sig, named)
        row = next((r for r in covering if ms.PublicKey.parse(r.key).key_id == sig.key_id), None)
        ev = [f"signature key id {sig.key_id_hex} = {signer or 'unknown key'}",
              f"algorithm {sig.algorithm.decode()} (prehashed BLAKE2b-512)" if sig.prehashed else "algorithm Ed (legacy)",
              f"trusted comment: {sig.trusted_comment}"]
        if row is None:
            out.append(Check(id=cid, title=f"{s['name']} is signed by an updater key valid for {ctx.version}",
                             status="fail", asset=target,
                             expected=[keys.key_id(r.key) for r in covering], actual=sig.key_id_hex, evidence=ev,
                             notes="the signature's key id is not a ladder key whose window covers this version",
                             sensitive=True))
            continue
        pk = ms.PublicKey.parse(row.key)
        with Timer() as t:
            d = ctx.digests(target)
        if d is None:
            tc = _tc_only(pk, sig)
            out.append(Check(
                id=cid, title=f"{s['name']} verifies against the updater key ladder", status="skip" if tc else "fail",
                asset=target, expected=pk.key_id_hex, actual=sig.key_id_hex, evidence=ev,
                notes=("metadata-only run: key id and trusted-comment signature checked; the file signature needs the "
                       "asset's BLAKE2b-512, computed only in full runs") if tc else "trusted-comment signature does not verify",
                sensitive=not tc))
            continue
        if not sig.prehashed:
            out.append(Check(id=cid, title=f"{s['name']} verifies against the updater key ladder", status="error",
                             asset=target, notes="legacy (non-prehashed) signature over a streamed asset: not supported"))
            continue
        v = ms.verify(pk, sig, blake2b512=bytes.fromhex(d["blake2b512"]))
        out.append(Check(
            id=cid,
            title=f"{s['name']} verifies against the updater key ladder for {ctx.version}",
            status="pass" if v.ok else "fail",
            asset=target,
            expected=f"valid {pk.key_id_hex} signature over BLAKE2b-512 of {target}",
            actual=v.summary(),
            metrics={"bytes": d["size"]},
            evidence=ev + [f"BLAKE2b-512 from {d['source']}", "verifier: checks/integrity/minisign.py (PyNaCl)"],
            notes=None if v.ok else v.reason,
            duration_ms=t.ms,
            sensitive=not v.ok,
        ))
    return out


def _ext_minisig(ctx: Context) -> list[Check]:
    out = []
    named = keys.all_named_keys(ctx.keys)
    for s in ctx.of_kind("minisig"):
        target = s["signature_of"]
        if target == "SHA256SUMS":
            continue  # integrity.sums.minisig
        cid = f"integrity.extension.minisig.{target.lower()}"
        sig = ms.Signature.parse(assets.read_text(ctx.version, s["name"]))
        signer = ms.find_key(sig, named)
        if signer is None:
            out.append(Check(id=cid, title=f"{s['name']} is signed by a key the installers pin", status="fail",
                             asset=target, actual=sig.key_id_hex, sensitive=True,
                             notes=f"key id {sig.key_id_hex} is none of {[(k, p.key_id_hex) for k, p in named.items()]}"))
            continue
        v = ms.verify(named[signer], sig, data=assets.read_bytes(ctx.version, target))
        out.append(Check(
            id=cid,
            title=f"{s['name']} verifies (signed by the {signer} key)",
            status="pass" if v.ok else "fail",
            asset=target,
            expected=f"valid signature by a pinned key",
            actual=v.summary(),
            evidence=[f"signer identified by key id: {signer} ({sig.key_id_hex})", f"trusted comment: {sig.trusted_comment}"],
            notes=None if v.ok else v.reason,
            sensitive=not v.ok,
        ))
    return out
