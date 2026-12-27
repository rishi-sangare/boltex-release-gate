"""Family 5: the Sigstore bundle over SHA256SUMS (sigstore-python, optional group).

Run with `uv run --group sigstore ...`. Verification uses Sigstore's public-good
trust root (fetched over TUF), checks the Fulcio certificate chain, the Rekor
inclusion proof and signed timestamps, and that the signature covers these exact
SHA256SUMS bytes. The signer identity is then pinned to the first value seen, like
the minisign keys, so a change of signer is reported.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from gate.results import Check

from . import assets
from .context import Context

PINNED = Path(__file__).with_name("pinned_sigstore.json")

# Fulcio certificate extension OIDs (https://github.com/sigstore/fulcio/blob/main/docs/oid-info.md)
OIDS = {
    "1.3.6.1.4.1.57264.1.1": "issuer (v1)",
    "1.3.6.1.4.1.57264.1.8": "issuer",
    "1.3.6.1.4.1.57264.1.9": "build_signer_uri",
    "1.3.6.1.4.1.57264.1.11": "runner_environment",
    "1.3.6.1.4.1.57264.1.12": "source_repository_uri",
    "1.3.6.1.4.1.57264.1.14": "source_repository_ref",
    "1.3.6.1.4.1.57264.1.18": "build_config_uri",
    "1.3.6.1.4.1.57264.1.20": "build_trigger",
    "1.3.6.1.4.1.57264.1.21": "run_invocation_uri",
}


def _der_utf8(raw: bytes) -> str:
    # v2 extensions are DER UTF8String (tag 0x0c, short length); v1 ones are raw bytes.
    if len(raw) >= 2 and raw[0] == 0x0C and raw[1] < 0x80:
        raw = raw[2 : 2 + raw[1]]
    try:
        return raw.decode()
    except UnicodeDecodeError:
        return base64.b64encode(raw).decode()


def identity_of(bundle) -> dict:
    from cryptography.x509 import RFC822Name, UniformResourceIdentifier
    from cryptography.x509.oid import ExtensionOID

    c = bundle.signing_certificate
    san = c.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    out = {
        "san": [g.value for g in san if isinstance(g, (RFC822Name, UniformResourceIdentifier))],
        "cert_not_before": c.not_valid_before_utc.isoformat(),
        "cert_not_after": c.not_valid_after_utc.isoformat(),
        "cert_issuer": c.issuer.rfc4514_string(),
        "fulcio_extensions": {},
    }
    for e in c.extensions:
        oid = e.oid.dotted_string
        if oid.startswith("1.3.6.1.4.1.57264.1."):
            out["fulcio_extensions"][OIDS.get(oid, oid)] = _der_utf8(e.value.value)
    out["issuer"] = out["fulcio_extensions"].get("issuer") or out["fulcio_extensions"].get("issuer (v1)")
    out["workflow_ref"] = out["fulcio_extensions"].get("build_signer_uri")
    return out


def run(ctx: Context) -> list[Check]:
    cid = "integrity.sums.sigstore"
    name = "SHA256SUMS.sigstore.json"
    if not ctx.asset(name):
        return [Check(id=cid, title="Sigstore bundle published", status="fail", asset="SHA256SUMS",
                      notes=f"no {name}")]
    try:
        from sigstore.models import Bundle
        from sigstore.verify import Verifier, policy
    except ImportError:
        return [Check(id=cid, title="SHA256SUMS.sigstore.json verifies", status="error", asset="SHA256SUMS",
                      notes="sigstore-python not installed; run with `uv run --group sigstore`")]
    raw = assets.read_bytes(ctx.version, name)
    media = json.loads(raw).get("mediaType")
    try:
        bundle = Bundle.from_json(raw)
        ident = identity_of(bundle)
    except Exception as e:  # malformed bundle is a release problem, not a gate problem
        return [Check(id=cid, title="SHA256SUMS.sigstore.json parses", status="fail", asset="SHA256SUMS",
                      notes=f"{type(e).__name__}: {e}"[:400], sensitive=True)]
    pinned = json.loads(PINNED.read_text()) if PINNED.exists() else None
    created = False
    if pinned is None:
        pinned = {"first_seen_version": ctx.version, "identity": ident["san"][0], "issuer": ident["issuer"]}
        PINNED.write_text(json.dumps(pinned, indent=2) + "\n")
        created = True
    try:
        verifier = Verifier.production()
    except Exception as e:
        return [Check(id=cid, title="SHA256SUMS.sigstore.json verifies", status="error", asset="SHA256SUMS",
                      notes=f"could not load the Sigstore trust root: {type(e).__name__}: {e}"[:400])]
    try:
        verifier.verify_artifact(
            assets.read_bytes(ctx.version, "SHA256SUMS"),
            bundle,
            policy.Identity(identity=pinned["identity"], issuer=pinned["issuer"]),
        )
        ok, why = True, None
    except Exception as e:
        ok, why = False, f"{type(e).__name__}: {e}"[:400]
        # Tell "the signer changed" apart from "the signature is bad".
        try:
            verifier.verify_artifact(assets.read_bytes(ctx.version, "SHA256SUMS"), bundle, policy.UnsafeNoOp())
            why += f" | the bundle itself verifies; only the signer identity differs from the pinned one ({ident['san']})"
        except Exception as e2:
            why += f" | also fails without an identity policy: {type(e2).__name__}"
    notes = []
    extra = []
    if ok and not ident["workflow_ref"]:
        extra.append(Check(
            id=f"{cid}.provenance", title="The Sigstore certificate names the CI workflow that built the release",
            status="warn", asset="SHA256SUMS", sensitive=True,
            actual={"san": ident["san"], "issuer": ident["issuer"], "workflow_ref": None},
            notes="signed by a person's identity, not a CI workflow identity: the bundle proves who signed "
                  "SHA256SUMS but carries no build provenance (no repository, workflow or commit)",
        ))
    if created:
        notes.append("signer identity pinned from this release")
    return [Check(
        id=cid,
        title="SHA256SUMS.sigstore.json verifies (Fulcio chain, Rekor inclusion, signer identity pinned)",
        status=("pass" if ok else "fail"),
        asset="SHA256SUMS",
        expected={"identity": pinned["identity"], "issuer": pinned["issuer"], "pinned_in": pinned["first_seen_version"]},
        actual=ident | {"bundle_media_type": media},
        evidence=["verifier: sigstore-python Verifier.production() with policy.Identity"],
        notes=(why if not ok else " ".join(notes)) or None,
        sensitive=not ok,
    )] + extra
