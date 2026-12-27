"""Minisign, verified from first principles with PyNaCl (Ed25519).

Why write it instead of shelling out to `minisign`: so every step can be explained
and unit tested. The official `minisign` binary is used separately, as a second
opinion, whenever this module reports a failure.

Formats (https://jedisct1.github.io/minisign/):

Public key (one base64 line, optionally under an "untrusted comment:" line):
    base64( "Ed" | key_id[8] | ed25519_public_key[32] )                    42 bytes

Signature file (4 lines):
    untrusted comment: <free text, NOT covered by any signature>
    base64( alg[2] | key_id[8] | signature[64] )                           74 bytes
    trusted comment: <text>
    base64( global_signature[64] )

    alg "Ed"  legacy: signature = Ed25519(secret, file bytes)
    alg "ED"  prehashed: signature = Ed25519(secret, BLAKE2b-512(file bytes))
    global_signature = Ed25519(secret, signature[64] | trusted_comment_bytes)

The global signature is what makes the trusted comment trustworthy: without checking
it, anyone could change "trusted comment: file:foo 2026-01-01" without detection.

Key ids are 8 raw bytes; minisign prints them as a little-endian 64-bit number in
uppercase hex, so bytes 72 e5 bd ed be 99 be ec print as ECBE99BEEDBDE572.

Tauri updater signatures (.sig files, and the "signature" field of latest*.json) are
a whole minisign signature file, base64-encoded once more. Tauri signs prehashed (ED).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

PK_ALG = b"Ed"
ALG_LEGACY = b"Ed"
ALG_PREHASHED = b"ED"
UNTRUSTED_PREFIX = "untrusted comment:"
TRUSTED_PREFIX = "trusted comment: "


class MinisignFormatError(ValueError):
    pass


def key_id_hex(raw: bytes) -> str:
    """8 raw key-id bytes -> the id minisign prints (little-endian u64, uppercase hex)."""
    if len(raw) != 8:
        raise MinisignFormatError("key id must be 8 bytes")
    return raw[::-1].hex().upper()


def _b64(s: str, what: str) -> bytes:
    try:
        return base64.b64decode(s.strip(), validate=True)
    except (binascii.Error, ValueError) as e:
        raise MinisignFormatError(f"{what} is not valid base64: {e}") from None


@dataclass(frozen=True)
class PublicKey:
    key_id: bytes  # 8 raw bytes
    key: bytes  # 32-byte Ed25519 public key

    @property
    def key_id_hex(self) -> str:
        return key_id_hex(self.key_id)

    @classmethod
    def parse(cls, text: str) -> "PublicKey":
        """Accepts the bare base64 line (as pinned in install.sh) or a .pub file."""
        lines = [ln.strip() for ln in text.strip().splitlines() if ln.strip()]
        lines = [ln for ln in lines if not ln.startswith(UNTRUSTED_PREFIX)]
        if len(lines) != 1:
            raise MinisignFormatError("expected exactly one base64 public key line")
        raw = _b64(lines[0], "public key")
        if len(raw) != 42:
            raise MinisignFormatError(f"public key is {len(raw)} bytes, expected 42")
        if raw[:2] != PK_ALG:
            raise MinisignFormatError(f"public key algorithm {raw[:2]!r}, expected b'Ed'")
        return cls(key_id=raw[2:10], key=raw[10:42])

    def to_base64(self) -> str:
        return base64.b64encode(PK_ALG + self.key_id + self.key).decode()


@dataclass(frozen=True)
class Signature:
    algorithm: bytes  # b"Ed" or b"ED"
    key_id: bytes
    signature: bytes  # 64 bytes
    trusted_comment: str
    global_signature: bytes  # 64 bytes
    untrusted_comment: str = ""

    @property
    def key_id_hex(self) -> str:
        return key_id_hex(self.key_id)

    @property
    def prehashed(self) -> bool:
        return self.algorithm == ALG_PREHASHED

    @classmethod
    def parse(cls, text: str) -> "Signature":
        lines = text.replace("\r\n", "\n").split("\n")
        lines = [ln for ln in lines if ln != ""]
        if len(lines) < 4:
            raise MinisignFormatError(f"signature has {len(lines)} non-empty lines, expected 4")
        if not lines[0].startswith(UNTRUSTED_PREFIX):
            raise MinisignFormatError("line 1 is not an untrusted comment")
        raw = _b64(lines[1], "signature line")
        if len(raw) != 74:
            raise MinisignFormatError(f"signature line is {len(raw)} bytes, expected 74")
        alg = raw[:2]
        if alg not in (ALG_LEGACY, ALG_PREHASHED):
            raise MinisignFormatError(f"unknown signature algorithm {alg!r}")
        if not lines[2].startswith(TRUSTED_PREFIX):
            raise MinisignFormatError("line 3 is not a trusted comment")
        glob = _b64(lines[3], "global signature line")
        if len(glob) != 64:
            raise MinisignFormatError(f"global signature is {len(glob)} bytes, expected 64")
        return cls(
            algorithm=alg,
            key_id=raw[2:10],
            signature=raw[10:74],
            trusted_comment=lines[2][len(TRUSTED_PREFIX) :],
            global_signature=glob,
            untrusted_comment=lines[0][len(UNTRUSTED_PREFIX) :].strip(),
        )

    @classmethod
    def parse_tauri(cls, text: str) -> "Signature":
        """A Tauri .sig: the minisign file, base64-encoded once more."""
        inner = _b64("".join(text.split()), "tauri signature")
        try:
            return cls.parse(inner.decode("utf-8"))
        except UnicodeDecodeError:
            raise MinisignFormatError("tauri signature does not decode to text") from None

    def to_text(self) -> str:
        return (
            f"{UNTRUSTED_PREFIX} {self.untrusted_comment}\n"
            + base64.b64encode(self.algorithm + self.key_id + self.signature).decode()
            + "\n"
            + TRUSTED_PREFIX
            + self.trusted_comment
            + "\n"
            + base64.b64encode(self.global_signature).decode()
            + "\n"
        )


@dataclass
class Verification:
    ok: bool
    key_id_matches: bool
    file_signature_ok: bool
    trusted_comment_ok: bool
    algorithm: str
    signature_key_id: str
    public_key_id: str
    trusted_comment: str
    reason: str

    def summary(self) -> str:
        return (
            f"alg={self.algorithm} sig_key_id={self.signature_key_id} pub_key_id={self.public_key_id} "
            f"key_id_match={self.key_id_matches} file_sig={self.file_signature_ok} "
            f"trusted_comment_sig={self.trusted_comment_ok}"
            + ("" if self.ok else f" reason={self.reason}")
        )


def _ed25519_ok(pub: bytes, message: bytes, sig: bytes) -> bool:
    try:
        VerifyKey(pub).verify(message, sig)
        return True
    except BadSignatureError:
        return False


def verify(
    pk: PublicKey,
    sig: Signature,
    data: bytes | None = None,
    blake2b512: bytes | None = None,
) -> Verification:
    """Verify a signature. Give the file bytes, or (prehashed only) its BLAKE2b-512.

    All three things must hold: key id matches, file signature verifies, and the global
    signature over signature||trusted_comment verifies. Each is reported separately so
    a failure says exactly which part broke.
    """
    if data is None and blake2b512 is None:
        raise ValueError("need data or blake2b512")
    key_match = sig.key_id == pk.key_id
    if sig.prehashed:
        digest = blake2b512 if blake2b512 is not None else hashlib.blake2b(data, digest_size=64).digest()
        if len(digest) != 64:
            raise ValueError("blake2b512 must be 64 bytes")
        message = digest
    else:
        if data is None:
            raise ValueError("a legacy 'Ed' signature signs the whole file; pass data")
        message = data
    file_ok = _ed25519_ok(pk.key, message, sig.signature)
    tc_ok = _ed25519_ok(pk.key, sig.signature + sig.trusted_comment.encode("utf-8"), sig.global_signature)
    reasons = []
    if not key_match:
        reasons.append(f"signature key id {sig.key_id_hex} is not the public key's {pk.key_id_hex}")
    if not file_ok:
        reasons.append("file signature does not verify")
    if not tc_ok:
        reasons.append("trusted comment signature does not verify")
    return Verification(
        ok=key_match and file_ok and tc_ok,
        key_id_matches=key_match,
        file_signature_ok=file_ok,
        trusted_comment_ok=tc_ok,
        algorithm=sig.algorithm.decode(),
        signature_key_id=sig.key_id_hex,
        public_key_id=pk.key_id_hex,
        trusted_comment=sig.trusted_comment,
        reason="; ".join(reasons) or "ok",
    )


# ── Signing. Used by the unit tests to make real signatures with a throwaway key. ──


def generate(key_id: bytes | None = None, seed: bytes | None = None) -> tuple[SigningKey, PublicKey]:
    sk = SigningKey(seed) if seed is not None else SigningKey.generate()
    kid = key_id if key_id is not None else hashlib.sha256(bytes(sk.verify_key)).digest()[:8]
    return sk, PublicKey(key_id=kid, key=bytes(sk.verify_key))


def sign(
    sk: SigningKey,
    key_id: bytes,
    data: bytes,
    trusted_comment: str = "timestamp:0",
    prehashed: bool = True,
    untrusted_comment: str = "signature from minisign secret key",
) -> Signature:
    alg = ALG_PREHASHED if prehashed else ALG_LEGACY
    message = hashlib.blake2b(data, digest_size=64).digest() if prehashed else data
    s = sk.sign(message).signature
    g = sk.sign(s + trusted_comment.encode("utf-8")).signature
    return Signature(
        algorithm=alg,
        key_id=key_id,
        signature=s,
        trusted_comment=trusted_comment,
        global_signature=g,
        untrusted_comment=untrusted_comment,
    )


def find_key(sig: Signature, keys: dict[str, PublicKey]) -> str | None:
    """Name of the key (from a {name: PublicKey} map) whose id matches the signature."""
    for name, pk in keys.items():
        if pk.key_id == sig.key_id:
            return name
    return None
