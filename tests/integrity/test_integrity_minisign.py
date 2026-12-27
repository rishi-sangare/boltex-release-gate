"""Unit tests for checks.integrity.minisign, using signatures made with a throwaway key."""

import base64
import hashlib

import pytest

from checks.integrity import minisign as ms

DATA = b"Boltex test payload\n" * 1000


@pytest.fixture(scope="module")
def keypair():
    return ms.generate(key_id=bytes.fromhex("72e5bdedbe99beec"), seed=b"\x01" * 32)


def roundtrip(sig: ms.Signature) -> ms.Signature:
    return ms.Signature.parse(sig.to_text())


@pytest.mark.parametrize("prehashed", [True, False])
def test_good_signature_verifies(keypair, prehashed):
    sk, pk = keypair
    sig = roundtrip(ms.sign(sk, pk.key_id, DATA, "timestamp:1 file:x", prehashed=prehashed))
    v = ms.verify(pk, sig, data=DATA)
    assert v.ok, v.summary()
    assert v.algorithm == ("ED" if prehashed else "Ed")


def test_prehashed_with_digest_only(keypair):
    sk, pk = keypair
    sig = ms.sign(sk, pk.key_id, DATA)
    v = ms.verify(pk, sig, blake2b512=hashlib.blake2b(DATA, digest_size=64).digest())
    assert v.ok


def test_legacy_needs_data(keypair):
    sk, pk = keypair
    sig = ms.sign(sk, pk.key_id, DATA, prehashed=False)
    with pytest.raises(ValueError):
        ms.verify(pk, sig, blake2b512=b"\0" * 64)


@pytest.mark.parametrize("prehashed", [True, False])
def test_flipped_byte_in_file_fails(keypair, prehashed):
    sk, pk = keypair
    sig = ms.sign(sk, pk.key_id, DATA, prehashed=prehashed)
    bad = bytearray(DATA)
    bad[1234] ^= 0x01
    v = ms.verify(pk, sig, data=bytes(bad))
    assert not v.ok
    assert not v.file_signature_ok
    assert v.trusted_comment_ok and v.key_id_matches


def test_edited_trusted_comment_fails(keypair):
    sk, pk = keypair
    text = ms.sign(sk, pk.key_id, DATA, "timestamp:1 file:real.dmg").to_text()
    text = text.replace("file:real.dmg", "file:evil.dmg")
    v = ms.verify(pk, ms.Signature.parse(text), data=DATA)
    assert not v.ok
    assert v.file_signature_ok
    assert not v.trusted_comment_ok


def test_untrusted_comment_is_not_covered(keypair):
    sk, pk = keypair
    text = ms.sign(sk, pk.key_id, DATA).to_text()
    text = text.replace("signature from minisign secret key", "anything at all")
    assert ms.verify(pk, ms.Signature.parse(text), data=DATA).ok


def test_wrong_key_id_fails(keypair):
    sk, pk = keypair
    sig = ms.sign(sk, b"\xaa" * 8, DATA)  # same secret, different id in the signature
    v = ms.verify(pk, sig, data=DATA)
    assert not v.ok
    assert not v.key_id_matches
    assert v.file_signature_ok


def test_other_key_fails(keypair):
    sk, pk = keypair
    sk2, pk2 = ms.generate(key_id=pk.key_id, seed=b"\x02" * 32)  # same id, other key
    v = ms.verify(pk, ms.sign(sk2, pk.key_id, DATA), data=DATA)
    assert not v.ok and not v.file_signature_ok and not v.trusted_comment_ok


def test_key_id_hex_is_little_endian():
    # BOLT_MINISIGN_PUBKEY from install.sh; install.sh's own comment names it ECBE99BEEDBDE572.
    pk = ms.PublicKey.parse("RWRy5b3tvpm+7D6NivaAYoCh3DmRxotJEYxoInIC2BEmEPdz6s7G21Dc")
    assert pk.key_id_hex == "ECBE99BEEDBDE572"
    assert pk.to_base64() == "RWRy5b3tvpm+7D6NivaAYoCh3DmRxotJEYxoInIC2BEmEPdz6s7G21Dc"


def test_pubkey_file_form(keypair):
    _, pk = keypair
    assert ms.PublicKey.parse(f"untrusted comment: minisign public key\n{pk.to_base64()}\n") == pk


def test_tauri_double_base64(keypair):
    sk, pk = keypair
    sig = ms.sign(sk, pk.key_id, DATA, "timestamp:1\tfile:Boltex.app.tar.gz",
                  untrusted_comment="signature from tauri secret key")
    wrapped = base64.b64encode(sig.to_text().encode()).decode()
    parsed = ms.Signature.parse_tauri(wrapped)
    assert parsed == sig
    assert ms.verify(pk, parsed, data=DATA).ok


@pytest.mark.parametrize(
    "text",
    [
        "",
        "untrusted comment: x\nnotbase64!!\ntrusted comment: y\nAAAA\n",
        "untrusted comment: x\n" + base64.b64encode(b"Ed" + b"\0" * 10).decode() + "\ntrusted comment: y\n"
        + base64.b64encode(b"\0" * 64).decode(),
        "untrusted comment: x\n" + base64.b64encode(b"XX" + b"\0" * 72).decode() + "\ntrusted comment: y\n"
        + base64.b64encode(b"\0" * 64).decode(),
    ],
)
def test_malformed_signatures_rejected(text):
    with pytest.raises(ms.MinisignFormatError):
        ms.Signature.parse(text)


def test_malformed_pubkey_rejected():
    with pytest.raises(ms.MinisignFormatError):
        ms.PublicKey.parse(base64.b64encode(b"Xx" + b"\0" * 40).decode())
    with pytest.raises(ms.MinisignFormatError):
        ms.PublicKey.parse(base64.b64encode(b"Ed" + b"\0" * 10).decode())


def test_find_key(keypair):
    sk, pk = keypair
    _, other = ms.generate(key_id=b"\x01" * 8, seed=b"\x03" * 32)
    sig = ms.sign(sk, pk.key_id, DATA)
    assert ms.find_key(sig, {"other": other, "mine": pk}) == "mine"
    assert ms.find_key(sig, {"other": other}) is None
