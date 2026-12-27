"""Sealed private artifacts.

CI runners cannot keep a secret from the logs and artifacts of a public repo, but security
details found on a runner still need to reach Rishi so he can verify them himself. So the
runner encrypts its private/ folder to a public key (libsodium sealed box: X25519 +
XSalsa20-Poly1305, anonymous sender) and uploads only ciphertext, kept for one day. Only the
private key in the git-ignored private/seal.key can open it.

  uv run gate seal-keygen                       # once: writes private/seal.key, .github/seal.pub
  uv run gate seal --in DIR --out DIR           # on the runner
  uv run gate unseal --in DIR [--out private/sealed]   # locally
"""

from __future__ import annotations

import base64
import io
import struct
import tarfile
from pathlib import Path

from nacl.public import PrivateKey, PublicKey, SealedBox

from . import config

PUB_PATH = config.REPO_ROOT / ".github" / "seal.pub"
KEY_PATH = config.PRIVATE_DIR / "seal.key"


def keygen() -> str:
    if KEY_PATH.exists():
        raise SystemExit(f"{KEY_PATH} exists; refusing to overwrite")
    sk = PrivateKey.generate()
    KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
    KEY_PATH.write_text(base64.b64encode(bytes(sk)).decode() + "\n")
    KEY_PATH.chmod(0o600)
    pub = base64.b64encode(bytes(sk.public_key)).decode()
    PUB_PATH.write_text(pub + "\n")
    return pub


BLOB = "private.tar.sealed"
PAD = 256 * 1024  # ciphertext size is rounded up to this, so it says little about what is inside


def seal_dir(src: Path, out: Path, pub_b64: str | None = None) -> int:
    """Seal src (which may be missing or empty) into one padded blob, out/private.tar.sealed.

    Every job uploads exactly one blob of the same name, so whether private details exist, how
    many files there are and what they are called is not visible from the artifact.
    Returns the number of files sealed (for tests; the CLI does not print it)."""
    pub = PublicKey(base64.b64decode((pub_b64 or PUB_PATH.read_text()).strip()))
    buf = io.BytesIO()
    n = 0
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        if src.exists():
            for f in sorted(p for p in src.rglob("*") if p.is_file()):
                tar.add(f, arcname=str(f.relative_to(src)))
                n += 1
    raw = buf.getvalue()
    body = struct.pack(">Q", len(raw)) + raw
    body += b"\0" * (-len(body) % PAD)
    out.mkdir(parents=True, exist_ok=True)
    (out / BLOB).write_bytes(SealedBox(pub).encrypt(body))
    return n


def unseal_dir(src: Path, out: Path) -> int:
    sk = PrivateKey(base64.b64decode(KEY_PATH.read_text().strip()))
    box = SealedBox(sk)
    n = 0
    for f in sorted(src.rglob("*.sealed")):
        plain = box.decrypt(f.read_bytes())
        if f.name == BLOB:
            (size,) = struct.unpack(">Q", plain[:8])
            dest = out / f.parent.relative_to(src)
            dest.mkdir(parents=True, exist_ok=True)
            with tarfile.open(fileobj=io.BytesIO(plain[8 : 8 + size]), mode="r:gz") as tar:
                members = tar.getmembers()
                tar.extractall(dest, filter="data")
            n += sum(1 for m in members if m.isfile())
            continue
        # Older runs sealed each file separately.
        rel = f.relative_to(src)
        dest = out / str(rel)[: -len(".sealed")]
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(plain)
        n += 1
    return n
