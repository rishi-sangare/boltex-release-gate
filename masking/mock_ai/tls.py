"""Self-signed TLS certificate for the mock page, generated at run time into the cache.

Some AI hostnames are HSTS-preloaded, so a browser only talks to them over HTTPS. For the
automated run we point a hostname at 127.0.0.1 with Chrome's --host-resolver-rules and
accept this certificate with --ignore-certificate-errors in a throwaway profile. Nothing
is added to any trust store.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from .. import paths

# Hostnames the shipped extension treats as AI sites by default (from its published
# manifest.json / managed_schema.json), plus local aliases.
AI_HOSTS = [
    "chatgpt.com", "chat.openai.com", "claude.ai", "gemini.google.com",
    "copilot.microsoft.com", "perplexity.ai",
]
LOCAL_HOSTS = ["localhost", "chat.localhost", "mock-chat.test"]


def ensure_cert(hosts: list[str] | None = None, directory: Path | None = None) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    directory = directory or paths.TLS
    hosts = hosts or (LOCAL_HOSTS + AI_HOSTS)
    cert_p, key_p = directory / "mock-chat.crt", directory / "mock-chat.key"
    stamp_p = directory / "hosts.txt"
    want = "\n".join(sorted(set(hosts)))
    if cert_p.exists() and key_p.exists() and stamp_p.exists() and stamp_p.read_text() == want:
        return cert_p, key_p
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Mock Chat local test certificate")])
    sans = [x509.DNSName(h) for h in sorted(set(hosts))]
    sans += [x509.IPAddress(ipaddress.ip_address("127.0.0.1")), x509.IPAddress(ipaddress.ip_address("::1"))]
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_p.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    key_p.chmod(0o600)
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    stamp_p.write_text(want)
    return cert_p, key_p
