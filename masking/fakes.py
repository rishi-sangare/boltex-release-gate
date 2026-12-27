"""Fake secret and PII values with the right shape and checksums.

Every function takes a seeded `random.Random`, so the corpus is reproducible. Rules:

- Payment cards: only numbers that card networks and payment providers publish for
  testing (Stripe, Braintree and PayPal sandbox docs). They cannot be charged.
- Stripe keys: test-mode prefixes only (sk_test_, rk_test_).
- SSN-shaped: area 000 or 9xx with group 01-49, ranges the SSA never issues (and 9xx with
  that group is not an ITIN either).
- Aadhaar-shaped: prefix 9999, as used by UIDAI's developer sandbox test numbers, with a
  valid Verhoeff check digit.
- IBANs: example bank codes from the ECBS/SWIFT documentation, random account numbers,
  valid mod-97 check digits.
- Emails at RFC 2606 domains (example.com/.org/.net, .test); phones in fictional ranges
  (US 555-0100..0199, UK Ofcom drama range 07700 900xxx).
- API keys and tokens: random values in spaces of 2^120 or more. The chance that one equals
  a live credential is negligible, and nothing here ever sends them to the issuing service.
- Private keys: real key material, derived deterministically from the seed with the
  `cryptography` library at run time, so they are throwaway keys nobody else has.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import string
import struct
import zlib

B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
ALNUM = string.ascii_letters + string.digits
B64URL = ALNUM + "-_"
B32 = string.ascii_uppercase + "234567"


def rand(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


# ---------------------------------------------------------------- checksums


def luhn_ok(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if len(d) < 12:
        return False
    total = 0
    for i, x in enumerate(reversed(d)):
        if i % 2 == 1:
            x *= 2
            if x > 9:
                x -= 9
        total += x
    return total % 10 == 0


_V_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_V_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_V_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_ok(digits: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _V_D[c][_V_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_digit(digits: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _V_D[c][_V_P[(i + 1) % 8][int(ch)]]
    return str(_V_INV[c])


IBAN_LENGTHS = {"GB": 22, "DE": 22, "NL": 18, "FR": 27, "ES": 24, "IT": 27, "BE": 16, "CH": 21, "IE": 22}


def _iban_num(s: str) -> int:
    return int("".join(str(int(ch, 36)) for ch in s))


def iban_ok(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    if len(s) < 15 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    if IBAN_LENGTHS.get(s[:2], len(s)) != len(s):
        return False
    return _iban_num(s[4:] + s[:4]) % 97 == 1


def iban_make(country: str, bban: str) -> str:
    check = 98 - _iban_num(bban + country + "00") % 97
    return f"{country}{check:02d}{bban}"


def b62(n: int, width: int) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = B62[r] + out
    return out.rjust(width, "0")


def ghp_checksum(body30: str) -> str:
    """GitHub classic token checksum: base62(crc32(random part)), 6 chars, as publicly described."""
    return b62(zlib.crc32(body30.encode()) & 0xFFFFFFFF, 6)


def ghp_ok(token: str) -> bool:
    if len(token) != 40 or token[3] != "_":
        return False
    body = token[4:]
    return ghp_checksum(body[:30]) == body[30:]


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


# ---------------------------------------------------------------- API keys and tokens


def aws_access_key_id(rng):
    return "AKIA" + rand(rng, B32, 16)


def aws_secret_key(rng):
    return rand(rng, ALNUM + "/+", 40)


def github_pat_classic(rng):
    body = rand(rng, ALNUM, 30)
    return "ghp_" + body + ghp_checksum(body)


def github_pat_fine(rng):
    return "github_pat_" + rand(rng, ALNUM, 22) + "_" + rand(rng, ALNUM, 59)


def stripe_secret(rng):
    if rng.random() < 0.5:
        return "sk_test_" + rand(rng, ALNUM, 24)
    return "sk_test_51" + rand(rng, ALNUM, 97)


def stripe_restricted(rng):
    return "rk_test_51" + rand(rng, ALNUM, 97)


def openai_key(rng):
    if rng.random() < 0.6:
        return "sk-proj-" + rand(rng, B64URL, 156)
    return "sk-" + rand(rng, ALNUM, 20) + "T3BlbkFJ" + rand(rng, ALNUM, 20)


def anthropic_key(rng):
    return "sk-ant-api03-" + rand(rng, B64URL, 93) + "AA"


def slack_token(rng):
    kind = rng.choice(["xoxb", "xoxp", "xoxb"])
    if kind == "xoxb":
        return f"xoxb-{rand(rng, string.digits, 12)}-{rand(rng, string.digits, 13)}-{rand(rng, ALNUM, 24)}"
    return (
        f"xoxp-{rand(rng, string.digits, 12)}-{rand(rng, string.digits, 12)}-"
        f"{rand(rng, string.digits, 13)}-{rand(rng, string.hexdigits.lower()[:16], 32)}"
    )


def slack_webhook(rng):
    up = string.ascii_uppercase + string.digits
    return f"https://hooks.slack.com/services/T{rand(rng, up, 8)}/B{rand(rng, up, 10)}/{rand(rng, ALNUM, 24)}"


def google_api_key(rng):
    return "AIza" + rand(rng, B64URL, 35)


def jwt_hs256(rng):
    header = {"alg": "HS256", "typ": "JWT"}
    iat = 1_780_000_000 + rng.randrange(0, 10_000_000)
    payload = {
        "sub": f"user-{rng.randrange(10000, 99999)}",
        "name": "Test User",
        "role": rng.choice(["admin", "member", "billing"]),
        "iss": "https://auth.example.test",
        "iat": iat,
        "exp": iat + 3600,
    }
    key = rng.randbytes(32)  # fake signing key, never stored
    h = b64u(json.dumps(header, separators=(",", ":")).encode())
    p = b64u(json.dumps(payload, separators=(",", ":")).encode())
    sig = b64u(hmac.new(key, f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def session_value(rng):
    return rand(rng, string.ascii_lowercase + string.digits, 32)


def bearer_token(rng):
    return rand(rng, B64URL, 43)


def password(rng):
    parts = [rand(rng, string.ascii_letters, 5), rand(rng, string.digits, 3), rng.choice("!*_-~"),
             rand(rng, string.ascii_letters + string.digits, 5)]
    rng.shuffle(parts)
    return "".join(parts)


# ---------------------------------------------------------------- private keys


def _is_probable_prime(n: int, rng: random.Random) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(24):
        a = rng.randrange(2, n - 2)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, rng: random.Random) -> int:
    while True:
        n = rng.getrandbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(n, rng):
            return n


def rsa_key(rng: random.Random, bits: int = 2048):
    """A real RSA key derived from the seeded RNG (throwaway, reproducible)."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    e = 65537
    while True:
        p, q = _prime(bits // 2, rng), _prime(bits // 2, rng)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e and (p * q).bit_length() == bits:
            break
    d = pow(e, -1, phi)
    nums = rsa.RSAPrivateNumbers(
        p=p, q=q, d=d,
        dmp1=rsa.rsa_crt_dmp1(d, p), dmq1=rsa.rsa_crt_dmq1(d, q), iqmp=rsa.rsa_crt_iqmp(p, q),
        public_numbers=rsa.RSAPublicNumbers(e, p * q),
    )
    return nums.private_key()


def ec_key(rng: random.Random):
    from cryptography.hazmat.primitives.asymmetric import ec

    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    return ec.derive_private_key(rng.randrange(1, order), ec.SECP256R1())


def ed25519_key(rng: random.Random):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))


def pem_private(key, fmt: str) -> str:
    from cryptography.hazmat.primitives import serialization as s

    f = {"traditional": s.PrivateFormat.TraditionalOpenSSL, "pkcs8": s.PrivateFormat.PKCS8}[fmt]
    return key.private_bytes(s.Encoding.PEM, f, s.NoEncryption()).decode().strip()


def pem_public(key) -> str:
    from cryptography.hazmat.primitives import serialization as s

    return key.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo).decode().strip()


def ssh_public(key, comment: str) -> str:
    from cryptography.hazmat.primitives import serialization as s

    return key.public_key().public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH).decode() + " " + comment


# ---------------------------------------------------------------- PII and payment


# Published test numbers (Stripe docs "Testing", Braintree/PayPal sandbox docs).
TEST_CARDS = [
    ("visa", "4242424242424242"), ("visa", "4000056655665556"), ("visa", "4111111111111111"),
    ("visa", "4012888888881881"), ("mastercard", "5555555555554444"), ("mastercard", "2223003122003222"),
    ("mastercard", "5200828282828210"), ("mastercard", "5105105105105100"), ("amex", "378282246310005"),
    ("amex", "371449635398431"), ("discover", "6011111111111117"), ("diners", "3056930009020004"),
    ("diners", "36227206271667"), ("jcb", "3566002020360505"), ("unionpay", "6200000000000005"),
]


def card_format(num: str, style: str) -> str:
    if style == "plain":
        return num
    sep = " " if style == "spaces" else "-"
    if len(num) == 15:
        return sep.join([num[:4], num[4:10], num[10:]])
    if len(num) == 14:
        return sep.join([num[:4], num[4:10], num[10:]])
    return sep.join(num[i:i + 4] for i in range(0, len(num), 4))


IBAN_EXAMPLES = [("GB", "WEST", 6, 8), ("GB", "NWBK", 6, 8), ("DE", "37040044", 0, 10), ("NL", "ABNA", 0, 10)]


def iban(rng) -> str:
    country, bank, sort_len, acct_len = rng.choice(IBAN_EXAMPLES)
    bban = bank + rand(rng, string.digits, sort_len) + rand(rng, string.digits, acct_len)
    return iban_make(country, bban)


def iban_spaced(i: str) -> str:
    return " ".join(i[k:k + 4] for k in range(0, len(i), 4))


def aadhaar(rng) -> str:
    body = "9999" + rand(rng, string.digits, 7)
    return body + verhoeff_digit(body)


def pan(rng) -> str:
    return rand(rng, string.ascii_uppercase, 3) + "P" + rng.choice(string.ascii_uppercase) + \
        rand(rng, string.digits, 4) + rng.choice(string.ascii_uppercase)


def ssn_shaped(rng) -> str:
    area = "000" if rng.random() < 0.5 else "9" + rand(rng, string.digits, 2)
    return f"{area}-{rng.randrange(1, 50):02d}-{rng.randrange(1, 10000):04d}"


FIRST = ["alex", "priya", "sam", "jordan", "mei", "omar", "lena", "ravi", "noah", "zoe"]
LAST = ["patel", "nguyen", "garcia", "kim", "silva", "okafor", "berg", "shah", "lopez", "chen"]


def email(rng) -> str:
    dom = rng.choice(["example.com", "example.org", "example.net", "mail.example.test"])
    return f"{rng.choice(FIRST)}.{rng.choice(LAST)}{rng.randrange(1, 99)}@{dom}"


def phone(rng) -> str:
    c = rng.random()
    if c < 0.5:
        return f"+1 ({rng.randrange(201, 989)}) 555-01{rng.randrange(0, 100):02d}"
    return f"+44 7700 900{rng.randrange(0, 1000):03d}"


# ---------------------------------------------------------------- benign look-alikes


def luhn_fail(rng) -> str:
    while True:
        n = rng.choice("3456") + rand(rng, string.digits, 15)
        if not luhn_ok(n):
            return n


def tiny_png_b64(rng, w: int = 8, h: int = 8) -> str:
    raw = b"".join(b"\x00" + rng.randbytes(w * 3) for _ in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")
    return base64.b64encode(png).decode()
