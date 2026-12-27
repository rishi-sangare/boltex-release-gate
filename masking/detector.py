"""Reference detector: simple regex + checksum rules. NOT Boltex.

It exists for two reasons only:
1. to prove the measurement pipeline end to end (corpus -> mock AI page -> capture -> score)
   without the product, and
2. to check that the corpus's must-not-flag items contain nothing secret-shaped.

It was written alongside the corpus, so its numbers on this corpus say nothing about how
good it is in the wild. Never compare it with Boltex as if it were a benchmark.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

from . import fakes as F

PLACEHOLDER = re.compile(
    r"^(your[-_ ]|<|\$\{|x{4,}|changeme$|placeholder$|password$|secret$|example|dummy|redacted|\*{3,}|\.\.\.)", re.I
)


@dataclass(frozen=True)
class Hit:
    type: str
    start: int
    end: int


def _jwt_ok(tok: str) -> bool:
    try:
        h = tok.split(".")[0]
        return "alg" in json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
    except Exception:
        return False


def _card_ok(s: str) -> bool:
    d = re.sub(r"\D", "", s)
    if not 13 <= len(d) <= 19 or not F.luhn_ok(d):
        return False
    return bool(re.match(r"4|5[1-5]|2[2-7]|3[47]|3[068]|35|6011|64[4-9]|65|62", d))


# (type, compiled regex, group holding the secret, validator or None)
RULES: list[tuple[str, re.Pattern, int, object]] = [
    ("private-key-pem", re.compile(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?)PRIVATE KEY-----"
                                   r"[\s\S]+?-----END \1PRIVATE KEY-----"), 0, None),
    ("github-pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"), 0, F.ghp_ok),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b"), 0, None),
    ("stripe-secret-key", re.compile(r"\bsk_(?:test|live)_[A-Za-z0-9]{24,}\b"), 0, None),
    ("stripe-restricted-key", re.compile(r"\brk_(?:test|live)_[A-Za-z0-9]{24,}\b"), 0, None),
    ("anthropic-api-key", re.compile(r"\bsk-ant-(?:api|admin)\d\d-[A-Za-z0-9_-]{80,}"), 0, None),
    ("openai-api-key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"), 0, None),
    ("slack-token", re.compile(r"\bxox[abposr]-[0-9A-Za-z-]{20,}"), 0, None),
    ("slack-token", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"), 0, None),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"), 0, None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}"), 0, _jwt_ok),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z2-7]{16}\b"), 0, None),
    ("aws-access-key", re.compile(r"(?i)(?:aws_?secret_?access_?key|secret[ _]?key|secret)\W{1,5}([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"), 1, None),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/-]{20,}=*)"), 1, None),
    ("cookie", re.compile(r"(?i)\b((?:__secure-|__host-)?(?:session|sessionid|sid|csrftoken|auth_token|token|auth))=([A-Za-z0-9._~+/-]{16,})"), 2, None),
    ("db-url", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]*:([^\s@/]+)@[^\s/]+"), 1,
     lambda s: not PLACEHOLDER.match(s)),
    ("env-block", re.compile(r"(?im)^[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*=([^\s#]+)$"), 1,
     lambda s: not PLACEHOLDER.match(s)),
    ("bearer-token", re.compile(r"(?i)(?:bearer|token)[^\n]{0,40}?[\s:=\"'`]([A-Za-z0-9._~+/-]{32,})"), 1, None),
    ("password-inline", re.compile(r"(?i)\b(?:password|passwd|pwd)\b(?:[^\n]{0,30}?\bis)?\s*[:=]?\s*([A-Za-z0-9_!*~-][^\s\"'<>]{7,})"), 1,
     lambda s: not PLACEHOLDER.match(s) and sum(bool(re.search(p, s)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")) >= 3),
    ("card-test", re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"), 0, _card_ok),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"), 0, F.iban_ok),
    ("aadhaar", re.compile(r"(?<!\d)(?<!\d[ -])[2-9]\d{3} ?\d{4} ?\d{4}(?![ -]?\d)"), 0, lambda s: F.verhoeff_ok(s.replace(" ", ""))),
    ("pan", re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b"), 0, None),
    ("ssn-shaped", re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])"), 0, None),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0, None),
    ("phone", re.compile(r"\+1 \(\d{3}\) \d{3}-\d{4}|\+44 ?7\d{3} ?\d{6}|\b07\d{3} ?\d{6}\b"), 0, None),
]


def detect(text: str) -> list[Hit]:
    hits: list[Hit] = []
    for type_, rx, group, ok in RULES:
        for m in rx.finditer(text):
            s, e = m.span(group)
            val = text[s:e]
            if ok is not None and not ok(val):
                continue
            hits.append(Hit(type_, s, e))
    # drop hits fully inside an earlier, longer hit (e.g. a key inside a PEM or a URL)
    hits.sort(key=lambda h: (h.start, -(h.end - h.start)))
    out: list[Hit] = []
    for h in hits:
        if out and h.start >= out[-1].start and h.end <= out[-1].end:
            continue
        out.append(h)
    return out


def redact(text: str, keep_last4_cards: bool = True) -> str:
    """Replace detected spans. Cards keep their last 4 digits, like most real masking."""
    out, pos = [], 0
    for h in sorted(detect(text), key=lambda h: h.start):
        if h.start < pos:
            continue
        out.append(text[pos:h.start])
        val = text[h.start:h.end]
        if h.type == "card-test" and keep_last4_cards:
            out.append("**** " + re.sub(r"\D", "", val)[-4:])
        else:
            out.append(f"[REDACTED:{h.type}]")
        pos = h.end
    out.append(text[pos:])
    return "".join(out)
