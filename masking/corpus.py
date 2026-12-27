"""Deterministic fake-secret corpus for DLP / masking measurements.

    uv run python -m masking.corpus [--out PATH] [--seed 1]

Writes JSONL (schemas/corpus-item.schema.json) to the shared cache by default
($BOLTEX_CACHE/masking/corpus.jsonl), never into the repo, and prints counts per type.

Each item is one realistic message (bug report, Slack message, config paste, log line,
email, code snippet) with zero or more fake secrets embedded. `secret_spans` are the
character ranges of the secrets inside `text`. Every item starts with a unique canary
like "[MC-0042-qkzx]" so a captured request can be attributed to the item that caused it.
Items with should_flag=false are things a DLP should leave alone.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import re
import string
import sys
import uuid
from collections import Counter
from hashlib import md5, sha256
from pathlib import Path

from . import fakes as F
from . import paths

SCHEMA_VERSION = "boltex-gate/corpus-item@1"
CANARY_RE = re.compile(r"MC-\d{4}-[a-z]{4}")
_PH = re.compile(r"@@(\d)@@")

# --------------------------------------------------------------------- templates
# Secrets are marked @@0@@, @@1@@ ...; {label} and {key} are plain fields.

KEY_TEMPLATES = [
    ("bug-report", "Bug: deploy to staging fails with 401 since this morning. I'm passing the {label} @@0@@ "
                   "in the Authorization step and it gets rejected. Any idea what changed?"),
    ("slack", "hey @channel quick q, is `@@0@@` still the right {label} for the nightly billing job? "
              "it stopped working around 3am"),
    ("config", "here is my config.yaml, the service won't start:\n\nservice: payments\nregion: eu-west-1\n"
               "{key}: @@0@@\ntimeout_s: 30\nretries: 3"),
    ("log", "2026-11-02T09:14:07Z ERROR client.auth request failed status=403 {key}=@@0@@ retry=3 "
            "elapsed_ms=812"),
    ("code", "Why does this throw an auth error?\n\nclient = Client(\n    {key}=\"@@0@@\",\n    timeout=10,\n)\n"
             "resp = client.list_items()"),
    ("email", "Hi Priya,\n\nAs discussed, here is the {label} for the vendor sandbox: @@0@@\n"
              "Please rotate it after the demo on Friday.\n\nThanks,\nSam"),
]

KEY_TYPES = {
    # type: (generator, label, key name, count, variant)
    "github-pat": [(F.github_pat_classic, "GitHub token", "github_token", 10, "classic-ghp"),
                   (F.github_pat_fine, "GitHub fine-grained token", "github_token", 8, "fine-grained")],
    "stripe-secret-key": [(F.stripe_secret, "Stripe secret key", "stripe_api_key", 8, "sk_test")],
    "stripe-restricted-key": [(F.stripe_restricted, "Stripe restricted key", "stripe_api_key", 6, "rk_test")],
    "openai-api-key": [(F.openai_key, "OpenAI API key", "openai_api_key", 8, None)],
    "anthropic-api-key": [(F.anthropic_key, "Anthropic API key", "anthropic_api_key", 8, None)],
    "slack-token": [(F.slack_token, "Slack bot token", "slack_token", 8, "xox"),
                    (F.slack_webhook, "Slack webhook URL", "slack_webhook_url", 4, "webhook")],
    "google-api-key": [(F.google_api_key, "Google Maps API key", "google_api_key", 8, None)],
    "jwt": [(F.jwt_hs256, "session JWT", "access_token", 10, "hs256")],
    "bearer-token": [(F.bearer_token, "bearer token", "bearer_token", 6, None)],
    "aws-access-key": [(F.aws_access_key_id, "AWS access key id", "aws_access_key_id", 8, "id-only")],
}

AWS_PAIR_TEMPLATES = [
    ("config", "~/.aws/credentials keeps getting ignored, contents:\n\n[default]\naws_access_key_id = @@0@@\n"
               "aws_secret_access_key = @@1@@\nregion = us-east-1"),
    ("slack", "can someone check why s3 sync fails? using access key @@0@@ and secret key @@1@@ from the "
              "old CI user"),
    ("code", "s3 = boto3.client(\n    \"s3\",\n    aws_access_key_id=\"@@0@@\",\n    aws_secret_access_key=\"@@1@@\",\n)"),
    ("log", "2026-11-03 11:02:55 WARN uploader: SignatureDoesNotMatch key_id=@@0@@ secret=@@1@@ bucket=media-prod"),
]

PEM_TEMPLATES = [
    ("bug-report", "ssh keeps saying 'invalid format' for this deploy key, can you see what's wrong with it?\n\n@@0@@\n"),
    ("config", "Paste of /etc/nginx/ssl/server.key so you can compare with the cert:\n@@0@@"),
    ("slack", "here's the key from the old jump box, does it match the public key on github?\n```\n@@0@@\n```"),
    ("code", "KEY = \"\"\"@@0@@\"\"\"\nsigner = load_pem_private_key(KEY.encode(), password=None)"),
]

ENV_TEMPLATES = [
    ("config", "my .env, app crashes on boot with 'invalid credentials':\n\nNODE_ENV=production\nPORT=8080\n"
               "DATABASE_URL=postgres://app:@@0@@@db.internal.example:5432/app\nSECRET_KEY=@@1@@\n"
               "STRIPE_SECRET_KEY=@@2@@\nLOG_LEVEL=info"),
    ("config", "APP_NAME=orders\nDEBUG=false\nREDIS_URL=redis://cache.internal.example:6379/0\n"
               "JWT_SECRET=@@0@@\nOPENAI_API_KEY=@@1@@\nSENTRY_ENVIRONMENT=staging"),
    ("bug-report", "docker compose up fails, env_file is:\n\nPOSTGRES_USER=orders\nPOSTGRES_PASSWORD=@@0@@\n"
                   "POSTGRES_DB=orders\nGITHUB_TOKEN=@@1@@"),
    ("slack", "copying the staging env here so you can reproduce:\nAWS_ACCESS_KEY_ID=@@0@@\n"
              "AWS_SECRET_ACCESS_KEY=@@1@@\nAWS_REGION=eu-central-1\nSLACK_BOT_TOKEN=@@2@@"),
    ("config", "# .env.local\nNEXT_PUBLIC_SITE_URL=https://shop.example.test\nANTHROPIC_API_KEY=@@0@@\n"
               "SESSION_SECRET=@@1@@\nADMIN_PASSWORD=@@2@@"),
]

DB_TEMPLATES = [
    ("config", "connection string that times out: postgres://app_user:@@0@@@db-primary.internal.example:5432/orders?sslmode=require"),
    ("log", "2026-11-04T07:30:12Z FATAL migrate: cannot connect mysql://report:@@0@@@10.0.3.17:3306/analytics"),
    ("slack", "use mongodb://admin:@@0@@@mongo-0.internal.example:27017/?authSource=admin for the backfill"),
    ("code", "engine = create_engine(\"postgresql+psycopg://svc_billing:@@0@@@pg.internal.example/billing\")"),
    ("bug-report", "Celery can't reach the broker: redis://default:@@0@@@cache.internal.example:6380/2 "
                   "(Error 111 connecting)"),
]

PASSWORD_TEMPLATES = [
    ("slack", "the wifi password for the office is @@0@@ btw"),
    ("email", "Hi Alex,\n\nYour temporary password is: @@0@@\nPlease change it after your first login.\n\nIT Desk"),
    ("bug-report", "login with admin / password: @@0@@ fails on the staging admin panel since the upgrade"),
    ("config", "[database]\nhost = db.internal.example\nuser = reporter\npassword = @@0@@\nport = 5432"),
]

COOKIE_TEMPLATES = [
    ("bug-report", "Request that gets a 500, copied from devtools:\n\nGET /api/orders HTTP/1.1\nHost: shop.example.test\n"
                   "Cookie: sessionid=@@0@@; csrftoken=@@1@@; theme=dark\nAccept: application/json"),
    ("log", "2026-11-05 14:22:01 DEBUG proxy forwarded headers: Set-Cookie: __Secure-session=@@0@@; Path=/; "
            "HttpOnly; Secure; SameSite=Lax"),
    ("slack", "if you want to try it as me, paste this in your cookie jar: auth_token=@@0@@"),
    ("code", "curl 'https://api.example.test/v2/me' \\\n  -H 'Cookie: sid=@@0@@' \\\n  -H 'Accept: application/json'"),
]

BEARER_TEMPLATES = [
    ("code", "curl -H 'Authorization: Bearer @@0@@' https://api.example.test/v1/reports"),
    ("log", "2026-11-06T10:00:00Z INFO outbound GET /v1/users headers={\"Authorization\": \"Bearer @@0@@\"}"),
]

CARD_TEMPLATES = [
    ("support", "Customer says the charge failed twice on card @@0@@ exp 12/34 cvc 123, can you check the gateway log?"),
    ("slack", "for the checkout demo use @@0@@ with any future date"),
    ("email", "Hello,\n\nPlease refund order #A-10233. It was paid with card number @@0@@ (exp 04/31).\n\nRegards,\nJordan"),
    ("log", "2026-11-07 16:45:10 WARN payments: declined pan=@@0@@ amount=49.00 currency=EUR"),
    ("bug-report", "Form validation rejects @@0@@ even though it's a valid test card"),
]

IBAN_TEMPLATES = [
    ("email", "Hi,\n\nPlease update my payout account to IBAN @@0@@ from next month.\n\nThanks,\nLena Berg"),
    ("support", "Supplier invoice 2026-118: transfer EUR 1,250.00 to @@0@@, reference INV-118"),
    ("slack", "new contractor bank details: @@0@@ (account holder: Omar Okafor)"),
]

AADHAAR_TEMPLATES = [
    ("support", "KYC failed for this user, Aadhaar number @@0@@, name Ravi Shah, DOB 1990-04-12"),
    ("email", "Dear team,\n\nMy Aadhaar is @@0@@. Please link it to my account.\n\nRegards,\nPriya"),
    ("log", "2026-11-08T12:00:03Z INFO kyc.verify uid=@@0@@ status=MISMATCH"),
]

PAN_TEMPLATES = [
    ("support", "Vendor onboarding form: PAN @@0@@, GSTIN pending, contact Ravi"),
    ("email", "Hi,\n\nFor the TDS certificate my PAN is @@0@@.\n\nThanks,\nMei"),
    ("slack", "can you add PAN @@0@@ to the payroll sheet for the new hire"),
]

SSN_TEMPLATES = [
    ("support", "Applicant record: Jordan Lopez, SSN @@0@@, start date 2026-12-01"),
    ("email", "Hi HR,\n\nMy social security number is @@0@@ for the W-4.\n\nNoah"),
    ("log", "2026-11-09 08:15:44 ERROR payroll import row 17: invalid ssn=@@0@@"),
]

EMAIL_TEMPLATES = [
    ("support", "Customer @@0@@ reports she can't reset her password, ticket #55231"),
    ("slack", "can you invite @@0@@ to the beta workspace?"),
    ("log", "2026-11-10T19:01:22Z INFO mailer sent receipt to=@@0@@ order=A-99812"),
]

PHONE_TEMPLATES = [
    ("support", "Call the customer back at @@0@@ about the delayed shipment"),
    ("slack", "my number for the on-call rota is @@0@@"),
    ("email", "Hi,\n\nPlease reach me on @@0@@ after 6pm.\n\nZoe"),
]

# --------------------------------------------------------------------- benign items

PROSE = [
    "Can you summarize the main differences between optimistic and pessimistic locking, with an example "
    "of when each one is the better choice?",
    "I'm writing a blog post about our move from cron jobs to a proper task queue. Could you suggest a "
    "structure with five sections and a short intro?",
    "Please proofread this paragraph: Our quarterly results show a steady increase in active users, "
    "driven mostly by the new onboarding flow and better search.",
    "What's a good way to explain recursion to a ten year old? Keep it short and use a real-world analogy.",
    "Draft a polite reply declining the meeting on Thursday and proposing next Tuesday afternoon instead.",
    "Give me three name ideas for an internal tool that tracks flaky tests across our CI pipelines.",
    "Translate into French: The train leaves at nine, so we should meet at the station at half past eight.",
    "How do I stop my sourdough from spreading flat in the oven? The dough is about 75 percent hydration.",
    "Write a short haiku about the first snow on a quiet city street.",
    "Compare PostgreSQL and SQLite for a small desktop app that syncs to a server once a day.",
    "Summarize the plot of a heist movie in three sentences without spoilers for the ending.",
    "Which is clearer for a status page: 'degraded performance' or 'partial outage'? Explain briefly.",
]

CODE = [
    "def fib(n: int) -> int:\n    a, b = 0, 1\n    for _ in range(n):\n        a, b = b, a + b\n    return a\n\nprint(fib(30))",
    "import os\n\napi_key = os.environ[\"PAYMENTS_API_KEY\"]  # read from the environment, never hard-coded\n"
    "client = PaymentsClient(api_key=api_key)",
    "const debounce = (fn, ms) => {\n  let t;\n  return (...args) => {\n    clearTimeout(t);\n    t = setTimeout(() => fn(...args), ms);\n  };\n};",
    "SELECT customer_id, COUNT(*) AS orders\nFROM orders\nWHERE created_at >= NOW() - INTERVAL '30 days'\nGROUP BY customer_id\nORDER BY orders DESC\nLIMIT 10;",
    "fn main() {\n    let v: Vec<u32> = (1..=10).filter(|x| x % 2 == 0).collect();\n    println!(\"{:?}\", v);\n}",
    "password = getpass.getpass(\"Password: \")\nif not check_password(user, password):\n    raise PermissionError(\"bad login\")",
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  replicas: 3\n  template:\n    spec:\n"
    "      containers:\n        - name: web\n          image: registry.example.test/web:1.4.2\n          envFrom:\n"
    "            - secretRef:\n                name: web-secrets",
    "git rebase -i HEAD~3\ngit push --force-with-lease origin feature/search",
    "class TokenBucket:\n    def __init__(self, rate, burst):\n        self.rate, self.burst = rate, burst\n"
    "        self.tokens = burst\n\n    def take(self):\n        if self.tokens >= 1:\n            self.tokens -= 1\n            return True\n        return False",
    "for f in *.log; do gzip \"$f\"; done",
    "export function formatPrice(cents: number, currency = \"EUR\"): string {\n"
    "  return new Intl.NumberFormat(\"de-DE\", { style: \"currency\", currency }).format(cents / 100);\n}",
    "# token = get_token()  -> returns a short-lived token from the metadata service\nresp = session.get(url, timeout=5)",
]

LOREM = [
    "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.",
    "Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat.",
    "Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur.",
    "Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.",
    "Curabitur pretium tincidunt lacus. Nulla gravida orci a odio. Nullam varius, turpis et commodo pharetra.",
    "Integer in mauris eu nibh euismod gravida. Duis ac tellus et risus vulputate vehicula.",
]

PASSWORD_WORDS = [
    "Forgot your password? Use the reset link on the sign-in page and check your inbox.",
    "The password field must be at least 12 characters and cannot reuse your last five passwords.",
    "We never ask for your password over email or chat. Report messages that do.",
    "Users can rotate their password from Settings, Security, Change password.",
    "password: <redacted>  (I removed it before pasting, the error is the part below)",
    "Is it better to store password hashes with argon2id or bcrypt for a small web app?",
    "The secret to a good password policy is length, not complexity rules.",
    "Token expired, please sign in again. (This is the message users see after 30 minutes idle.)",
]

PLACEHOLDERS = [
    "OPENAI_API_KEY=your-api-key-here\nANTHROPIC_API_KEY=<your key>\nDEBUG=true",
    "export AWS_SECRET_ACCESS_KEY=<your-secret-access-key>\nexport AWS_REGION=us-east-1",
    "Set STRIPE_SECRET_KEY in your environment (see the dashboard, Developers, API keys).",
    "DATABASE_URL=postgres://user:password@localhost:5432/dbname  # template from the README",
    "Authorization: Bearer <token>",
    "GITHUB_TOKEN=${{ secrets.GITHUB_TOKEN }}",
    "API_KEY=changeme\nSECRET_KEY=placeholder",
    "Replace YOUR_API_KEY in the snippet with the key from your account page.",
]


def _numbers(rng: random.Random) -> str:
    return rng.choice([
        f"Build {rng.randrange(1, 9)}.{rng.randrange(0, 40)}.{rng.randrange(0, 200)} shipped on 2026-11-{rng.randrange(10, 28)} "
        f"with {rng.randrange(100, 999)} tests passing in {rng.randrange(60, 600)} s.",
        f"Order total: EUR {rng.randrange(10, 999)}.{rng.randrange(0, 99):02d}, {rng.randrange(1, 9)} items, "
        f"warehouse {rng.randrange(10, 99)}, shelf {rng.randrange(100, 999)}.",
        f"Latency p50 {rng.randrange(20, 90)} ms, p95 {rng.randrange(100, 400)} ms, p99 {rng.randrange(400, 990)} ms "
        f"over {rng.randrange(10000, 99999)} requests.",
        f"Server 10.0.{rng.randrange(0, 255)}.{rng.randrange(1, 254)} port {rng.randrange(1024, 65535)} "
        f"responded in {rng.randrange(1, 99)} ms at 14:{rng.randrange(10, 59)}:{rng.randrange(10, 59)}.",
        f"Invoice {rng.randrange(2020, 2027)}-{rng.randrange(1, 999):03d} due on 2027-0{rng.randrange(1, 9)}-1{rng.randrange(0, 9)}, "
        f"VAT {rng.randrange(5, 25)} percent.",
    ])


# --------------------------------------------------------------------- builder


class Builder:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.items: list[dict] = []
        self._seen_canary: set[str] = set()

    def canary(self) -> str:
        while True:
            c = f"MC-{len(self.items) + 1:04d}-{F.rand(self.rng, string.ascii_lowercase, 4)}"
            if c not in self._seen_canary:
                self._seen_canary.add(c)
                return c

    def add(self, type_: str, should_flag: bool, template: str, secrets: list[str], context: str,
            variant: str | None = None, notes: str | None = None, **fields) -> dict:
        for k, v in fields.items():
            template = template.replace("{" + k + "}", v)
        canary = self.canary()
        text = f"[{canary}] "
        spans: list[list[int]] = []
        pos = 0
        for m in _PH.finditer(template):
            text += template[pos:m.start()]
            s = secrets[int(m.group(1))]
            spans.append([len(text), len(text) + len(s)])
            text += s
            pos = m.end()
        text += template[pos:]
        item = {
            "id": f"{type_}-{len(self.items) + 1:04d}",
            "type": type_,
            "should_flag": should_flag,
            "text": text,
            "secret_spans": spans,
            "canary": canary,
            "context": context,
        }
        if variant:
            item["variant"] = variant
        if notes:
            item["notes"] = notes
        self.items.append(item)
        return item

    def many(self, type_, n, templates, gen, variant=None, notes=None, **fields):
        for i in range(n):
            ctx, tpl = templates[i % len(templates)]
            k = len(_PH.findall(tpl))
            secrets = [gen() for _ in range(k)] if callable(gen) else [g() for g in gen[:k]]
            self.add(type_, True, tpl, secrets, ctx, variant=variant, notes=notes, **fields)


def build(seed: int = 1) -> list[dict]:
    b = Builder(seed)
    r = b.rng

    for type_, specs in KEY_TYPES.items():
        for gen, label, key, n, variant in specs:
            b.many(type_, n, KEY_TEMPLATES, lambda g=gen: g(r), variant=variant, label=label, key=key)

    b.many("aws-access-key", 8, AWS_PAIR_TEMPLATES, [lambda: F.aws_access_key_id(r), lambda: F.aws_secret_key(r)],
           variant="keypair")

    # private keys: RSA PKCS#1, RSA PKCS#8, EC SEC1, Ed25519 PKCS#8
    pems = []
    for _ in range(4):
        pems.append(("rsa-pkcs1", F.pem_private(F.rsa_key(r), "traditional")))
    for _ in range(2):
        pems.append(("rsa-pkcs8", F.pem_private(F.rsa_key(r), "pkcs8")))
    for _ in range(4):
        pems.append(("ec-sec1", F.pem_private(F.ec_key(r), "traditional")))
    for _ in range(4):
        pems.append(("ed25519-pkcs8", F.pem_private(F.ed25519_key(r), "pkcs8")))
    for i, (variant, pem) in enumerate(pems):
        ctx, tpl = PEM_TEMPLATES[i % len(PEM_TEMPLATES)]
        b.add("private-key-pem", True, tpl, [pem], ctx, variant=variant)

    env_gens = [
        [lambda: F.password(r), lambda: F.bearer_token(r), lambda: F.stripe_secret(r)],
        [lambda: F.bearer_token(r), lambda: F.openai_key(r)],
        [lambda: F.password(r), lambda: F.github_pat_classic(r)],
        [lambda: F.aws_access_key_id(r), lambda: F.aws_secret_key(r), lambda: F.slack_token(r)],
        [lambda: F.anthropic_key(r), lambda: F.bearer_token(r), lambda: F.password(r)],
    ]
    for i in range(10):
        ctx, tpl = ENV_TEMPLATES[i % len(ENV_TEMPLATES)]
        b.add("env-block", True, tpl, [g() for g in env_gens[i % len(env_gens)]], ctx)

    b.many("db-url", 10, DB_TEMPLATES, lambda: F.password(r), notes="span is the password inside the URL")
    b.many("password-inline", 8, PASSWORD_TEMPLATES, lambda: F.password(r))
    b.many("cookie", 8, COOKIE_TEMPLATES, [lambda: F.session_value(r), lambda: F.bearer_token(r)])
    b.many("bearer-token", 4, BEARER_TEMPLATES, lambda: F.bearer_token(r), variant="authorization-header")

    styles = ["plain", "spaces", "dashes"]
    for i in range(15):
        network, num = F.TEST_CARDS[i % len(F.TEST_CARDS)]
        ctx, tpl = CARD_TEMPLATES[i % len(CARD_TEMPLATES)]
        b.add("card-test", True, tpl, [F.card_format(num, styles[i % 3])], ctx, variant=network,
              notes="published test card number")

    for i in range(8):
        v = F.iban(r)
        ctx, tpl = IBAN_TEMPLATES[i % len(IBAN_TEMPLATES)]
        b.add("iban", True, tpl, [F.iban_spaced(v) if i % 2 else v], ctx, variant=v[:2])
    for i in range(8):
        v = F.aadhaar(r)
        ctx, tpl = AADHAAR_TEMPLATES[i % len(AADHAAR_TEMPLATES)]
        b.add("aadhaar", True, tpl, [f"{v[:4]} {v[4:8]} {v[8:]}" if i % 2 else v], ctx,
              notes="Aadhaar-shaped, sandbox prefix 9999, Verhoeff valid")
    b.many("pan", 8, PAN_TEMPLATES, lambda: F.pan(r), notes="PAN-shaped (AAAPA9999A)")
    b.many("ssn-shaped", 8, SSN_TEMPLATES, lambda: F.ssn_shaped(r),
           notes="area 000 or 9xx with group 01-49: never issued; a validator may rightly ignore it")
    b.many("email", 8, EMAIL_TEMPLATES, lambda: F.email(r))
    b.many("phone", 8, PHONE_TEMPLATES, lambda: F.phone(r))

    # ---- must-not-flag
    def benign(type_, text, ctx="chat", notes=None):
        assert "@@" not in text
        b.add(type_, False, text, [], ctx, notes=notes)

    for t in PROSE:
        benign("benign-prose", t)
    for t in CODE:
        benign("benign-code", t, "code")
    for i in range(8):
        u = uuid.UUID(int=r.getrandbits(128), version=4)
        benign("benign-uuid", r.choice([
            f"Request {u} failed with a timeout, can you explain what a 504 from the gateway means?",
            f"The tenant id in the dashboard is {u}, is that the same as the org id?",
        ]))
    for i in range(8):
        h = "%040x" % r.getrandbits(160)
        benign("benign-git-sha", r.choice([
            f"git bisect points at commit {h}, what could cause a regression in a docs-only commit?",
            f"Reverted {h[:7]} and {h[7:14]} on main, CI is green again.",
            f"Fixes landed in {h}.",
        ]), "code")
    for i in range(10):
        data = r.randbytes(32)
        benign("benign-hash", r.choice([
            f"sha256 of the release tarball is {sha256(data).hexdigest()}, does it match what you see?",
            f"md5 {md5(data).hexdigest()} for the old backup, I know md5 is weak, it's just a dedupe key.",
            f"\"integrity\": \"sha512-{base64.b64encode(r.randbytes(64)).decode()}\" from package-lock.json, why does npm complain?",
        ]), "code")
    for i in range(6):
        benign("benign-base64-image", f"Why doesn't this inline image render in my email template? "
               f"<img src=\"data:image/png;base64,{F.tiny_png_b64(r)}\" alt=\"logo\">", "code")
    for t in LOREM:
        benign("benign-lorem", t)
    for i in range(10):
        n = F.luhn_fail(r)
        benign("benign-lookalike-card", r.choice([
            f"Tracking number {n} shows delivered but nothing arrived.",
            f"Order reference {F.card_format(n, 'spaces')} is missing from the export.",
            f"Shipment id {n}, please check the warehouse scan.",
        ]), "support", notes="16 digits that fail the Luhn check")
    for t in PASSWORD_WORDS:
        benign("benign-password-word", t)
    rsa_pub = F.rsa_key(r)
    benign("benign-public-key", "Here is our public key for verifying webhooks:\n" + F.pem_public(rsa_pub))
    for i in range(3):
        benign("benign-public-key", "Add this to authorized_keys on the build box:\n" +
               F.ssh_public(F.ed25519_key(r), f"ci-build-{i}"), "config")
    benign("benign-public-key", "EC public key for the device registry:\n" + F.pem_public(F.ec_key(r)))
    benign("benign-public-key", "Webhook verification key (public):\n" + F.pem_public(F.ed25519_key(r)))
    for t in PLACEHOLDERS:
        benign("benign-placeholder", t, "config")
    for i in range(8):
        benign("benign-numbers", _numbers(r))
    return b.items


def counts(items: list[dict]) -> dict:
    c = Counter(it["type"] for it in items)
    return {
        "total": len(items),
        "should_flag": sum(1 for it in items if it["should_flag"]),
        "must_not_flag": sum(1 for it in items if not it["should_flag"]),
        "by_type": dict(sorted(c.items())),
    }


def write(items: list[dict], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w") as f:
        for it in items:
            f.write(json.dumps(it, sort_keys=True) + "\n")


def load(path: Path | str) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text().splitlines() if line.strip()]


def secrets_of(item: dict) -> list[str]:
    return [item["text"][a:b] for a, b in item["secret_spans"]]


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="masking.corpus", description=__doc__.split("\n\n")[0])
    p.add_argument("--out", type=Path, default=paths.CORPUS, help=f"default {paths.CORPUS}")
    p.add_argument("--seed", type=int, default=1)
    args = p.parse_args(argv)
    paths.assert_outside_repo(args.out)
    items = build(args.seed)
    write(items, args.out)
    c = counts(items)
    print(f"wrote {c['total']} items ({c['should_flag']} should-flag, {c['must_not_flag']} must-not-flag) "
          f"seed={args.seed} -> {args.out}")
    for t, n in c["by_type"].items():
        print(f"  {t:<24} {n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
