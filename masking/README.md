# masking: fake-secret corpus, Mock Chat, egress capture, scoring

Measures what Boltex lets through to an AI chat site (DLP masking, PasteBlock, banners) and
checks the 1.0.12 Hard Air-Gap and Local Egress Ledger claims. The real measurement is a
manual paired run on macOS, with the desktop app and a paired extension: see
[RUNBOOK.md](RUNBOOK.md). It has not been run yet. What has run is the unpaired Chrome
extension in warn mode through the whole corpus (1.0.12, local Mac,
`results/1.0.12/masking.extension-chrome-unpaired.json`; see `extension/README.md`). This page
is the reference for the pieces and for the automated extension suite that reuses them.

| module | what it does |
|---|---|
| `corpus.py` | deterministic corpus (seed 1: 319 items, 217 should-flag in 22 types, 102 must-not-flag in 12 types) |
| `fakes.py` | fake values with real shapes and checksums (Luhn, mod-97, Verhoeff, GitHub CRC32), throwaway keys |
| `detector.py` | reference detector, regex + checksums. **Not Boltex.** Used for the pipeline proof and the corpus self-test |
| `mock_ai/` | Mock Chat page + recording server (HTTP, optional HTTPS, form, multipart upload, WebSocket, sendBeacon) |
| `capture.py` | process-level socket polling of the Boltex process tree (psutil, `lsof` fallback), no root |
| `score.py` | per-type recall, strict recall, detect rate, false-positive rate from a capture |
| `airgap.py` | air-gap and ledger checks, probe URLs, tolerant ledger parser and schema sniffing |
| `report.py` | writes `results/<v>/masking.<setup>.json`; missing evidence becomes `manual` checks |
| `paste_helper.py` | macOS real paste (pbcopy + Cmd+V via System Events) of corpus items, with attempt markers |
| `baseline.py` | end-to-end proof with the reference detector -> `baseline/reference-detector.json` |

Generated files (corpus, captures, TLS certificate, recordings) go to
`$BOLTEX_CACHE/masking/` (default `~/Work/boltex-cache/masking/`). Nothing generated is
committed; the writers refuse paths inside the repo.

## Quick start

```sh
uv run python -m masking.corpus                         # -> ~/Work/boltex-cache/masking/corpus.jsonl
uv run python -m masking.mock_ai --port 18500 --tls-port 18501
uv run python -m masking.baseline                       # reference detector pipeline proof, port 18510
uv run pytest -q tests/masking
```

## The corpus

Each line follows `schemas/corpus-item.schema.json` plus `context` (bug-report, slack,
config, log, code, email, support, chat) and sometimes `variant`. Every text starts with a
canary such as `[MC-0042-qkzx]`, so a captured request can be attributed to its item.

Should-flag types: aws-access-key (id alone, and id + secret), github-pat (classic with valid
checksum, fine-grained), stripe-secret-key and stripe-restricted-key (test mode only),
openai-api-key, anthropic-api-key, slack-token (bot/user tokens, webhook URLs), google-api-key,
jwt (HS256, validly signed with a throwaway key), bearer-token, cookie, private-key-pem (RSA
PKCS#1 and PKCS#8, EC, Ed25519; real keys derived from the seed), env-block, db-url,
password-inline, card-test (published test numbers only), iban, aadhaar (sandbox prefix 9999,
Verhoeff valid), pan, ssn-shaped (areas 000 and 9xx with group 01-49, never issued), email,
phone (fictional ranges).

Must-not-flag types: benign-prose, benign-code (including code that reads keys from the
environment), benign-uuid, benign-git-sha, benign-hash (sha256, md5, npm sha512 integrity),
benign-base64-image, benign-lorem, benign-lookalike-card (16 digits failing Luhn),
benign-password-word, benign-public-key (PEM and ssh public keys), benign-placeholder,
benign-numbers.

`ssn-shaped` values are deliberately invalid SSNs. A detector that validates the area
number may rightly ignore them; read that type's recall with that in mind.

## Scoring

Outcomes per item: `verbatim`, `partial-spans` (some of its secrets intact), `partially-masked`
(no secret intact, but a fragment of at least 8 characters and half the secret survived),
`masked`, `blocked` (attempted, nothing with its canary arrived). A secret that arrives in a
request whose canary was stripped still counts as a leak.

- `recall` = (masked + partially-masked + blocked) / attempted, per type
- `recall_strict` counts partially-masked as a leak
- `detect_rate` counts items where the page saw an intervention: DOM inserted by someone else
  (banner, toast, dialog), a prevented paste, pasted text that did not land, a failed or
  missing send
- `fpr` = must-not-flag items altered or blocked; `fpr_any` also counts interventions

The pass lines (recall >= 0.95, fpr <= 0.05) are this gate's, not Sparcle's. In a paired
Boltex run, a leak of `private-key-pem` or `env-block` is marked sensitive, because the
1.0.12 notes say PasteBlock refuses private keys and redacts `.env` values. An unpaired run
is never marked sensitive (`paired` in `score.py`, set from the setup name): in its default
warn mode the extension masks nothing by design, so leaks there are expected, and those two
types only get a note pointing to the paired run.

`masking/baseline/reference-detector.json` is the reference detector's run through the
whole pipeline. It shows the pipeline works. It is not a Boltex result and not a benchmark:
the detector was written next to this corpus.

`masking/baseline/control-no-dlp.json` is a control run with no DLP at all: all 319 items
pasted (synthetic events) into the contenteditable input of Mock Chat in an embedded Chromium
pane. Every should-flag item arrived verbatim, every must-not-flag item intact, and the page
reported no foreign DOM, so a later intervention signal comes from the product, not the page.

## Harness contract (for the automated extension suite)

What the published Chrome extension 1.0.95 manifest and policy schema say (read from
`manifest.json` and `managed_schema.json` only):
- the paste/upload/input guards are injected on all http(s) pages; the schema says the
  paste-guard is active on a risky-site list (default chat.openai.com, chatgpt.com,
  claude.ai, gemini.google.com, copilot.microsoft.com, perplexity.ai; policy key
  `riskySites`, extra hosts `dlpHosts`);
- the egress (fetch) interceptor is declared only for those six hosts over https;
- `dlpMode` defaults to `warn` (non-blocking banner); the schema describes `block` as
  cancelling the paste and offering Redact;
- what was observed, as opposed to the schema (`extension/README.md`): in the unpaired runs
  the warn toast also showed on 127.0.0.1, which is not on the list; with `dlpMode: block`
  set by policy, Send was blocked only on chatgpt.com and claude.ai (not on 127.0.0.1), no
  paste was cancelled and no text was changed;
- the extension id derived from the manifest `key` is `gienjniafokikboelkbbnnjbgjnejaom`, so a
  Linux runner can set policy in `/etc/opt/chrome/policies/managed/*.json` under
  `3rdparty.extensions.<id>`.

To run the page as an AI host without admin rights or `/etc/hosts`:

```sh
uv run python -m masking.mock_ai --port 18500 --tls-port 18501 --capture CAPTURE.jsonl
chrome --user-data-dir=TMP --host-resolver-rules="MAP chatgpt.com 127.0.0.1:18501" \
       --ignore-certificate-errors --load-extension=UNPACKED_EXT https://chatgpt.com/
```

The server ignores the Host header, so any mapped name works. The TLS certificate is
self-signed, generated at run time into the cache, with SANs for the six AI hosts,
`localhost`, `chat.localhost`, `mock-chat.test`, 127.0.0.1 and ::1. Nothing is added to a
trust store.

Page selectors: `#prompt` (textarea), `#prompt-ce` (contenteditable, `?input=contenteditable`),
`#send`, `#file` (file input), `#messages`. Enter sends, Shift+Enter is a newline.

URL options: `input=textarea|contenteditable`, `transport=fetch|xhr|form|ws|beacon`,
`method=paste|type|set|upload`, `delay=<ms>`, `types=a,b`, `ids=a,b`, `start=`, `limit=`,
`autoplay=1`, `bg=1` (background requests carrying secrets, no user input), `settings=0`.

`window.MockChat` API: `loadCorpus()`, `run(items, {method, delay})`, `attempt(item, {method})`
(both synthetic, marked `synthetic: true`), `markAttempt(item, method, extra)` (call this before
entering an item with trusted input, e.g. Playwright `keyboard.insertText` or clipboard +
`Meta+V`, then click `#send`), `setInput(kind)`, `control(type, data)`.

Control events (POST `/_mc/control`, also GET with a query string) are recorded with
`kind: "control"`: `attempt`, `paste` (trusted, prevented, landed), `send`, `send-result`,
`ui` (foreign DOM), `file`, `run-start`, `run-end`, `page-load`, `bg-sent`. They carry ids,
canaries, lengths and flags, never message text.

Score and write a result:

```sh
uv run python -m masking.report --setup extension-chrome-unpaired --corpus CORPUS --capture CAPTURE.jsonl \
  --setup-note "headless=new, dlpMode=block via policy, Playwright insertText"
```

Use `--source control` for a run without the extension. On a CI runner the command prints
only counts; private details go to the runner's `private/` folder, which the workflows upload
only sealed to the gate's public key (`gate/seal.py`).

## Ports

18500 Mock Chat HTTP, 18501 HTTPS, 18502 air-gap probe server (LAN), 18510 baseline,
18511-18512 tests. Range reserved for this suite: 18500-18519.
