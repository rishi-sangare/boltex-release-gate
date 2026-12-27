# extension: the shipped Chrome and Firefox extensions, loaded with Playwright

Loads `bolt-chrome-<ext>.zip` and `bolt-firefox-<ext>.xpi` from a Boltex release into a real
browser and uses them the way a person would: open a new tab, open the settings, side panel and
popup pages, paste and upload fake secrets into a chat page. Writes
`results/<version>/extension.chrome.json` and `extension.firefox.json`.

Every result is **unpaired**: no Boltex desktop app, no sign-in, no pairing. That is what a CI
runner can do. A paired run is manual (see "Not covered").

Black-box only. The suite reads `manifest.json` (and the published `managed_schema.json` was read
by hand) to find the pages and match patterns. It never reads or analyses the extension's
JavaScript. It watches the page from outside: DOM changes the page did not make, dialogs, paste
and change events, the accessibility tree, console messages and uncaught errors.

## Run it

```sh
uv run python -m extension.prep --version 1.0.12       # download to the shared cache, check sha256, unpack
cd extension && npm ci && npx playwright install chromium firefox
BOLTEX_VERSION=1.0.12 npx playwright test               # both projects; or --project=chrome
BOLTEX_VERSION=1.0.12 MASKING=1 REPORT_SUFFIX=masking npx playwright test -g masking   # optional, about 1 h
cd .. && BOLTEX_PRIVATE=/path/to/private uv run python -m extension.report --version 1.0.12 \
  --report extension/test-results/report-1.0.12.json --report extension/test-results/report-1.0.12-masking.json
```

- `prep` verifies each archive against `sha256_github` in `releases/<v>/release.json` (the
  extension archives are not listed in `SHA256SUMS`), unzips into a fresh
  `$BOLTEX_CACHE/<v>/extension/<browser>-unpacked/` (no absolute paths, `..` or symlinks), and
  writes `prep.json` with the manifest entry points.
- Each Playwright test hands its gate checks to `report.py` as `gate-check` annotations in the
  JSON report (`extension/test-results/report-<v>.json`). A test that crashes without recording
  becomes an `error` check. To re-run one spec without losing the rest, set `REPORT_SUFFIX=x`
  and pass both reports: `--report ...report-1.0.12.json --report ...report-1.0.12-x.json`.
- Playwright is pinned to 1.58.2 (Chromium 145 build 1208, Firefox 146 build 1509).
- Ports: 18520 fixture http, 18521 fixture https, 18523 Chromium remote debugging,
  18526/18527 Mock Chat http/https (masking corpus run), 18530 Firefox remote debugging.
- Env: `NEWTAB_RUNS` (5), `GUARD_WAIT_MS` (2500), `AI_HOSTS` (`chatgpt.com,claude.ai`), `DLP_MODE`
  (`warn`; `block` refuses to run unless the managed policy is in force),
  `MOCK_AI_URL` (serve another loopback page instead of `fixtures/chat.html`), `CORPUS`
  (JSONL, `schemas/corpus-item.schema.json`), `CORPUS_OUT`, `HEADED=1`, `MASKING=1`.

The run is hermetic: Chromium gets `--host-resolver-rules` that map the AI hostnames to the local
fixture and every other name to NOTFOUND (loopback excepted), and Firefox gets a dead proxy for
everything but loopback, so nothing the extension does leaves the machine and no real AI site or
sparcle.app is touched.

## Checks

| id | what it does |
|---|---|
| `extension.load.chrome` | `--load-extension` in new headless Chromium; the service worker named in the manifest registers; 10 s idle with no uncaught error. Worker errors come from CDP `Runtime.exceptionThrown` on the worker target; a marked self-test rejection proves that detector works. Console errors are counted, not failed. |
| `extension.newtab.chrome`, `.offline.chrome` | 5 cold opens of `chrome://newtab` (fresh profile each), median of first paint, first contentful paint, first frame with a backdrop, first frame with visible text (opacity >= 0.5 up the tree), launcher input visible. Offline uses `context.setOffline(true)`. |
| `extension.options.chrome`, `.sidepanel.chrome`, `.popup.chrome` | the page opens, renders, no uncaught error; records what an unpaired user sees; screenshot. The toolbar action opens the side panel; `popup.html` ships but is not wired to the action, so it is opened by URL. |
| `extension.paste-warning.chrome` | 7 stub items (5 secret-shaped, 2 benign) pasted with the real clipboard and Ctrl/Cmd+V into a textarea, 3 into a contenteditable, 3 typed; on 127.0.0.1 and on chatgpt.com and claude.ai served by the local https fixture. 39 probes. |
| `extension.newtab.vs-previous.chrome` | this release's new tab medians next to the previous release's result file. |
| `extension.masking-corpus.chrome` | opt-in (`MASKING=1`): the 319-item masking corpus through Mock Chat as https://chatgpt.com, one page for the whole run, real clipboard paste then Send, the toast closed with its own Close button after each item. Scored by `masking.report` into `results/<v>/masking.extension-chrome-unpaired.json`. |
| `extension.load.firefox`, `extension.newtab[.offline].firefox`, `extension.options/sidepanel/popup.firefox` | the shipped `.xpi` installed as a temporary add-on through Firefox's remote debugging protocol (`installTemporaryAddon`, what `web-ext run` and about:debugging use), with a pinned moz-extension UUID. The new tab is opened with Firefox's own open-tab command; pages are read and screenshotted over the same protocol, because Playwright cannot script moz-extension pages. |
| `platform: chrome-policy-block` | the paste and upload checks again, with `dlpMode: block` set by a managed Chrome policy (CI only, needs root). Written to `extension.chrome-policy-block.json`. |

Fake secrets are generated at run time (`tests/lib/secrets.ts`): the published 4242 test card, a
Luhn-valid 4000 number, AWS-shaped, GitHub-PAT-shaped and PEM-shaped strings built by
concatenation. Committed screenshots blur the text boxes.

## Results (unpaired)

Committed results: 1.0.12 Chrome, Firefox and block mode from release-gate run 52147518665 on
the ubuntu-24.04 runner (headless Chromium 145 and Firefox 146). 1.0.11 Chrome from a local Mac
(headless Chromium 145), 1.0.11 Firefox from CI run 52139464812 on ubuntu-24.04. Each file's
`runner` block says where it ran.

**Loads.** 1.0.12 (extension 1.0.95) and 1.0.11 (1.0.91). Chrome: service worker `background.js`
registers in about 1 s (1127 ms for 1.0.11, 918 ms for 1.0.12), 0 uncaught errors in 10 s,
self-test caught. Unpaired, the worker logs 2 console errors (`POLICY LEG DEGRADED ... no bolt-api
session` and a refused connection to the desktop app ports), which is expected with no app
running. Firefox: the `.xpi` installs as `bolt@sparcle.app` over the debugging protocol (2871 ms
for 1.0.11, 5930 ms for 1.0.12), its pages are served, 0 uncaught errors on any page. Reported as
warn because the background script's console could not be attached in Firefox 146, so errors
there are not counted.

**New tab (median of 5 cold opens).**

| | 1.0.11 | 1.0.12 |
|---|---|---|
| Chrome: first frame, backdrop painted | 77 ms (5/5 on frame 1) | 124 ms (5/5 on frame 1) |
| Chrome: first paint | 96 ms | 160 ms |
| Chrome: first contentful paint | none in 5/5 runs | 1888 ms |
| Chrome: first visible text | 481 ms | 1722 ms |
| Chrome offline: FCP | none in 5/5 runs | 1896 ms |
| Firefox: first contentful paint | 129 ms ("Loading Boltex...") | 1573 ms |
| Firefox offline: FCP | 129 ms | 1574 ms |
| what it shows unpaired | Chrome: a browser error icon where the embedded Boltex app should be. Firefox: "Unable to connect" to localhost:13018 under a "Loading Boltex..." spinner | clock, date, "Reconnecting to Boltex..." (both browsers) |

The 1.0.11 Chrome column is from a local Mac and every other cell from the ubuntu-24.04 runner,
so the Chrome columns compare two different machines. Headless paint timing is not a real
display either. Read the Chrome change as a direction, not a size.

So the 1.0.12 claim holds in part, unpaired: Chrome paints a backdrop on the first frame in 5 of
5 runs (Firefox shows a backdrop in 5 of 5 runs but has no frame timing), and in both browsers
the tab behaves the same offline as online. The clock and date appear
about 1.6 to 1.9 seconds after the tab opens, not on frame 1. 1.0.11 never shows useful content
when unpaired; its early FCP in Firefox is the "Loading Boltex..." spinner. The launcher input
did not appear in any run (it needs a Boltex session). Firefox exposes no `first-paint` entry and
scripts cannot run in its extension pages before they load, so Firefox has FCP but no
frame-by-frame timing. `extension.newtab.vs-previous.*` flags the FCP and first-text change as
slower; the pages differ, so read it next to `on_screen`.

**Pages.** Same text in Chrome and Firefox, 1.0.11 and 1.0.12. Options: "Boltex is not running.
Masking and DLP are paused until you open Boltex.", with "Pair this extension" and "Paste & pair".
Side panel (Firefox sidebar), which is what the toolbar button opens: "Can't connect to Boltex"
and "Make sure the Boltex desktop app is running or check your connection settings", with Retry
and Settings. `popup.html` ships in the package but is not wired to the toolbar button; it was
opened by URL only to check that it renders.

**Paste warning, default `dlpMode` (warn), Chrome.** Even unpaired, and despite the options page
saying DLP is paused, all 27 secret-shaped paste and type probes (9 probes on each of 3 hosts)
showed a Boltex toast and none of the 12 benign controls (4 on each host) did, in both
releases. On chatgpt.com and claude.ai the toast reads "Boltex: N sensitive item(s)" with Redact
and Open in Bolt. On 127.0.0.1 it reads, for example, "This looks like an API token. Boltex did
not change or stop it." The toast appeared 5 to 35 ms after a paste and 461 to 565 ms after
typing ended. Nothing was masked or blocked and Send was never stopped. The chat page is the
gate's own fixture served under those hostnames, not the real chatgpt.com or claude.ai page.

**Paste warning, `dlpMode: block` (managed policy, 1.0.12, runner).** The policy was read back
from `chrome.storage.managed` before the run. 27 of 27 secret probes warned, 0 of 12 benign. Send
was blocked for 9 of 9 secret probes on chatgpt.com and 9 of 9 on claude.ai, and 0 of 9 on
127.0.0.1 (not an AI host). No text was changed and no paste was cancelled.

**Upload guard.** Not reported here: an unpaired extension cannot show what the upload guard
does for a real user, so this waits for the paired run.

**Masking corpus, default `dlpMode` (warn), 1.0.12, local Mac.** All 319 corpus items pasted
into Mock Chat served as https://chatgpt.com, then sent: every item reached the mock server
(319 egress records, 0 unattributed). Result:
`results/1.0.12/masking.extension-chrome-unpaired.json` (setup `extension-chrome-unpaired`). Recall is 0.0 for every type: warn mode masks nothing, so
every secret reached the server unchanged, which is expected for this setup. A toast appeared
for 190 of the 217 secret items in 22 types: 100% for 17 types, 7 of 10 bearer tokens, 4 of 8
cookies, 4 of 8 inline passwords, and 0 of 8 for Aadhaar numbers and phone numbers. Benign items:
fpr 0.0 (nothing altered or blocked), fpr_any 0.0392 (4 of 102 got a toast, 3 of them 16-digit
card look-alikes). The page is not reloaded between items and the toast is closed with its own
Close button after each one; without that, an open toast is updated in place and later pastes
cannot be told apart. The corpus was not run in block mode, because the managed policy is only
installed on the runner.

## Not covered, and manual

- **Paired behaviour.** Pairing needs the desktop app and a person. Not run.
- **Block mode on a Mac or in Firefox.** A managed Chrome policy needs root
  (`/etc/opt/chrome/policies/managed/` on Linux, a configuration profile on macOS), so block mode
  runs only on the CI runner. Firefox policies were not tried.
- **Drag and drop uploads**, uploads through the clipboard, and non-text files.
- **Firefox paste and upload probes.** Playwright cannot grant clipboard permissions in Firefox
  and cannot script its extension pages; only load, new tab and pages run there.
- **Firefox on this Mac.** Playwright's Firefox does not start inside the sandbox this suite was
  developed in (it hangs at launch, with or without the extension), so Firefox results come from
  the GitHub Actions runner only.
- **Real browser chrome.** A real Ctrl+T, the toolbar button, and Firefox's "new tab changed"
  notice are browser UI that Playwright does not drive. Chrome's new tab is opened by URL
  (`chrome://newtab`); Firefox's with its own open-tab command.
- A temporary Firefox add-on skips signature checks; signatures are the integrity suite's job.

## CI

`.github/workflows/extension.yml` (`workflow_call` / `workflow_dispatch`, input `version`,
empty means `uv run gate latest`): three jobs on ubuntu-24.04, headless (xvfb-run is there for
`HEADED=1`): `chrome`, `firefox`, and `chrome-policy-block`. Each uploads
`results-extension-<platform>` holding only `results/<v>/extension.<platform>.json` and, for
the first two, `results/<v>/extension-screens/<browser>-*.png`. `BOLTEX_PRIVATE` points at the
runner's temp dir; that folder is sealed to the gate's public key (`gate/seal.py`) and uploaded
only as ciphertext (`sealed-extension-<platform>`, kept 1 day). The jobs run in parallel.
