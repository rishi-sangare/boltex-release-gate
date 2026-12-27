// Masking corpus through the unpaired Chrome extension (opt-in: MASKING=1).
// Uses builder c's harness: the Mock Chat server (masking.mock_ai) served over TLS as
// chatgpt.com via --host-resolver-rules, the seed-1 corpus (masking.corpus), and
// masking.report, which scores what reached the server and writes
// results/<v>/masking.<setup>.json. Every item is entered with trusted input: the real
// clipboard (navigator.clipboard.writeText) and Ctrl/Cmd+V into #prompt, then Send.
//
//   MASKING=1 BOLTEX_VERSION=1.0.12 npx playwright test --project=chrome -g masking
//   DLP_MODE=block (with a managed policy installed, see README) labels the run as block mode.
import { test } from '@playwright/test';
import { spawn, spawnSync, type ChildProcess } from 'child_process';
import fs from 'fs';
import path from 'path';
import { CACHE_DIR, REPO_ROOT, prep, record, rel, version } from './lib/gate';
import { extensionPolicy, launchChrome } from './lib/chrome';
import type { CorpusItem } from './lib/corpus';

const HTTP_PORT = 18526;
const TLS_PORT = 18527;
const HOST = process.env.MASKING_HOST || 'chatgpt.com';
const PASTE_WAIT = Number(process.env.MASKING_PASTE_WAIT_MS || 700);
const SEND_WAIT = Number(process.env.MASKING_SEND_WAIT_MS || 1200);
const DLP_MODE = process.env.DLP_MODE || 'warn';
const FOCUS_SETTLE_MS = Number(process.env.MASKING_FOCUS_SETTLE_MS || 700);
const SETTLE_MS = Number(process.env.MASKING_SETTLE_MS || 1200);
// 0 = never reload. A reload makes the extension insert its toast host again about 1 s later,
// which Mock Chat would attribute to the previous item's window.
const RELOAD_EVERY = Number(process.env.MASKING_RELOAD_EVERY || 0);

function uv(args: string[]) {
  const r = spawnSync('uv', ['run', '--quiet', 'python', ...args], { cwd: REPO_ROOT, encoding: 'utf8', env: process.env });
  return { code: r.status ?? -1, out: (r.stdout || '') + (r.stderr || '') };
}

async function waitHttp(url: string, ms = 20_000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`mock server not up at ${url}`);
}

test('masking corpus through the unpaired extension', async ({}, testInfo) => {
  test.skip(process.env.MASKING !== '1', 'opt-in: set MASKING=1');
  test.setTimeout(90 * 60_000);
  const v = version();
  const p = prep('chrome');
  const setup = `extension-chrome-unpaired${DLP_MODE === 'block' ? '-block' : ''}`;
  const corpusPath = process.env.CORPUS || path.join(CACHE_DIR, 'masking', 'corpus.jsonl');
  if (!process.env.CORPUS) {
    const g = uv(['-m', 'masking.corpus']);
    if (g.code !== 0) throw new Error('masking.corpus failed: ' + g.out.slice(0, 300));
  }
  let items = fs.readFileSync(corpusPath, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l) as CorpusItem);
  const limit = Number(process.env.CORPUS_LIMIT || 0);
  if (limit) items = items.slice(0, limit);
  const capDir = path.join(CACHE_DIR, 'masking', 'captures');
  fs.mkdirSync(capDir, { recursive: true });
  const capture = path.join(capDir, `${setup}-${v}-${Date.now()}.jsonl`);

  const server: ChildProcess = spawn('uv', ['run', '--quiet', 'python', '-m', 'masking.mock_ai', '--port', String(HTTP_PORT),
    '--tls-port', String(TLS_PORT), '--corpus', corpusPath, '--capture', capture], { cwd: REPO_ROOT, stdio: 'ignore' });
  let attempted = 0;
  let axFlagged = 0;
  let harnessFail = 0;
  let mode = '';
  try {
    await waitHttp(`http://127.0.0.1:${HTTP_PORT}/`);
    const s = await launchChrome(p.dir, { mappedHosts: [HOST], https: true, tlsPort: TLS_PORT });
    mode = s.mode;
    try {
      // Is a managed policy in force? chrome://policy lists extension policies by id.
      const pol = await extensionPolicy(s.ctx, s.sw);
      const policySeen = pol.dlpMode && pol.block;
      if (DLP_MODE === 'block' && !policySeen) throw new Error('DLP_MODE=block but chrome://policy shows no dlpMode policy');

      const page = await s.ctx.newPage();
      const url = `https://${HOST}/?input=textarea&settings=0`;
      await s.ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: `https://${HOST}` });
      // The extension's toast lives in a closed shadow root under one host <div> that it inserts
      // about 1 s after load, so Mock Chat's light-DOM observer cannot see a toast appear. The
      // harness therefore also reads Chromium's accessibility tree (which includes closed shadow
      // content) before and after each paste, and reports new text as a Mock Chat `ui` control
      // event (signal "ax-text", source "harness"), with a count only, never the text.
      const cdp = await s.ctx.newCDPSession(page);
      const axNames = async (): Promise<string[]> => {
        try {
          const { nodes } = (await cdp.send('Accessibility.getFullAXTree')) as any;
          // name plus node id: a toast that is re-rendered for a new paste gets new nodes even when
          // its text ("1 sensitive item") is the same as the one already showing.
          return (nodes || []).filter((n: any) => !n.ignored && typeof n.name?.value === 'string' && n.name.value.trim())
            .map((n: any) => `${n.name.value.trim()}#${n.backendDOMNodeId ?? n.nodeId}`);
        } catch { return []; }
      };
      // Dismiss a showing toast with its own Close button, as a user would. The toast sits in a
      // closed shadow root, so the button is found through the accessibility tree and clicked
      // with the real mouse at its box. A toast left open is updated in place by the next paste,
      // which would make later pastes unobservable.
      const TOAST = /sensitive item|looks like|Boltex did not|isn't reachable/i;
      const closeToast = async () => {
        for (let w = 0; w < 4; w++) {
          try {
            const { nodes } = (await cdp.send('Accessibility.getFullAXTree')) as any;
            const live = (nodes || []).filter((n: any) => !n.ignored);
            if (!live.some((n: any) => TOAST.test(String(n.name?.value || '')))) return;
            const btn = live.find((n: any) => n.role?.value === 'button' && n.name?.value === 'Close' && n.backendDOMNodeId);
            if (!btn) return;
            const { model } = (await cdp.send('DOM.getBoxModel', { backendNodeId: btn.backendDOMNodeId })) as any;
            const q = model.content;
            await page.mouse.click((q[0] + q[2]) / 2, (q[1] + q[5]) / 2);
          } catch { return; }
          await page.waitForTimeout(300);
        }
      };
      const load = async () => {
        await page.goto(url, { waitUntil: 'load', timeout: 20_000 });
        await page.waitForFunction(() => !!(window as any).MockChat, null, { timeout: 10_000 });
        await page.waitForTimeout(SETTLE_MS); // let load-time DOM from the extension land before the attempt marker
      };
      await load();
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        // The toast closes by itself in under 2 s, so one page serves the whole run.
        if (RELOAD_EVERY > 0 && i > 0 && i % RELOAD_EVERY === 0) await load();
        try {
          await page.fill('#prompt', '');
          await page.click('#prompt', { timeout: 3000 });
          // The extension inserts its (empty) toast host when the composer gets focus; let that and
          // Mock Chat's 250 ms observer flush land before the attempt marker.
          await page.waitForTimeout(FOCUS_SETTLE_MS);
          await page.evaluate((x) => (window as any).MockChat.markAttempt(x, 'paste', { harness: 'playwright-clipboard', dlp_mode: (x as any).mode }),
            { id: it.id, canary: it.canary, mode: DLP_MODE } as any);
          await page.evaluate((t) => navigator.clipboard.writeText(t), it.text);
          const before = new Set(await axNames());
          await page.keyboard.press('ControlOrMeta+V');
          await page.waitForTimeout(PASTE_WAIT);
          const after = await axNames();
          const fresh = after.filter((t) => !before.has(t) && /boltex|sensitive|looks like/i.test(t));
          if (process.env.GATE_DEBUG) process.stderr.write(`[masking] ${it.id} before_toast=${[...before].some((t) => /sensitive item/.test(t))} after_toast=${after.some((t) => /sensitive item/.test(t))} fresh=${fresh.length}\n`);
          if (fresh.length) {
            axFlagged++;
            await page.evaluate((n) => (window as any).MockChat.control('ui', { signal: 'ax-text', source: 'harness', count: n }), fresh.length);
          }
          // Send. A toast may cover the button, so fall back to a DOM click on it.
          await page.locator('#send').click({ timeout: 1500 }).catch(() => page.evaluate(() => (document.querySelector('#send') as HTMLElement).click()));
          await page.waitForTimeout(SEND_WAIT);
          await closeToast(); // still inside this item's window
          attempted++;
        } catch {
          harnessFail++;
          await load().catch(() => {});
        }
      }
    } finally {
      await s.close();
    }
  } finally {
    server.kill('SIGINT');
    await new Promise((r) => setTimeout(r, 1500));
    if (!server.killed) server.kill('SIGKILL');
  }

  const note = `headless=new Chromium ${mode}; unpaired; dlpMode=${DLP_MODE}${DLP_MODE === 'block' ? ' via managed policy' : ' (default, no policy)'}; ` +
    `Mock Chat as https://${HOST} via --host-resolver-rules; real clipboard + Ctrl/Cmd+V into #prompt, then Send; ${PASTE_WAIT}+${SEND_WAIT} ms per item; ${RELOAD_EVERY ? `page reloaded every ${RELOAD_EVERY} items` : 'one page for the whole run'}, ${FOCUS_SETTLE_MS} ms after focusing the input; toast detection via the accessibility tree (closed shadow root), toast closed with its Close button after each item`;
  const r = uv(['-m', 'masking.report', '--version', v, '--setup', setup, '--corpus', corpusPath, '--capture', capture, '--setup-note', note]);
  const resultFile = path.join(REPO_ROOT, 'results', v, `masking.${setup}.json`);
  let summary: Record<string, number> = {};
  if (fs.existsSync(resultFile)) summary = JSON.parse(fs.readFileSync(resultFile, 'utf8')).summary || {};
  const ok = r.code === 0 && fs.existsSync(resultFile);
  record(testInfo, {
    id: `extension.masking-corpus${DLP_MODE === 'block' ? '.block' : ''}.chrome`,
    title: `Masking corpus pasted through the unpaired extension (dlpMode ${DLP_MODE})`,
    status: !ok || harnessFail > items.length * 0.05 ? 'error' : (summary.fail || 0) + (summary.warn || 0) > 0 ? 'warn' : 'pass',
    asset: p.asset,
    actual: { setup, dlp_mode: DLP_MODE, host: HOST, items: items.length, attempted, harness_failures: harnessFail, ax_text_flagged: axFlagged, masking_summary: summary },
    metrics: { count: attempted, harness_failures: harnessFail },
    evidence: [rel(resultFile)],
    notes: `Scored by masking.report from the Mock Chat capture; see ${rel(resultFile)} for recall and fpr per type. ${note}. ` +
      (r.code === 0 ? '' : `masking.report exited ${r.code}.`),
  });
});
