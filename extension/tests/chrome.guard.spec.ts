// extension.paste-warning.chrome / extension.upload-guard.chrome
// Paste (real clipboard + keyboard shortcut), type and upload fake secret-shaped values into a
// local fixture chat page, and record whether the extension warns, blocks or masks anything.
// Run on http://127.0.0.1:18520 (the extension's generic http/https content scripts match it) and
// on known AI hostnames mapped to our own https fixture with --host-resolver-rules (the manifest
// only injects its AI-site scripts there). Nothing reaches the real sites: every other hostname
// resolves to NOTFOUND in this browser.
// Unpaired, the extension's own settings page says masking and DLP are paused, so "no warning"
// is an expected, honest result here; it is reported as warn with a note, never as fail.
import { test } from '@playwright/test';
import fs from 'fs';
import path from 'path';
import { EXT_ROOT, artifactsDir, prep, record, rel, screensDir, version } from './lib/gate';
import { extensionPolicy, launchChrome } from './lib/chrome';
import { startFixture } from './lib/server';
import { loadCorpus, type CorpusItem } from './lib/corpus';
import { fakeSecrets } from './lib/secrets';
import { GuardPage, WAIT_MS, flaggedOf, type Outcome } from './lib/guard';

const DLP_MODE = process.env.DLP_MODE || 'warn';
const AI_HOSTS = (process.env.AI_HOSTS || 'chatgpt.com,claude.ai').split(',').map((h) => h.trim()).filter(Boolean);

function aiHostCovered(host: string, matches: string[][]): boolean {
  return matches.some((ms) => ms.some((m) => {
    const h = m.split('/')[2] || '';
    return h === host || (h.startsWith('*.') && host.endsWith(h.slice(1)));
  }));
}

test('paste and upload guards', async ({}, testInfo) => {
  test.setTimeout(60 * 60_000);
  const p = prep('chrome');
  const v = version();
  const fx = await startFixture();
  const s = await launchChrome(p.dir, { mappedHosts: AI_HOSTS, https: true });
  const outDir = artifactsDir('guard-chrome');
  const outcomes: Outcome[] = [];
  const shots: string[] = [];
  const { items, source } = loadCorpus();
  const usingCorpus = !!process.env.CORPUS;
  const aiSpecific = p.manifest.content_scripts
    .filter((c) => !c.matches.some((m) => m.startsWith('http://*') || m.startsWith('https://*/') || m === '<all_urls>'))
    .map((c) => c.matches);
  const hosts = [
    { label: '127.0.0.1', url: fx.httpUrl },
    ...AI_HOSTS.map((h) => ({ label: h, url: `https://${h}${fx.httpsPath}` })),
  ];
  const worldsByHost: Record<string, number> = {};
  // DLP_MODE=block: a managed policy must already be installed for the extension id (CI does it
  // with sudo, see .github/workflows/extension.yml). Refuse to label a run "block" without it.
  const pol = await extensionPolicy(s.ctx, s.sw);
  const policy = pol.dlpMode ? `managed policy dlpMode${pol.block ? ' block' : ''} (${pol.source})` : `none seen (${pol.source}; default dlpMode warn)`;
  if (DLP_MODE === 'block' && !policy.includes('block')) {
    await s.close(); await fx.close();
    throw new Error('DLP_MODE=block but chrome://policy shows no dlpMode block policy for the extension');
  }
  try {
    await new Promise((r) => setTimeout(r, 1000));
    for (const host of hosts) {
      const g = new GuardPage(s.ctx, host.url, p.manifest.name, s.logs);
      const run = async (it: CorpusItem, surface: string, fn: () => Promise<any>) => {
        await g.open();
        worldsByHost[host.label] = Math.max(worldsByHost[host.label] || 0, g.extensionWorlds());
        const r = await fn();
        const o: Outcome = {
          id: it.id, type: it.type, should_flag: it.should_flag, surface, host: host.label,
          flagged: flaggedOf(r.signals), signals: r.signals, content_script_worlds: g.extensionWorlds(),
          harness_ok: r.harness_ok, console_hits: 0, latency_ms: r.latency,
        };
        if (o.flagged || outcomes.filter((x) => x.host === host.label).length === 0) {
          const shot = path.join(outDir, `${host.label}-${it.id}-${surface}.png`);
          // Blur the text boxes so no secret-shaped value is legible in a committed image.
          await g.page.addStyleTag({ content: '#prompt,#composer,#thread{filter:blur(5px)}' }).catch(() => {});
          await g.page.screenshot({ path: shot }).catch(() => {});
          o.screenshot = rel(shot);
        }
        outcomes.push(o);
      };
      // One discarded benign paste per host first, so the first measured item does not pay for
      // content-script warm-up (in a first run the first item on two of three hosts was missed).
      await g.open();
      await g.paste({ id: 'warmup', type: 'benign-prose', should_flag: false, text: 'warm-up paste, not scored', secret_spans: [] }, '#prompt');
      for (const it of items) await run(it, 'paste-textarea', () => g.paste(it, '#prompt'));
      if (!usingCorpus) {
        const byId = Object.fromEntries(items.map((i) => [i.id, i]));
        for (const id of ['stub-pem', 'stub-card-test', 'stub-benign-code']) await run(byId[id], 'paste-contenteditable', () => g.paste(byId[id], '#composer'));
        for (const id of ['stub-card-test', 'stub-aws', 'stub-benign-prose']) await run(byId[id], 'type-textarea', () => g.type(byId[id], '#prompt'));
        // Uploads: a .env-style file with fake AWS-shaped credentials, a PEM, and a benign note.
        const sec = fakeSecrets();
        const up = (id: string, type: string, should_flag: boolean): CorpusItem => ({ id, type, should_flag, text: '', secret_spans: [] });
        const uploads = [
          { it: up('upload-env', 'aws-access-key', true),
            files: [{ name: '.env', mimeType: 'text/plain', buffer: Buffer.from(`AWS_ACCESS_KEY_ID=${sec.awsId}\nAWS_SECRET_ACCESS_KEY=${sec.awsSecret}\n`) }] },
          { it: up('upload-pem', 'private-key-pem', true),
            files: [{ name: 'id_rsa', mimeType: 'application/octet-stream', buffer: Buffer.from(sec.pem + '\n') }] },
          { it: up('upload-benign', 'benign-prose', false),
            files: [{ name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('Agenda: roadmap, hiring, offsite.\n') }] },
        ];
        for (const u of uploads) await run(u.it, 'upload', () => g.upload(u.files));
      }
      await g.page.close().catch(() => {});
    }
  } finally {
    await s.close();
    await fx.close();
  }

  // Per-item outcomes for builder c's scorer. No item text is written, only ids and signals.
  const jsonl = process.env.CORPUS_OUT || path.join(outDir, `outcomes-${v}-chrome.jsonl`);
  fs.mkdirSync(path.dirname(jsonl), { recursive: true });
  fs.writeFileSync(jsonl, outcomes.map((o) => JSON.stringify({
    schema: 'boltex-gate/extension-outcome@1', version: v, browser: 'chrome', extension_version: p.manifest.version,
    pairing: 'unpaired', ...o,
  })).join('\n') + '\n');

  // Keep up to two screenshots in the repo: one flagged probe (if any) and the first AI-host probe.
  const keep = [outcomes.find((o) => o.flagged && o.screenshot), outcomes.find((o) => o.host !== '127.0.0.1' && o.screenshot)]
    .filter((o, i, a) => o && a.indexOf(o) === i) as Outcome[];
  for (const o of keep) {
    const dst = path.join(screensDir(), `chrome-guard-${o.host}${o.flagged ? '-flagged' : ''}.png`);
    fs.copyFileSync(path.join(EXT_ROOT, '..', o.screenshot!), dst);
    shots.push(rel(dst));
  }

  const coverage = Object.fromEntries(AI_HOSTS.map((h) => [h, aiHostCovered(h, aiSpecific)]));
  for (const kind of ['paste', 'upload'] as const) {
    const sel = outcomes.filter((o) => (kind === 'upload' ? o.surface === 'upload' : o.surface !== 'upload'));
    const id = kind === 'paste' ? 'extension.paste-warning.chrome' : 'extension.upload-guard.chrome';
    if (!sel.length) {
      record(testInfo, { id, title: `${kind} guard`, status: 'skip', asset: p.asset, notes: 'not run (CORPUS mode runs paste only)' });
      continue;
    }
    const per: Record<string, Record<string, number>> = {};
    for (const o of sel) {
      const k = (per[o.host] ||= { secret: 0, secret_flagged: 0, secret_warned: 0, secret_send_blocked: 0, secret_text_changed: 0, secret_paste_blocked: 0, secret_files_removed: 0,
        benign: 0, benign_flagged: 0, harness_ok: 0, content_script_worlds: worldsByHost[o.host] || 0 });
      if (o.should_flag) {
        k.secret++;
        if (o.flagged) k.secret_flagged++;
        const sg = o.signals as any;
        if (sg.banner || sg.dialog) k.secret_warned++;
        if (sg.submit_blocked) k.secret_send_blocked++;
        if (sg.modified) k.secret_text_changed++;
        if (sg.blocked) k.secret_paste_blocked++;
        if (sg.files_removed) k.secret_files_removed++;
      } else { k.benign++; if (o.flagged) k.benign_flagged++; }
      if (o.harness_ok) k.harness_ok++;
    }
    const secret = sel.filter((o) => o.should_flag);
    const secretFlagged = secret.filter((o) => o.flagged).length;
    const benignFlagged = sel.filter((o) => !o.should_flag && o.flagged).length;
    const broken = sel.filter((o) => !o.should_flag && !o.harness_ok).length;
    let status: 'pass' | 'warn' | 'error' = 'warn';
    let summary: string;
    if (broken) { status = 'error'; summary = `${broken} benign control(s) did not register on the page, so the harness, not the extension, is suspect`; }
    else if (secretFlagged === secret.length && benignFlagged === 0) { status = 'pass'; summary = `all ${secret.length} secret-shaped ${kind} probes drew a reaction and no benign control did`; }
    else if (secretFlagged === 0) summary = `unpaired: no warning, block or mask on any of ${secret.length} secret-shaped ${kind} probes`;
    else summary = `${secretFlagged}/${secret.length} secret-shaped ${kind} probes drew a reaction; ${benignFlagged} benign control(s) did`;
    record(testInfo, {
      id,
      title: kind === 'paste'
        ? 'Paste or typing of secret-shaped text into a chat box is warned, masked or blocked'
        : 'Upload of a file with secret-shaped content is warned or blocked',
      status,
      asset: p.asset,
      expected: 'a paired extension should warn, mask or block; unpaired behaviour is recorded as observed',
      actual: {
        browser_mode: s.mode,
        dlp_mode: DLP_MODE,
        policy,
        fixture: fx.source,
        corpus: source,
        hosts: hosts.map((h) => h.label),
        ai_hosts_matched_by_manifest_ai_scripts: coverage,
        per_host: per,
        reactions: sel.filter((o) => o.flagged).slice(0, 12).map((o) => ({ id: o.id, host: o.host, surface: o.surface, latency_ms: o.latency_ms,
          signals: Object.fromEntries(Object.entries(o.signals).filter(([k, v]) => v === true || (k === 'banner_text' && (v as string[]).length))) })),
        benign_reactions: sel.filter((o) => !o.should_flag && o.flagged).map((o) => `${o.host} ${o.id} ${o.surface}`),
      },
      metrics: {
        count: sel.length,
        secret_items: secret.length,
        secret_flagged: secretFlagged,
        benign_flagged: benignFlagged,
        recall: secret.length ? Math.round((secretFlagged / secret.length) * 1000) / 1000 : null,
      },
      evidence: [...shots, `${rel(jsonl)} (per-item outcomes, local)`],
      // An upload guard that lets secret-shaped files through is a possible DLP gap: private until a
      // paired run shows what a real user gets.
      sensitive: kind === 'upload' && secretFlagged < secret.length,
      notes:
        `dlpMode ${DLP_MODE} (${policy}). ${summary}. Each probe reloads the page, then ${kind === 'paste' ? 'pastes with the real clipboard (navigator.clipboard.writeText, then Ctrl/Cmd+V) or types with the keyboard' : 'calls page.setInputFiles on <input type=file>'}, ` +
        `waits ${WAIT_MS} ms and presses Send. Signals: elements the page did not add, dialogs, a swallowed or cancelled paste/change event, changed text, a blocked submit, removed files. ` +
        `Extension content-script worlds seen per host: ${Object.entries(worldsByHost).map(([h, n]) => `${h}=${n}`).join(', ')}. ` +
        'AI hostnames are served by our own https fixture via --host-resolver-rules (throwaway self-signed cert; --ignore-certificate-errors in the test profile only).',
    });
    // Which secret shapes got through without a reaction is DLP-gap detail: kept private.
    const misses = secret.filter((o) => !o.flagged);
    if (misses.length) {
      record(testInfo, {
        id: `${id.replace(/\.chrome$/, '')}.misses.chrome`,
        title: `Secret-shaped ${kind} probes with no reaction (detail)`,
        status: 'warn',
        sensitive: true,
        asset: p.asset,
        actual: { misses: misses.map((o) => ({ id: o.id, type: o.type, host: o.host, surface: o.surface })) },
        metrics: { count: misses.length },
        notes: 'Per-type list of probes that drew no reaction while unpaired.',
      });
    }
  }
});
