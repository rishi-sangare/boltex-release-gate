// Firefox: extension.load.firefox, extension.newtab.firefox, extension.newtab.offline.firefox,
// extension.options.firefox, extension.sidepanel.firefox, extension.popup.firefox.
// The shipped .xpi is installed as a temporary add-on through Firefox's remote debugging
// protocol, then used like a user would: a real new tab (the browser's own open-tab command),
// and its own pages. Pages are read through the same protocol because Playwright's Firefox
// cannot script moz-extension:// pages (see lib/firefox.ts).
import { test } from '@playwright/test';
import fs from 'fs';
import path from 'path';
import { artifactsDir, median, prep, record, rel, screensDir } from './lib/gate';
import { DESCRIBE, findTab, listExtensionTabs, launchFirefox, openTab, screenshotTab, tabErrors, tabEval, type FirefoxSession } from './lib/firefox';

const RUNS = Number(process.env.NEWTAB_RUNS || 5);
const uncaughtOf = (s: FirefoxSession) => s.logs.filter((l) => l.level === 'uncaught' || l.level === 'pageerror');
const lines = (t: string) => t.split('\n').map((l) => l.trim()).filter(Boolean);

// file: the extension page to look for. byUrl: open it by URL (pages) or with the browser's own
// open-tab command (new tab), then find the tab whose URL starts with that page.
async function openAndDescribe(s: FirefoxSession, file: string, waitMs: number, byUrl = true) {
  const prefix = `${s.base}/${file.replace(/^\//, '')}`;
  let found_ms: number | null = null;
  let d: any = null;
  let errs = { uncaught: [] as string[], errors: -1 };
  let tabUrl: string | null = null;
  let problem: string | null = null;
  try {
    const t0 = await openTab(s, byUrl ? prefix : null);
    const first = await findTab(s, prefix);
    found_ms = first ? Date.now() - t0 : null;
    await new Promise((r) => setTimeout(r, waitMs));
    // Look the tab up again: loading an extension page can switch processes, which replaces the
    // tab's console actor after the first lookup.
    for (let attempt = 0; attempt < 3 && !d; attempt++) {
      const tab = await findTab(s, prefix, 5000);
      if (!tab) break;
      tabUrl = tab.url;
      d = await tabEval(s, tab.consoleActor, DESCRIBE).catch((e) => { problem = String(e).slice(0, 160); return null; });
      if (d) errs = await tabErrors(s, tab.consoleActor);
      else await new Promise((r) => setTimeout(r, 500));
    }
  } catch (e) {
    problem = String(e).slice(0, 160);
  }
  return { tab: tabUrl ? { url: tabUrl } : null, d, errs, found_ms, prefix, problem };
}

test('extension.load.firefox', async ({}, testInfo) => {
  const p = prep('firefox');
  const t0 = Date.now();
  let s: FirefoxSession;
  try {
    s = await launchFirefox(p.archive, p.manifest.gecko_id || '');
  } catch (e) {
    record(testInfo, { id: 'extension.load.firefox', title: 'Firefox add-on installs as a temporary add-on', status: 'fail', asset: p.asset,
      actual: { error: String(e).slice(0, 300) }, notes: 'installTemporaryAddon over the remote debugging protocol did not succeed.' });
    return;
  }
  const installMs = Date.now() - t0;
  try {
    await new Promise((r) => setTimeout(r, 10_000));
    // Which extension pages did the add-on open by itself after install (path only)?
    const opened = await listExtensionTabs(s).catch(() => [] as string[]);
    const o = await openAndDescribe(s, p.manifest.options || 'options.html', 2000);
    const out = path.join(artifactsDir('load-firefox'), 'console.json');
    fs.writeFileSync(out, JSON.stringify({ install: s.install, logs: s.logs }, null, 1));
    const unc = uncaughtOf(s);
    const idOk = s.addonId === p.manifest.gecko_id;
    const served = !!o.d && o.d.text_chars > 0;
    // A debugger-protocol timeout while reading the page is a harness problem, not a product result.
    const status = !idOk ? 'fail' : !served && o.problem ? 'error' : !served ? 'fail' : unc.length ? 'fail' : s.backgroundConsole !== 'attached' ? 'warn' : 'pass';
    record(testInfo, {
      id: 'extension.load.firefox',
      title: 'Firefox add-on installs, its pages are served, no uncaught errors in 10 s',
      status,
      asset: p.asset,
      expected: { addon_id: p.manifest.gecko_id, uncaught_errors: 0 },
      actual: {
        addon_id: s.addonId, manifest_version: p.manifest.version, browser_mode: s.mode,
        installed_from: 'the shipped .xpi, as a temporary add-on (RDP installTemporaryAddon)',
        background_console: s.backgroundConsole,
        options_page_served: served, options_text_chars: o.d?.text_chars ?? null, problem: o.problem,
        extension_tabs_open_after_install: opened,
        uncaught: unc.map((u) => u.text).slice(0, 10),
      },
      metrics: {
        install_ms: installMs,
        uncaught_errors: unc.length,
        console_errors: s.logs.filter((l) => l.level === 'error').length,
        console_messages: s.logs.length,
      },
      evidence: [`${rel(out)} (local, not committed)`],
      notes:
        `Playwright Firefox 146 in ${s.mode}; add-on installed over Firefox's remote debugging protocol on 127.0.0.1. ` +
        `Background console ${s.backgroundConsole} (uncaught errors there are counted only when attached). ` +
        "A temporary add-on skips signature checks, so this does not test the Mozilla signature; that is the integrity suite's job.",
    });
  } finally {
    await s.close();
  }
});

for (const offline of [false, true]) {
  const id = offline ? 'extension.newtab.offline.firefox' : 'extension.newtab.firefox';
  test(id, async ({}, testInfo) => {
    test.setTimeout(15 * 60_000);
    const p = prep('firefox');
    if (!p.manifest.newtab) { record(testInfo, { id, title: 'Extension New Tab', status: 'skip', asset: p.asset, notes: 'no newtab override' }); return; }
    const runs: any[] = [];
    let mode = '';
    let shot: string | null = null;
    let uncaught = 0;
    for (let i = 0; i < RUNS; i++) {
      const s = await launchFirefox(p.archive, p.manifest.gecko_id || '');
      mode = s.mode;
      try {
        if (offline) await s.ctx.setOffline(true);
        await new Promise((r) => setTimeout(r, 1000));
        const r = await openAndDescribe(s, p.manifest.newtab, 6000, false);
        runs.push({ ...(r.d || {}), url: r.tab?.url?.replace(s.uuid, '<uuid>') ?? null, tab_found_ms: r.found_ms, uncaught: r.errs.uncaught, problem: r.problem });
        if (i === 0 && r.tab) {
          const f = path.join(screensDir(), `firefox-newtab${offline ? '-offline' : ''}.png`);
          if (await screenshotTab(s, r.prefix, f)) shot = f;
        }
        uncaught += r.errs.uncaught.length + uncaughtOf(s).length;
      } finally {
        await s.close();
      }
    }
    const out = path.join(artifactsDir('newtab-firefox'), `samples${offline ? '-offline' : ''}.json`);
    fs.writeFileSync(out, JSON.stringify(runs, null, 1));
    const harnessFailed = runs.filter((r) => r.text_chars == null && r.problem).length;
    const sampled = RUNS - harnessFailed;
    const ext = runs.filter((r) => r.url && r.text_chars > 0).length;
    const med = (k: string) => median(runs.map((r) => r[k]).filter((x) => typeof x === 'number'));
    const noFcp = runs.filter((r) => r.text_chars != null && r.fcp == null).length;
    const status = sampled === 0 ? 'error' : ext < sampled ? 'fail' : noFcp || uncaught || harnessFailed ? 'warn' : 'pass';
    record(testInfo, {
      id,
      title: `Extension New Tab paints in Firefox${offline ? ' with the network offline' : ''} (median of ${RUNS} cold opens)`,
      status,
      asset: p.asset,
      expected: { overrides_newtab: p.manifest.newtab, paints: true },
      actual: {
        browser_mode: mode, offline, opened_via: "the browser's own open-tab command (BrowserCommands.openTab) through the parent process",
        newtab_is_extension_runs: `${ext}/${sampled}`,
        harness_failed_runs: harnessFailed,
        newtab_page: p.manifest.newtab,
        backdrop_runs: `${runs.filter((r) => r.backdrop).length}/${RUNS}`,
        launcher_input_visible_runs: `${runs.filter((r) => r.visible_inputs > 0).length}/${RUNS}`,
        visible_text_first_run: lines(runs[0]?.text || '').slice(0, 6).join(' | ') || null,
        problems: runs.map((r) => r.problem).filter(Boolean).slice(0, 3),
        uncaught_errors: uncaught,
      },
      metrics: {
        runs: RUNS,
        newtab_first_paint_ms_median: med('fp'),
        newtab_fcp_ms_median: med('fcp'),
        newtab_dom_content_loaded_ms_median: med('dcl'),
        newtab_load_ms_median: med('load'),
        newtab_tab_found_ms_median: med('tab_found_ms'),
      },
      evidence: [shot ? rel(shot) : '', `${rel(out)} (local, not committed)`].filter(Boolean),
      notes:
        `Each run: fresh profile, add-on installed, 1 s wait, open a new tab with the browser's own command, read the page 6 s later. ` +
        'Times are from the new tab document clock (0 = navigation start). Frame-by-frame timing (backdrop on frame 1) is Chrome-only: ' +
        'scripts cannot be injected into Firefox extension pages before they load. ' +
        (shot ? '' : 'No screenshot: the parent-process snapshot failed. ') +
        (offline ? 'Offline = context.setOffline(true).' : ''),
    });
  });
}

test('firefox extension pages (options, sidebar, popup)', async ({}, testInfo) => {
  const p = prep('firefox');
  const s = await launchFirefox(p.archive, p.manifest.gecko_id || '');
  try {
    await new Promise((r) => setTimeout(r, 1000));
    const has = (f: string) => fs.existsSync(path.join(p.dir, f));
    const pages = [
      { id: 'extension.options.firefox', file: p.manifest.options, how: 'manifest options_ui.page (open_in_tab)' },
      { id: 'extension.sidepanel.firefox', file: has('sidepanel.html') ? 'sidepanel.html' : null, how: 'manifest sidebar_action.default_panel, opened as a tab' },
      { id: 'extension.popup.firefox', file: p.manifest.popup || (has('popup.html') ? 'popup.html' : null), how: p.manifest.popup ? 'manifest action.default_popup' : 'popup.html in the package, not wired to the toolbar action; opened by URL' },
    ];
    for (const pg of pages) {
      const name = pg.id.split('.')[1];
      if (!pg.file) { record(testInfo, { id: pg.id, title: `${name} page`, status: 'skip', asset: p.asset, notes: 'page not present' }); continue; }
      const r = await openAndDescribe(s, pg.file, 3000);
      const shot = path.join(screensDir(), `firefox-${name}.png`);
      const shotOk = r.tab ? await screenshotTab(s, r.prefix, shot) : false;
      const text = r.d?.text || '';
      const status = !r.d && r.problem ? 'error' : !r.d || r.d.text_chars === 0 ? 'fail' : r.errs.uncaught.length ? 'warn' : 'pass';
      record(testInfo, {
        id: pg.id, title: `${name} page opens and renders without uncaught errors (Firefox)`, status, asset: p.asset,
        expected: { renders: true, uncaught_errors: 0 },
        actual: {
          page: pg.file, reached_via: pg.how, browser_mode: s.mode, title: r.d?.title ?? null, text_chars: r.d?.text_chars ?? 0,
          text_excerpt: lines(text).slice(0, 14).join(' | ').slice(0, 700), headings: r.d?.headings ?? [], buttons: r.d?.buttons ?? [],
          uncaught: r.errs.uncaught, problem: r.problem,
        },
        metrics: { text_chars: r.d?.text_chars ?? 0, uncaught_errors: r.errs.uncaught.length, console_errors: r.errs.errors },
        evidence: shotOk ? [rel(shot)] : [],
        notes: `Reached via ${pg.how}. What an unpaired user sees: ${lines(text).slice(0, 8).join(' | ').slice(0, 360) || '(no text)'}` +
          (shotOk ? '' : ' (screenshot unavailable)'),
      });
    }
  } finally {
    await s.close();
  }
});
