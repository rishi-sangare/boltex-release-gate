// extension.newtab.chrome / extension.newtab.offline.chrome
// 1.0.12 claims an "instant offline-ready Extension New Tab" that paints a matched backdrop on
// frame 1. Each sample is a fresh browser and profile (cold), opening chrome://newtab, which the
// extension overrides; then a second new tab in the same browser (warm). 5 samples, median reported.
import { test } from '@playwright/test';
import fs from 'fs';
import path from 'path';
import { artifactsDir, median, prep, record, rel, screensDir } from './lib/gate';
import { launchChrome, summarizeLogs } from './lib/chrome';
import { TIMELINE_SCRIPT, sampleNewtab, type NewtabSample } from './lib/newtab';

const RUNS = Number(process.env.NEWTAB_RUNS || 5);

for (const offline of [false, true]) {
  const id = offline ? 'extension.newtab.offline.chrome' : 'extension.newtab.chrome';
  test(id, async ({}, testInfo) => {
    test.setTimeout(15 * 60_000);
    const p = prep('chrome');
    if (!p.manifest.newtab) {
      record(testInfo, { id, title: 'Extension New Tab', status: 'skip', asset: p.asset, notes: 'manifest has no chrome_url_overrides.newtab' });
      return;
    }
    const cold: NewtabSample[] = [];
    const warm: NewtabSample[] = [];
    let uncaught = 0;
    let mode = '';
    let shot: string | null = null;
    for (let i = 0; i < RUNS; i++) {
      const s = await launchChrome(p.dir);
      mode = s.mode;
      try {
        await s.ctx.addInitScript(TIMELINE_SCRIPT);
        if (offline) await s.ctx.setOffline(true);
        // Give the service worker the same 1 s head start every run.
        await new Promise((r) => setTimeout(r, 1000));
        const a = await s.ctx.newPage();
        await a.bringToFront();
        cold.push(await sampleNewtab(a, () => a.goto('chrome://newtab', { waitUntil: 'load', timeout: 15_000 })));
        if (i === 0) {
          shot = path.join(screensDir(), `chrome-newtab${offline ? '-offline' : ''}.png`);
          await a.screenshot({ path: shot });
        }
        await a.close();
        const b = await s.ctx.newPage();
        await b.bringToFront();
        warm.push(await sampleNewtab(b, () => b.goto('chrome://newtab', { waitUntil: 'load', timeout: 15_000 }), 4000));
        uncaught += summarizeLogs(s.logs).uncaught.length;
      } finally {
        await s.close();
      }
    }
    const out = path.join(artifactsDir('newtab-chrome'), `samples${offline ? '-offline' : ''}.json`);
    fs.writeFileSync(out, JSON.stringify({ cold, warm }, null, 1));
    const med = (xs: NewtabSample[], k: keyof NewtabSample) => median(xs.map((x) => x[k] as number));
    const extUrl = cold.every((c) => c.url.startsWith('chrome-extension://') && c.url.endsWith('/' + p.manifest.newtab));
    const inputSeen = cold.filter((c) => c.input_ms !== null || c.input_in_iframe_ms !== null).length;
    const backdropFirst = cold.filter((c) => c.backdrop_at_first_frame).length;
    const fcp = med(cold, 'fcp_ms');
    // Pass/fail only on what an unpaired extension can show: the override page loads and paints.
    // The launcher input needs a paired Boltex session, so its absence is reported, not failed.
    const fpAll = cold.every((c) => c.first_paint_ms !== null);
    const noContent = cold.filter((c) => c.fcp_ms === null).length;
    const errFrames = cold.filter((c) => c.frames.some((u) => u.startsWith('chrome-error://'))).length;
    let status: 'pass' | 'warn' | 'fail' = 'pass';
    const why: string[] = [];
    if (!extUrl) { status = 'fail'; why.push('chrome://newtab did not open the extension page'); }
    else if (!fpAll) { status = 'fail'; why.push('no first paint in at least one run'); }
    else {
      if (noContent) { status = 'warn'; why.push(`no first-contentful-paint in the new tab document in ${noContent}/${RUNS} runs (only a backdrop, or content inside a failed embedded frame)`); }
      if (uncaught) { status = 'warn'; why.push(`${uncaught} uncaught errors`); }
    }
    record(testInfo, {
      id,
      title: `Extension New Tab paints${offline ? ' with the network offline' : ''} (median of ${RUNS} cold opens)`,
      status,
      asset: p.asset,
      expected: { overrides_newtab: p.manifest.newtab, paints: true, claim_1_0_12: 'backdrop on frame 1, no multi-second stall' },
      actual: {
        browser_mode: mode,
        offline,
        newtab_url_is_extension: extUrl,
        backdrop_on_first_frame_runs: `${backdropFirst}/${RUNS}`,
        launcher_input_visible_runs: `${inputSeen}/${RUNS}`,
        visible_text_first_run: cold[0]?.visible_text ?? null,
        frames_first_run: cold[0]?.frames ?? [],
        uncaught_errors: uncaught,
        runs_with_failed_embedded_frame: `${errFrames}/${RUNS}`,
        status_reasons: why,
      },
      metrics: {
        runs: RUNS,
        newtab_first_paint_ms_median: med(cold, 'first_paint_ms'),
        newtab_fcp_ms_median: fcp,
        newtab_first_frame_ms_median: med(cold, 'first_frame_ms'),
        newtab_backdrop_ms_median: med(cold, 'backdrop_ms'),
        newtab_text_in_dom_ms_median: med(cold, 'text_ms'),
        newtab_text_opaque_ms_median: med(cold, 'text_opaque_ms'),
        newtab_input_visible_ms_median: med(cold.map((c) => ({ ...c, input_ms: c.input_ms ?? c.input_in_iframe_ms })), 'input_ms'),
        newtab_load_wall_ms_median: med(cold, 'wall_to_load_ms'),
        newtab_warm_fcp_ms_median: med(warm, 'fcp_ms'),
        newtab_warm_load_wall_ms_median: med(warm, 'wall_to_load_ms'),
        newtab_fcp_ms_max: Math.max(...cold.map((c) => c.fcp_ms ?? 0)),
      },
      evidence: [shot ? rel(shot) : '', `${rel(out)} (local, not committed)`].filter(Boolean),
      notes: (why.length ? why.join('; ') + '. ' : '') +
        `Each run: fresh profile in ${mode}, 1 s after the service worker registers, open chrome://newtab (cold), then a second new tab (warm). ` +
        'Times come from the new tab document clock (0 = navigation start). Headless paint timing is not the same as a real display; ' +
        'compare releases only within this suite. Unpaired there is no Boltex session, so the launcher input is not expected to appear ' +
        `(seen in ${inputSeen}/${RUNS} runs).` + (offline ? ' Offline = Playwright context.setOffline(true) before opening the tab.' : ''),
    });
  });
}
