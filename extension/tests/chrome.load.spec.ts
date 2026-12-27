// extension.load.chrome: the shipped zip loads, its service worker registers, the extension
// id resolves, and nothing throws uncaught in 10 s of an idle, unpaired browser.
import { test } from '@playwright/test';
import fs from 'fs';
import path from 'path';
import { artifactsDir, prep, record, rel } from './lib/gate';
import { launchChrome, summarizeLogs } from './lib/chrome';

test('extension.load.chrome', async ({}, testInfo) => {
  const p = prep('chrome');
  const t0 = Date.now();
  let s;
  try {
    s = await launchChrome(p.dir);
  } catch (e) {
    record(testInfo, {
      id: 'extension.load.chrome', title: 'Chrome extension loads and its service worker registers', status: 'fail',
      asset: p.asset, expected: 'service worker registers within 20 s', actual: { error: String(e).slice(0, 300) },
      notes: 'The unpacked extension did not register a service worker.',
    });
    return;
  }
  const swMs = Date.now() - t0;
  try {
    // Idle for 10 s with one ordinary tab open, the way a fresh install would sit.
    const page = await s.ctx.newPage();
    await page.goto('about:blank');
    await page.waitForTimeout(10_000);
    const sum = summarizeLogs(s.logs);
    const out = path.join(artifactsDir('load-chrome'), 'console.json');
    fs.writeFileSync(out, JSON.stringify(s.logs, null, 1));
    const expectedSw = p.manifest.background_service_worker;
    const swOk = !!expectedSw && s.sw.url().endsWith('/' + expectedSw);
    const status = !swOk ? 'fail' : sum.uncaught.length ? 'fail' : !sum.selftest ? 'warn' : 'pass';
    record(testInfo, {
      id: 'extension.load.chrome',
      title: 'Chrome extension loads, service worker registers, no uncaught errors in 10 s',
      status,
      asset: p.asset,
      expected: { service_worker: expectedSw, uncaught_errors: 0 },
      actual: {
        extension_id: s.extId,
        manifest_version: p.manifest.version,
        service_worker_url: s.sw.url(),
        browser_mode: s.mode,
        worker_debugger_attached: s.swAttached,
        worker_error_detector_selftest: sum.selftest ? 'caught' : 'missed',
        uncaught: sum.uncaught.map((u) => u.text).slice(0, 10),
        console_error_groups: sum.errorGroups,
      },
      metrics: {
        sw_register_ms: swMs,
        uncaught_errors: sum.uncaught.length,
        console_errors: sum.errors.length,
        console_warnings: sum.warnings.length,
        console_messages: s.logs.length,
      },
      evidence: [`${rel(out)} (local, not committed)`, `extension id ${s.extId}`],
      notes:
        `Loaded with --load-extension in ${s.mode}. Uncaught errors are pageerrors from pages plus Runtime.exceptionThrown ` +
        `from the service worker (attached over CDP: ${s.swAttached}; a marked self-test throw was ${sum.selftest ? 'caught' : 'NOT caught, so worker errors may be missed'}). Console errors are counted, not failed: unpaired, the ` +
        'extension logs errors about the desktop app being unreachable, which is expected with no Boltex app running.',
    });
  } finally {
    await s.close();
  }
});
