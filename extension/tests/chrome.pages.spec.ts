// extension.options.chrome / extension.sidepanel.chrome / extension.popup.chrome
// The extension's own pages open and render without uncaught errors; record what an unpaired
// user sees on each. The manifest's toolbar action opens the side panel (no default_popup);
// popup.html ships in the package and is opened directly by URL, which a user can also do.
import { test } from '@playwright/test';
import fs from 'fs';
import path from 'path';
import { prep, record, rel, screensDir } from './lib/gate';
import { launchChrome } from './lib/chrome';
import { openExtensionPage } from './lib/pages';

test('extension pages (options, side panel, popup)', async ({}, testInfo) => {
  const p = prep('chrome');
  const s = await launchChrome(p.dir);
  try {
    await new Promise((r) => setTimeout(r, 1000));
    const pages: { id: string; file: string | null; how: string }[] = [
      { id: 'extension.options.chrome', file: p.manifest.options, how: 'manifest options_page' },
      { id: 'extension.sidepanel.chrome', file: fs.existsSync(path.join(p.dir, 'sidepanel.html')) ? 'sidepanel.html' : null, how: 'manifest side_panel.default_path (what the toolbar button opens)' },
      { id: 'extension.popup.chrome', file: p.manifest.popup || (fs.existsSync(path.join(p.dir, 'popup.html')) ? 'popup.html' : null), how: p.manifest.popup ? 'manifest action.default_popup' : 'popup.html in the package, not wired to the toolbar action; opened by URL' },
    ];
    for (const pg of pages) {
      if (!pg.file) {
        record(testInfo, { id: pg.id, title: `${pg.id.split('.')[1]} page`, status: 'skip', asset: p.asset, notes: 'page not present in this package' });
        continue;
      }
      const name = pg.id.split('.')[1];
      const shot = path.join(screensDir(), `chrome-${name}.png`);
      const r = await openExtensionPage(s.ctx, `chrome-extension://${s.extId}/${pg.file}`, s.logs, shot);
      const status = !r.loaded || r.text_chars === 0 ? 'fail' : r.uncaught.length ? 'warn' : 'pass';
      record(testInfo, {
        id: pg.id,
        title: `${name} page opens and renders without uncaught errors`,
        status,
        asset: p.asset,
        expected: { renders: true, uncaught_errors: 0 },
        actual: { page: pg.file, reached_via: pg.how, browser_mode: s.mode, ...r },
        metrics: { text_chars: r.text_chars, uncaught_errors: r.uncaught.length, console_errors: r.console_errors },
        evidence: [rel(shot)],
        notes: `Reached via ${pg.how}. What an unpaired user sees: ${r.text_excerpt.slice(0, 360) || '(no text)'}`,
      });
    }
  } finally {
    await s.close();
  }
});
