import { defineConfig } from '@playwright/test';
import path from 'path';

// One worker: the suite measures timing and uses fixed ports (18520-18539).
const version = process.env.BOLTEX_VERSION || '';
// REPORT_SUFFIX lets a partial re-run write its own report instead of replacing the full one;
// pass both to `extension.report --report A --report B`.
const suffix = process.env.REPORT_SUFFIX ? `-${process.env.REPORT_SUFFIX}` : '';
export default defineConfig({
  testDir: './tests',
  timeout: 180_000,
  workers: 1,
  fullyParallel: false,
  retries: 0,
  outputDir: path.join('test-results', 'artifacts', version || 'unknown'),
  reporter: [
    ['list'],
    ['json', { outputFile: path.join('test-results', `report-${version || 'unknown'}${suffix}.json`) }],
  ],
  projects: [
    { name: 'chrome', testMatch: /chrome\..*\.spec\.ts/ },
    { name: 'firefox', testMatch: /firefox\..*\.spec\.ts/ },
  ],
});
