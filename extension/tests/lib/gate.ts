// Shared helpers: where the unpacked extensions are, and how a test hands a gate check
// to report.py (as a JSON annotation in Playwright's JSON report).
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { TestInfo } from '@playwright/test';

export const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
export const EXT_ROOT = path.resolve(__dirname, '..', '..');
export const CACHE_DIR = process.env.BOLTEX_CACHE || path.join(os.homedir(), 'Work', 'boltex-cache');
export const PAIRING = 'unpaired';

// Ports 18520-18539 belong to this suite.
export const PORTS = {
  http: 18520,        // fixture page over plain http on 127.0.0.1
  https: 18521,       // same fixture over https, reached as a mapped AI hostname
  chromeDebug: 18523, // Chromium --remote-debugging-port (service worker console)
  firefoxRdp: 18530,  // Firefox remote debugging protocol (temporary add-on install)
};

export function version(): string {
  const v = (process.env.BOLTEX_VERSION || '').replace(/^v/, '');
  if (!v) throw new Error('set BOLTEX_VERSION (and run `uv run python -m extension.prep --version <v>` first)');
  return v;
}

export interface BrowserPrep {
  asset: string;
  archive: string;
  dir: string;
  sha256: string;
  sha256_ok: boolean;
  error?: string;
  manifest: {
    name: string; version: string; manifest_version: number;
    background_service_worker: string | null; background_scripts: string[] | null;
    newtab: string | null; popup: string | null; options: string | null;
    content_scripts: { matches: string[]; run_at: string | null; all_frames: boolean; world: string | null; js_count: number }[];
    gecko_id: string | null;
  };
}

export function prep(browser: 'chrome' | 'firefox'): BrowserPrep {
  const p = path.join(CACHE_DIR, version(), 'extension', 'prep.json');
  if (!fs.existsSync(p)) throw new Error(`${p} missing: run uv run python -m extension.prep --version ${version()}`);
  const doc = JSON.parse(fs.readFileSync(p, 'utf8'));
  const b = doc.browsers[browser];
  if (!b || b.error) throw new Error(`prep for ${browser} failed: ${b?.error ?? 'missing'}`);
  return b as BrowserPrep;
}

export interface GateCheck {
  id: string;
  title: string;
  status: 'pass' | 'fail' | 'warn' | 'skip' | 'manual' | 'error';
  asset?: string | null;
  expected?: unknown;
  actual?: unknown;
  metrics?: Record<string, number | null>;
  evidence?: string[];
  notes?: string;
  sensitive?: boolean;
}

// Every result from this suite is labelled with the pairing state.
export function record(testInfo: TestInfo, c: GateCheck): void {
  const notes = `[${PAIRING}] ` + (c.notes || '');
  const actual = c.actual && typeof c.actual === 'object' && !Array.isArray(c.actual)
    ? { pairing: PAIRING, ...(c.actual as object) }
    : { pairing: PAIRING, value: c.actual ?? null };
  testInfo.annotations.push({ type: 'gate-check', description: JSON.stringify({ ...c, notes, actual }) });
}

export function screensDir(): string {
  const d = path.join(REPO_ROOT, 'results', version(), 'extension-screens');
  fs.mkdirSync(d, { recursive: true });
  return d;
}

// Repo-relative path for evidence lists.
export function rel(p: string): string {
  return path.relative(REPO_ROOT, p).split(path.sep).join('/');
}

export function artifactsDir(name: string): string {
  const d = path.join(EXT_ROOT, 'test-results', 'gate', version(), name);
  fs.mkdirSync(d, { recursive: true });
  return d;
}

export function median(xs: number[]): number | null {
  const v = xs.filter((x) => typeof x === 'number' && Number.isFinite(x)).sort((a, b) => a - b);
  if (!v.length) return null;
  const m = Math.floor(v.length / 2);
  return v.length % 2 ? v[m] : Math.round(((v[m - 1] + v[m]) / 2) * 10) / 10;
}

export function tmpProfile(prefix: string): string {
  const base = path.join(EXT_ROOT, 'test-results', 'profiles');
  fs.mkdirSync(base, { recursive: true });
  return fs.mkdtempSync(path.join(base, prefix + '-'));
}

export function rmrf(p: string): void {
  try { fs.rmSync(p, { recursive: true, force: true }); } catch { /* best effort */ }
}
