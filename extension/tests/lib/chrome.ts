// Launch Chromium with the unpacked extension and collect every console message and
// uncaught error from pages and from the extension's service worker.
import { chromium, type BrowserContext, type Worker } from '@playwright/test';
import WebSocket from 'ws';
import { PORTS, rmrf, tmpProfile } from './gate';

export interface LogEntry { t: number; source: string; level: string; text: string; url?: string | null }

export interface ChromeSession {
  ctx: BrowserContext;
  sw: Worker;
  extId: string;
  mode: string;
  logs: LogEntry[];
  swAttached: boolean;
  close: () => Promise<void>;
}

// Keep the run hermetic: nothing resolves except loopback and hostnames we map to our own
// fixture server. The extension's own calls to other hosts fail fast instead of leaving the machine.
export function hostRules(mapped: string[] = [], port: number = PORTS.https): string {
  const maps = mapped.map((h) => `MAP ${h} 127.0.0.1:${port}`);
  return [...maps, 'MAP * ~NOTFOUND', 'EXCLUDE localhost', 'EXCLUDE 127.0.0.1'].join(', ');
}

export const SELFTEST = '__gate_detector_selftest__';

const clip = (s: string, n = 400) => (s.length > n ? s.slice(0, n) + '...' : s);

export async function launchChrome(extDir: string, opts: { mappedHosts?: string[]; https?: boolean; tlsPort?: number } = {}): Promise<ChromeSession> {
  const headless = process.env.HEADED !== '1';
  const userDataDir = tmpProfile('chrome');
  const args = [
    `--disable-extensions-except=${extDir}`,
    `--load-extension=${extDir}`,
    `--remote-debugging-port=${PORTS.chromeDebug}`,
    `--host-resolver-rules=${hostRules(opts.mappedHosts, opts.tlsPort)}`,
    '--no-first-run',
    '--no-default-browser-check',
  ];
  // Only this throwaway test profile, only when the fixture is served with a self-signed cert.
  if (opts.https) args.push('--ignore-certificate-errors');
  const t0 = Date.now();
  const logs: LogEntry[] = [];
  const ctx = await chromium.launchPersistentContext(userDataDir, {
    channel: 'chromium', // full Chromium build: extensions work in the new headless mode
    headless,
    args,
    ignoreHTTPSErrors: !!opts.https,
    viewport: { width: 1024, height: 640 },
  });
  ctx.setDefaultTimeout(20_000);
  ctx.setDefaultNavigationTimeout(20_000);
  const push = (e: Omit<LogEntry, 't'>) => logs.push({ t: Date.now() - t0, ...e, text: clip(e.text) });
  ctx.on('console', (m) => push({ source: m.page() ? 'page' : 'worker', level: m.type(), text: m.text(), url: m.page()?.url() ?? m.location()?.url ?? null }));
  ctx.on('weberror', (e) => push({ source: 'page', level: 'pageerror', text: String(e.error()), url: e.page()?.url() ?? null }));
  let sw = ctx.serviceWorkers().find((w) => w.url().startsWith('chrome-extension://'));
  if (!sw) sw = await ctx.waitForEvent('serviceworker', { timeout: 20_000, predicate: (w) => w.url().startsWith('chrome-extension://') });
  const extId = new URL(sw.url()).host;
  const swAttached = await attachWorkerErrors(extId, push);
  return {
    ctx, sw, extId, logs, swAttached,
    mode: headless ? 'headless (new headless, channel=chromium)' : 'headed',
    close: async () => { await ctx.close().catch(() => {}); rmrf(userDataDir); },
  };
}

// Playwright does not surface uncaught exceptions from service workers, so attach to the
// worker target over the remote debugging port and listen for Runtime.exceptionThrown.
// Runtime.enable replays exceptions and console messages the worker logged before we attached.
async function attachWorkerErrors(extId: string, push: (e: Omit<LogEntry, 't'>) => void): Promise<boolean> {
  try {
    const deadline = Date.now() + 10_000;
    let target: { webSocketDebuggerUrl: string } | undefined;
    while (!target && Date.now() < deadline) {
      const list = (await (await fetch(`http://127.0.0.1:${PORTS.chromeDebug}/json/list`)).json()) as any[];
      target = list.find((t) => t.type === 'service_worker' && String(t.url).startsWith(`chrome-extension://${extId}/`));
      if (!target) await new Promise((r) => setTimeout(r, 250));
    }
    if (!target) return false;
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise<void>((res, rej) => { ws.once('open', () => res()); ws.once('error', rej); });
    ws.on('message', (raw) => {
      const msg = JSON.parse(String(raw));
      if (msg.method === 'Runtime.exceptionThrown') {
        const d = msg.params.exceptionDetails;
        push({ source: 'worker-cdp', level: 'uncaught', text: `${d.text || ''} ${d.exception?.description || ''}`.trim() || 'exception', url: d.url ?? null });
      } else if (msg.method === 'Log.entryAdded' && msg.params.entry.level === 'error') {
        push({ source: 'worker-cdp', level: 'log-error', text: msg.params.entry.text, url: msg.params.entry.url ?? null });
      }
    });
    ws.send(JSON.stringify({ id: 1, method: 'Runtime.enable' }));
    ws.send(JSON.stringify({ id: 2, method: 'Log.enable' }));
    // Self-test of the detector (not of the extension): schedule one marked throw in the worker
    // and confirm it arrives. Counted separately and excluded from the uncaught total.
    // (An unhandled rejection, sent once the worker script has loaded: timers are not defined
    // in the worker's global scope until then.)
    await new Promise((r) => setTimeout(r, 500));
    ws.send(JSON.stringify({ id: 3, method: 'Runtime.evaluate', params: { expression: `Promise.resolve().then(() => { throw new Error('${SELFTEST}'); }); 1` } }));
    ws.on('error', () => {});
    return true;
  } catch {
    return false;
  }
}

export function summarizeLogs(logs: LogEntry[]) {
  const isUncaught = (l: LogEntry) => l.level === 'pageerror' || l.level === 'uncaught';
  const selftest = logs.some((l) => isUncaught(l) && l.text.includes(SELFTEST));
  const uncaught = logs.filter((l) => isUncaught(l) && !l.text.includes(SELFTEST));
  const errors = logs.filter((l) => (l.level === 'error' || l.level === 'log-error') && !l.text.includes(SELFTEST));
  const warnings = logs.filter((l) => l.level === 'warning');
  // Group console errors by a short prefix so the evidence stays readable.
  const groups: Record<string, number> = {};
  for (const e of errors) {
    const k = e.text.replace(/https?:\/\/[^\s)]+/g, '<url>').replace(/\d+/g, 'N').slice(0, 90);
    groups[k] = (groups[k] || 0) + 1;
  }
  return { uncaught, errors, warnings, errorGroups: groups, selftest };
}

// Is a managed policy for the extension in force? Primary: ask the extension's own managed
// storage from its service worker (chrome.storage.managed is where Chrome delivers 3rdparty
// extension policy; this reads a browser API, not the extension's code). Fallback: chrome://policy.
export async function extensionPolicy(ctx: BrowserContext, sw?: Worker): Promise<{ dlpMode: boolean; block: boolean; source: string; keys: string[] }> {
  if (sw) {
    try {
      const managed = (await sw.evaluate(() => new Promise((res) => (globalThis as any).chrome.storage.managed.get(null, (v: any) => res(v || {}))))) as Record<string, unknown>;
      const keys = Object.keys(managed || {});
      if (keys.length) return { dlpMode: 'dlpMode' in managed, block: managed.dlpMode === 'block', source: 'chrome.storage.managed', keys };
    } catch { /* fall back */ }
  }
  const pol = await ctx.newPage();
  try {
    await pol.goto('chrome://policy').catch(() => {});
    await pol.waitForTimeout(2000);
    const dlpMode = (await pol.getByText('dlpMode', { exact: true }).count().catch(() => 0)) > 0;
    const block = (await pol.getByText('block', { exact: true }).count().catch(() => 0)) > 0;
    return { dlpMode, block, source: 'chrome://policy', keys: [] };
  } finally {
    await pol.close().catch(() => {});
  }
}
