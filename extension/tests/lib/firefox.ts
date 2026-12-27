// Firefox: Playwright cannot install extensions, so start Firefox's own remote debugging server
// (-start-debugger-server) and ask its add-ons actor to install the unpacked extension as a
// temporary add-on, the same call `web-ext run` and about:debugging make. A fixed internal UUID
// is pinned through the extensions.webextensions.uuids pref so moz-extension:// URLs are known.
import { firefox, type BrowserContext } from '@playwright/test';
import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import { PORTS, rmrf, tmpProfile } from './gate';
import type { LogEntry } from './chrome';

export class Rdp {
  private buf = Buffer.alloc(0);
  private waiters: { match: (m: any) => boolean; resolve: (m: any) => void }[] = [];
  listeners: ((m: any) => void)[] = [];
  unsolicited = 0;
  constructor(private sock: net.Socket) {
    sock.on('data', (d) => { this.buf = Buffer.concat([this.buf, d]); this.drain(); });
  }
  static async connect(port: number, timeoutMs = 20_000): Promise<Rdp> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      try {
        const sock = await new Promise<net.Socket>((res, rej) => {
          // The timer only guards the connect itself; it must be cleared once connected, or it
          // destroys a live session 5 s later.
          const timer = setTimeout(() => { s.destroy(); rej(new Error('connect timeout')); }, 5000);
          const s = net.connect(port, '127.0.0.1', () => { clearTimeout(timer); res(s); });
          s.once('error', (e) => { clearTimeout(timer); rej(e); });
          s.setKeepAlive(true);
          s.on('close', () => dbg('rdp socket closed'));
        });
        const r = new Rdp(sock);
        await r.wait((m) => m.from === 'root' && !!m.applicationType, 10_000);
        return r;
      } catch (e) {
        if (Date.now() > deadline) throw e;
        await new Promise((r) => setTimeout(r, 300));
      }
    }
  }
  private drain() {
    for (;;) {
      const colon = this.buf.indexOf(':'.charCodeAt(0));
      if (colon < 0) return;
      const len = Number(this.buf.subarray(0, colon).toString());
      if (this.buf.length < colon + 1 + len) return;
      const msg = JSON.parse(this.buf.subarray(colon + 1, colon + 1 + len).toString('utf8'));
      this.buf = this.buf.subarray(colon + 1 + len);
      for (const l of this.listeners) l(msg);
      const i = this.waiters.findIndex((w) => w.match(msg));
      if (i >= 0) this.waiters.splice(i, 1)[0].resolve(msg);
      else { this.backlog.push({ msg, t: Date.now() }); if (this.backlog.length > 200) this.backlog.shift(); }
      if (i < 0 && process.env.GATE_DEBUG && this.unsolicited++ < 60) dbg(`rdp unsolicited from=${String(msg.from).replace(/\d+/g, 'N')} type=${msg.type} keys=${Object.keys(msg).join(',').slice(0, 100)}`);
    }
  }
  // Messages nobody was waiting for yet. A reply and its follow-up event (evaluateJSAsync's
  // resultID, then evaluationResult) can arrive in one chunk, before the second wait is set up.
  // Only the last 3 s count, so a late reply to a request that already timed out is not taken.
  private backlog: { msg: any; t: number }[] = [];
  wait(match: (m: any) => boolean, timeoutMs = 15_000): Promise<any> {
    const now = Date.now();
    this.backlog = this.backlog.filter((b) => now - b.t < 3000);
    const j = this.backlog.findIndex((b) => match(b.msg));
    if (j >= 0) return Promise.resolve(this.backlog.splice(j, 1)[0].msg);
    return new Promise((resolve, reject) => {
      const w = { match, resolve };
      this.waiters.push(w);
      setTimeout(() => {
        const i = this.waiters.indexOf(w);
        if (i >= 0) { this.waiters.splice(i, 1); reject(new Error('RDP timeout')); }
      }, timeoutMs);
    });
  }
  async request(to: string, type: string, extra: object = {}, timeoutMs = 30_000): Promise<any> {
    const body = Buffer.from(JSON.stringify({ to, type, ...extra }), 'utf8');
    const t0 = Date.now();
    const p = this.wait((m) => m.from === to && !m.type?.match(/^(pageError|consoleAPICall|resources-available-array|tabNavigated|tabListChanged|addonListChanged|frameUpdate|networkEvent|evaluationResult)$/), timeoutMs);
    this.sock.write(`${body.length}:`);
    this.sock.write(body);
    const short = to.replace(/\d+/g, 'N');
    return p.then((m) => { dbg(`rdp ${type} -> ${short} ok ${Date.now() - t0}ms keys=${Object.keys(m).join(',').slice(0, 120)}${m.error ? ' error=' + m.error : ''}`); return m; },
      (e) => { dbg(`rdp ${type} -> ${short} TIMEOUT ${Date.now() - t0}ms`); throw e; });
  }
  close() { this.sock.destroy(); }
}

export interface FirefoxSession {
  ctx: BrowserContext;
  uuid: string;
  addonId: string | null;
  base: string;
  mode: string;
  install: any;
  logs: LogEntry[];
  backgroundConsole: 'attached' | 'not attached';
  rdp: Rdp;
  close: () => Promise<void>;
}

const clip = (s: string, n = 400) => (s.length > n ? s.slice(0, n) + '...' : s);
// Progress lines on stderr (GATE_DEBUG=1). They name steps only, never page content.
const dbg = (m: string) => { if (process.env.GATE_DEBUG) process.stderr.write(`[firefox] ${new Date().toISOString()} ${m}\n`); };

// Closing a stuck browser can itself hang; never wait more than 15 s for it.
export async function closeWithin(ctx: BrowserContext, ms = 15_000): Promise<void> {
  await Promise.race([ctx.close().catch(() => {}), new Promise((r) => setTimeout(r, ms))]);
}

export async function launchFirefox(extDir: string, geckoId: string): Promise<FirefoxSession> {
  const headless = process.env.HEADED !== '1';
  const uuid = crypto.randomUUID();
  const userDataDir = tmpProfile('firefox');
  const logs: LogEntry[] = [];
  const t0 = Date.now();
  const push = (e: Omit<LogEntry, 't'>) => logs.push({ t: Date.now() - t0, ...e, text: clip(e.text) });
  dbg('launching');
  const ctx = await firefox.launchPersistentContext(userDataDir, {
    headless,
    timeout: 60_000,
    args: ['-start-debugger-server', String(PORTS.firefoxRdp)],
    viewport: { width: 1024, height: 640 },
    firefoxUserPrefs: {
      'devtools.debugger.remote-enabled': true,
      'devtools.debugger.prompt-connection': false,
      'devtools.chrome.enabled': true,
      'extensions.webextensions.uuids': JSON.stringify({ [geckoId]: uuid }),
      // Hermetic: no real DNS. Loopback still works.
      'network.dns.disableIPv6': true,
      'network.proxy.type': 1,
      'network.proxy.http': '127.0.0.1',
      'network.proxy.http_port': 9,
      'network.proxy.ssl': '127.0.0.1',
      'network.proxy.ssl_port': 9,
      'network.proxy.no_proxies_on': 'localhost, 127.0.0.1',
      'network.proxy.allow_hijacking_localhost': false,
    },
  });
  dbg('launched');
  // No Playwright action may wait forever (screenshots have no timeout by default).
  ctx.setDefaultTimeout(20_000);
  ctx.setDefaultNavigationTimeout(20_000);
  ctx.on('console', (m) => push({ source: 'page', level: m.type(), text: m.text(), url: m.page()?.url() ?? null }));
  ctx.on('weberror', (e) => push({ source: 'page', level: 'pageerror', text: String(e.error()), url: e.page()?.url() ?? null }));
  try {
    return await afterLaunch(ctx, extDir, uuid, userDataDir, headless, logs, push);
  } catch (e) {
    dbg('failed: ' + String(e).slice(0, 300));
    await closeWithin(ctx);
    rmrf(userDataDir);
    throw e;
  }
}

async function afterLaunch(ctx: BrowserContext, extDir: string, uuid: string, userDataDir: string, headless: boolean,
  logs: LogEntry[], push: (e: Omit<LogEntry, 't'>) => void): Promise<FirefoxSession> {
  dbg('rdp connect');
  const rdp = await Rdp.connect(PORTS.firefoxRdp);
  dbg('rdp connected');
  const root = await rdp.request('root', 'getRoot', {}, 15_000);
  if (!root.addonsActor) throw new Error('RDP root has no addonsActor: ' + JSON.stringify(root).slice(0, 200));
  const install = await rdp.request(root.addonsActor, 'installTemporaryAddon', { addonPath: extDir, openDevTools: false }, 30_000);
  if (install.error) throw new Error(`installTemporaryAddon: ${install.error} ${install.message || ''}`.slice(0, 300));
  const addonId: string | null = install?.addon?.id ?? null;
  dbg('installed ' + addonId);
  // Best effort: attach to the add-on's background console to catch uncaught errors there.
  let backgroundConsole: 'attached' | 'not attached' = 'not attached';
  try {
    const list = await rdp.request('root', 'listAddons', {}, 8000);
    const addon = (list.addons || []).find((a: any) => a.id === addonId);
    if (!addon) throw new Error('add-on not listed');
    const target = await rdp.request(addon.actor, 'getTarget', {}, 8000);
    const consoleActor = target.form?.consoleActor;
    if (consoleActor) {
      rdp.listeners.push((m) => {
        if (m.from !== consoleActor) return;
        if (m.type === 'pageError' && m.pageError) {
          const pe = m.pageError;
          push({ source: 'background-rdp', level: pe.warning ? 'warning' : pe.exception || pe.error ? 'uncaught' : 'error', text: String(pe.errorMessage), url: pe.sourceName ?? null });
        } else if (m.type === 'consoleAPICall' && m.message) {
          const lvl = m.message.level === 'warn' ? 'warning' : m.message.level;
          push({ source: 'background-rdp', level: lvl, text: (m.message.arguments || []).map((a: any) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' '), url: m.message.filename ?? null });
        }
      });
      const started = await rdp.request(consoleActor, 'startListeners', { listeners: ['PageError', 'ConsoleAPI'] }, 8000);
      if (started.error) throw new Error(started.error);
      const cached = await rdp.request(consoleActor, 'getCachedMessages', { messageTypes: ['PageError', 'ConsoleAPI'] }, 8000);
      for (const m of cached.messages || []) {
        if (m.pageError) push({ source: 'background-rdp', level: m.pageError.warning ? 'warning' : m.pageError.exception || m.pageError.error ? 'uncaught' : 'error', text: String(m.pageError.errorMessage), url: m.pageError.sourceName ?? null });
        else if (m.message) push({ source: 'background-rdp', level: m.message.level === 'warn' ? 'warning' : m.message.level, text: (m.message.arguments || []).map((a: any) => (typeof a === 'string' ? a : JSON.stringify(a))).join(' '), url: m.message.filename ?? null });
      }
      backgroundConsole = 'attached';
    }
  } catch (e) { dbg('background console not attached: ' + String(e).slice(0, 200)); }
  dbg('ready');
  return {
    ctx, uuid, addonId, install, logs, backgroundConsole, rdp,
    base: `moz-extension://${uuid}`,
    mode: headless ? 'headless' : 'headed',
    close: async () => { rdp.close(); await closeWithin(ctx); rmrf(userDataDir); },
  };
}

// ---------------------------------------------------------------------------------------------
// Playwright's Firefox (Juggler) cannot script moz-extension:// pages: evaluate never returns
// there. So extension pages are opened and read through the same remote debugging protocol:
// the parent process opens tabs (a real new tab, or a URL), and each tab's console actor
// evaluates a read-only expression in the page. Results are JSON strings kept under 9000 chars.

async function evalIn(rdp: Rdp, consoleActor: string, expr: string, timeoutMs = 15_000): Promise<any> {
  const text = `(() => { try { return JSON.stringify((${expr})); } catch (e) { return JSON.stringify({ __error: String(e) }); } })()`;
  const reply = await rdp.request(consoleActor, 'evaluateJSAsync', { text }, timeoutMs);
  if (reply.error) throw new Error(`evaluateJSAsync: ${reply.error} ${reply.message || ''}`);
  const res = reply.type === 'evaluationResult' ? reply : reply.resultID
    ? await rdp.wait((m) => m.from === consoleActor && m.type === 'evaluationResult' && m.resultID === reply.resultID, timeoutMs)
    : reply;
  const r = res.result;
  let str: string | null = typeof r === 'string' ? r : null;
  if (r?.type === 'longString') {
    const sub = await rdp.request(r.actor, 'substring', { start: 0, end: r.length }, timeoutMs);
    str = sub.substring ?? r.initial;
  }
  if (str === null) return null;
  return JSON.parse(str);
}

let parentConsole: { rdp: Rdp; actor: string } | null = null;

async function parentActor(rdp: Rdp): Promise<string> {
  if (parentConsole && parentConsole.rdp === rdp) return parentConsole.actor;
  const proc = await rdp.request('root', 'getProcess', { id: 0 }, 10_000);
  const desc = proc.processDescriptor?.actor;
  if (!desc) throw new Error('no parent process descriptor: ' + JSON.stringify(proc).slice(0, 200));
  const t = await rdp.request(desc, 'getTarget', {}, 10_000);
  const form = t.process || t.frame || t.form;
  if (!form?.consoleActor) throw new Error('no parent console actor');
  parentConsole = { rdp, actor: form.consoleActor };
  return form.consoleActor;
}

// Open a tab in the browser window: url = null opens a real new tab (Ctrl+T path, which follows
// the add-on's new tab override); otherwise it opens that URL.
export async function openTab(s: FirefoxSession, url: string | null): Promise<number> {
  const actor = await parentActor(s.rdp);
  const target = url === null ? 'null' : JSON.stringify(url);
  const t0 = Date.now();
  const r = await evalIn(s.rdp, actor, `(() => {
    const w = Services.wm.getMostRecentWindow('navigator:browser');
    const u = ${target};
    if (u === null) { if (w.BrowserCommands && w.BrowserCommands.openTab) w.BrowserCommands.openTab(); else w.BrowserOpenTab(); }
    else { w.gBrowser.selectedTab = w.gBrowser.addTrustedTab(u); }
    return { ok: true };
  })()`);
  if (!r?.ok) throw new Error('openTab failed: ' + JSON.stringify(r).slice(0, 200));
  return t0;
}

export async function findTab(s: FirefoxSession, prefix: string, timeoutMs = 15_000): Promise<{ consoleActor: string; url: string } | null> {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const list = await s.rdp.request('root', 'listTabs', {}, 10_000);
    const tab = (list.tabs || []).find((t: any) => String(t.url || '').startsWith(prefix));
    if (tab) {
      const t = await s.rdp.request(tab.actor, 'getTarget', {}, 10_000);
      const form = t.frame || t.form;
      if (form?.consoleActor) return { consoleActor: form.consoleActor, url: tab.url };
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  return null;
}

// Paths of the extension's own pages open in tabs (no query strings, no UUID).
export async function listExtensionTabs(s: FirefoxSession): Promise<string[]> {
  const list = await s.rdp.request('root', 'listTabs', {}, 10_000);
  return (list.tabs || []).map((t: any) => String(t.url || '')).filter((u: string) => u.startsWith(s.base + '/')).map((u: string) => u.slice(s.base.length).split(/[?#]/)[0]);
}

export async function tabEval(s: FirefoxSession, consoleActor: string, expr: string): Promise<any> {
  return evalIn(s.rdp, consoleActor, expr);
}

// Read-only description of the page: timing entries, visible text, headings, buttons.
export const DESCRIBE = `(() => {
  const paint = Object.fromEntries(performance.getEntriesByType('paint').map((e) => [e.name, Math.round(e.startTime)]));
  const nav = performance.getEntriesByType('navigation')[0];
  const txt = (document.body ? document.body.innerText : '').replace(/[ \\t]+/g, ' ').trim();
  const pick = (sel) => [...document.querySelectorAll(sel)].map((e) => (e.innerText || '').trim()).filter(Boolean).slice(0, 25);
  const inputs = [...document.querySelectorAll('input:not([type=hidden]), textarea, [contenteditable=true]')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 4 && r.height > 4; }).length;
  const cs = getComputedStyle(document.body || document.documentElement);
  return { url: location.href, title: document.title, readyState: document.readyState, now: Math.round(performance.now()),
    fp: paint['first-paint'] ?? null, fcp: paint['first-contentful-paint'] ?? null,
    dcl: nav ? Math.round(nav.domContentLoadedEventEnd) : null, load: nav ? Math.round(nav.loadEventEnd) : null,
    text: txt.slice(0, 1500), text_chars: txt.length, headings: pick('h1,h2,h3'), buttons: pick('button,[role=button]'),
    visible_inputs: inputs, frames: [...document.querySelectorAll('iframe')].map((f) => f.src).slice(0, 6),
    backdrop: (cs.backgroundColor !== 'rgba(0, 0, 0, 0)' && cs.backgroundColor !== 'transparent') || cs.backgroundImage !== 'none' };
})()`;

// Uncaught errors and console errors the tab logged (cached by its console actor).
export async function tabErrors(s: FirefoxSession, consoleActor: string): Promise<{ uncaught: string[]; errors: number }> {
  try {
    const cached = await s.rdp.request(consoleActor, 'getCachedMessages', { messageTypes: ['PageError', 'ConsoleAPI'] }, 8000);
    const msgs = cached.messages || [];
    const uncaught = msgs.filter((m: any) => m.pageError && !m.pageError.warning && (m.pageError.exception || m.pageError.error)).map((m: any) => String(m.pageError.errorMessage).slice(0, 300));
    const errors = msgs.filter((m: any) => (m.message && m.message.level === 'error') || (m.pageError && !m.pageError.warning)).length;
    return { uncaught, errors };
  } catch {
    return { uncaught: [], errors: -1 };
  }
}

// Screenshot of the selected tab, taken in the parent process with drawSnapshot (Playwright
// cannot capture extension tabs in Firefox). Two steps: start it, then poll for the data URL.
export async function screenshotTab(s: FirefoxSession, _urlPrefix: string, file: string): Promise<boolean> {
  try {
    const actor = await parentActor(s.rdp);
    await evalIn(s.rdp, actor, `(() => {
      const w = Services.wm.getMostRecentWindow('navigator:browser');
      w.__gateShot = null;
      const b = w.gBrowser.selectedBrowser;
      const W = 1024, H = 640;
      b.browsingContext.currentWindowGlobal.drawSnapshot(new w.DOMRect(0, 0, W, H), 1, 'white').then((bmp) => {
        const c = w.document.createElementNS('http://www.w3.org/1999/xhtml', 'canvas');
        c.width = bmp.width; c.height = bmp.height;
        c.getContext('2d').drawImage(bmp, 0, 0);
        w.__gateShot = c.toDataURL('image/png');
      }, (e) => { w.__gateShot = 'error:' + e; });
      return { started: true };
    })()`);
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 250));
      const d = await evalIn(s.rdp, actor, `Services.wm.getMostRecentWindow('navigator:browser').__gateShot`);
      if (typeof d === 'string' && d.startsWith('data:image/png;base64,')) {
        fs.writeFileSync(file, Buffer.from(d.slice('data:image/png;base64,'.length), 'base64'));
        return true;
      }
      if (typeof d === 'string' && d.startsWith('error:')) return false;
    }
  } catch { /* fall through */ }
  return false;
}
