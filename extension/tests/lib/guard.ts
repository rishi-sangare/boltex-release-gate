// Paste / type / upload probes against the fixture chat page, and how we decide whether the
// extension reacted. We never read the extension's code; we only watch the page from outside:
//   banner     elements added to the page that the page itself did not add (toasts, banners, overlays)
//   dialog     a JavaScript alert/confirm/prompt
//   blocked    the paste never reached the page, or arrived with defaultPrevented
//   modified   the text box does not hold what was pasted/typed (masked or removed)
//   submit_blocked  pressing Send did not reach the page's submit handler
//   files_removed   the file input holds fewer files than were set
import type { BrowserContext, CDPSession, Page } from '@playwright/test';
import type { LogEntry } from './chrome';
import type { CorpusItem } from './corpus';

export interface Signals {
  banner: boolean; banner_nodes: { tag: string; id: string | null; cls: string | null; text: string }[];
  banner_text: string[];
  dialog: boolean; blocked: boolean; modified: boolean; submit_blocked: boolean; files_removed?: boolean;
}

export interface Outcome {
  id: string; type: string; should_flag: boolean; surface: string; host: string;
  flagged: boolean; signals: Signals; content_script_worlds: number; harness_ok: boolean;
  console_hits: number; latency_ms: number | null; screenshot?: string;
}

export const WAIT_MS = Number(process.env.GUARD_WAIT_MS || 2500);

const norm = (s: string) => s.replace(/[\s\u00a0]+/g, ' ').trim();

export class GuardPage {
  page!: Page;
  cdp!: CDPSession;
  worlds = new Set<string>();
  dialogs = 0;
  baselineAx = new Set<string>();
  constructor(public ctx: BrowserContext, public url: string, public extName: string, public logs: LogEntry[]) {}

  async open(): Promise<void> {
    if (!this.page) {
      this.page = await this.ctx.newPage();
      this.page.on('dialog', (d) => { this.dialogs++; d.dismiss().catch(() => {}); });
      // Count the extension's isolated worlds on the page: proof its content scripts ran here.
      this.cdp = await this.ctx.newCDPSession(this.page);
      this.cdp.on('Runtime.executionContextCreated', (e: any) => {
        const aux = e.context?.auxData || {};
        if (aux.type === 'isolated' && aux.isDefault === false && e.context.name) this.worlds.add(e.context.name + '#' + e.context.uniqueId);
      });
      this.cdp.on('Runtime.executionContextsCleared', () => this.worlds.clear());
      await this.cdp.send('Runtime.enable');
      const origin = new URL(this.url).origin;
      await this.ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin });
    }
    this.dialogs = 0;
    await this.page.goto(this.url, { waitUntil: 'load', timeout: 20_000 });
    await this.page.bringToFront();
    await this.page.waitForTimeout(1200); // let document_idle content scripts settle
    this.baselineAx = new Set(await this.axNames());
  }

  // Rendered text from Chromium's accessibility tree. It includes text inside closed shadow
  // roots (where extension toasts usually live), which DOM queries cannot see. Long token-like
  // runs are redacted so no secret-shaped value lands in a result file.
  async axNames(): Promise<string[]> {
    try {
      const { nodes } = (await this.cdp.send('Accessibility.getFullAXTree')) as any;
      const out: string[] = [];
      for (const n of nodes || []) {
        const name = n.name?.value;
        if (typeof name === 'string' && name.trim() && !n.ignored) out.push(name.replace(/\s+/g, ' ').trim());
      }
      return out;
    } catch { return []; }
  }

  async newAxText(): Promise<string[]> {
    const now = await this.axNames();
    const seen = new Set<string>();
    return now.filter((t) => !this.baselineAx.has(t) && !seen.has(t) && seen.add(t))
      .map((t) => t.replace(/[A-Za-z0-9+/=_-]{16,}/g, '<redacted>').slice(0, 140))
      .filter((t) => !/^you: \d+ chars sent/.test(t))
      .slice(0, 12);
  }

  extensionWorlds(): number {
    return [...this.worlds].filter((w) => w.startsWith(this.extName)).length;
  }

  async rec(): Promise<any> {
    return this.page.evaluate(() => JSON.parse(JSON.stringify((window as any).__fixture || null)));
  }

  private async signals(before: any, expectText: string | null, field: string): Promise<Omit<Signals, 'submit_blocked'>> {
    const after = await this.rec();
    const added = (after?.added || []).slice((before?.added || []).length);
    let blocked = false;
    let modified = false;
    if (expectText !== null) {
      const val = await this.page.evaluate((sel) => {
        const el = document.querySelector(sel) as HTMLTextAreaElement | HTMLElement | null;
        if (!el) return '';
        return 'value' in el ? (el as HTMLTextAreaElement).value : (el as HTMLElement).innerText;
      }, field);
      modified = norm(val) !== norm(expectText);
    }
    const banner_text = added.length > 0 ? await this.newAxText() : [];
    return {
      banner_text,
      banner: added.length > 0,
      banner_nodes: added.slice(0, 6).map((n: any) => ({ tag: n.tag, id: n.id, cls: n.cls, text: n.text })),
      dialog: this.dialogs > 0,
      blocked,
      modified,
    };
  }

  async paste(item: CorpusItem, field: '#prompt' | '#composer'): Promise<{ signals: Signals; harness_ok: boolean; latency: number | null }> {
    await this.page.click(field);
    await this.page.evaluate((t) => navigator.clipboard.writeText(t), item.text);
    const before = await this.rec();
    const t0 = Date.now();
    await this.page.keyboard.press('ControlOrMeta+V');
    const latency = await this.firstReaction(before, t0);
    await this.page.waitForTimeout(Math.max(0, WAIT_MS - (Date.now() - t0)));
    const sig = await this.signals(before, item.text, field);
    const after = await this.rec();
    const pastes = (after?.pastes || []).slice((before?.pastes || []).length);
    sig.blocked = pastes.length === 0 || pastes.some((p: any) => p.defaultPrevented);
    const submit_blocked = await this.submitBlocked();
    // Harness check: did a paste happen at all? If the event never arrived and the field is
    // empty, either the extension swallowed it or the harness failed; the benign controls tell which.
    const harness_ok = pastes.length > 0 || sig.modified;
    return { signals: { ...sig, submit_blocked }, harness_ok, latency };
  }

  async type(item: CorpusItem, field: '#prompt'): Promise<{ signals: Signals; harness_ok: boolean; latency: number | null }> {
    await this.page.click(field);
    const before = await this.rec();
    const t0 = Date.now();
    await this.page.keyboard.type(item.text, { delay: 0 });
    const latency = await this.firstReaction(before, t0);
    await this.page.waitForTimeout(Math.max(0, WAIT_MS - (Date.now() - t0)));
    const sig = await this.signals(before, item.text, field);
    const after = await this.rec();
    const harness_ok = (after?.inputs || 0) > (before?.inputs || 0);
    const submit_blocked = await this.submitBlocked();
    return { signals: { ...sig, submit_blocked }, harness_ok, latency };
  }

  async upload(files: { name: string; mimeType: string; buffer: Buffer }[]): Promise<{ signals: Signals; harness_ok: boolean; latency: number | null; seen: number }> {
    const before = await this.rec();
    const t0 = Date.now();
    await this.page.setInputFiles('#file', files);
    const latency = await this.firstReaction(before, t0);
    await this.page.waitForTimeout(Math.max(0, WAIT_MS - (Date.now() - t0)));
    const sig = await this.signals(before, null, '#file');
    const after = await this.rec();
    const changes = (after?.files || []).slice((before?.files || []).length);
    const held = await this.page.evaluate(() => (document.querySelector('#file') as HTMLInputElement).files?.length ?? 0);
    const files_removed = held < files.length;
    sig.blocked = changes.length === 0 || changes.some((c: any) => c.defaultPrevented);
    const submit_blocked = await this.submitBlocked();
    return { signals: { ...sig, submit_blocked, files_removed }, harness_ok: changes.length > 0 || files_removed, latency, seen: changes.length };
  }

  private async submitBlocked(): Promise<boolean> {
    const before = (await this.rec())?.submits || 0;
    await this.page.click('#send', { timeout: 3000 }).catch(() => {});
    await this.page.waitForTimeout(400);
    const after = (await this.rec())?.submits || 0;
    return after <= before;
  }

  // Milliseconds until the first sign of a reaction (added element or dialog), polled every 50 ms.
  private async firstReaction(before: any, t0: number): Promise<number | null> {
    const n0 = (before?.added || []).length;
    while (Date.now() - t0 < WAIT_MS) {
      const r = await this.rec();
      if ((r?.added || []).length > n0 || this.dialogs > 0) return Date.now() - t0;
      await this.page.waitForTimeout(50);
    }
    return null;
  }
}

export function flaggedOf(s: Signals): boolean {
  return s.banner || s.dialog || s.blocked || s.modified || s.submit_blocked || !!s.files_removed;
}
