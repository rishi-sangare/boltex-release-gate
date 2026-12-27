// Open one of the extension's own UI pages the way a user would reach it, wait, and describe it.
import type { BrowserContext } from '@playwright/test';
import type { LogEntry } from './chrome';

export interface PageReport {
  url: string;
  loaded: boolean;
  title: string;
  text_chars: number;
  text_excerpt: string;
  headings: string[];
  buttons: string[];
  unpaired_hints: string[];
  uncaught: string[];
  console_errors: number;
}

const HINT = /(not (running|paired|connected|reachable)|pair|sign[ -]?in|reconnect|paused|offline|unavailable|connect)/i;

export async function openExtensionPage(ctx: BrowserContext, url: string, logs: LogEntry[], screenshot: string | null, waitMs = 3000): Promise<PageReport> {
  const before = logs.length;
  const page = await ctx.newPage();
  await page.bringToFront();
  let loaded = true;
  try { await page.goto(url, { waitUntil: 'load', timeout: 15_000 }); } catch { loaded = false; }
  await page.waitForTimeout(waitMs);
  const info = await page.evaluate(() => {
    const txt = (document.body?.innerText || '').replace(/[ \t]+/g, ' ').trim();
    const pick = (sel: string) => [...document.querySelectorAll(sel)].map((e) => (e as HTMLElement).innerText?.trim()).filter(Boolean).slice(0, 25) as string[];
    return { title: document.title, txt, headings: pick('h1,h2,h3'), buttons: pick('button,[role=button]') };
  }).catch(() => ({ title: '', txt: '', headings: [] as string[], buttons: [] as string[] }));
  if (screenshot) await page.screenshot({ path: screenshot }).catch(() => {});
  const mine = logs.slice(before).filter((l) => !l.url || l.url.startsWith(url.split('/').slice(0, 3).join('/')));
  await page.close();
  const lines = info.txt.split('\n').map((l) => l.trim()).filter(Boolean);
  return {
    url,
    loaded,
    title: info.title,
    text_chars: info.txt.length,
    text_excerpt: lines.slice(0, 14).join(' | ').slice(0, 700),
    headings: info.headings.map((h) => h.slice(0, 80)),
    buttons: info.buttons.map((b) => b.replace(/\s+/g, ' ').slice(0, 50)),
    unpaired_hints: lines.filter((l) => HINT.test(l) && l.length < 200).slice(0, 8),
    uncaught: mine.filter((l) => l.level === 'pageerror').map((l) => l.text).slice(0, 10),
    console_errors: mine.filter((l) => l.level === 'error').length,
  };
}
