// New tab timing. An init script records, from the new tab document's own clock
// (performance.now(), 0 = navigation start):
//   first_frame_ms     first requestAnimationFrame callback
//   backdrop_ms        first frame where <html>/<body> has a non-transparent background colour or image
//   text_ms            first frame where the DOM has any text (it may still be transparent)
//   text_opaque_ms     first frame where some text has effective opacity >= 0.5
//   input_ms           first frame with a visible text input/textarea/contenteditable (the launcher bar)
// plus the browser's own first-paint and first-contentful-paint entries.
import type { Page } from '@playwright/test';

export const TIMELINE_SCRIPT = `(() => {
  if (window.__gateTimeline) return;
  const tl = window.__gateTimeline = { first_frame_ms: null, backdrop_ms: null, backdrop_at_first_frame: null,
    text_ms: null, text_opaque_ms: null, input_ms: null, frames: 0 };
  const visible = (el) => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el);
    return r.width > 4 && r.height > 4 && cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0.05; };
  const hasBg = (el) => { if (!el) return false; const cs = getComputedStyle(el);
    const c = cs.backgroundColor; return (c && c !== 'rgba(0, 0, 0, 0)' && c !== 'transparent') || (cs.backgroundImage && cs.backgroundImage !== 'none'); };
  const tick = () => {
    const t = Math.round(performance.now());
    tl.frames++;
    if (tl.first_frame_ms === null) tl.first_frame_ms = t;
    const bg = hasBg(document.documentElement) || hasBg(document.body);
    if (tl.backdrop_at_first_frame === null) tl.backdrop_at_first_frame = bg;
    if (bg && tl.backdrop_ms === null) tl.backdrop_ms = t;
    if (tl.text_ms === null && document.body && (document.body.innerText || '').trim().length > 0) tl.text_ms = t;
    if (tl.text_opaque_ms === null && document.body) {
      // Text that a person can actually see: an element with its own text whose opacity, multiplied
      // up its ancestors, is at least 0.5 (fade-ins and invisible placeholders do not count).
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      let n; let budget = 400;
      while ((n = walker.nextNode()) && budget-- > 0) {
        if (!n.nodeValue || !n.nodeValue.trim()) continue;
        let el = n.parentElement; let op = 1; let ok = true;
        while (el && ok) { const cs = getComputedStyle(el); op *= Number(cs.opacity);
          if (cs.visibility === 'hidden' || cs.display === 'none') ok = false; el = el.parentElement; }
        if (ok && op >= 0.5 && visible(n.parentElement)) { tl.text_opaque_ms = t; break; }
      }
    }
    if (tl.input_ms === null) {
      const els = document.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=file]), textarea, [contenteditable=""], [contenteditable=true]');
      for (const el of els) { if (visible(el)) { tl.input_ms = t; break; } }
    }
    if (t < 15000) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
})();`;

export interface NewtabSample {
  url: string;
  wall_to_load_ms: number | null;
  first_paint_ms: number | null;
  fcp_ms: number | null;
  dom_content_loaded_ms: number | null;
  first_frame_ms: number | null;
  backdrop_ms: number | null;
  backdrop_at_first_frame: boolean | null;
  text_ms: number | null;
  text_opaque_ms: number | null;
  input_ms: number | null;
  input_in_iframe_ms: number | null;
  visible_text: string;
  frames: string[];
}

export async function sampleNewtab(page: Page, open: () => Promise<unknown>, settleMs = 8000): Promise<NewtabSample> {
  const t0 = Date.now();
  let wall: number | null = null;
  try { await open(); wall = Date.now() - t0; } catch { wall = null; }
  // The launcher may live in an iframe (the Boltex web app). Watch for a visible input in any frame.
  let iframeInput: number | null = null;
  const deadline = t0 + settleMs;
  while (Date.now() < deadline) {
    for (const f of page.frames()) {
      if (f === page.mainFrame()) continue;
      const n = await f.locator('input:visible, textarea:visible, [contenteditable=true]:visible').count().catch(() => 0);
      if (n > 0 && iframeInput === null) iframeInput = Date.now() - t0;
    }
    await page.waitForTimeout(100);
  }
  const data = await page.evaluate(() => {
    const paint = Object.fromEntries(performance.getEntriesByType('paint').map((e) => [e.name, Math.round(e.startTime)]));
    const nav = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
    return {
      tl: (window as any).__gateTimeline || null,
      fp: paint['first-paint'] ?? null,
      fcp: paint['first-contentful-paint'] ?? null,
      dcl: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
      text: (document.body?.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 240),
    };
  }).catch(() => ({ tl: null, fp: null, fcp: null, dcl: null, text: '' }));
  return {
    url: page.url(),
    wall_to_load_ms: wall,
    first_paint_ms: data.fp,
    fcp_ms: data.fcp,
    dom_content_loaded_ms: data.dcl,
    first_frame_ms: data.tl?.first_frame_ms ?? null,
    backdrop_ms: data.tl?.backdrop_ms ?? null,
    backdrop_at_first_frame: data.tl?.backdrop_at_first_frame ?? null,
    text_ms: data.tl?.text_ms ?? null,
    text_opaque_ms: data.tl?.text_opaque_ms ?? null,
    input_ms: data.tl?.input_ms ?? null,
    input_in_iframe_ms: iframeInput,
    visible_text: data.text,
    frames: page.frames().map((f) => f.url()).filter((u) => u && u !== 'about:blank').slice(0, 8),
  };
}
