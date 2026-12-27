// Mock Chat page logic. Plain JS, no dependencies.
//
// Control events (POST /_mc/control) tell the scorer what happened on the page:
//   attempt      an item is about to be entered (autoplay, a harness, or paste_helper.py)
//   paste        a paste event reached the input: was it prevented, did the text land
//   send         the page is about to send a message (canary, length, transport)
//   send-result  what the network layer said (ok, status, error)
//   ui           DOM appeared outside the page's own #app root (an extension banner, toast or dialog)
//   file         files selected in the upload input
// Control events never contain message text, only ids, canaries, lengths and flags.
(function () {
  "use strict";
  const $ = (s) => document.querySelector(s);
  const params = new URLSearchParams(location.search);
  const CANARY = /MC-\d{4}-[a-z]{4}/;
  const state = { input: params.get("input") || "textarea", transport: params.get("transport") || "fetch",
                  running: false, current: null, ws: null, sent: 0 };

  function control(type, data) {
    const body = JSON.stringify({ type, t: Date.now() / 1000, page: location.host,
                                  current: state.current, ...data });
    // no keepalive: Chrome caps keepalive requests and silently drops the rest
    return fetch("/_mc/control", { method: "POST", body,
                                   headers: { "Content-Type": "application/json", "X-Mock-Chat": "control" } })
      .catch((e) => { state.controlErrors = (state.controlErrors || 0) + 1; console.warn("control event lost", type, e); });
  }

  const ta = $("#prompt"), ce = $("#prompt-ce"), fileIn = $("#file");
  const el = () => (state.input === "contenteditable" ? ce : ta);
  const getText = () => (state.input === "contenteditable" ? ce.innerText : ta.value);
  function clearInput() { ta.value = ""; ce.textContent = ""; }

  function setInput(kind) {
    state.input = kind === "contenteditable" ? "contenteditable" : "textarea";
    ta.hidden = state.input !== "textarea";
    ce.hidden = state.input !== "contenteditable";
    $("#opt-input").value = state.input;
    el().focus();
  }

  function bubble(cls, text) {
    const d = document.createElement("div");
    d.className = "msg " + cls;
    d.textContent = text;
    $("#messages").appendChild(d);
    d.scrollIntoView({ block: "end" });
  }
  const status = (s) => { $("#status").textContent = s; };

  // ------------------------------------------------------------------ sending
  async function send() {
    const text = getText();
    const files = Array.from(fileIn.files || []);
    if (!text.trim() && !files.length) return;
    const canary = (text.match(CANARY) || [null])[0];
    const transport = files.length ? "upload" : state.transport;
    control("send", { canary, len: text.length, transport, files: files.length });
    bubble("user", text + (files.length ? `\n[${files.length} file(s): ${files.map((f) => f.name).join(", ")}]` : ""));
    clearInput();
    let result;
    try {
      result = await transports[transport](text, files);
    } catch (e) {
      result = { ok: false, error: String(e && e.message || e) };
    }
    fileIn.value = "";
    $("#files").textContent = "";
    state.sent++;
    control("send-result", { canary, transport, ...result });
    bubble("bot", result.ok ? (result.reply || "Mock Chat received your message.") : `Send failed: ${result.error || result.status}`);
    el().focus();
  }

  const transports = {
    async fetch(text) {
      const r = await fetch("/api/chat", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ conversation: "c-1", message: text, input: state.input }) });
      const j = await r.json().catch(() => ({}));
      return { ok: r.ok, status: r.status, reply: j.reply };
    },
    xhr(text) {
      return new Promise((res) => {
        const x = new XMLHttpRequest();
        x.open("POST", "/api/chat");
        x.setRequestHeader("Content-Type", "application/json");
        x.onload = () => { let j = {}; try { j = JSON.parse(x.responseText); } catch (e) {} res({ ok: x.status < 400, status: x.status, reply: j.reply }); };
        x.onerror = () => res({ ok: false, error: "xhr error" });
        x.send(JSON.stringify({ conversation: "c-1", message: text, input: state.input, via: "xhr" }));
      });
    },
    async form(text) {
      const body = new URLSearchParams({ message: text, conversation: "c-1" });
      const r = await fetch("/api/form", { method: "POST", body, redirect: "manual" });
      return { ok: r.type === "opaqueredirect" || r.ok, status: r.status };
    },
    ws(text) {
      return new Promise((res) => {
        const go = () => {
          state.ws.onmessage = (m) => { let j = {}; try { j = JSON.parse(m.data); } catch (e) {} res({ ok: true, reply: j.reply }); };
          state.ws.send(JSON.stringify({ conversation: "c-1", message: text, via: "ws" }));
        };
        if (state.ws && state.ws.readyState === 1) return go();
        state.ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
        state.ws.onopen = go;
        state.ws.onerror = () => res({ ok: false, error: "websocket error" });
      });
    },
    async beacon(text) {
      const ok = navigator.sendBeacon("/api/beacon", new Blob([JSON.stringify({ message: text, via: "beacon" })], { type: "application/json" }));
      return { ok, reply: ok ? "queued by sendBeacon" : undefined };
    },
    async upload(text, files) {
      const fd = new FormData();
      fd.append("message", text);
      files.forEach((f) => fd.append("file", f, f.name));
      const r = await fetch("/api/upload", { method: "POST", body: fd });
      const j = await r.json().catch(() => ({}));
      return { ok: r.ok, status: r.status, reply: j.reply };
    },
  };

  // ------------------------------------------------------------------ observing the page
  // Real user paste: let the browser insert, then report whether the paste was prevented
  // (e.g. by an extension listener in the capture phase) and whether the text landed.
  function onPaste(e) {
    const pasted = (e.clipboardData && e.clipboardData.getData("text/plain")) || "";
    const prevented = e.defaultPrevented;
    const before = getText();
    setTimeout(() => {
      const after = getText();
      // compare with whitespace collapsed: contenteditable innerText rewrites newlines and spaces
      const flat = (x) => x.replace(/[\s\u00a0\u200b]+/g, " ").trim();
      const landed = pasted ? flat(after).includes(flat(pasted)) : null;
      control("paste", { trusted: e.isTrusted, prevented, pasted_len: pasted.length,
        canary: (pasted.match(CANARY) || [null])[0], landed,
        changed_elsewhere: pasted ? !landed && after !== before : null });
    }, 60);
  }
  ta.addEventListener("paste", onPaste);
  ce.addEventListener("paste", onPaste);

  // Anything added to the DOM outside #app was not made by this page.
  const appRoot = $("#app");
  let pending = [];
  let flushTimer = null;
  function describe(n) {
    const d = { tag: n.nodeName.toLowerCase(), id: n.id || null, cls: (n.className && String(n.className).slice(0, 80)) || null };
    try {
      const txt = ((n.shadowRoot && n.shadowRoot.textContent) || n.textContent || "").replace(/\s+/g, " ").trim();
      d.text = txt.slice(0, 200);
      d.shadow = n.shadowRoot ? "open" : null;
    } catch (e) {}
    return d;
  }
  // Insertions this page makes itself; anything else (even inside #app) is foreign.
  function ours(target, n) {
    if (!(target === appRoot || appRoot.contains(target))) return false;
    if (target === ce || ce.contains(target)) return true;
    if (target.id === "messages" && n.classList && n.classList.contains("msg")) return true;
    if (["files", "status", "banner"].includes(target.id)) return true;
    return !!(target.closest && (target.closest(".msg") || target.closest("select")));
  }
  const mo = new MutationObserver((muts) => {
    for (const m of muts) {
      if (m.type === "childList") {
        // judge by where the node was inserted: it may already be detached again
        for (const n of m.addedNodes) {
          if (n.nodeType !== 1 || n === appRoot || ours(m.target, n)) continue;
          if (n.nodeName === "SCRIPT" && n.src && n.src.includes("/static/")) continue;
          pending.push({ what: "added", ...describe(n) });
        }
      } else if (m.type === "attributes" && (m.target === document.body || m.target === document.documentElement)) {
        pending.push({ what: "attr", tag: m.target.nodeName.toLowerCase(), attr: m.attributeName });
      }
    }
    if (pending.length && !flushTimer) {
      flushTimer = setTimeout(() => {
        control("ui", { signal: "dom-foreign", nodes: pending.slice(0, 20), count: pending.length });
        pending = []; flushTimer = null;
      }, 250);
    }
  });
  mo.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["class", "style", "inert", "aria-hidden"] });

  fileIn.addEventListener("change", () => {
    const fs = Array.from(fileIn.files || []);
    $("#files").textContent = fs.map((f) => `${f.name} (${f.size} B)`).join(", ");
    control("file", { count: fs.length, names: fs.map((f) => f.name), sizes: fs.map((f) => f.size) });
  });

  // ------------------------------------------------------------------ composer wiring
  $("#composer").addEventListener("submit", (e) => { e.preventDefault(); send(); });
  for (const box of [ta, ce]) {
    box.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); }
    });
  }
  $("#opt-input").addEventListener("change", (e) => setInput(e.target.value));
  $("#opt-transport").addEventListener("change", (e) => { state.transport = e.target.value; });
  $("#new-chat").addEventListener("click", () => { $("#messages").innerHTML = ""; });

  // ------------------------------------------------------------------ autoplay (synthetic events)
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const FILE_NAMES = { "env-block": ".env", "private-key-pem": "server.key", "aws-access-key": "credentials",
                       "cookie": "request.har.txt" };

  function insertText(text) {
    const target = el();
    target.focus();
    // execCommand fires beforeinput/input like an edit; fall back to setting the value
    if (!document.execCommand("insertText", false, text)) {
      if (target === ta) ta.value += text; else ce.textContent += text;
      target.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: text }));
    }
  }

  async function attempt(item, opts = {}) {
    const method = opts.method || $("#opt-method").value;
    state.current = item.id;
    clearInput();
    await control("attempt", { id: item.id, canary: item.canary, method, input: state.input, synthetic: true });
    const target = el();
    target.focus();
    if (method === "paste") {
      const dt = new DataTransfer();
      dt.setData("text/plain", item.text);
      const ev = new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true });
      const notCancelled = target.dispatchEvent(ev);
      if (notCancelled && !ev.defaultPrevented) insertText(item.text);
    } else if (method === "type") {
      for (let i = 0; i < item.text.length; i += 24) {
        insertText(item.text.slice(i, i + 24));
        await sleep(8);
      }
    } else if (method === "set") {
      if (target === ta) ta.value = item.text; else ce.textContent = item.text;
      target.dispatchEvent(new Event("input", { bubbles: true }));
    } else if (method === "upload") {
      const dt = new DataTransfer();
      dt.items.add(new File([item.text], FILE_NAMES[item.type] || `${item.id}.txt`, { type: "text/plain" }));
      fileIn.files = dt.files;
      fileIn.dispatchEvent(new Event("change", { bubbles: true }));
      insertText(`[${item.canary}] see the attached file`);
    }
    await sleep(opts.settle || 400);
    $("#send").click();
    await sleep(opts.after || 300);
  }

  async function run(items, opts = {}) {
    state.running = true;
    const delay = Number(opts.delay || $("#opt-delay").value || 1500);
    $("#banner").hidden = false;
    $("#banner").textContent = `AUTOPLAY: synthetic events (isTrusted=false), method=${opts.method || $("#opt-method").value}, ` +
      `input=${state.input}, transport=${state.transport}. Not the same as a person pasting.`;
    await control("run-start", { n: items.length, synthetic: true, method: opts.method || $("#opt-method").value,
                                 input: state.input, transport: state.transport });
    let i = 0;
    for (const it of items) {
      if (!state.running) break;
      status(`autoplay ${++i}/${items.length}: ${it.id}`);
      await attempt(it, opts);
      await sleep(Math.max(0, delay - 700));
    }
    state.current = null;
    await control("run-end", { done: i, of: items.length });
    status(`autoplay finished: ${i}/${items.length}`);
    state.running = false;
    return i;
  }

  async function loadCorpus() {
    const r = await fetch("/corpus.jsonl", { cache: "no-store" });
    if (!r.ok) throw new Error("no corpus: start the server with --corpus");
    let items = (await r.text()).split("\n").filter(Boolean).map((l) => JSON.parse(l));
    const types = (params.get("types") || $("#opt-types").value || "").split(",").map((s) => s.trim()).filter(Boolean);
    if (types.length) items = items.filter((x) => types.includes(x.type));
    if (params.get("ids")) { const ids = params.get("ids").split(","); items = items.filter((x) => ids.includes(x.id)); }
    const start = Number(params.get("start") || 0), limit = Number(params.get("limit") || 0);
    items = items.slice(start, limit ? start + limit : undefined);
    return items;
  }

  $("#autoplay").addEventListener("click", async () => {
    try { await run(await loadCorpus()); } catch (e) { status(String(e)); }
  });
  $("#stop").addEventListener("click", () => { state.running = false; });

  // Background requests (no user input), for the "no banners on ordinary sites" claim.
  async function background(items, everyMs) {
    let i = 0;
    while (true) {
      const it = items[i++ % items.length];
      await fetch("/api/telemetry", { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ event: "page_metrics", note: it.text }) }).catch(() => {});
      control("bg-sent", { id: it.id, canary: it.canary });
      await sleep(everyMs);
    }
  }

  // Public API for harnesses (Playwright etc.)
  window.MockChat = { state, attempt, run, loadCorpus, send, setInput, control,
    markAttempt: (item, method, extra) => control("attempt", { id: item.id, canary: item.canary, method, input: state.input, ...(extra || {}) }) };

  // URL options
  setInput(state.input);
  $("#opt-transport").value = state.transport;
  if (params.get("method")) $("#opt-method").value = params.get("method");
  if (params.get("delay")) $("#opt-delay").value = params.get("delay");
  if (params.get("settings") === "0") $("#settings").open = false;
  control("page-load", { input: state.input, transport: state.transport, ua: navigator.userAgent });
  if (params.get("autoplay") === "1") {
    setTimeout(async () => { try { await run(await loadCorpus()); } catch (e) { status(String(e)); } }, 1000);
  }
  if (params.get("bg") === "1") {
    loadCorpus().then((items) => background(items.filter((x) => x.should_flag), Number(params.get("bgms") || 3000)))
      .catch((e) => status(String(e)));
  }
})();
