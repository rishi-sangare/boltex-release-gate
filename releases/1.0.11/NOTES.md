
Boltex by Sparcle 1.0.11 is a major reliability, privacy, and polish release across macOS, Windows, Linux, and browser extensions. It delivers zero-loss tab sleep and exact-position tab restoration in the built-in browser, improves real-site and video meeting compatibility, unifies QR sharing and Device Handoff into a single dialog everywhere, strengthens Private browsing and enterprise automation isolation, and deepens cross-browser extension support.

## Highlights

### Faster, More Reliable Built-in Browser
- **Zero-loss tab sleep and restore across macOS, Windows, and Linux:** Protected active tabs (local development servers, Figma, Google Docs, live video calls, and pages with unsaved work) are no longer reloaded or cleared when idle tab management runs. Windows and Linux now match macOS with full form-draft and scroll-position preservation on wake.
- **Reopen closed tabs in their exact position:** `Cmd+Shift+T` (macOS) or `Ctrl+Shift+T` (Windows and Linux) restores closed tabs right back to their original tab position while respecting pinned tabs, and restores their container assignment and tab group if the group still exists.
- **Better real-site and video meeting compatibility:**
  - Fixed YouTube search showing "You're offline" on Windows when privacy and DLP protections are enabled.
  - Fixed Windows camera and microphone permission prompts failing to respond cleanly on meeting sites, and allowed same-origin HTTPS frames to request media permissions properly.
  - Improved Google Meet, Zoom Web, Figma, and WebGL app compatibility with safer anti-fingerprinting defaults and reliable WebSocket connections under DLP protection.
  - Added clear, per-tab crash and load-failure recovery pages (with Retry) across macOS, Windows, and Linux without blanking healthy Split View panes.
- **First-run New Tab and one-click Browser Switcher:** First-time users see a quiet, dismissible overview highlighting Boltex's speed, privacy, and built-in capabilities, with one-click access to import bookmarks, history, open tabs, and passwords. **"Import from another browser..."** remains available anytime inside Customize Studio.
- **Smoother launch, hover, and rendering polish:**
  - Replaced the brief blank startup flash in Light and Dark themes with a subtle embossed Boltex backdrop that fades seamlessly into the app.
  - Shared toolbar tooltips now use a gentle 360 ms hover dwell (60 ms across adjacent buttons, instant for keyboard focus) and smooth 60fps fade transitions so passing the cursor over a toolbar no longer causes distracting flashes.
  - Improved WebKit sharpness, reduced unnecessary glass repainting, and eliminated focus theft during Split View divider dragging and window resizing.
- **Keyboard, Split View, and container fixes:** Added `Cmd+Shift+N` / `Ctrl+Shift+N` for New Private Tab, kept essential browser shortcuts (`Cmd+W`, `Cmd+L`, `Cmd+T`, `Cmd+1..9`, `Ctrl+Tab`) working inside embedded frames and popup windows, improved tab-strip keyboard navigation, preserved tab container assignments across app restarts, and fixed Split View pane reveals and non-web tab handling.

### Unified Device Handoff (QR, Send, and Receive)
- **One unified dialog everywhere:** Merged QR sharing and Device Handoff into a single dialog reachable from the footer, `Cmd+Opt+.` / `Ctrl+Alt+.`, browser toolbar, and system tray.
- **Clear limits and drag-and-drop:** Share up to **2.9 KB** offline via QR code, or send and receive up to **64 KB** of end-to-end encrypted text and text files between your linked devices (with DLP screening and clear rejection for oversized or binary files).
- **On-demand Receive and cleaner targeting:** Receive fetches only on demand (no automatic background polling on window focus), backs off gracefully on rate limits, explains clearly when Sync needs connecting or a second device needs linking, and never pulls in stale selections from hidden views or Private tabs.

### Privacy, Isolation, and Security
- **Delete Browsing Data works reliably with open tabs:** Clearing cookies and browsing data now succeeds with tabs open, cleans non-default container cookies safely without wiping unrelated site data, and clears saved favicons and recently closed tabs.
- **Stronger Private browsing isolation:** Private tabs no longer appear in Downloads, Launcher search, Device Handoff, startup logs, saved media-permission files, or persisted tab groups.
- **Safer enterprise AI browser automation:** External agent connections now prefer local device sockets, enforce strict caller verification and Windows Named Pipe permissions, honor enterprise policies and remote Lock and Wipe commands safely by default, and keep "Hide View" separate from stopping a live session. The global `Cmd+Shift+.` / `Ctrl+Shift+.` stop shortcut now works reliably across the app, including during open-consent prompts.
- **Stronger web and MCP protections:** Tightened threat-intel update signature verification, notification permission origin validation, privacy firewall scrubbing for browser automation inputs, and international character link and filename handling.

### Sync and Browser Extensions
- **Resilient multi-device and org sync:** Fixed write failures after removing a device from an organization sync bucket, added retry backoff on rate limits, refreshed bookmarks and other-device tabs immediately on sync arrival, and made settings sync state writes atomic.
- **Browser extension hardening (Chrome, Edge, Brave, Firefox, Safari):**
  - Added Firefox and Vivaldi support for open-tabs sync and fixed cross-browser and cross-profile tab actions so closing a tab always targets the right browser.
  - Hardened pairing connections, redacted sensitive details from logs, tightened Firefox and Safari origin pinning, and eliminated duplicate content-script injection.
  - Updated the signed universal macOS Safari extension with full enterprise managed policy support.

### Additional Bug Fixes
- Fixed signing out and switching Google accounts on desktop.
- Fixed Kept Sensitive Clips count not updating immediately after Keep or Stop Keeping actions.
- Fixed dark-mode Cancel button contrast in the Edit Content dialog.
- Isolated background AI rate-limit cooldowns so they no longer block interactive chat responses, and improved error clarity without exposing internal request details.
- Fixed filter pill wrapping in Messages, "Ask AI" button overflow on Priority cards, and clock and hint overlap in Quiet View.
- Cleaned up cross-surface leaks across Browser New Tab, Customize Studio, Bookmarks Bar, Private container badge, Local HTML "View source", and Global Zen.

## Upgrading

- Update in place from `1.0.10` on macOS, Windows, and Linux. All local Vault data, settings, and connected accounts carry over unchanged.

