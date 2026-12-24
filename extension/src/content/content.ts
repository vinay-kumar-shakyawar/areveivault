/**
 * Content script (isolated world, all frames). Detects fields, draws the inline
 * icon, hosts the extension-origin menu/prompt iframes inside closed shadow roots,
 * fills only what the service worker sends for THIS frame, and captures
 * submitted credentials. It never sees vault data otherwise.
 */

import { capturedPassword, classifyInput, fillOtp, findGroups, isFillable, setFieldValue, type FieldGroup } from "../shared/fields";
import type { FieldKind } from "../shared/messages";
import { EXTRA_VAULT_ORIGINS, VAULT_ORIGIN } from "../shared/config";

const ICON_SIZE = 20;
const icons = new Map<HTMLInputElement, HTMLDivElement>();
let groups: FieldGroup[] = [];
let activeField: HTMLInputElement | null = null;
let menu: { host: HTMLDivElement; token: string; field: HTMLInputElement; timer: number; auto: boolean } | null = null;
let prompt: HTMLDivElement | null = null;
let lastCreds: { username: string; password: string; field: HTMLInputElement; ts: number; group: FieldGroup } | null = null;
let lastUsername = "";

// Every listener this copy of the script adds goes through this signal, so teardown() can remove
// them all. A second copy (re-injected into an open tab after an install or update) tears the
// first one down, and a copy whose extension was updated or removed tears itself down.
const life = new AbortController();
const on = { signal: life.signal };
const bound = new WeakSet<HTMLInputElement>();

/** False once the extension was reloaded, updated or removed under this page. */
function alive(): boolean {
  try {
    return !!chrome.runtime?.id;
  } catch {
    return false;
  }
}

const send = <T = any>(msg: unknown): Promise<T> => {
  if (!alive()) {
    teardown();
    return Promise.resolve({} as T);
  }
  return chrome.runtime.sendMessage(msg) as Promise<T>;
};

function groupOf(el: HTMLInputElement): FieldGroup | undefined {
  return groups.find((g) => g.username === el || g.passwords.some((p) => p.el === el) || g.otp.includes(el));
}

function fieldKindOf(el: HTMLInputElement): FieldKind {
  return classifyInput(el) ?? "username";
}

// ------------------------------------------------------------------ inline icon

const ICON_SVG = `<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><circle cx="12" cy="11" r="2"/><path d="M12 13v3"/></svg>`;

/** Inside the field's right edge, or (when that spot is taken) a small badge on its top-right corner. */
type Spot = "inside" | "corner";
const CORNER_SIZE = 16;
const iconButtons = new WeakMap<HTMLDivElement, HTMLButtonElement>();
/** Placement per field, kept while the field's size stays the same (scrolling only moves it). */
let spots = new WeakMap<HTMLInputElement, { spot: Spot; w: number; h: number }>();

function makeHost(): HTMLDivElement {
  const host = document.createElement("div");
  host.style.cssText = "all: initial; position: absolute; z-index: 2147483647; width: 0; height: 0;";
  return host;
}

function attachIcon(field: HTMLInputElement) {
  if (icons.has(field)) return;
  const host = makeHost();
  host.setAttribute("data-arevei-icon", "");
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    button{all:initial;box-sizing:border-box;position:absolute;left:0;top:0;width:${ICON_SIZE}px;height:${ICON_SIZE}px;display:flex;align-items:center;justify-content:center;
      border-radius:6px;cursor:pointer;color:#c0c0c0;background:#0a0a0a;border:1px solid #3a3a3a;box-shadow:0 1px 3px rgb(0 0 0 / .35);}
    button.corner{border-radius:5px}
    button.corner svg{width:10px;height:10px}
    button:hover{color:#f5f5f5;border-color:#6b6b6b}
    button:focus-visible{outline:2px solid #c0c0c0;outline-offset:1px}
  </style><button type="button" title="Arevei Vault" aria-label="Open Arevei Vault autofill">${ICON_SVG}</button>`;
  const btn = root.querySelector("button")!;
  btn.addEventListener("mousedown", (e) => e.preventDefault());
  btn.addEventListener("click", (e) => {
    // Only real user clicks open the menu; page scripts can't synthesize trusted events.
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopPropagation();
    void openMenu(field);
  });
  (document.body ?? document.documentElement).appendChild(host);
  icons.set(field, host);
  iconButtons.set(host, btn);
  positionIcon(field, host);
}

const isOurs = (el: Element) => el.hasAttribute("data-arevei-icon") || el.hasAttribute("data-arevei-menu") || el.hasAttribute("data-arevei-prompt");

/**
 * Whether the icon's usual spot inside the field is free. Taken when the page reserves room at
 * the right (a show-password eye, a clear button, another extension's icon) or when something
 * other than the field is drawn there.
 */
function insideSpotFree(field: HTMLInputElement, r: DOMRect): boolean {
  const padRight = parseFloat(getComputedStyle(field).paddingRight || "0");
  if (padRight >= 28) return false;
  if (r.width < ICON_SIZE * 4) return false;
  const y = r.top + r.height / 2;
  for (const x of [r.right - 6 - ICON_SIZE / 2, r.right - 4, r.right - 6 - ICON_SIZE - 4]) {
    if (x < 0 || y < 0 || x > window.innerWidth || y > window.innerHeight) continue;
    const top = document.elementsFromPoint(x, y).find((el) => !isOurs(el));
    if (top && top !== field && !top.contains(field)) return false;
  }
  return true;
}

function spotFor(field: HTMLInputElement, r: DOMRect): Spot {
  const cached = spots.get(field);
  if (cached && cached.w === Math.round(r.width) && cached.h === Math.round(r.height)) return cached.spot;
  const spot: Spot = insideSpotFree(field, r) ? "inside" : "corner";
  spots.set(field, { spot, w: Math.round(r.width), h: Math.round(r.height) });
  return spot;
}

function positionIcon(field: HTMLInputElement, host: HTMLDivElement) {
  if (!field.isConnected || !isFillable(field)) {
    host.style.display = "none";
    return;
  }
  const r = field.getBoundingClientRect();
  // Something of the page's is drawn over the field (a sticky header it scrolled under, a modal,
  // a cookie banner): hide the icon rather than paint it on top of that.
  if (covered(field, r)) {
    host.style.display = "none";
    return;
  }
  // Measure before showing, so our own icon is never mistaken for something of the page's.
  const spot = spotFor(field, r);
  const btn = iconButtons.get(host);
  host.style.display = "block";
  if (spot === "inside") {
    btn?.classList.remove("corner");
    if (btn) btn.style.width = btn.style.height = `${ICON_SIZE}px`;
    host.style.left = `${r.right + window.scrollX - ICON_SIZE - 6}px`;
    host.style.top = `${r.top + window.scrollY + (r.height - ICON_SIZE) / 2}px`;
  } else {
    btn?.classList.add("corner");
    if (btn) btn.style.width = btn.style.height = `${CORNER_SIZE}px`;
    host.style.left = `${r.right + window.scrollX - 10}px`;
    host.style.top = `${r.top + window.scrollY - 6}px`;
  }
}

function covered(field: HTMLInputElement, r: DOMRect): boolean {
  const x = r.left + r.width / 2;
  const y = r.top + r.height / 2;
  if (x < 0 || y < 0 || x > window.innerWidth || y > window.innerHeight) return false; // off screen: nothing to check
  const top = document.elementsFromPoint(x, y).find((el) => !isOurs(el));
  return !!top && top !== field && !top.contains(field) && !field.contains(top);
}

let rafPending = false;
function repositionAll() {
  if (rafPending) return;
  rafPending = true;
  requestAnimationFrame(() => {
    rafPending = false;
    for (const [f, h] of icons) {
      if (!f.isConnected) {
        h.remove();
        icons.delete(f);
      } else positionIcon(f, h);
    }
    if (menu) positionMenu(menu.host, menu.field);
  });
}

// ------------------------------------------------------------------ scanning

function scan() {
  groups = findGroups(document);
  for (const g of groups) {
    // A lone username/email field (newsletter boxes etc.) gets an icon only when explicitly marked as a login field.
    const loginish = g.passwords.length > 0 || /\b(username|webauthn)\b/.test(g.username?.getAttribute("autocomplete") ?? "");
    const fields = [loginish ? g.username : null, ...g.passwords.map((p) => p.el), ...g.otp].filter(Boolean) as HTMLInputElement[];
    for (const f of fields) {
      attachIcon(f);
      if (!bound.has(f)) {
        bound.add(f);
        f.addEventListener("input", () => onFieldInput(f), on);
        f.addEventListener(
          "focus",
          (e) => {
            activeField = f;
            if (e.isTrusted) scheduleAutoSuggest(f);
          },
          on,
        );
        f.addEventListener(
          "keydown",
          (e) => {
            if (e.key === "Enter" && e.isTrusted) captureGroup(groupOf(f));
          },
          on,
        );
      }
    }
  }
}

function onFieldInput(f: HTMLInputElement) {
  // Typing instead of picking: the suggestion that opened on focus steps aside.
  if (menu?.auto && menu.field === f) dismissMenu();
  const g = groupOf(f);
  if (!g) return;
  if (g.username === f) lastUsername = f.value;
  const pw = capturedPassword(g);
  if (pw) lastCreds = { username: g.username?.value || lastUsername, password: pw, field: g.passwords[0]?.el ?? f, ts: Date.now(), group: g };
}

/** A mutation caused by our own icons, menu or prompt (moving an icon on scroll, adding a host). */
function ownRecord(r: MutationRecord): boolean {
  if (r.target instanceof Element && isOurs(r.target)) return true;
  if (r.type !== "childList") return false;
  const nodes = [...r.addedNodes, ...r.removedNodes];
  return nodes.length > 0 && nodes.every((n) => n instanceof Element && isOurs(n));
}

// Rescan 250 ms after the page settles, but at least once a second: pages that never stop
// changing (carousels, tickers, clocks) must not keep a login form that opens later unscanned.
const SCAN_QUIET_MS = 250;
const SCAN_MAX_WAIT_MS = 1000;
let scanTimer: number | undefined;
let scanDue = 0;
const observer = new MutationObserver((records) => {
  if (!alive()) return teardown();
  if (records.every(ownRecord)) return;
  const now = Date.now();
  if (!scanDue) scanDue = now + SCAN_MAX_WAIT_MS;
  clearTimeout(scanTimer);
  scanTimer = window.setTimeout(() => {
    scanDue = 0;
    checkSpaSubmit();
    checkHeldPrompt();
    // Layout may have changed (an eye button appeared, the form re-rendered): measure icon spots again.
    spots = new WeakMap();
    scan();
    repositionAll();
  }, Math.max(0, Math.min(SCAN_QUIET_MS, scanDue - now)));
});

// ------------------------------------------------------------------ menu

function positionMenu(host: HTMLDivElement, field: HTMLInputElement) {
  const r = field.getBoundingClientRect();
  host.style.position = "fixed";
  host.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - 328))}px`;
  host.style.top = `${Math.min(r.bottom + 4, window.innerHeight - 290)}px`;
}

async function openMenu(field: HTMLInputElement, existingToken?: string, auto = false) {
  closeMenu();
  const g = groupOf(field);
  let token = existingToken;
  if (!token) {
    const req = { type: "cs:open-menu", field: fieldKindOf(field), formKind: g?.kind ?? "login", ...(auto ? { auto: true } : {}) };
    const r = await send<{ token?: string; error?: string }>(req);
    // The user moved on while the service worker was deciding.
    if (auto && document.activeElement !== field) return;
    if (!r?.token) return;
    token = r.token;
  }
  const host = makeHost();
  host.setAttribute("data-arevei-menu", "");
  const root = host.attachShadow({ mode: "closed" });
  const iframe = document.createElement("iframe");
  iframe.src = `${chrome.runtime.getURL("menu.html")}#${token}`;
  iframe.style.cssText =
    "all: initial; display: block; width: 320px; height: 280px; border: 0; border-radius: 12px; color-scheme: normal; box-shadow: 0 16px 48px rgb(0 0 0 / .45); opacity: 1;";
  iframe.setAttribute("title", "Arevei Vault");
  root.appendChild(iframe);
  (document.body ?? document.documentElement).appendChild(host);
  positionMenu(host, field);
  activeField = field;
  const timer = window.setInterval(() => reportVisibility(), 250);
  menu = { host, token, field, timer, auto };
  reportVisibility();
}

/** Page-side clickjacking checks: our host must be the topmost element and fully opaque. */
let lastVisible: boolean | null = null;
function reportVisibility() {
  if (!menu) return;
  const r = menu.host.getBoundingClientRect();
  const pts: [number, number][] = [
    [r.left + 160, r.top + 140],
    [r.left + 20, r.top + 20],
    [r.left + 300, r.top + 260],
  ];
  let visible = pts.every(([x, y]) => {
    const el = document.elementFromPoint(x, y);
    return el === menu!.host;
  });
  for (const el of [document.documentElement, document.body, menu.host]) {
    if (!el) continue;
    const cs = getComputedStyle(el);
    if (parseFloat(cs.opacity) < 1 || cs.visibility !== "visible" || (cs.filter && cs.filter !== "none")) visible = false;
  }
  if (visible !== lastVisible) {
    lastVisible = visible;
    void send({ type: "cs:menu-visibility", token: menu.token, visible });
  }
}

function closeMenu() {
  if (!menu) return;
  clearInterval(menu.timer);
  void send({ type: "cs:close-menu", token: menu.token }).catch(() => {});
  menu.host.remove();
  menu = null;
  lastVisible = null;
}

document.addEventListener(
  "mousedown",
  (e) => {
    if (menu && e.target !== menu.host && !icons.has(e.target as HTMLInputElement)) {
      const path = e.composedPath();
      if (!path.includes(menu.host) && ![...icons.values()].some((h) => path.includes(h))) dismissMenu();
    }
  },
  { capture: true, signal: life.signal },
);
document.addEventListener(
  "keydown",
  (e) => {
    if (e.key === "Escape") {
      dismissMenu();
    }
  },
  on,
);

// ------------------------------------------------------------------ suggest on focus

/** Fields whose suggestion the user closed (Escape or a click elsewhere): not offered again on this page. */
const dismissed = new WeakSet<HTMLInputElement>();
let autoTimer: number | undefined;

/**
 * A login or sign-up field got focus: offer the saved logins for this site right away, the way
 * the browser's own password manager does. The service worker answers only when the vault is
 * unlocked and has something for this site, so a locked vault or an unknown site stays quiet.
 */
function scheduleAutoSuggest(f: HTMLInputElement) {
  clearTimeout(autoTimer);
  autoTimer = window.setTimeout(() => {
    if (menu || dismissed.has(f) || document.activeElement !== f || f.value || !isFillable(f)) return;
    // A login widget framed smaller than the menu can't show it whole (it would be refused as
    // covered); the icon, the shortcut and the toolbar popup still work there.
    if (window.top !== window && (window.innerHeight < 300 || window.innerWidth < 330)) return;
    const g = groupOf(f);
    if (!g || (g.kind !== "login" && g.kind !== "signup")) return;
    const kind = classifyInput(f);
    const ok = g.kind === "login" ? kind === "username" || kind === "password" || kind === "current-password" : kind === "new-password" || kind === "password";
    if (!ok) return;
    void openMenu(f, undefined, true);
  }, 150);
}

function dismissMenu() {
  if (menu?.auto) dismissed.add(menu.field);
  closeMenu();
}

// ------------------------------------------------------------------ prompt

function showPrompt(token: string) {
  if (window.top !== window) return;
  prompt?.remove();
  const host = makeHost();
  host.setAttribute("data-arevei-prompt", "");
  host.style.position = "fixed";
  host.style.top = "16px";
  host.style.right = "16px";
  host.style.left = "auto";
  const root = host.attachShadow({ mode: "closed" });
  const iframe = document.createElement("iframe");
  iframe.src = `${chrome.runtime.getURL("prompt.html")}#${token}`;
  iframe.style.cssText =
    "all: initial; display: block; width: 360px; height: 300px; border: 0; border-radius: 12px; color-scheme: normal; box-shadow: 0 16px 48px rgb(0 0 0 / .45);";
  iframe.setAttribute("title", "Arevei Vault — save login");
  root.appendChild(iframe);
  host.style.width = "360px";
  (document.body ?? document.documentElement).appendChild(host);
  prompt = host;
}

// ------------------------------------------------------------------ capture

/**
 * A capture waiting for the login to succeed. The prompt is not shown on the click itself: a
 * mistyped password would otherwise be offered for saving, or worse, as an update over the right
 * one. It appears once the password field goes away (a single-page app signed in), or on the
 * next page (the service worker re-offers it from cs:hello).
 */
let held: { token: string; field: HTMLInputElement; ts: number } | null = null;
const HOLD_MS = 60_000;

function holdPrompt(token: string, field: HTMLInputElement | undefined) {
  if (!field) return showPrompt(token);
  held = { token, field, ts: Date.now() };
  for (const ms of [1500, 4000]) window.setTimeout(checkHeldPrompt, ms);
}

function checkHeldPrompt() {
  if (!held) return;
  if (Date.now() - held.ts > HOLD_MS) {
    held = null;
    return;
  }
  if (!held.field.isConnected || !isFillable(held.field)) {
    const t = held.token;
    held = null;
    showPrompt(t);
  }
}

/** The page still shows a password field: after a submit, most likely the login failed. */
const passwordFieldVisible = () => groups.some((g) => g.passwords.some((p) => isFillable(p.el)));

function captureGroup(g: FieldGroup | undefined) {
  if (!g || !g.passwords.length) return;
  const password = capturedPassword(g);
  if (!password) return;
  const username = (g.username?.value || lastUsername || "").trim();
  lastCreds = null;
  const field = g.passwords.find((p) => p.el.value === password)?.el ?? g.passwords[0]?.el;
  void send<{ prompt?: string }>({ type: "cs:capture", username, password, formKind: g.kind }).then((r) => {
    if (r?.prompt) holdPrompt(r.prompt, field);
  });
}

document.addEventListener(
  "submit",
  (e) => {
    const form = e.target as HTMLFormElement;
    captureGroup(groups.find((g) => g.root === form) ?? groups.find((g) => g.passwords.some((p) => p.el.form === form)));
  },
  { capture: true, signal: life.signal },
);

document.addEventListener(
  "click",
  (e) => {
    if (!e.isTrusted) return;
    const t = (e.target as Element)?.closest?.("button, input[type=submit], input[type=button], [role=button]");
    if (!t) return;
    const text = (t.textContent || (t as HTMLInputElement).value || t.getAttribute("aria-label") || "").toLowerCase();
    const inForm = (t as HTMLButtonElement).form ?? t.closest("form");
    const g = inForm ? groups.find((x) => x.root === inForm) : groups.find((x) => x.root === document);
    if (g && (/(log|sign)\s?in|continue|next|submit|save|update|change|register|sign\s?up|create/.test(text) || (t as HTMLButtonElement).type === "submit")) {
      captureGroup(g);
    }
  },
  { capture: true, signal: life.signal },
);

/** SPA heuristic: the password field vanished shortly after the user typed credentials. */
function checkSpaSubmit() {
  if (!lastCreds || Date.now() - lastCreds.ts > 60_000) return;
  const f = lastCreds.field;
  if (!f.isConnected || !isFillable(f)) {
    const c = lastCreds;
    lastCreds = null;
    void send<{ prompt?: string }>({ type: "cs:capture", username: c.username, password: c.password, formKind: c.group.kind }).then((r) => {
      if (r?.prompt) showPrompt(r.prompt);
    });
  }
}

// ------------------------------------------------------------------ fill

function fillFromServiceWorker(m: { field: FieldKind; username: string; password: string; totp: string | null }) {
  const anchor = menu?.field ?? activeField;
  const g = (anchor && groupOf(anchor)) ?? groups.find((x) => x.passwords.length) ?? groups[0];
  closeMenu();
  if (!g) return;
  if (m.field === "otp" || (!g.passwords.length && g.otp.length)) {
    const otp = g.otp.filter((f) => isFillable(f));
    if (m.totp && otp.length) fillOtp(otp, m.totp);
    return;
  }
  if (g.username && isFillable(g.username) && m.username) setFieldValue(g.username, m.username);
  // Login forms: fill the password / current-password field, never new-password fields.
  const targets = g.passwords.filter((p) => isFillable(p.el) && (p.kind === "password" || p.kind === "current-password"));
  const target = g.kind === "change" ? targets.filter((p) => p.kind === "current-password").slice(0, 1) : targets.slice(0, 1);
  for (const p of target) setFieldValue(p.el, m.password);
  const otp = g.otp.filter((f) => isFillable(f));
  if (m.totp && otp.length) fillOtp(otp, m.totp);
}

function fillGenerated(password: string) {
  const anchor = menu?.field ?? activeField;
  const g = anchor ? groupOf(anchor) : undefined;
  closeMenu();
  const fields = g?.passwords.filter((p) => p.kind !== "current-password" && isFillable(p.el)).map((p) => p.el) ?? [];
  const targets = fields.length ? fields : anchor && isFillable(anchor) ? [anchor] : [];
  for (const f of targets) setFieldValue(f, password);
  if (g) onFieldInput(targets[0]);
}

function onWorkerMessage(m: any, sender: chrome.runtime.MessageSender) {
  if (sender.id !== chrome.runtime.id || sender.tab) return; // only the service worker
  switch (m?.type) {
    case "fill":
      fillFromServiceWorker(m);
      break;
    case "fill-generated":
      if (typeof m.password === "string") fillGenerated(m.password);
      break;
    case "close-menu":
      closeMenu();
      break;
    case "close-prompt":
      prompt?.remove();
      prompt = null;
      break;
    case "shortcut": {
      const el = document.activeElement as HTMLInputElement | null;
      if (!el || el.tagName !== "INPUT" || !groupOf(el) || !isFillable(el)) return;
      const g = groupOf(el)!;
      activeField = el;
      void send<{ token?: string; filled?: boolean }>({ type: "cs:shortcut-fill", field: fieldKindOf(el), formKind: g.kind }).then((r) => {
        if (r?.token) void openMenu(el, r.token);
      });
      break;
    }
  }
}

// ------------------------------------------------------------------ boot

/** The vault's own pages (sign-in, unlock, export): the extension stays out of them entirely. */
async function isVaultPage(): Promise<boolean> {
  const o = location.origin;
  if (o === VAULT_ORIGIN || EXTRA_VAULT_ORIGINS.includes(o)) return true;
  try {
    // A self-hosted server the user connected the extension to (store.ts setServer).
    return (await chrome.storage.local.get("server")).server === o;
  } catch {
    return false;
  }
}

function teardown() {
  life.abort();
  observer.disconnect();
  clearTimeout(scanTimer);
  clearTimeout(autoTimer);
  if (menu) clearInterval(menu.timer);
  for (const h of icons.values()) h.remove();
  icons.clear();
  menu?.host.remove();
  menu = null;
  prompt?.remove();
  prompt = null;
  held = null;
  try {
    chrome.runtime.onMessage.removeListener(onWorkerMessage);
  } catch {
    /* extension context already gone */
  }
}

async function boot() {
  // Replace an earlier copy of this script in the same page, and anything it left behind.
  const g = globalThis as { __areveiTeardown?: () => void };
  g.__areveiTeardown?.();
  g.__areveiTeardown = teardown;
  for (const el of document.querySelectorAll("[data-arevei-icon], [data-arevei-menu], [data-arevei-prompt]")) el.remove();
  if (await isVaultPage()) {
    // The page-wide capture listeners are already attached; remove them too.
    life.abort();
    return;
  }
  chrome.runtime.onMessage.addListener(onWorkerMessage);
  scan();
  observer.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ["style", "class", "hidden", "type"] });
  window.addEventListener("scroll", repositionAll, { capture: true, signal: life.signal });
  window.addEventListener("resize", repositionAll, on);
  // A login field the page focused on load (autofocus) gets its suggestion too.
  const focused = document.activeElement;
  if (focused instanceof HTMLInputElement && icons.has(focused)) {
    activeField = focused;
    scheduleAutoSuggest(focused);
  }
  if (window.top === window) {
    void send<{ prompt?: string; kind?: string }>({ type: "cs:hello" }).then((r) => {
      // Back on a page with a password field right after an update was captured: the new password
      // was most likely rejected, so don't offer it over the saved one.
      if (r?.prompt && !(r.kind === "update" && passwordFieldVisible())) showPrompt(r.prompt);
    });
  }
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => void boot(), { once: true });
else void boot();
