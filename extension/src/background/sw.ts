/**
 * Service worker: hosts the vault engine and makes every policy decision.
 * Content scripts never receive vault data except the single credential the
 * user picked for their own frame (architecture §13).
 */

import {
  Api,
  ApiError,
  completeLogin,
  loginPassword,
  nowSecs,
  retireSecretKey,
  SecretKeyNeededError,
  unlockLocal,
  type AuditEventInput,
  type Engine,
} from "@arevei/client";
import { BUNDLE_MANIFEST_URL, CLIPBOARD_CLEAR_MS, EXTRA_VAULT_ORIGINS, MENU_TOKEN_TTL_MS, PENDING_CAPTURE_TTL_MS, SYNC_INTERVAL_MINUTES, VAULT_ORIGIN } from "../shared/config";
import {
  randomToken,
  validateContentMessage,
  validateExternalMessage,
  validateMenuMessage,
  validatePromptMessage,
  type FieldKind,
  type FormKind,
} from "../shared/messages";
import { PendingStore } from "../shared/pending";
import { decideFill, isOwnExtensionPage, resolveFrame, type MatchResult } from "../shared/policy";
import { getEngine } from "./engine";
import { forgetSecretKey, forgetUnlockedSession, loadSecretKey, loadUnlockedSession, saveSecretKey, saveUnlockedSession } from "./secretStore";
import * as store from "./store";

// Referenced directly (not via config.ts) so esbuild folds it to a literal and the
// E2E-only code paths below are removed from release bundles.
declare const __E2E__: boolean;

// ------------------------------------------------------------------ state

interface MenuCtx {
  token: string;
  tabId: number;
  frameId: number;
  url: string;
  topUrl?: string;
  field: FieldKind;
  formKind: FormKind;
  createdAt: number;
  visible: boolean;
}

const pending = new PendingStore(PENDING_CAPTURE_TTL_MS);
const menus = new Map<string, MenuCtx>();
const externalPorts = new Set<chrome.runtime.Port>();
let auditQueue: AuditEventInput[] = [];
let memToken: string | null = null;
/**
 * Between the password step and the two-step code. `legacy` accounts (keyset version 1, from
 * before the Secret Key was retired) keep the password here, memory only, so they can be moved
 * off the key right after the code is accepted; it is dropped straight after.
 */
let loginCtx: { email: string; secretKey: string; mfaToken: string; legacy: boolean; password: string | null } | null = null;
let restoring: Promise<boolean> | null = null;

// MV3 may terminate the service worker at any moment. Menu contexts and pending
// captures are mirrored to chrome.storage.session (memory-only, trusted contexts
// only — the same store that already holds the unlocked engine session).
let hydrated: Promise<void> | null = null;
function hydrate(): Promise<void> {
  hydrated ??= (async () => {
    const s = await chrome.storage.session.get(["menus", "pending"]);
    for (const c of (s.menus as MenuCtx[] | undefined) ?? []) if (!menus.has(c.token)) menus.set(c.token, c);
    pending.load((s.pending as any[] | undefined) ?? []);
  })();
  return hydrated;
}
async function persistVolatile(): Promise<void> {
  const now = Date.now();
  for (const [t, c] of menus) if (now - c.createdAt > MENU_TOKEN_TTL_MS) menus.delete(t);
  await chrome.storage.session.set({ menus: [...menus.values()], pending: pending.toJSON() });
}

/** The server this extension talks to: the built-in default, or the user's self-hosted one. */
async function vaultOrigin(): Promise<string> {
  return (await store.getServer()) ?? VAULT_ORIGIN;
}

/**
 * Normalizes a user-typed server address to an origin. HTTPS is required, except for
 * localhost during development.
 */
function parseServerOrigin(input: string): string | null {
  const text = input.trim();
  let u: URL;
  try {
    u = new URL(text.includes("://") ? text : `https://${text}`);
  } catch {
    return null;
  }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;
  if (u.username || u.password) return null;
  return u.origin;
}

/** True when an Arevei Vault API answers at `origin` (the session endpoint replies 401 JSON when signed out). */
async function isVaultServer(origin: string): Promise<boolean> {
  try {
    const res = await fetch(`${origin}/api/v1/auth/session`, { credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" });
    if (res.status !== 401 && res.status !== 200) return false;
    return (res.headers.get("content-type") ?? "").includes("application/json");
  } catch {
    return false;
  }
}

const api = new Api({
  baseUrl: vaultOrigin,
  getToken: async () => memToken ?? (await store.getAccount())?.token ?? null,
});

// ------------------------------------------------------------------ backend (real or __E2E__-local)

let e2eRevision = 0;
async function putItem(req: any): Promise<any> {
  if (__E2E__) {
    const acct = await store.getAccount();
    const t = nowSecs();
    return { ...req, revision: ++e2eRevision, created_at: t, updated_at: t, created_by: acct?.userId, updated_by: acct?.userId, deleted_at: null };
  }
  return api.putItem(req);
}

// ------------------------------------------------------------------ engine lifecycle

async function engine(): Promise<Engine> {
  return getEngine();
}

async function isUnlocked(): Promise<boolean> {
  const e = await engine();
  const s = await e.call<{ unlocked: boolean }>("status");
  if (s.unlocked) return true;
  // Service worker restarted: restore the unlocked session from memory-only storage.
  if (!restoring) {
    restoring = (async () => {
      let blob = await store.getSessionBlob();
      let fromDisk = false;
      if (!blob && (await staysUnlocked())) {
        // Browser restarted with "Auto-lock: Never": restore the encrypted copy kept on this device.
        blob = await loadUnlockedSession();
        fromDisk = !!blob;
      }
      if (!blob) return false;
      try {
        await e.call("import_session", { session: blob });
      } catch {
        await store.setSessionBlob(null);
        await forgetUnlockedSession();
        return false;
      }
      try {
        if (fromDisk) await store.setSessionBlob(blob);
        // Unlocked before "Never" existed (extension update): start keeping the copy now.
        else if (await staysUnlocked()) await saveUnlockedSession(blob);
        await applyCache();
        return true;
      } catch {
        await store.setSessionBlob(null);
        return false;
      }
    })().finally(() => (restoring = null));
  }
  return restoring;
}

/** "Auto-lock: Never": the vault stays unlocked until the user locks it or signs out. */
async function staysUnlocked(): Promise<boolean> {
  return (await store.getSettings()).autolockMinutes === 0;
}

async function persistSession(): Promise<void> {
  const e = await engine();
  const { session } = await e.call<{ session: string }>("export_session");
  await store.setSessionBlob(session);
  if (await staysUnlocked()) await saveUnlockedSession(session);
  else await forgetUnlockedSession();
}

/** Feed the full ciphertext cache to the engine (the engine expects full lists). */
async function applyCache(): Promise<string[]> {
  const e = await engine();
  const c = await store.getCache();
  let pinned: string | null = null;
  if (c.org) {
    pinned = await store.getPin(c.org.id);
    if (!pinned) {
      await store.setPin(c.org.id, c.org.org_sign_pk);
      pinned = c.org.org_sign_pk;
    }
  }
  const r = await e.call<{ warnings: string[] }>("sync_apply", {
    org: c.org,
    members: c.members,
    vaults: c.vaults,
    clients: c.clients,
    grants: c.grants,
    items: Object.values(c.items),
    purged_item_ids: [],
    pinned_org_pk: pinned,
  });
  return r.warnings;
}

async function syncNow(full = false): Promise<void> {
  if (__E2E__ || !(await isUnlocked())) return;
  const c = await store.getCache();
  let data: any;
  try {
    data = await api.sync(full ? 0 : c.revision);
  } catch (e) {
    // The server ended the session (device removed, account disabled, or a year unused).
    if (e instanceof ApiError && e.status === 401) await signOut(false);
    return;
  }
  // A newly granted vault's items carry revisions older than our cursor, so an
  // incremental pull would never return them: re-pull everything in that case.
  if (!full && c.revision > 0) {
    const known = new Set(c.vaults.map((v: any) => v.id));
    if ((data.vaults ?? []).some((v: any) => !known.has(v.id))) return syncNow(true);
  }
  const next: store.SyncCache = {
    revision: data.revision,
    org: data.org ?? null,
    me: data.me ?? null,
    members: data.members ?? [],
    vaults: data.vaults ?? [],
    clients: data.clients ?? [],
    grants: data.grants ?? [],
    items: full ? {} : { ...c.items },
  };
  for (const row of data.items ?? []) next.items[row.id] = row;
  for (const id of data.purged_item_ids ?? []) delete next.items[id];
  const vaultIds = new Set<string>([...(next.vaults.map((v: any) => v.id) as string[]), (await store.getAccount())?.userId ?? ""]);
  for (const [id, row] of Object.entries(next.items)) if (!vaultIds.has(row.vault_id)) delete next.items[id];
  await store.setCache(next);
  await applyCache();
}

async function storeRow(row: any): Promise<void> {
  const c = await store.getCache();
  c.items[row.id] = row;
  c.revision = Math.max(c.revision, row.revision ?? 0);
  await store.setCache(c);
  await applyCache();
  void syncNow();
}

async function touch(): Promise<void> {
  const s = await store.getSettings();
  if (s.autolockMinutes === 0) await chrome.alarms.clear("autolock");
  else await chrome.alarms.create("autolock", { delayInMinutes: Math.max(1, s.autolockMinutes) });
}

async function lock(): Promise<void> {
  if (__E2E__) (self as any).__e2eLockCount++;
  const e = await engine();
  await e.call("lock");
  await store.setSessionBlob(null);
  await forgetUnlockedSession();
  menus.clear();
  pending.clear();
  await chrome.storage.session.remove(["menus", "pending"]);
  loginCtx = null;
  await chrome.alarms.clear("autolock");
  await clearBadges();
  for (const p of externalPorts) {
    try {
      p.postMessage({ type: "locked" });
    } catch {
      externalPorts.delete(p);
    }
  }
}

/**
 * `callServer = false` means the server already ended the session. The Secret Key then
 * stays on the device (it is useless without the master password), so signing back in
 * needs only the master password and a two-factor code.
 */
/**
 * Moves an unlocked account off its Secret Key (same keys, wrapped under the master password
 * alone), like the web app does. Best effort: on failure the key stays on this device so the
 * next unlock does not ask for it, and the next sign-in tries again. Returns the new keyset.
 */
async function retireLegacyKey(email: string, password: string, secretKey: string): Promise<unknown | null> {
  if (__E2E__ || !password || !secretKey) return null;
  const e = await engine();
  try {
    await retireSecretKey(e, api, email, password, secretKey);
    const keyset = await api.keyset();
    await forgetSecretKey();
    return keyset;
  } catch {
    await saveSecretKey(email, secretKey).catch(() => {});
    return null;
  }
}

async function signOut(callServer = true): Promise<void> {
  const email = (await store.getAccount())?.email ?? null;
  if (callServer && !__E2E__) {
    try {
      await api.logout();
    } catch {
      /* already invalid */
    }
  }
  await lock();
  memToken = null;
  await store.setAccount(null);
  await store.setCache(store.emptyCache());
  if (callServer) {
    await store.setRememberedEmail(null);
    await forgetSecretKey();
  } else {
    await store.setRememberedEmail(email);
  }
}

// ------------------------------------------------------------------ audit

function audit(ev: Omit<AuditEventInput, "client_ts">): void {
  if (__E2E__) return;
  auditQueue.push({ ...ev, client_ts: nowSecs() });
  if (auditQueue.length >= 20) void flushAudit();
}

async function flushAudit(): Promise<void> {
  if (!auditQueue.length) return;
  const batch = auditQueue.splice(0, 100);
  try {
    await api.reportEvents(batch);
  } catch {
    auditQueue = [...batch, ...auditQueue].slice(0, 500);
  }
}

// ------------------------------------------------------------------ clipboard (offscreen)

async function copyToClipboard(text: string): Promise<void> {
  const url = "offscreen.html";
  const contexts = await (chrome.runtime as any).getContexts?.({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
  if (!contexts?.length) {
    await chrome.offscreen.createDocument({
      url,
      reasons: [chrome.offscreen.Reason.CLIPBOARD],
      justification: "Copy credentials and clear the clipboard after 30 seconds",
    });
  }
  await chrome.runtime.sendMessage({ target: "offscreen", type: "copy", text, clearAfterMs: CLIPBOARD_CLEAR_MS });
}

// ------------------------------------------------------------------ matching / filling

async function matchFor(url: string, topUrl?: string): Promise<MatchResult & { matches: any[] }> {
  const e = await engine();
  return e.call("match_url", { url, top_url: topUrl ?? null });
}

async function sendFill(ctx: { tabId: number; frameId: number; field: FieldKind; url: string }, itemId: string, allowInsecure: boolean) {
  const e = await engine();
  const data = await e.call<{ username: string; password: string; totp: string | null }>("fill_data", {
    item_id: itemId,
    url: ctx.url,
    now: nowSecs(),
    allow_insecure: allowInsecure,
  });
  await chrome.tabs.sendMessage(ctx.tabId, { type: "fill", field: ctx.field, ...data }, { frameId: ctx.frameId });
  audit({ event_type: "autofill", target_type: "item", target_id: itemId });
}

// ------------------------------------------------------------------ toolbar badge

/** The number of saved logins for the tab's site on the toolbar icon, while unlocked. */
async function updateBadge(tabId: number, url: string | undefined): Promise<void> {
  try {
    let text = "";
    if (url && /^https?:/.test(url) && (await isUnlocked())) {
      const m = await matchFor(url);
      const n = m.lookalike ? 0 : m.matches.length;
      text = n ? (n > 9 ? "9+" : String(n)) : "";
    }
    await chrome.action.setBadgeText({ tabId, text });
    if (text) await chrome.action.setBadgeBackgroundColor({ tabId, color: "#3a3a3a" });
  } catch {
    /* tab closed or not scriptable */
  }
}

async function clearBadges(): Promise<void> {
  try {
    const tabs = await chrome.tabs.query({});
    await Promise.all(tabs.map((t) => (t.id ? chrome.action.setBadgeText({ tabId: t.id, text: "" }).catch(() => {}) : undefined)));
  } catch {
    /* ignore */
  }
}

async function refreshActiveBadge(): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true }).catch(() => []);
  if (tab?.id) await updateBadge(tab.id, tab.url);
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status === "complete" || info.url) void updateBadge(tabId, tab.url);
});
chrome.tabs.onActivated.addListener(({ tabId }) => {
  void chrome.tabs.get(tabId).then((t) => updateBadge(tabId, t.url)).catch(() => {});
});

function menuItems(m: MatchResult & { matches: any[] }, field: FieldKind) {
  return m.matches
    .filter((x) => field !== "otp" || x.has_totp)
    .map((x) => ({ id: x.id, title: x.title, subtitle: x.subtitle, insecure: x.insecure, hasTotp: x.has_totp }));
}

function senderFrame(sender: chrome.runtime.MessageSender) {
  if (!sender.tab?.id || sender.frameId === undefined || !sender.url) return null;
  const f = resolveFrame({ url: sender.url, origin: (sender as any).origin, frameId: sender.frameId, topUrl: sender.tab.url });
  return f ? { ...f, tabId: sender.tab.id, frameId: sender.frameId } : null;
}

async function writableVaults(): Promise<any[]> {
  const e = await engine();
  const lv = await e.call<{ vaults: any[]; org_admin: boolean }>("list_vaults");
  return lv.vaults
    .filter((v) => v.unlocked && (v.kind === "personal" || lv.org_admin || v.role === "manager" || v.role === "member"))
    .map((v) => ({ id: v.id, name: v.name, client_name: v.client_name, kind: v.kind }));
}

// ------------------------------------------------------------------ capture (save / update)

async function handleCapture(tabId: number, url: string, username: string, password: string, formKind: FormKind): Promise<string | null> {
  if (!/^https?:/i.test(url)) return null;
  if (pending.isDuplicate(tabId, username, password)) {
    const p = pending.forTab(tabId)!;
    return p.shown ? null : p.token;
  }
  const e = await engine();
  const info = await e.call<{ registrable_domain: string | null; host: string } | null>("parse_url", { url });
  const domain = info?.registrable_domain ?? info?.host;
  if (!domain || (await store.isNeverSite(domain))) return null;

  if (!(await isUnlocked())) {
    // Locked: hold the capture and decide save vs update after the user unlocks from the prompt.
    const p = pending.put({ token: randomToken(), tabId, url, username, password, kind: "save", unclassified: true, formKind });
    return p.token;
  }
  const c = await classifyCapture(url, username, password, formKind);
  if (!c) return null;
  const p = pending.put({ token: randomToken(), tabId, url, username, password, ...c });
  return p.token;
}

/**
 * Save or update? Null when there is nothing to do (look-alike site, or the password
 * is already saved). Requires an unlocked vault.
 */
async function classifyCapture(
  url: string,
  username: string,
  password: string,
  formKind: FormKind | undefined,
): Promise<{ kind: "save" | "update"; itemId?: string; itemTitle?: string } | null> {
  const m = await matchFor(url);
  if (m.lookalike) return null;
  const candidates = m.matches.filter((x: any) => x.type === "login");
  const sameUser = candidates.filter((x: any) => username && (x.subtitle ?? "").toLowerCase() === username.toLowerCase());
  const target = sameUser[0] ?? (formKind === "change" && candidates.length === 1 ? candidates[0] : undefined);
  if (!target) return { kind: "save" };
  const e = await engine();
  const detail = await e.call<any>("get_item", { id: target.id });
  if (detail.item.data.password === password) return null;
  return { kind: "update", itemId: target.id, itemTitle: target.title };
}

// ------------------------------------------------------------------ unlock requested from the inline menu / save prompt

/**
 * Inline menus and save prompts that asked for an unlock, with a callback that
 * re-sends their state once the vault is unlocked. The master password is never
 * typed into a frame embedded in the page: a page can steal keyboard focus from its
 * own iframes, so unlock always happens in the extension's own popup or window.
 */
const unlockWaiters = new Map<chrome.runtime.Port, () => Promise<void>>();
let unlockRequestedAt = 0;

async function requestUnlock(port: chrome.runtime.Port, resume: () => Promise<void>): Promise<void> {
  if (!unlockWaiters.has(port)) port.onDisconnect.addListener(() => unlockWaiters.delete(port));
  unlockWaiters.set(port, resume);
  unlockRequestedAt = Date.now();
  try {
    // Chrome 127+: opens the toolbar popup anchored to the extension icon.
    await (chrome.action as any).openPopup();
    return;
  } catch {
    /* unsupported or no focused window: fall back to a small extension window */
  }
  await chrome.windows.create({ url: chrome.runtime.getURL("popup.html?unlock=1"), type: "popup", width: 380, height: 560, focused: true });
}

async function resumeAfterUnlock(): Promise<void> {
  const waiters = [...unlockWaiters.entries()];
  unlockWaiters.clear();
  for (const [, resume] of waiters) {
    try {
      await resume();
    } catch {
      /* the frame went away */
    }
  }
  await persistVolatile();
}

// ------------------------------------------------------------------ content script messages

chrome.runtime.onMessage.addListener((raw, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  if ((raw as any)?.target === "offscreen") return false;
  const handler = sender.tab && !isOwnExtensionPage(sender, chrome.runtime.id) ? onContentMessage(raw, sender) : onPageMessage(raw, sender);
  handler.then(sendResponse, (err) => sendResponse({ error: String(err?.message ?? err) }));
  return true;
});

async function onContentMessage(raw: unknown, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const msg = validateContentMessage(raw);
  if (!msg) return { error: "invalid message" };
  await hydrate();
  try {
    return await handleContent(msg, sender);
  } finally {
    await persistVolatile();
  }
}

/** The vault's own web app (built-in, extra or the connected self-hosted server): never filled or captured. */
async function isVaultPage(url: string | undefined): Promise<boolean> {
  let origin: string;
  try {
    origin = new URL(url ?? "").origin;
  } catch {
    return false;
  }
  return isVaultOrigin(origin) || origin === (await store.getServer());
}

/** Same site (registrable domain, e.g. example.com for app.example.com), for re-offering a capture. */
async function sameSite(a: string, b: string | undefined): Promise<boolean> {
  if (!b) return false;
  const e = await engine();
  const site = async (url: string) => {
    const info = await e.call<{ registrable_domain: string | null; host: string } | null>("parse_url", { url });
    return info?.registrable_domain ?? info?.host ?? null;
  };
  const [x, y] = await Promise.all([site(a), site(b)]);
  return !!x && x === y;
}

async function handleContent(msg: NonNullable<ReturnType<typeof validateContentMessage>>, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const frame = senderFrame(sender);
  if (msg.type !== "cs:hello" && (await isVaultPage(frame?.url ?? sender.url))) return {};
  switch (msg.type) {
    case "cs:hello": {
      if (sender.frameId !== 0 || !sender.tab?.id) return {};
      // Re-show an undecided capture on the next page (the form usually navigates away
      // right after submit, destroying the prompt that was opened on the old page). Only on the
      // same site: a prompt for one site must not follow the user to the next one.
      const p = pending.forTab(sender.tab.id);
      if (!p || (p.shown && Date.now() - p.createdAt >= 60_000)) return {};
      return (await sameSite(p.url, sender.url ?? sender.tab.url)) ? { prompt: p.token, kind: p.kind } : {};
    }
    case "cs:open-menu":
    case "cs:shortcut-fill": {
      if (!frame) return { error: "unsupported frame" };
      const ctx: MenuCtx = {
        token: randomToken(),
        tabId: frame.tabId,
        frameId: frame.frameId,
        url: frame.url,
        topUrl: frame.topUrl,
        field: msg.field,
        formKind: msg.formKind,
        createdAt: Date.now(),
        visible: true,
      };
      // Opened on focus, not by a click: only when unlocked and there is something to offer,
      // so a locked vault or an unknown site never gets a menu pushed at the user.
      if (msg.type === "cs:open-menu" && msg.auto) {
        if (!(await isUnlocked())) return {};
        if (msg.formKind !== "signup") {
          const m = await matchFor(ctx.url, ctx.topUrl);
          if (m.lookalike || !menuItems(m, ctx.field).length) return {};
        }
      }
      if (msg.type === "cs:shortcut-fill" && (await isUnlocked())) {
        await touch();
        const m = await matchFor(ctx.url, ctx.topUrl);
        const items = menuItems(m, ctx.field);
        if (items.length === 1 && decideFill(m, items[0].id, { visible: true, confirmInsecure: false }).ok) {
          await sendFill(ctx, items[0].id, false);
          return { filled: true };
        }
      }
      for (const [t, c] of menus) if (Date.now() - c.createdAt > MENU_TOKEN_TTL_MS || c.tabId === ctx.tabId) menus.delete(t);
      menus.set(ctx.token, ctx);
      if (await isUnlocked()) await touch();
      return { token: ctx.token };
    }
    case "cs:menu-visibility": {
      const ctx = menus.get(msg.token);
      if (ctx && ctx.tabId === sender.tab?.id) ctx.visible = msg.visible;
      return {};
    }
    case "cs:close-menu":
      menus.delete(msg.token);
      return {};
    case "cs:capture": {
      if (!frame) return {};
      const token = await handleCapture(frame.tabId, frame.url, msg.username, msg.password, msg.formKind);
      const p = token ? pending.byToken(token) : undefined;
      return token ? { prompt: token, kind: p?.kind } : {};
    }
  }
}

// ------------------------------------------------------------------ inline menu & prompt (extension iframes)

chrome.runtime.onConnect.addListener((port) => {
  const s = port.sender;
  if (!s || s.id !== chrome.runtime.id) return port.disconnect();
  if (port.name === "menu" && isOwnExtensionPage(s, chrome.runtime.id, "menu.html") && s.tab?.id) {
    port.onMessage.addListener((m) => void onMenuMessage(port, s.tab!.id!, m));
  } else if (port.name === "prompt" && isOwnExtensionPage(s, chrome.runtime.id, "prompt.html") && s.tab?.id) {
    port.onMessage.addListener((m) => void onPromptMessage(port, s.tab!.id!, m));
  } else if (port.name === "popup" && isOwnExtensionPage(s, chrome.runtime.id, "popup.html")) {
    // Keeps the service worker alive while the popup is open (sign-in + MFA).
    port.onMessage.addListener(() => void touch());
  } else {
    port.disconnect();
  }
});

async function onMenuMessage(port: chrome.runtime.Port, tabId: number, raw: unknown) {
  const msg = validateMenuMessage(raw);
  if (!msg) return;
  await hydrate();
  try {
    await handleMenu(port, tabId, msg);
  } finally {
    await persistVolatile();
  }
}

async function handleMenu(port: chrome.runtime.Port, tabId: number, msg: NonNullable<ReturnType<typeof validateMenuMessage>>): Promise<void> {
  const ctx = menus.get(msg.token);
  // The menu iframe must live in the same tab the menu was opened for.
  if (!ctx || ctx.tabId !== tabId || Date.now() - ctx.createdAt > MENU_TOKEN_TTL_MS) {
    port.postMessage({ type: "error", message: "This menu has expired." });
    return;
  }
  const reply = (m: unknown) => port.postMessage(m);
  if (msg.type === "menu:close") {
    menus.delete(ctx.token);
    void chrome.tabs.sendMessage(ctx.tabId, { type: "close-menu" }, { frameId: ctx.frameId }).catch(() => {});
    return;
  }
  const canGenerate = ctx.field === "new-password" || (ctx.field === "password" && (ctx.formKind === "signup" || ctx.formKind === "change"));
  if (msg.type === "menu:generate") {
    if (!msg.visible || !ctx.visible) return reply({ type: "error", message: "The menu is covered by another element. Close it and try again." });
    const e = await engine();
    const g = await e.call<{ value: string }>("generate_password");
    await chrome.tabs.sendMessage(ctx.tabId, { type: "fill-generated", password: g.value }, { frameId: ctx.frameId });
    menus.delete(ctx.token);
    return reply({ type: "done" });
  }
  if (msg.type === "menu:unlock") {
    if (await isUnlocked()) return handleMenu(port, tabId, { type: "menu:init", token: ctx.token });
    return requestUnlock(port, async () => {
      // Give the user a fresh menu lifetime after unlocking.
      ctx.createdAt = Date.now();
      menus.set(ctx.token, ctx);
      await handleMenu(port, tabId, { type: "menu:init", token: ctx.token });
    });
  }
  if (!(await isUnlocked())) return reply({ type: "state", state: "locked", canGenerate });
  await touch();
  const m = await matchFor(ctx.url, ctx.topUrl);
  if (msg.type === "menu:init") {
    const host = (() => {
      try {
        return new URL(ctx.url).host;
      } catch {
        return "";
      }
    })();
    return reply({
      type: "state",
      state: "ok",
      host,
      field: ctx.field,
      items: menuItems(m, ctx.field),
      lookalike: m.lookalike,
      insecurePage: m.insecure_page,
      crossOrigin: m.cross_origin_frame,
      canGenerate,
    });
  }
  if (msg.type === "menu:select") {
    const d = decideFill(m, msg.itemId, { visible: msg.visible && ctx.visible, confirmInsecure: msg.confirmInsecure });
    if (!d.ok) return reply({ type: "refused", reason: d.reason, itemId: msg.itemId });
    try {
      await sendFill(ctx, msg.itemId, msg.confirmInsecure);
      menus.delete(ctx.token);
      reply({ type: "done" });
    } catch (e: any) {
      reply({ type: "error", message: e?.message ?? "Fill failed" });
    }
  }
}

async function onPromptMessage(port: chrome.runtime.Port, tabId: number, raw: unknown) {
  const msg = validatePromptMessage(raw);
  if (!msg) return;
  await hydrate();
  try {
    await handlePrompt(port, tabId, msg);
  } finally {
    await persistVolatile();
  }
}

async function handlePrompt(port: chrome.runtime.Port, tabId: number, msg: NonNullable<ReturnType<typeof validatePromptMessage>>): Promise<void> {
  const p = pending.byToken(msg.token);
  const reply = (m: unknown) => port.postMessage(m);
  if (!p || p.tabId !== tabId) return reply({ type: "error", message: "This prompt has expired." });
  const close = () => {
    pending.remove(p.token);
    void chrome.tabs.sendMessage(tabId, { type: "close-prompt" }, { frameId: 0 }).catch(() => {});
  };
  const host = new URL(p.url).host;
  switch (msg.type) {
    case "prompt:init": {
      p.shown = true;
      if (!(await isUnlocked())) return reply({ type: "state", state: "locked", host, kind: p.kind });
      await touch();
      if (p.unclassified) {
        const c = await classifyCapture(p.url, p.username, p.password, p.formKind);
        if (!c) {
          // Already saved (or a look-alike site): nothing to ask.
          reply({ type: "done", kind: "unchanged" });
          setTimeout(() => {
            close();
            void persistVolatile();
          }, 1200);
          return;
        }
        Object.assign(p, c, { unclassified: false });
      }
      return reply({
        type: "state",
        state: "ok",
        kind: p.kind,
        host,
        username: p.username,
        itemTitle: p.itemTitle ?? null,
        vaults: p.kind === "save" ? await writableVaults() : [],
      });
    }
    case "prompt:dismiss":
      return close();
    case "prompt:unlock": {
      const init = (): Promise<void> => handlePrompt(port, tabId, { type: "prompt:init", token: p.token });
      if (await isUnlocked()) return init();
      return requestUnlock(port, init);
    }
    case "prompt:never": {
      const e = await engine();
      const info = await e.call<any>("parse_url", { url: p.url });
      await store.addNeverSite(info?.registrable_domain ?? info?.host);
      return close();
    }
    case "prompt:save":
    case "prompt:update": {
      if (!msg.visible) return reply({ type: "error", message: "The prompt is covered by another element." });
      if (!(await isUnlocked())) return reply({ type: "error", message: "Unlock Arevei Vault first." });
      const e = await engine();
      try {
        let req: any;
        if (msg.type === "prompt:save") {
          const origin = new URL(p.url).origin;
          req = await e.call("encrypt_item", {
            vault_id: msg.vaultId,
            item: {
              title: msg.title.trim() || host,
              data: { type: "login", username: p.username, password: p.password, urls: [{ url: origin }] },
            },
            now: nowSecs(),
          });
        } else {
          const detail = await e.call<any>("get_item", { id: p.itemId });
          const item = { ...detail.item, data: { ...detail.item.data, password: p.password } };
          req = await e.call("encrypt_item", { vault_id: detail.vault_id, item_id: p.itemId, item, now: nowSecs() });
        }
        const row = await putItem(req);
        await storeRow(row);
        reply({ type: "done", kind: msg.type === "prompt:save" ? "saved" : "updated" });
        setTimeout(() => {
          close();
          void persistVolatile();
        }, 1200);
      } catch (err: any) {
        reply({ type: "error", message: err instanceof ApiError && err.status === 409 ? "The item changed elsewhere; try again." : err?.message ?? "Save failed" });
      }
    }
  }
}

// ------------------------------------------------------------------ popup & onboarding RPC

async function onPageMessage(raw: any, sender: chrome.runtime.MessageSender): Promise<unknown> {
  if (!isOwnExtensionPage(sender, chrome.runtime.id, "popup.html") && !isOwnExtensionPage(sender, chrome.runtime.id, "onboarding.html")) {
    return { error: "forbidden" };
  }
  if (raw?.target !== "sw" || typeof raw.method !== "string") return { error: "invalid" };
  const a = raw.args ?? {};
  const e = await engine();
  switch (raw.method) {
    case "state": {
      const acct = await store.getAccount();
      const unlocked = acct ? await isUnlocked() : false;
      const remembered = acct ? null : await store.getRememberedEmail();
      // Only an account from before the Secret Key was retired still needs one, and only
      // when this device does not remember it.
      const legacy = acct?.keyset?.version === 1;
      return {
        signedIn: !!acct,
        rememberedEmail: remembered || null,
        unlocked,
        email: acct?.email ?? null,
        hasSecretKey: acct ? !legacy || !!(await loadSecretKey(acct.email)) : false,
        needsSecretKey: acct ? legacy && !(await loadSecretKey(acct.email)) : false,
        mfaPending: !!loginCtx,
        vaultOrigin: await vaultOrigin(),
        defaultOrigin: VAULT_ORIGIN,
        settings: await store.getSettings(),
      };
    }
    case "setServer": {
      // Switching servers while signed in would mix one server's cache with another's session.
      if (await store.getAccount()) return { error: "Sign out before changing the server." };
      const raw = String(a.url ?? "").trim();
      if (!raw) {
        await store.setServer(null);
        return { ok: true, vaultOrigin: VAULT_ORIGIN };
      }
      const origin = parseServerOrigin(raw);
      if (!origin) return { error: "Enter the address of your server, like https://vault.yourco.com. It must use HTTPS." };
      if (!(await isVaultServer(origin))) return { error: `No Arevei Vault server answered at ${origin}. Check the address and that the server is running.` };
      loginCtx = null;
      await store.setServer(origin === VAULT_ORIGIN ? null : origin);
      return { ok: true, vaultOrigin: origin };
    }
    case "signin": {
      const { email, password } = a as { email: string; password: string };
      const normalized = String(email ?? "").trim().toLowerCase();
      // An older account signing back in: its Secret Key may still be on this device.
      const remembered = normalized === (await store.getRememberedEmail()) ? await loadSecretKey(normalized) : null;
      const typed = String(a.secretKey ?? "").trim();
      if (typed) {
        const v = await e.call<{ valid: boolean }>("validate_secret_key", { secret_key: typed });
        if (!v.valid) return { error: "That Secret Key isn't valid. Check your Emergency Kit.", needSecretKey: true };
      }
      const secretKey = typed || remembered || "";
      try {
        const r = await loginPassword(e, api, normalized, String(password ?? ""), secretKey);
        loginCtx = { email: normalized, secretKey: r.legacy ? secretKey : "", mfaToken: r.mfaToken, legacy: r.legacy, password: r.legacy ? String(password) : null };
        return { mfa: r.methods };
      } catch (err) {
        if (err instanceof SecretKeyNeededError) {
          return {
            needSecretKey: true,
            error: "This account was created before Secret Keys were retired. Enter it once from your Emergency Kit; after this sign-in it is no longer needed.",
          };
        }
        const tooMany = err instanceof ApiError && err.status === 429;
        return {
          error: tooMany
            ? "Too many attempts. Wait a few minutes and try again."
            : secretKey
              ? "Sign-in failed. Check your email, master password and Secret Key."
              : "Sign-in failed. Check your email and master password.",
        };
      }
    }
    case "mfa": {
      if (!loginCtx) return { error: "Start sign-in again." };
      try {
        const code = String(a.code ?? "").replace(/\s/g, "");
        const s = await api.verifyMfa({ mfa_token: loginCtx.mfaToken, code, device_name: deviceName(), persistent: true });
        memToken = s.session_token;
        await completeLogin(e, api);
        let keyset = await api.keyset();
        await store.setAccount({ email: loginCtx.email, userId: s.user_id, token: s.session_token, keyset });
        if (loginCtx.legacy) {
          keyset = (await retireLegacyKey(loginCtx.email, loginCtx.password ?? "", loginCtx.secretKey)) ?? keyset;
          await store.setAccount({ email: loginCtx.email, userId: s.user_id, token: s.session_token, keyset });
        } else {
          await forgetSecretKey();
        }
        await store.setRememberedEmail(null);
        loginCtx = null;
        memToken = null;
        await persistSession();
        await touch();
        await syncNow(true);
        void refreshActiveBadge();
        return { ok: true };
      } catch (err) {
        return { error: err instanceof ApiError && err.status === 401 ? "Incorrect code. Enter the 6-digit code from your authenticator app, or a backup code." : "Verification failed. Try again." };
      }
    }
    case "unlock": {
      const acct = await store.getAccount();
      if (!acct) return { error: "Not signed in." };
      const legacy = acct.keyset?.version === 1;
      const typed = String(a.secretKey ?? "").trim();
      const sk = legacy ? typed || (await loadSecretKey(acct.email)) : null;
      const password = String(a.password ?? "");
      try {
        await unlockLocal(e, acct.keyset, password, sk);
      } catch (err) {
        if (err instanceof SecretKeyNeededError) return { error: "Enter your Secret Key.", needSecretKey: true };
        return { error: legacy ? "Incorrect master password or Secret Key." : "Incorrect master password." };
      }
      if (legacy && sk) {
        const keyset = await retireLegacyKey(acct.email, password, sk);
        if (keyset) await store.setAccount({ ...acct, keyset });
      }
      await persistSession();
      await applyCache();
      await touch();
      void syncNow();
      void refreshActiveBadge();
      notifyExternal({ type: "unlocked" });
      // Opened from an inline menu / save prompt: let it continue, and close the unlock UI.
      const requested = Date.now() - unlockRequestedAt < 5 * 60_000;
      unlockRequestedAt = 0;
      void resumeAfterUnlock();
      return { ok: true, close: requested };
    }
    case "lock":
      await lock();
      return { ok: true };
    case "signout":
      await signOut();
      return { ok: true };
    case "tabMatches": {
      if (!(await isUnlocked())) return { error: "locked" };
      await touch();
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.url || !/^https?:/.test(tab.url)) return { matches: [], lookalike: null, insecure_page: false, url: tab?.url ?? null };
      const m = await matchFor(tab.url);
      return { ...m, url: tab.url };
    }
    case "listItems": {
      if (!(await isUnlocked())) return { error: "locked" };
      await touch();
      const items = await e.call<any[]>("list_items", { query: String(a.query ?? "") });
      return { items: items.slice(0, 100) };
    }
    case "totp": {
      if (!(await isUnlocked())) return { error: "locked" };
      return e.call("totp", { item_id: String(a.itemId), now: nowSecs() });
    }
    case "copy": {
      if (!(await isUnlocked())) return { error: "locked" };
      await touch();
      const field = String(a.field);
      const id = String(a.itemId);
      let value = "";
      if (field === "totp") value = (await e.call<{ code: string }>("totp", { item_id: id, now: nowSecs() })).code;
      else {
        const d = await e.call<any>("get_item", { id });
        value = field === "username" ? (d.item.data.username ?? d.item.data.account ?? "") : (d.item.data.password ?? d.item.data.secret ?? "");
      }
      audit({ event_type: field === "totp" ? "totp_copy" : "item_copy", target_type: "item", target_id: id });
      // Firefox has no offscreen documents: the popup writes the clipboard itself.
      if (!chrome.offscreen) return { ok: true, value };
      await copyToClipboard(value);
      return { ok: true };
    }
    case "settings": {
      const minutes = Number(a.autolockMinutes);
      await store.setSettings({ autolockMinutes: store.AUTOLOCK_CHOICES.includes(minutes) ? minutes : 0 });
      // Writes or removes the copy that survives a browser restart, to match the new choice.
      if ((await store.getAccount()) && (await isUnlocked())) {
        await persistSession();
        await touch();
      }
      return { ok: true };
    }
    case "importCsv": {
      if (!(await isUnlocked())) return { error: "Unlock first." };
      const acct = await store.getAccount();
      const parsed = await e.call<{ items: any[]; skipped: string[] }>("import_parse", { format: a.format ?? "chrome", text: String(a.text ?? "") });
      let imported = 0;
      const c = await store.getCache();
      for (const it of parsed.items) {
        const req = await e.call("encrypt_item", { vault_id: acct!.userId, item: it.item, now: nowSecs() });
        const row = await putItem(req);
        c.items[row.id] = row;
        c.revision = Math.max(c.revision, row.revision ?? 0);
        imported++;
      }
      await store.setCache(c);
      await applyCache();
      void syncNow();
      return { imported, skipped: parsed.skipped };
    }
    default:
      return { error: "unknown method" };
  }
}

function deviceName(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : "Browser";
  return `Arevei Vault extension (${browser})`;
}

// ------------------------------------------------------------------ vault web app (externally_connectable)

// Browsers only deliver external messages from origins listed in the manifest's
// externally_connectable, so a self-hosted origin set at runtime never reaches these handlers.
function isVaultOrigin(origin: string | undefined): boolean {
  if (!origin) return false;
  return origin === VAULT_ORIGIN || EXTRA_VAULT_ORIGINS.includes(origin);
}

function notifyExternal(m: unknown) {
  for (const p of externalPorts) {
    try {
      p.postMessage(m);
    } catch {
      externalPorts.delete(p);
    }
  }
}

chrome.runtime.onMessageExternal?.addListener((raw, sender, sendResponse) => {
  if (!isVaultOrigin((sender as any).origin ?? (sender.url ? new URL(sender.url).origin : undefined))) return false;
  const msg = validateExternalMessage(raw);
  if (!msg) return false;
  void (async () => {
    if (msg.type === "lock-now" || msg.type === "locked") {
      await lock();
      sendResponse({ ok: true });
    } else if (msg.type === "verify-build") {
      sendResponse(await verifyBuild());
    } else {
      sendResponse({ ok: true });
    }
  })();
  return true;
});

chrome.runtime.onConnectExternal?.addListener((port) => {
  const origin = (port.sender as any)?.origin ?? (port.sender?.url ? new URL(port.sender.url).origin : undefined);
  if (!isVaultOrigin(origin)) return port.disconnect();
  externalPorts.add(port);
  port.onDisconnect.addListener(() => externalPorts.delete(port));
  port.onMessage.addListener((raw) => {
    const msg = validateExternalMessage(raw);
    if (msg && (msg.type === "lock-now" || msg.type === "locked")) void lock();
  });
});

/** Compares the served web bundle with the signed, published manifest (architecture §12.3). */
async function verifyBuild(): Promise<{ status: "verified" | "mismatch" | "unverified" | "error"; mismatches?: string[] }> {
  if (!BUNDLE_MANIFEST_URL) return { status: "unverified" };
  try {
    const manifest = (await (await fetch(BUNDLE_MANIFEST_URL, { cache: "no-store" })).json()) as { files: Record<string, string> };
    const sha = async (buf: ArrayBuffer) =>
      Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", buf)), (b) => b.toString(16).padStart(2, "0")).join("");
    const htmlBuf = await (await fetch(`${VAULT_ORIGIN}/`, { cache: "no-store", credentials: "omit" })).arrayBuffer();
    const mismatches: string[] = [];
    if (manifest.files["index.html"] !== (await sha(htmlBuf))) mismatches.push("index.html");
    const html = new TextDecoder().decode(htmlBuf);
    const refs = [...html.matchAll(/<(?:script|link)\b[^>]*?(?:src|href)="(\/[^"]+)"/g)].map((m) => m[1]);
    for (const ref of refs) {
      const key = ref.replace(/^\//, "");
      const buf = await (await fetch(`${VAULT_ORIGIN}${ref}`, { cache: "no-store", credentials: "omit" })).arrayBuffer();
      if (manifest.files[key] !== (await sha(buf))) mismatches.push(key);
    }
    return { status: mismatches.length ? "mismatch" : "verified", mismatches };
  } catch {
    return { status: "error" };
  }
}

// ------------------------------------------------------------------ alarms, idle, commands, context menus, install

chrome.alarms.onAlarm.addListener((a) => {
  // An alarm set before the user chose "Never" must not lock the vault.
  if (a.name === "autolock") void staysUnlocked().then((stay) => (stay ? undefined : lock()));
  if (a.name === "sync") {
    pending.sweep();
    void flushAudit();
    void syncNow();
  }
});
// Created once: re-creating it each time the worker wakes would restart its clock, and a worker
// woken more often than the period (every page load sends cs:hello) would never sync.
void chrome.alarms.get("sync").then((a) => {
  if (!a || a.periodInMinutes !== SYNC_INTERVAL_MINUTES) void chrome.alarms.create("sync", { periodInMinutes: SYNC_INTERVAL_MINUTES });
});

chrome.idle.setDetectionInterval(60);
chrome.idle.onStateChanged.addListener((state) => {
  if (state === "locked") void staysUnlocked().then((stay) => (stay ? undefined : lock()));
});

chrome.commands.onCommand.addListener((command, tab) => {
  if (command === "fill-login" && tab?.id) void chrome.tabs.sendMessage(tab.id, { type: "shortcut" }).catch(() => {});
});

chrome.runtime.onInstalled.addListener((details) => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "fill-login", title: "Fill login", contexts: ["editable"] });
    chrome.contextMenus.create({ id: "generate-password", title: "Generate password", contexts: ["editable"] });
    chrome.contextMenus.create({ id: "copy-totp", title: "Copy one-time code", contexts: ["editable"] });
  });
  if (details.reason === "install" && !__E2E__) void chrome.tabs.create({ url: chrome.runtime.getURL("onboarding.html") });
  // Inject into tabs that were already open (content scripts only run on new loads otherwise).
  // Not after a browser update: those tabs already run the script.
  if (details.reason !== "install" && details.reason !== "update") return;
  void chrome.tabs.query({ url: ["http://*/*", "https://*/*"] }).then((tabs) => {
    for (const t of tabs) {
      if (t.id) void chrome.scripting.executeScript({ target: { tabId: t.id, allFrames: true }, files: ["content.js"] }).catch(() => {});
    }
  });
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab?.id) return;
  const frameId = info.frameId ?? 0;
  void (async () => {
    if (info.menuItemId === "fill-login") {
      await chrome.tabs.sendMessage(tab.id!, { type: "shortcut" }, { frameId }).catch(() => {});
    } else if (info.menuItemId === "generate-password") {
      const e = await engine();
      const g = await e.call<{ value: string }>("generate_password");
      await chrome.tabs.sendMessage(tab.id!, { type: "fill-generated", password: g.value }, { frameId }).catch(() => {});
    } else if (info.menuItemId === "copy-totp" && tab.url && (await isUnlocked())) {
      const m = await matchFor(tab.url);
      const withTotp = m.lookalike ? [] : m.matches.filter((x: any) => x.has_totp);
      if (withTotp.length === 1) {
        const e = await engine();
        const { code } = await e.call<{ code: string }>("totp", { item_id: withTotp[0].id, now: nowSecs() });
        await copyToClipboard(code);
        audit({ event_type: "totp_copy", target_type: "item", target_id: withTotp[0].id });
      }
    }
  })();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  pending.clearTab(tabId);
  for (const [t, c] of menus) if (c.tabId === tabId) menus.delete(t);
});

// ------------------------------------------------------------------ __E2E__-only seeding hook (compiled out of release builds)

if (__E2E__) {
  (self as any).__e2eBootedAt = Date.now();
  (self as any).__e2eLockCount = 0;
  (self as any).__e2eSeed = async (items: { title: string; url: string; username: string; password: string; totp?: string }[]) => {
    const e = await engine();
    const { secret_key } = await e.call<{ secret_key: string }>("generate_secret_key");
    const params = await e.call<any>("new_account_params");
    await e.call("derive", { password: "__E2E__-Master-Password-1!", secret_key, salt: params.salt, kdf: params.kdf });
    const userId = crypto.randomUUID();
    const acct = await e.call<any>("create_account", { user_id: userId, email: "e2e@arevei.test", salt: params.salt, kdf: params.kdf, now: nowSecs() });
    await store.setAccount({ email: "e2e@arevei.test", userId, token: "e2e", keyset: acct.keyset });
    const cache = store.emptyCache();
    await store.setCache(cache);
    for (const it of items) {
      const req = await e.call("encrypt_item", {
        vault_id: userId,
        item: { title: it.title, data: { type: "login", username: it.username, password: it.password, urls: [{ url: it.url }], totp: it.totp ?? null } },
        now: nowSecs(),
      });
      const row = await putItem(req);
      cache.items[row.id] = row;
    }
    await store.setCache(cache);
    await applyCache();
    await persistSession();
    await touch();
    return { userId };
  };
  (self as any).__e2eItems = async () => (await engine()).call("list_items", {});
  (self as any).__e2eGetItem = async (id: string) => (await engine()).call("get_item", { id });
}
