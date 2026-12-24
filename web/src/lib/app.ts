/**
 * Application controller: owns the crypto Worker transport, API client, sync, and
 * session lifecycle. React reads it through `useApp()` (useSyncExternalStore).
 */
import { useSyncExternalStore } from "react";
import {
  Api,
  ApiError,
  SyncManager,
  completeLogin,
  createEngine,
  createRecoveryCode as createRecoveryCodeFlow,
  loginPassword,
  nowSecs,
  recoverFinish,
  recoverStart,
  retireSecretKey,
  SecretKeyNeededError,
  signup as signupFlow,
  unlockLocal,
  type AccountSecurity,
  type Engine,
  type Item,
  type RecoveryPending,
  type Session,
  type SignupInput,
  type SignupPending,
  type SyncResult,
} from "@arevei/client";
import { AuditQueue } from "./audit";
import { startAutoLock } from "./autolock";
import { ClipboardManager, browserClipboardDeps } from "./clipboard";
import { accountStore, pinStore } from "./idb";
import { createWorkerTransport, type WorkerTransport } from "./rpc";
import { secretKeyStore } from "./secretKeyStore";
import { settings } from "./settings";
import { toast } from "./toast";
import { trustedWorkerUrl } from "./trustedTypes";
import cryptoWorkerUrl from "../crypto.worker.ts?worker&url";

export type Phase = "boot" | "signed_out" | "locked" | "unlocked";

export interface Prefs {
  favorites: string[];
}

export interface AppState {
  phase: Phase;
  session: Session | null;
  sync: SyncResult | null;
  /** Bumps whenever vault data changes; queries re-run on change. */
  version: number;
  prefs: Prefs;
  warnings: string[];
  /** Backup codes left, recovery code, a waiting reset of two-step verification. Loaded after unlock. */
  security: AccountSecurity | null;
  /** An invitation link this (already existing) account opened: the user is asked whether to join. */
  invite: string | null;
}

export class ConflictError extends Error {
  constructor() {
    super("This item was changed elsewhere. The latest version has been loaded — review it and save again.");
  }
}

let transport: WorkerTransport | null = null;
let stopAutoLock: (() => void) | null = null;

function newTransport(): WorkerTransport {
  // Worker construction is a Trusted Types sink; the URL goes through our single policy.
  const w = new Worker(trustedWorkerUrl(cryptoWorkerUrl), { type: "module", name: "arevei-crypto" });
  return createWorkerTransport(w);
}

transport = newTransport();
export const engine: Engine = createEngine((m, a) => transport!.call(m, a));

let wakingToastAt = 0;
export const api = new Api({
  baseUrl: "",
  onUnauthorized: () => {
    if (state.phase === "unlocked") lock("Your session ended. Sign in again.");
  },
  onWaking: () => {
    // Several requests can hit the sleeping backend at once; show one toast per minute.
    const now = Date.now();
    if (now - wakingToastAt < 60_000) return;
    wakingToastAt = now;
    toast.info("Waking up the server. This can take up to a minute.", 15_000);
  },
});

export const sync = new SyncManager(engine, api, pinStore);
export const clipboard = new ClipboardManager(browserClipboardDeps());
export const audit = new AuditQueue(() => (state.phase === "unlocked" ? api : null));

// ---------------- store ----------------
let state: AppState = { phase: "boot", session: null, sync: null, version: 0, prefs: { favorites: [] }, warnings: [], security: null, invite: null };
const listeners = new Set<() => void>();
function set(patch: Partial<AppState>) {
  state = { ...state, ...patch };
  listeners.forEach((l) => l());
}
export const getState = () => state;
export function useApp(): AppState {
  return useSyncExternalStore(
    (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    () => state,
  );
}
export const bump = () => set({ version: state.version + 1 });

sync.onSynced((r) => {
  set({ sync: r, version: state.version + 1, warnings: r.warnings });
  if (r.me && state.session && (r.me.role !== state.session.role || r.me.status !== state.session.status)) {
    set({ session: { ...state.session, role: r.me.role as Session["role"], status: r.me.status as Session["status"] } });
  }
  void completeShares();
});

export function deviceName(): string {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS X/.test(ua) ? "macOS" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Linux/.test(ua) ? "Linux" : "";
  return os ? `${browser} on ${os}` : browser;
}

// ---------------- lifecycle ----------------
export async function boot(): Promise<void> {
  try {
    const session = await api.session();
    set({ session, phase: "locked" });
  } catch {
    set({ phase: "signed_out" });
  }
}

async function cacheAccount(session: Session): Promise<void> {
  const keyset = await api.keyset();
  await accountStore.set({ email: session.email, user_id: session.user_id, keyset });
}

// ---------------- links opened from an email ----------------
/**
 * "Open the shared item" from an email: `/signin#share=<token>`. The token stays in the URL
 * fragment (never sent to a server, never written to storage) until an account is signed in
 * and unlocked, then it is spent in `afterUnlock`.
 */
function shareLinkToken(): string | null {
  return /^#share=([A-Za-z0-9._-]{16,200})$/.exec(location.hash)?.[1] ?? null;
}

/** True while a share link is waiting for a sign-in (the sign-in screen says so). */
export const hasShareLink = () => !!shareLinkToken();

async function claimShareLink(): Promise<void> {
  const token = shareLinkToken();
  if (!token) return;
  history.replaceState(null, "", location.pathname + location.search);
  try {
    await api.claimShare(token);
    toast.info("The shared item is now under “Shared with me”.", 10_000);
  } catch (e) {
    toast.error(e instanceof ApiError && e.message ? e.message : "This sharing link could not be used.");
  }
}

/** An account that signed up through the invitation has already joined. */
let joinedBySignup = false;

function inviteFromUrl(): string | null {
  const t = new URLSearchParams(location.search).get("invite");
  return t && /^[A-Za-z0-9._-]{16,200}$/.test(t) ? t : null;
}

function clearInviteUrl(): void {
  if (new URLSearchParams(location.search).has("invite")) history.replaceState(null, "", "/");
}

/** Join the inviting organization with this account. Everything it owns moves along. */
export async function acceptInvite(): Promise<void> {
  const token = state.invite;
  if (!token) return;
  const r = await api.acceptInvite(token);
  clearInviteUrl();
  set({ invite: null, session: state.session ? { ...state.session, org_id: r.org_id, role: r.role as Session["role"], status: r.status as Session["status"] } : null });
  // A different organization, with its own revisions: read everything again.
  await sync.sync(true).catch(() => undefined);
}

export function declineInvite(): void {
  clearInviteUrl();
  set({ invite: null });
}

async function afterUnlock(session: Session): Promise<void> {
  const invite = joinedBySignup ? null : inviteFromUrl();
  if (joinedBySignup) clearInviteUrl();
  set({ session, phase: "unlocked", invite });
  await claimShareLink();
  try {
    await sync.sync(true);
  } catch (e) {
    toast.error(e instanceof Error ? e.message : "Sync failed");
  }
  await loadPrefs();
  void refreshSecurity();
  sync.startEvents("/api/v1/events");
  stopAutoLock?.();
  stopAutoLock = startAutoLock({ minutes: () => settings.get().autoLockMinutes, onLock: () => lock() });
}

export async function signupStart(input: SignupInput): Promise<SignupPending> {
  return signupFlow(engine, api, input);
}

export async function signupConfirm(pending: SignupPending, email: string, code: string): Promise<void> {
  const res = await api.confirmTotp({ pending_token: pending.pendingToken, code: code.replace(/\s/g, ""), device_name: deviceName() });
  const { session_token: _t, ...session } = res;
  void email;
  joinedBySignup = true;
  await afterUnlock(session);
}

/**
 * An account from before the Secret Key was retired is signing in with it for the last time.
 * Kept only between the password step and the moment the account is moved off the key.
 */
let legacy: { email: string; password: string; secretKey: string } | null = null;
/** The last password check involved a Secret Key (for the wording of the error). */
let usedSecretKey = false;

/**
 * Password step of sign-in. An older account still needs its Secret Key this once: the one
 * remembered on this device is used, otherwise `SecretKeyNeededError` asks the user for it.
 */
export async function loginStart(email: string, password: string, secretKeyInput?: string) {
  email = email.trim().toLowerCase();
  legacy = null;
  usedSecretKey = !!secretKeyInput?.trim();
  const secretKey = secretKeyInput?.trim() || (await secretKeyStore.load(email)) || "";
  const step = await loginPassword(engine, api, email, password, secretKey);
  usedSecretKey = step.legacy;
  if (step.legacy) legacy = { email, password, secretKey };
  return step;
}

/** `code` is the authenticator's 6-digit code or a backup code. */
export async function loginMfa(mfaToken: string, code: string): Promise<void> {
  const res = await api.verifyMfa({ mfa_token: mfaToken, code: code.replace(/\s/g, ""), device_name: deviceName() });
  await enterVault(res);
}

/** The server opened a session: unlock with the keys derived during the password step. */
export async function enterVault(res: Session & { session_token?: string; backup_codes?: string[] }): Promise<void> {
  const { session_token: _t, backup_codes: _b, ...session } = res;
  await completeLogin(engine, api);
  await dropSecretKey();
  await cacheAccount(session);
  await afterUnlock(session);
}

/**
 * Moves the unlocked account off its Secret Key, if it still has one. A failure changes
 * nothing: the account keeps working with the key and the next sign-in tries again.
 */
async function dropSecretKey(): Promise<void> {
  const ctx = legacy;
  legacy = null;
  if (!ctx) {
    await secretKeyStore.clear();
    return;
  }
  try {
    await retireSecretKey(engine, api, ctx.email, ctx.password, ctx.secretKey);
    await secretKeyStore.clear();
    toast.info("Your account no longer needs a Secret Key. From now on you sign in with your master password and two-step code.", 12_000);
  } catch {
    // Keep the key on this device so the next unlock does not ask for it again.
    await secretKeyStore.save(ctx.email, ctx.secretKey).catch(() => undefined);
  }
}

/** Session valid, keys gone (after lock/reload): derive locally from the keyset. */
export async function unlock(password: string, secretKeyInput?: string): Promise<void> {
  const session = state.session ?? (await api.session());
  let keyset: any;
  try {
    keyset = await api.keyset();
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) throw e;
    keyset = (await accountStore.get())?.keyset;
  }
  if (!keyset) throw new Error("No account data available on this device. Sign in again.");
  // Only a keyset from before the Secret Key was retired still takes one.
  const isLegacy = keyset.version === 1;
  const secretKey = isLegacy ? secretKeyInput?.trim() || (await secretKeyStore.load(session.email)) || "" : "";
  usedSecretKey = isLegacy;
  await unlockLocal(engine, keyset, password, secretKey);
  await accountStore.set({ email: session.email, user_id: session.user_id, keyset });
  if (isLegacy) {
    legacy = { email: session.email, password, secretKey };
    await dropSecretKey();
    await cacheAccount(session).catch(() => undefined);
  }
  await afterUnlock(session);
}

/** Re-authenticate an unlocked user (export) by local re-derivation. */
export async function reauth(password: string): Promise<void> {
  const session = state.session!;
  const account = await accountStore.get();
  if (!account) throw new Error("No account data available on this device. Sign in again.");
  const secretKey = account.keyset?.version === 1 ? await secretKeyStore.load(session.email) : null;
  try {
    await unlockLocal(engine, account.keyset, password, secretKey);
  } catch (e) {
    if (e instanceof SecretKeyNeededError) throw e;
    throw new Error("Incorrect master password.");
  }
}

// ---------------- account recovery ----------------
export async function refreshSecurity(): Promise<AccountSecurity | null> {
  try {
    const security = await api.accountSecurity();
    set({ security });
    return security;
  } catch {
    return null;
  }
}

/**
 * Prove the master password to the server again, for a change that a stolen session alone must
 * not be able to make. Runs the password step of sign-in; the token it yields is the proof.
 */
export async function passwordProof(password: string): Promise<string> {
  const session = state.session!;
  usedSecretKey = false;
  const step = await loginPassword(engine, api, session.email, password, await secretKeyStore.load(session.email));
  // The password step left freshly derived keys in the engine; unlocking again consumes them.
  const account = await accountStore.get();
  if (account) await engine.call("unlock", { keyset: account.keyset }).catch(() => undefined);
  return step.mfaToken;
}

/** Create or replace the recovery code. Returns the code, which is shown once and stored nowhere. */
export async function newRecoveryCode(proof: string): Promise<string> {
  const code = await createRecoveryCodeFlow(engine, api, proof);
  void refreshSecurity();
  return code;
}

export function recoveryStart(input: { token: string; recoveryCode: string; code: string; password: string }): Promise<RecoveryPending> {
  return recoverStart(engine, api, input);
}

/** Replace the server's copy of the keyset and open the vault. The account comes back without a Secret Key. */
export async function recoveryFinish(pending: RecoveryPending): Promise<void> {
  const res = await recoverFinish(api, pending, deviceName());
  const { session_token: _t, ...session } = res;
  await cacheAccount(session);
  await secretKeyStore.clear();
  await afterUnlock(session);
}

/** Lock: kill the crypto worker (all keys gone), drop state, reload to purge the JS heap. */
export function lock(message?: string): void {
  void audit.flush();
  stopAutoLock?.();
  sync.stopEvents();
  transport?.terminate();
  transport = null;
  clipboard.dispose();
  if (message) sessionStorage.setItem("arevei-lock-message", message);
  location.reload();
}

export async function logout(): Promise<void> {
  try {
    await audit.flush();
    await api.logout();
  } catch {
    /* already signed out */
  }
  await accountStore.clear();
  await secretKeyStore.clear();
  transport?.terminate();
  transport = null;
  location.replace("/");
}

/**
 * Delete the account for good. The master password is proven to the server again (a stolen
 * session alone can't do this), then everything on this device is cleared as on sign-out.
 */
export async function deleteAccount(password: string, confirmEmail: string): Promise<void> {
  const proof = await passwordProof(password).catch((e) => {
    throw e instanceof ApiError && e.status === 401 ? new Error("Incorrect master password.") : e;
  });
  await api.deleteAccount({ proof, confirm_email: confirmEmail.trim().toLowerCase() });
  await accountStore.clear();
  await secretKeyStore.clear();
  transport?.terminate();
  transport = null;
  location.replace("/welcome");
}

/** Save the primary phone number support uses to confirm who you are. */
export async function savePhone(phone: string): Promise<string | null> {
  const r = await api.putPhone(phone);
  void refreshSecurity();
  return r.phone;
}

// ---------------- prefs (ASK-encrypted on server) ----------------
async function loadPrefs(): Promise<void> {
  try {
    const { blob } = await api.getPrefs();
    if (blob) {
      const { prefs } = await engine.call<{ prefs: Prefs }>("decrypt_prefs", { blob });
      set({ prefs: { ...prefs, favorites: Array.isArray(prefs?.favorites) ? prefs.favorites : [] } });
    }
  } catch {
    /* no prefs yet */
  }
}

export async function savePrefs(prefs: Prefs): Promise<void> {
  set({ prefs });
  const { blob } = await engine.call<{ blob: string }>("encrypt_prefs", { prefs });
  await api.putPrefs(blob);
}

export async function toggleFavorite(id: string): Promise<void> {
  const fav = new Set(state.prefs.favorites);
  if (fav.has(id)) fav.delete(id);
  else fav.add(id);
  await savePrefs({ ...state.prefs, favorites: [...fav] });
}

// ---------------- data ----------------
export async function refresh(full = false): Promise<void> {
  await sync.sync(full);
}

/** Encrypt + PUT. On 409, re-syncs so the engine holds the latest version, then throws ConflictError. */
export async function saveItem(vaultId: string, item: Item, itemId?: string | null, newId?: string): Promise<string> {
  const req = await engine.call("encrypt_item", { vault_id: vaultId, item, item_id: itemId ?? null, new_id: newId ?? null, now: nowSecs() });
  // An item someone shared with me is written through the share, not into a vault of mine.
  const viaShare = !!req.share_id;
  try {
    if (viaShare) {
      await api.putSharedItem(req);
      await sync.sync();
    } else {
      const row = await api.putItem(req);
      await sync.applyItemRows([row]);
    }
    bump();
    return req.id;
  } catch (e) {
    if (e instanceof ApiError && e.status === 409) {
      if (e.body?.current && !viaShare) await sync.applyItemRows([e.body.current]);
      else await sync.sync();
      bump();
      throw new ConflictError();
    }
    throw e;
  }
}

export async function moveItem(id: string, toVaultId: string): Promise<void> {
  const req = await engine.call("move_item", { id, to_vault_id: toVaultId });
  const row = await api.putItem(req);
  await sync.applyItemRows([row]);
  bump();
}

export async function trashItem(id: string): Promise<void> {
  await api.deleteItem(id);
  await sync.sync();
}

export async function restoreItem(id: string): Promise<void> {
  await api.restoreItem(id);
  await sync.sync();
}

export async function purgeItem(id: string): Promise<void> {
  await api.deleteItem(id, true);
  await sync.sync();
}

// ---------------- sharing single items ----------------
/**
 * Share one item with someone by email. They get an email saying who shared it; the item's
 * key reaches them here if they already have a verified account, or once they accept the link.
 */
export async function shareItem(itemId: string, email: string, role: "viewer" | "editor", note?: string): Promise<void> {
  const prep = await engine.call<{ item: any | null }>("share_item_prepare", { item_id: itemId });
  if (prep.item) await sync.applyItemRows([await api.putItem(prep.item)]);
  await api.createShare(itemId, email.trim().toLowerCase(), role, note);
  await sync.sync(); // hands over the key when the recipient can already receive it
}

export async function setShareRole(itemId: string, shareId: string, role: "viewer" | "editor"): Promise<void> {
  await api.updateShare(itemId, shareId, { role });
  await sync.sync();
}

/**
 * Stop sharing with one person. The server forgets their copy of the key at once; the item
 * then gets a new key, so even a copy they kept opens nothing that is written afterwards.
 */
export async function unshareItem(itemId: string, shareId: string): Promise<void> {
  await api.deleteShare(itemId, shareId);
  await sync.sync();
  const detail = await engine.call<{ shares: { id: string; recipient_id: string | null; public_keys: unknown }[] }>("get_item", { id: itemId });
  const recipients = detail.shares
    .filter((s) => s.id !== shareId && s.recipient_id && s.public_keys)
    .map((s) => ({ share_id: s.id, user_id: s.recipient_id, public_keys: s.public_keys }));
  const req = await engine.call("rotate_item_share", { item_id: itemId, recipients });
  await sync.applyItemRows([await api.putItem(req)]);
  await sync.sync();
}

/** A client is a folder for projects. Its name is encrypted before it leaves the device. */
export async function createClient(name: string): Promise<void> {
  const r = await engine.call<{ id: string; name_enc: string }>("create_client", { name: name.trim() });
  await api.createClient(r);
  await sync.sync();
}

/** A project holds passwords and is what gets shared with people. Returns its id. */
export async function createProject(name: string, clientId: string | null): Promise<string> {
  const req = await engine.call<{ id: string }>("create_vault", { name: name.trim(), client_id: clientId });
  await api.createVault(req);
  await sync.sync(true);
  return req.id;
}

/** Addresses to offer while sharing: the team, and people I have shared with before. */
export function shareSuggestions(): string[] {
  const me = state.session?.email;
  const out = new Set<string>();
  for (const m of state.sync?.members ?? []) if (m.status !== "disabled") out.add(m.email);
  for (const s of state.sync?.itemShares ?? []) out.add(s.recipient_email);
  for (const s of state.sync?.vaultShares ?? []) out.add(s.recipient_email);
  if (me) out.delete(me);
  return [...out].sort();
}

/** Share a whole project by email: every item in it, and those added later. */
export async function shareProject(vaultId: string, email: string, role: "viewer" | "editor", note?: string): Promise<void> {
  await api.createVaultShare(vaultId, email.trim().toLowerCase(), role, note);
  await sync.sync(); // the items get their keys in `completeShares`
}

export async function unshareProject(vaultId: string, shareId: string): Promise<void> {
  await api.deleteVaultShare(vaultId, shareId);
  await sync.sync();
}

/** Put a copy of an item (one shared with me, say) into a vault of my own. Files are not copied. */
export async function copyItemTo(itemId: string, vaultId: string): Promise<string> {
  const d = await engine.call<{ item: Item }>("get_item", { id: itemId });
  return saveItem(vaultId, { ...structuredClone(d.item), attachments: [] }, null, crypto.randomUUID());
}

/** Move several items to one vault. Returns how many could not be moved. */
export async function moveItems(ids: string[], toVaultId: string): Promise<number> {
  let failed = 0;
  for (const id of ids) {
    try {
      const req = await engine.call("move_item", { id, to_vault_id: toVaultId });
      await sync.applyItemRows([await api.putItem(req)]);
    } catch {
      failed++;
    }
  }
  await sync.sync().catch(() => undefined);
  bump();
  return failed;
}

/** Remove an item that was shared with me from my own list. */
export async function leaveSharedItem(shareId: string): Promise<void> {
  await api.leaveShare(shareId);
  await sync.sync();
}

/** Shares whose key delivery was tried in this session, so a refusal is not retried in a loop. */
const triedShares = new Set<string>();
let completingShares = false;
/** Items given a share key in this session (see `completeShares`). */
const preparedItems = new Set<string>();

/**
 * After every sync: people who accepted a share (or created their account) since I shared an
 * item now have a public key, so the item's key can be sealed to them.
 */
async function completeShares(): Promise<void> {
  if (completingShares || state.phase !== "unlocked") return;
  completingShares = true;
  try {
    // Items that are shared (through their project, say) but have no share key yet get one.
    const unkeyed = new Set<string>();
    for (const sh of state.sync?.itemShares ?? []) if (sh.recipient_id && !sh.key_version && !preparedItems.has(sh.item_id)) unkeyed.add(sh.item_id);
    for (const id of unkeyed) {
      preparedItems.add(id);
      try {
        const prep = await engine.call<{ item: any | null }>("share_item_prepare", { item_id: id });
        if (prep.item) await sync.applyItemRows([await api.putItem(prep.item)]);
      } catch {
        /* not mine to share, or changed meanwhile */
      }
    }
    const res = await engine.call<unknown>("pending_item_shares", {});
    const pending = (Array.isArray(res) ? res : []) as { item_id: string; share_id: string; user_id: string; public_keys: unknown }[];
    for (const id of [...triedShares]) if (!pending.some((p) => p.share_id === id)) triedShares.delete(id);
    let done = 0;
    for (const p of pending) {
      if (triedShares.has(p.share_id)) continue;
      triedShares.add(p.share_id);
      try {
        const grant = await engine.call<any>("grant_item_share", { item_id: p.item_id, user_id: p.user_id, public_keys: p.public_keys });
        await api.updateShare(p.item_id, p.share_id, { grant });
        done++;
      } catch {
        /* tried again after the next unlock */
      }
    }
    if (done) await sync.sync().catch(() => undefined);
  } catch {
    /* locked meanwhile */
  } finally {
    completingShares = false;
  }
}

export async function copyText(text: string, label: string, audited?: { itemId: string; vaultId: string; kind?: "item_copy" | "totp_copy" }): Promise<void> {
  try {
    await clipboard.copy(text, label, settings.get().clipboardSeconds);
  } catch {
    toast.error("Clipboard access was blocked by the browser.");
    return;
  }
  if (audited) audit.record(audited.kind ?? "item_copy", audited.itemId, audited.vaultId);
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 429) return "Too many attempts. Wait a moment and try again.";
    if (e.status === 403) return e.message || "You don't have permission to do that.";
    if (e.status === 502 || e.status === 503 || e.status === 504) return "The vault server is starting up or busy. Wait a minute and try again.";
    return e.message || `Request failed (${e.status})`;
  }
  // fetch() rejects with a TypeError when the network or the server can't be reached at all.
  if (e instanceof TypeError && /failed to fetch|networkerror|load failed|network request failed/i.test(e.message)) {
    return "Can't reach the vault server. Check your connection and try again in a minute.";
  }
  if (e instanceof Error) {
    if (/decryption failed|Opaque|authentication protocol/i.test(e.message)) return usedSecretKey ? "Incorrect master password or Secret Key." : "Incorrect master password.";
    return e.message;
  }
  return "Something went wrong.";
}
