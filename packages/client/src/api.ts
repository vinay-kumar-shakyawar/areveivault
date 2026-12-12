/** Typed client for the Arevei Vault API (docs/api.md). Carries only ciphertext. */

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public body?: any,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export interface ApiOptions {
  /**
   * e.g. "https://vault.arevei.com" for the extension; "" for same-origin web app. A function is
   * resolved on every request, for clients whose server address can change at runtime.
   */
  baseUrl: string | (() => string | Promise<string>);
  /** Extension uses a bearer token; the web app relies on the HttpOnly cookie. */
  getToken?: () => string | null | Promise<string | null>;
  onUnauthorized?: () => void;
  /**
   * Called once per request the first time it is retried because the gateway reported the API
   * unavailable (502/503/504), e.g. a Render free instance waking from spin-down. Lets the UI say
   * "waking up the server" instead of surfacing the transient error.
   */
  onWaking?: () => void;
}

/** Gateway statuses that mean "the API did not answer", which is safe to retry: no handler ran. */
const WAKING_STATUSES = new Set([502, 503, 504]);
/** Backoff between retries (ms). Sums to ~56s, which covers a Render free-tier cold start. */
const WAKING_DELAYS = [1000, 2000, 3000, 5000, 5000, 8000, 8000, 8000, 8000, 8000];
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

export interface Session {
  user_id: string;
  email: string;
  org_id: string | null;
  role: "owner" | "admin" | "member";
  status: "active" | "pending_approval";
  device_id: string;
}

/** A reset of two-step verification: emailed, waiting out its delay, or ready to finish. */
export interface MfaResetState {
  status: "email_sent" | "pending" | "ready";
  confirmed_at?: number;
  effective_at?: number;
}

/** A new authenticator seed awaiting its first code. */
export interface TotpEnrolment {
  enroll_token: string;
  totp_secret: string;
  otpauth_uri: string;
}

export interface AccountSecurity {
  /** Whether the server can email recovery links and security notices. */
  email_enabled: boolean;
  authenticator_since: number | null;
  backup_codes: { remaining: number; total: number };
  recovery_code: { created_at: number } | null;
  mfa_reset: MfaResetState | null;
  /** Primary phone number (+ and digits), if one was given. */
  phone?: string | null;
}

export interface KeyGrant {
  keyring_id: string;
  key_version: number;
  recipient_id: string;
  grantor_id: string;
  wrapped: string;
  signature: string;
}

export interface ItemWrite {
  id: string;
  vault_id: string;
  version: number;
  key_version: number;
  wrapped_key: string;
  payload: string;
  expected_version: number | null;
  /** Shared items: the share key wrapped by the vault key, and its version (0: not shared). */
  share_key?: string | null;
  share_key_version?: number;
  /** With a new share key: the key for each person who keeps access. */
  share_grants?: { share_id: string; grant: KeyGrant }[];
  /** Set by the engine on an item that was shared with me: it is written through the share. */
  share_id?: string | null;
}

/** One person a whole project is shared with. */
export interface VaultShare {
  id: string;
  vault_id: string;
  recipient_email: string;
  role: "viewer" | "editor";
  shared_by: string | null;
  created_at: number;
  /** Whether an account uses that address yet. */
  has_account: boolean;
  /** The note sent with the share, if any. */
  note?: string | null;
}

/** One person an item is shared with. */
export interface ItemShare {
  id: string;
  item_id: string;
  recipient_email: string;
  /** null until they accept the emailed link (or create an account). */
  recipient_id: string | null;
  role: "viewer" | "editor";
  /** Email of whoever shared it. */
  shared_by: string | null;
  created_at: number;
  /** Version of the share key they hold. 0: none yet. */
  key_version: number;
  /** The note sent with the share, if any. */
  note?: string | null;
  public_keys: { x25519: string; ed25519: string } | null;
}

export class Api {
  constructor(private opts: ApiOptions) {}

  async request<T = any>(method: string, path: string, body?: unknown, raw = false): Promise<T> {
    const headers: Record<string, string> = { "X-Arevei-Request": "1" };
    const token = await this.opts.getToken?.();
    if (token) headers.Authorization = `Bearer ${token}`;
    let payload: BodyInit | undefined;
    if (body instanceof Uint8Array) {
      headers["Content-Type"] = "application/octet-stream";
      payload = body as unknown as BodyInit;
    } else if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    const base = typeof this.opts.baseUrl === "function" ? await this.opts.baseUrl() : this.opts.baseUrl;
    const url = `${base}/api/v1${path}`;
    const init: RequestInit = {
      method,
      headers,
      body: payload,
      credentials: "same-origin",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    };
    let res = await fetch(url, init);
    // A 502/503/504 comes from the proxy in front of the API, not from the API itself, so the
    // request never reached a handler and can be repeated. This mostly happens while the backend
    // host wakes a spun-down instance; keep retrying for about a minute before giving up.
    for (let attempt = 0; WAKING_STATUSES.has(res.status) && attempt < WAKING_DELAYS.length; attempt++) {
      if (attempt === 0) this.opts.onWaking?.();
      await sleep(WAKING_DELAYS[attempt]);
      res = await fetch(url, init);
    }
    if (res.status === 401) this.opts.onUnauthorized?.();
    if (!res.ok) {
      let data: any = {};
      try {
        data = await res.json();
      } catch {
        /* non-JSON error */
      }
      throw new ApiError(res.status, data.error ?? "error", data.message ?? res.statusText, data);
    }
    if (res.status === 204) return undefined as T;
    if (raw) return new Uint8Array(await res.arrayBuffer()) as T;
    return (await res.json()) as T;
  }

  // ---- auth ----
  /** `version` 1: an account from before the Secret Key was retired, which still needs it once. */
  prelogin = (email: string) => this.request<{ salt: string; kdf: any; version?: number }>("POST", "/auth/prelogin", { email });
  registerStart = (b: { email: string; invite_token?: string | null; registration_request: string }) =>
    this.request<{ registration_response: string; signup_token: string }>("POST", "/auth/register/start", b);
  registerFinish = (b: {
    signup_token: string;
    user_id: string;
    registration_upload: string;
    keyset: unknown;
    org_bootstrap?: unknown;
    /** Primary phone number with country code, for support to confirm who someone is. */
    phone?: string;
  }) =>
    this.request<{ pending_token: string; totp_secret: string; otpauth_uri: string; backup_codes?: string[] }>(
      "POST",
      "/auth/register/finish",
      b,
    );
  confirmTotp = (b: { pending_token: string; code: string; device_name: string }) =>
    this.request<Session & { session_token: string }>("POST", "/auth/mfa/totp/confirm", b);
  loginStart = (b: { email: string; credential_request: string }) =>
    this.request<{ credential_response: string; login_token: string }>("POST", "/auth/login/start", b);
  loginFinish = (b: { login_token: string; credential_finalization: string }) =>
    this.request<{ mfa_token: string; methods: string[]; mfa_reset?: MfaResetState }>("POST", "/auth/login/finish", b);
  /** `code` is the authenticator's 6-digit code or a backup code. `persistent` (browser extension): the session has no idle or absolute timeout. */
  verifyMfa = (b: { mfa_token: string; code: string; device_name: string; persistent?: boolean }) =>
    this.request<Session & { session_token: string }>("POST", "/auth/mfa/verify", b);
  logout = () => this.request<void>("POST", "/auth/logout");
  session = () => this.request<Session>("GET", "/auth/session");

  // ---- account recovery (signed out) ----
  /** Lost authenticator: `mfa_token` proves the password step of sign-in. */
  mfaResetRequest = (mfa_token: string) => this.request<MfaResetState>("POST", "/auth/mfa/reset/request", { mfa_token });
  mfaResetConfirm = (token: string) => this.request<MfaResetState>("POST", "/auth/mfa/reset/confirm", { token });
  mfaResetCancel = (token: string) => this.request<void>("POST", "/auth/mfa/reset/cancel", { token });
  mfaResetStart = (mfa_token: string) => this.request<TotpEnrolment>("POST", "/auth/mfa/reset/start", { mfa_token });
  mfaResetFinish = (b: { enroll_token: string; code: string; device_name: string; persistent?: boolean }) =>
    this.request<Session & { session_token: string; backup_codes: string[] }>("POST", "/auth/mfa/reset/finish", b);
  /** Forgotten master password. Always succeeds, whether or not the account can be recovered. */
  recoveryRequest = (email: string) => this.request<void>("POST", "/auth/recovery/request", { email });
  recoveryStart = (b: { token: string; auth: string; code: string; registration_request: string }) =>
    this.request<{ recovery_token: string; email: string; keyset: unknown; wrapped_ask: string; registration_response: string }>(
      "POST",
      "/auth/recovery/start",
      b,
    );
  recoveryFinish = (b: { recovery_token: string; registration_upload: string; keyset: unknown; device_name: string }) =>
    this.request<Session & { session_token: string }>("POST", "/auth/recovery/finish", b);

  // ---- account ----
  keyset = () => this.request<any>("GET", "/keyset");
  getPrefs = () => this.request<{ blob: string | null }>("GET", "/prefs");
  putPrefs = (blob: string) => this.request<{ blob: string }>("PUT", "/prefs", { blob });
  devices = () => this.request<any[]>("GET", "/devices");
  revokeDevice = (id: string) => this.request<void>("DELETE", `/devices/${encodeURIComponent(id)}`);

  // ---- account recovery (signed in). `proof` is a fresh `mfa_token`: see flows.ts `loginPassword`. ----
  accountSecurity = () => this.request<AccountSecurity>("GET", "/account/security");
  regenerateBackupCodes = (proof: string) => this.request<{ backup_codes: string[] }>("POST", "/account/mfa/backup-codes", { proof });
  totpChangeStart = (proof: string) => this.request<TotpEnrolment>("POST", "/account/mfa/totp/start", { proof });
  totpChangeConfirm = (b: { enroll_token: string; code: string }) =>
    this.request<{ backup_codes: string[] }>("POST", "/account/mfa/totp/confirm", b);
  cancelMfaReset = () => this.request<void>("DELETE", "/account/mfa/reset");
  putRecoveryCode = (b: { proof: string; auth: string; wrapped_ask: string }) => this.request<void>("PUT", "/account/recovery-code", b);
  deleteRecoveryCode = () => this.request<void>("DELETE", "/account/recovery-code");
  /** The primary phone number on the account (`""` removes it). */
  putPhone = (phone: string) => this.request<{ phone: string | null }>("PUT", "/account/phone", { phone });
  /** Delete the signed-in account for good. `proof` is a fresh `mfa_token`; `confirm_email` must be the account's address. */
  deleteAccount = (b: { proof: string; confirm_email: string }) => this.request<void>("POST", "/account/delete", b);
  /** New unlock secrets for the signed-in account: a fresh OPAQUE registration, then the re-wrapped keyset. */
  rekeyStart = (b: { proof: string; registration_request: string }) =>
    this.request<{ rekey_token: string; registration_response: string }>("POST", "/account/rekey/start", b);
  rekeyFinish = (b: { rekey_token: string; registration_upload: string; keyset: unknown }) =>
    this.request<void>("POST", "/account/rekey/finish", b);

  // ---- sync ----
  sync = (since: number) => this.request<any>("GET", `/sync?since=${since}`);

  // ---- items ----
  putItem = (w: ItemWrite) => this.request<any>("PUT", `/items/${encodeURIComponent(w.id)}`, w);
  deleteItem = (id: string, purge = false) =>
    this.request<void>("DELETE", `/items/${encodeURIComponent(id)}${purge ? "?purge=true" : ""}`);
  restoreItem = (id: string) => this.request<any>("POST", `/items/${encodeURIComponent(id)}/restore`);

  // ---- sharing single items by email ----
  /** `note` is plain text for the recipient: it is emailed to them, so it is not encrypted. */
  createShare = (itemId: string, email: string, role: string, note?: string) =>
    this.request<ItemShare>("POST", `/items/${encodeURIComponent(itemId)}/shares`, { email, role, note: note?.trim() || undefined });
  /** Change what the person may do, and/or hand them the item's share key. */
  updateShare = (itemId: string, shareId: string, b: { role?: string; grant?: KeyGrant }) =>
    this.request<ItemShare>("PUT", `/items/${encodeURIComponent(itemId)}/shares/${encodeURIComponent(shareId)}`, b);
  deleteShare = (itemId: string, shareId: string) =>
    this.request<void>("DELETE", `/items/${encodeURIComponent(itemId)}/shares/${encodeURIComponent(shareId)}`);
  /** Share a whole project: every item in the vault, now and later. */
  createVaultShare = (vaultId: string, email: string, role: string, note?: string) =>
    this.request<VaultShare>("POST", `/vaults/${encodeURIComponent(vaultId)}/shares`, { email, role, note: note?.trim() || undefined });
  deleteVaultShare = (vaultId: string, shareId: string) =>
    this.request<void>("DELETE", `/vaults/${encodeURIComponent(vaultId)}/shares/${encodeURIComponent(shareId)}`);
  /** Accept a share from the link that was emailed to this account's address. */
  claimShare = (token: string) => this.request<{ accepted: boolean }>("POST", "/shared/claim", { token });
  /** Remove an item from my own "Shared with me". */
  leaveShare = (shareId: string) => this.request<void>("DELETE", `/shared/${encodeURIComponent(shareId)}`);
  /** Write a new version of an item that was shared with me to edit. */
  putSharedItem = (w: ItemWrite) =>
    this.request<any>("PUT", `/shared/items/${encodeURIComponent(w.id)}`, {
      version: w.version,
      wrapped_key: w.wrapped_key,
      payload: w.payload,
      expected_version: w.expected_version,
    });

  // ---- clients / vaults ----
  createClient = (b: { id: string; name_enc: string }) => this.request<any>("POST", "/clients", b);
  updateClient = (id: string, name_enc: string) => this.request<any>("PUT", `/clients/${id}`, { name_enc });
  deleteClient = (id: string) => this.request<void>("DELETE", `/clients/${id}`);
  createVault = (b: unknown) => this.request<any>("POST", "/vaults", b);
  updateVault = (id: string, name_enc: string) => this.request<any>("PUT", `/vaults/${id}`, { name_enc });
  deleteVault = (id: string) => this.request<void>("DELETE", `/vaults/${id}`);
  vaultMembers = (id: string) => this.request<{ user_id: string; role: string; copy_only: boolean }[]>("GET", `/vaults/${id}/members`);
  putVaultMember = (id: string, userId: string, b: { role: string; copy_only: boolean; grant: KeyGrant | null }) =>
    this.request<any>("PUT", `/vaults/${id}/members/${userId}`, b);
  removeVaultMember = (id: string, userId: string) => this.request<void>("DELETE", `/vaults/${id}/members/${userId}`);
  rotateVault = (id: string, b: unknown) => this.request<any>("POST", `/vaults/${id}/rotate`, b);

  // ---- org ----
  createInvite = (email: string, role: string) =>
    this.request<{ invite_token: string; expires_at: number; has_account?: boolean }>("POST", "/org/invites", { email, role });
  /** Join the inviting organization with the account that is signed in (it moves there). */
  acceptInvite = (invite_token: string) =>
    this.request<{ org_id: string; role: string; status: string }>("POST", "/org/invites/accept", { invite_token });
  invites = () => this.request<any[]>("GET", "/org/invites");
  deleteInvite = (id: string) => this.request<void>("DELETE", `/org/invites/${id}`);
  approveMember = (userId: string, b: { cert: unknown; grants: KeyGrant[] }) =>
    this.request<any>("POST", `/org/members/${userId}/approve`, b);
  updateMember = (userId: string, b: { role: string; grants?: KeyGrant[] }) =>
    this.request<any>("PATCH", `/org/members/${userId}`, b);
  offboardMember = (userId: string) => this.request<{ affected_vault_ids: string[] }>("DELETE", `/org/members/${userId}`);

  // ---- attachments ----
  putAttachment = (id: string, itemId: string, data: Uint8Array) =>
    this.request<void>("PUT", `/attachments/${id}?item_id=${encodeURIComponent(itemId)}`, data);
  getAttachment = (id: string) => this.request<Uint8Array>("GET", `/attachments/${id}`, undefined, true);
  deleteAttachment = (id: string) => this.request<void>("DELETE", `/attachments/${id}`);

  // ---- audit ----
  reportEvents = (events: AuditEventInput[]) => this.request<void>("POST", "/audit/events", { events });
  audit = (before?: number, limit = 100) =>
    this.request<any[]>("GET", `/audit?limit=${limit}${before ? `&before=${before}` : ""}`);
  auditVerify = () => this.request<any>("GET", "/audit/verify");
}

export interface AuditEventInput {
  event_type: "item_view" | "item_reveal" | "item_copy" | "autofill" | "export" | "totp_copy";
  target_type: "item" | "vault" | "org";
  target_id: string;
  vault_id?: string | null;
  client_ts: number;
}
