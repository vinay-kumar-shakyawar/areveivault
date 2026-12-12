import React, { useCallback, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { AlertTriangle, Copy, ExternalLink, KeyRound, Lock, LogOut, Search, ShieldAlert, Timer, User } from "lucide-react";
import { rpc } from "./rpc";
import { initials } from "./dom";

interface State {
  signedIn: boolean;
  unlocked: boolean;
  email: string | null;
  hasSecretKey: boolean;
  /** An account from before Secret Keys were retired, whose key this device doesn't hold. */
  needsSecretKey: boolean;
  mfaPending: boolean;
  vaultOrigin: string;
  defaultOrigin: string;
  /** Set when the server ended the session: the email is filled in for signing back in. */
  rememberedEmail: string | null;
  settings: { autolockMinutes: number };
}

interface Summary {
  id: string;
  title: string;
  subtitle: string;
  type: string;
  has_totp: boolean;
  host: string | null;
}

// Keep the service worker alive while the popup is open.
const keepAlive = chrome.runtime.connect({ name: "popup" });

function Logo() {
  return (
    <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true">
      <defs>
        <linearGradient id="av-silver" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#e8e8e8" />
          <stop offset=".5" stopColor="#a8a9ad" />
          <stop offset="1" stopColor="#d4d4d4" />
        </linearGradient>
      </defs>
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" fill="var(--logo-fill)" />
      <circle cx="12" cy="11" r="2" fill="var(--bg)" />
      <path d="M12 13v3" stroke="var(--bg)" strokeWidth="1.5" strokeLinecap="round" />
    </svg>
  );
}

function Header({ state, onLock, onSignOut }: { state: State; onLock?: () => void; onSignOut?: () => void }) {
  return (
    <header className="pop-head">
      <Logo />
      <span className="brand">Arevei Vault</span>
      <span className="spacer" />
      <a className="icon-btn" href={state.vaultOrigin} target="_blank" rel="noreferrer" title="Open web vault" aria-label="Open web vault">
        <ExternalLink size={16} strokeWidth={1.5} />
      </a>
      {onLock && (
        <button className="icon-btn" onClick={onLock} title="Lock" aria-label="Lock">
          <Lock size={16} strokeWidth={1.5} />
        </button>
      )}
      {onSignOut && (
        <button className="icon-btn" onClick={onSignOut} title="Sign out" aria-label="Sign out">
          <LogOut size={16} strokeWidth={1.5} />
        </button>
      )}
    </header>
  );
}

/** Lets a self-hoster point the extension at their own server. Only reachable while signed out. */
function ServerSetting({ state, onChanged }: { state: State; onChanged: () => void }) {
  const custom = state.vaultOrigin !== state.defaultOrigin;
  const [open, setOpen] = useState(false);
  const [url, setUrl] = useState(custom ? state.vaultOrigin : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async (value: string) => {
    setBusy(true);
    setError(null);
    const r = await rpc("setServer", { url: value });
    setBusy(false);
    if (r?.error) return setError(r.error);
    setOpen(false);
    onChanged();
  };

  if (!open)
    return (
      <p className="muted server-line">
        Server: <span className="mono">{new URL(state.vaultOrigin).host}</span>{" "}
        <button type="button" className="link" onClick={() => setOpen(true)}>
          {custom ? "Change" : "Use a self-hosted server"}
        </button>
      </p>
    );
  return (
    <div className="stack server-box">
      <label>
        Your server address
        <input className="input mono" type="url" placeholder="https://vault.yourco.com" value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => {
            // This sits inside the sign-in form: Enter must save the address, not submit sign-in.
            if (e.key !== "Enter") return;
            e.preventDefault();
            if (url.trim()) void save(url);
          }}
          spellCheck={false}
          autoFocus
        />
      </label>
      {error && (
        <p className="banner danger" role="alert">
          {error}
        </p>
      )}
      <div className="actions">
        <button type="button" className="secondary" disabled={busy || !url.trim()} onClick={() => void save(url)}>
          {busy ? "Checking…" : "Save"}
        </button>
        {custom && (
          <button type="button" className="link" disabled={busy} onClick={() => void save("")}>
            Use {new URL(state.defaultOrigin).host}
          </button>
        )}
        <button type="button" className="link" disabled={busy} onClick={() => setOpen(false)}>
          Cancel
        </button>
      </div>
    </div>
  );
}

/** Opens a page of the vault's website in a new tab (the popup closes on its own). */
function openSite(state: State, path: string) {
  void chrome.tabs.create({ url: `${state.vaultOrigin}${path}` });
  window.close();
}

/** "Forgot your password or locked out?": the support page on the vault's website. */
function HelpLink({ state }: { state: State }) {
  return (
    <p className="muted help-line">
      Forgot your password or locked out?{" "}
      <button type="button" className="link" onClick={() => openSite(state, "/welcome/support.html")}>
        Get help
      </button>
    </p>
  );
}

function SignIn({ state, onDone, onServerChanged }: { state: State; onDone: () => void; onServerChanged: () => void }) {
  const mfaPending = state.mfaPending;
  const [step, setStep] = useState<"creds" | "mfa">(mfaPending ? "mfa" : "creds");
  const [email, setEmail] = useState(state.rememberedEmail ?? "");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  // Asked for only when the server says this is an account from before Secret Keys were retired.
  const [askKey, setAskKey] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const r = step === "creds" ? await rpc("signin", { email, password, secretKey: askKey ? secretKey : "" }) : await rpc("mfa", { code });
    setBusy(false);
    if (r?.needSecretKey) {
      setAskKey(true);
      return setError(r.error ?? "Enter your Secret Key.");
    }
    setPassword("");
    if (r?.error) return setError(r.error);
    if (step === "creds") setStep("mfa");
    else onDone();
  };

  return (
    <form className="pad stack" onSubmit={submit}>
      <h1>{step === "creds" ? "Sign in" : "Two-step verification"}</h1>
      {step === "creds" ? (
        <>
          <label>
            Email
            <input className="input" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} autoFocus={!email} />
          </label>
          <label>
            Master password
            <input className="input" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} autoFocus={!!email} />
          </label>
          {askKey && (
            <label>
              Secret Key
              <input className="input mono" placeholder="AV1-XXXXXX-…" required value={secretKey} onChange={(e) => setSecretKey(e.target.value)} spellCheck={false} autoFocus />
              <span className="hint">From your Emergency Kit. Needed this one time only.</span>
            </label>
          )}
        </>
      ) : (
        <label>
          6-digit code or a backup code
          <input className="input mono" autoComplete="one-time-code" inputMode="text" required value={code} onChange={(e) => setCode(e.target.value)} autoFocus />
          <span className="hint">From your authenticator app. Lost it? Use one of the backup codes from your Emergency Kit.</span>
        </label>
      )}
      {error && (
        <p className="banner danger" role="alert">
          <AlertTriangle size={14} strokeWidth={1.5} /> {error}
        </p>
      )}
      <button className="primary" disabled={busy}>
        {busy ? "Working…" : step === "creds" ? "Continue" : "Verify"}
      </button>
      {step === "creds" && (
        <>
          <p className="muted">
            New to Arevei Vault?{" "}
            <button type="button" className="link" onClick={() => openSite(state, "/signin")}>
              Create an account
            </button>{" "}
            in the web vault, then sign in here.
          </p>
          <HelpLink state={state} />
          <ServerSetting state={state} onChanged={onServerChanged} />
        </>
      )}
      {step === "mfa" && <HelpLink state={state} />}
    </form>
  );
}

function Unlock({ state, onDone }: { state: State; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [askKey, setAskKey] = useState(state.needsSecretKey);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const r = await rpc("unlock", { password, secretKey: askKey ? secretKey : undefined });
    setBusy(false);
    if (r?.needSecretKey) {
      setAskKey(true);
      return setError(r.error ?? "Enter your Secret Key.");
    }
    setPassword("");
    if (r?.error) return setError(r.error);
    // Opened from an inline menu / save prompt: that frame continues on its own.
    if (r?.close) return window.close();
    onDone();
  };
  return (
    <form className="pad stack unlock" onSubmit={submit}>
      <div className="unlock-mark">
        <Logo />
      </div>
      <h1>Vault locked</h1>
      <p className="muted">{state.email}</p>
      <label>
        Master password
        <input className="input" type="password" autoComplete="current-password" autoFocus required value={password} onChange={(e) => setPassword(e.target.value)} />
      </label>
      {askKey && (
        <label>
          Secret Key
          <input className="input mono" placeholder="AV1-XXXXXX-…" required value={secretKey} onChange={(e) => setSecretKey(e.target.value)} spellCheck={false} />
          <span className="hint">From your Emergency Kit. Needed this one time only.</span>
        </label>
      )}
      {error && (
        <p className="banner danger" role="alert">
          {error}
        </p>
      )}
      <button className="primary" disabled={busy}>
        {busy ? "Unlocking…" : "Unlock"}
      </button>
      <HelpLink state={state} />
    </form>
  );
}

function TotpBadge({ id }: { id: string }) {
  const [t, setT] = useState<{ code: string; remaining: number; period: number } | null>(null);
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      const r = await rpc("totp", { itemId: id });
      if (alive && !r?.error) setT(r);
    };
    void tick();
    const iv = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(iv);
    };
  }, [id]);
  if (!t) return null;
  return (
    <span className="totp mono" aria-label={`One-time code, ${t.remaining} seconds left`}>
      {t.code.slice(0, 3)} {t.code.slice(3)}
      <span className="countdown">
        <Timer size={12} strokeWidth={1.5} /> {t.remaining}s
      </span>
    </span>
  );
}

function Row({ it, onCopied }: { it: Summary; onCopied: (what: string) => void }) {
  const copy = async (field: string, label: string) => {
    const r = await rpc("copy", { itemId: it.id, field });
    if (r?.error) return;
    if (typeof r.value === "string") {
      // Firefox fallback (no offscreen document): clear after 30s only while the popup stays open.
      await navigator.clipboard.writeText(r.value);
      setTimeout(() => void navigator.clipboard.writeText(""), 30_000);
    }
    onCopied(label);
  };
  return (
    <li className="row">
      <span className="avatar">{initials(it.title)}</span>
      <span className="text">
        <span className="title">{it.title}</span>
        <span className="sub">{it.subtitle || it.host || "—"}</span>
        {it.has_totp && <TotpBadge id={it.id} />}
      </span>
      <span className="row-actions">
        {(it.type === "login" || it.type === "server") && (
          <>
            <button className="icon-btn" title="Copy username" aria-label={`Copy username for ${it.title}`} onClick={() => copy("username", "Username")}>
              <User size={16} strokeWidth={1.5} />
            </button>
            <button className="icon-btn" title="Copy password" aria-label={`Copy password for ${it.title}`} onClick={() => copy("password", "Password")}>
              <KeyRound size={16} strokeWidth={1.5} />
            </button>
          </>
        )}
        {it.has_totp && (
          <button className="icon-btn" title="Copy one-time code" aria-label={`Copy one-time code for ${it.title}`} onClick={() => copy("totp", "Code")}>
            <Copy size={16} strokeWidth={1.5} />
          </button>
        )}
      </span>
    </li>
  );
}

const AUTOLOCK_LABELS: [number, string][] = [
  [0, "Never"],
  [5, "After 5 minutes"],
  [15, "After 15 minutes"],
  [60, "After 1 hour"],
];

function AutoLockSetting({ state, onChanged }: { state: State; onChanged: () => void }) {
  const value = state.settings.autolockMinutes;
  return (
    <footer className="pop-foot">
      <label>
        Auto-lock
        <select
          aria-label="Auto-lock"
          value={String(value)}
          onChange={(e) => void rpc("settings", { autolockMinutes: Number(e.target.value) }).then(onChanged)}
        >
          {AUTOLOCK_LABELS.map(([m, label]) => (
            <option key={m} value={m}>
              {label}
            </option>
          ))}
        </select>
      </label>
      <span className="muted hint">
        {value === 0 ? "Stays unlocked on this browser until you lock it or sign out." : "Also locks when the screen locks or the browser closes."}
      </span>
    </footer>
  );
}

function Vault({ onLocked }: { onLocked: () => void }) {
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<Summary[]>([]);
  const [site, setSite] = useState<any>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimer = useRef<number>();

  useEffect(() => {
    void rpc("tabMatches").then((r) => (r?.error === "locked" ? onLocked() : setSite(r)));
  }, [onLocked]);
  useEffect(() => {
    const t = setTimeout(async () => {
      const r = await rpc("listItems", { query });
      if (r?.error === "locked") onLocked();
      else setItems(r.items ?? []);
    }, 120);
    return () => clearTimeout(t);
  }, [query, onLocked]);

  const copied = useCallback((what: string) => {
    setToast(`${what} copied — clears in 30s`);
    clearTimeout(toastTimer.current);
    toastTimer.current = window.setTimeout(() => setToast(null), 2500);
  }, []);

  const host = site?.url ? new URL(site.url).host : null;
  return (
    <div className="vault">
      {site?.lookalike && (
        <div className="banner danger" role="alert">
          <ShieldAlert size={16} strokeWidth={1.5} /> <strong>Possible phishing:</strong> {site.lookalike.page_domain} {site.lookalike.reason} ({site.lookalike.imitates}).
        </div>
      )}
      {site?.insecure_page && !site?.lookalike && (
        <div className="banner warning" role="status">
          <AlertTriangle size={16} strokeWidth={1.5} /> This page is not secure (HTTP).
        </div>
      )}
      <div className="search">
        <Search size={16} strokeWidth={1.5} aria-hidden="true" />
        <input className="input" placeholder="Search vault" aria-label="Search vault" value={query} onChange={(e) => setQuery(e.target.value)} autoFocus />
      </div>
      {!query && host && (
        <section>
          <h2>On {host}</h2>
          <ul className="list">
            {(site.matches as Summary[]).map((it) => (
              <Row key={it.id} it={it} onCopied={copied} />
            ))}
            {!site.matches.length && <li className="muted empty">No logins for this site.</li>}
          </ul>
        </section>
      )}
      <section>
        <h2>{query ? "Results" : "All items"}</h2>
        <ul className="list">
          {items.map((it) => (
            <Row key={it.id} it={it} onCopied={copied} />
          ))}
          {!items.length && <li className="muted empty">Nothing found.</li>}
        </ul>
      </section>
      {toast && (
        <div className="toast" role="status">
          {toast}
        </div>
      )}
    </div>
  );
}

function App() {
  const [state, setState] = useState<State | null>(null);
  const refresh = useCallback(() => void rpc<State>("state").then(setState), []);
  useEffect(refresh, [refresh]);
  useEffect(() => {
    const iv = setInterval(() => keepAlive.postMessage({ type: "ping" }), 20_000);
    return () => clearInterval(iv);
  }, []);
  if (!state) return null;
  if (!state.signedIn)
    return (
      <>
        <Header state={state} />
        <SignIn state={state} onDone={refresh} onServerChanged={refresh} />
      </>
    );
  if (!state.unlocked)
    return (
      <>
        <Header state={state} onSignOut={() => void rpc("signout").then(refresh)} />
        <Unlock state={state} onDone={refresh} />
      </>
    );
  return (
    <>
      <Header state={state} onLock={() => void rpc("lock").then(refresh)} onSignOut={() => void rpc("signout").then(refresh)} />
      <Vault onLocked={refresh} />
      <AutoLockSetting state={state} onChanged={refresh} />
    </>
  );
}

createRoot(document.getElementById("app")!).render(<App />);
