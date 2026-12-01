import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Download, KeyRound, ShieldCheck } from "lucide-react";
import type { MfaResetState, Session, SignupPending, TotpEnrolment } from "@arevei/client";
import { Button, Field, Input, Toggle } from "@arevei/ui";
import { AuthLayout, ErrorNote } from "../components/AuthLayout";
import { BackupCodes, formatWhen } from "../components/BackupCodes";
import { useStrength, StrengthView } from "../components/PasswordStrength";
import { api, deviceName, enterVault, errorMessage, loginMfa, loginStart, signupConfirm, signupStart } from "../lib/app";
import { reportSignupConversion } from "../lib/conversion";
import { buildEmergencyKit, downloadBytes } from "../lib/emergencyKit";
import { QrCode } from "../lib/qr";
import { secretKeyStore } from "../lib/secretKeyStore";
import { settings } from "../lib/settings";

function initialMode(): "login" | "signup" {
  const p = new URLSearchParams(location.search);
  return p.has("invite") || location.pathname.startsWith("/signup") ? "signup" : "login";
}

export function AuthScreen() {
  const [mode, setMode] = useState<"login" | "signup">(initialMode);
  return mode === "login" ? <Login onSignup={() => setMode("signup")} /> : <Signup onLogin={() => setMode("login")} />;
}

// ---------------------------------------------------------------- login
/**
 * creds → code. From the code step a user without their authenticator can go to `lost` (backup
 * code, or a reset by email that takes 7 days), and once a reset is ready to `enroll` → `codes`.
 * `forgot` is the "Forgot master password?" request for a recovery link.
 */
type LoginView = "creds" | "code" | "lost" | "enroll" | "codes" | "forgot";

const linkClass = "text-[13px] text-muted underline underline-offset-2 hover:text-fg";

function Login({ onSignup }: { onSignup: () => void }) {
  const [view, setView] = useState<LoginView>("creds");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [remembered, setRemembered] = useState(false);
  const [mfa, setMfa] = useState<{ token: string; reset?: MfaResetState } | null>(null);
  const [code, setCode] = useState("");
  const [enrol, setEnrol] = useState<TotpEnrolment | null>(null);
  const [opened, setOpened] = useState<(Session & { session_token: string; backup_codes: string[] }) | null>(null);
  const [forgotSent, setForgotSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const lockMsg = useMemo(() => {
    const m = sessionStorage.getItem("arevei-lock-message");
    sessionStorage.removeItem("arevei-lock-message");
    return m;
  }, []);

  useEffect(() => setError(null), [view]);

  const lookupKey = async (e: string) => {
    const sk = await secretKeyStore.load(e.trim().toLowerCase());
    setRemembered(!!sk);
    if (sk) setSecretKey(sk);
  };

  /** Runs one step; errors land in the form's error note. */
  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const submit = (ev: FormEvent) => {
    ev.preventDefault();
    void run(async () => {
      if (view === "creds") {
        const r = await loginStart(email, password, secretKey);
        setMfa({ token: r.mfaToken, reset: r.mfaReset });
        setCode("");
        // The waiting period is over: go straight to setting up the new authenticator.
        setView(r.mfaReset?.status === "ready" ? "lost" : "code");
      } else if (view === "code") {
        await loginMfa(mfa!.token, code, email, secretKey);
      } else if (view === "enroll") {
        setOpened(await api.mfaResetFinish({ enroll_token: enrol!.enroll_token, code: code.replace(/\s/g, ""), device_name: deviceName() }));
        setView("codes");
      } else if (view === "forgot") {
        await api.recoveryRequest(email.trim().toLowerCase());
        setForgotSent(true);
      }
    });
  };

  const requestReset = () => run(async () => setMfa({ token: mfa!.token, reset: await api.mfaResetRequest(mfa!.token) }));
  const startEnrol = () =>
    run(async () => {
      setEnrol(await api.mfaResetStart(mfa!.token));
      setCode("");
      setView("enroll");
    });
  const restart = () => {
    setMfa(null);
    setEnrol(null);
    setPassword("");
    setView("creds");
  };

  const reset = mfa?.reset;

  return (
    <AuthLayout
      footer={
        view === "creds" ? (
          <>
            New to Arevei Vault?{" "}
            <button className="text-fg underline underline-offset-2" onClick={onSignup}>
              Create an account
            </button>
          </>
        ) : null
      }
    >
      {view === "creds" && (
        <form onSubmit={submit} className="space-y-4" data-testid="login-form">
          <div>
            <h1 className="text-lg font-semibold">Sign in</h1>
            <p className="mt-1 text-[13px] text-muted">Your master password never leaves this device.</p>
          </div>
          {lockMsg ? <p className="text-[13px] text-muted">{lockMsg}</p> : null}
          <Field label="Email" htmlFor="email">
            <Input id="email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} onBlur={() => void lookupKey(email)} data-testid="login-email" />
          </Field>
          <Field label="Master password" htmlFor="password">
            <Input id="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} data-testid="login-password" />
          </Field>
          <Field label="Secret Key" htmlFor="sk" hint={remembered ? "Remembered on this device." : "From your Emergency Kit (AV1-…)."}>
            <Input id="sk" mono autoComplete="off" spellCheck={false} required value={secretKey} onChange={(e) => setSecretKey(e.target.value)} placeholder="AV1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXX" data-testid="login-secret-key" />
          </Field>
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="login-submit">
            {busy ? "Deriving keys…" : "Sign in"}
          </Button>
          <div className="text-center">
            <button type="button" className={linkClass} onClick={() => (setForgotSent(false), setView("forgot"))} data-testid="login-forgot">
              Forgot master password?
            </button>
          </div>
        </form>
      )}

      {view === "code" && (
        <form onSubmit={submit} className="space-y-4" data-testid="login-form">
          <div>
            <h1 className="text-lg font-semibold">Two-step verification</h1>
            <p className="mt-1 text-[13px] text-muted">Enter the 6-digit code from your authenticator app, or one of your backup codes.</p>
          </div>
          {reset?.status === "pending" && reset.effective_at ? (
            <p className="text-[13px] text-muted" data-testid="login-reset-pending">
              A reset of two-step verification is scheduled for {formatWhen(reset.effective_at)}. Signing in with your authenticator app cancels it.
            </p>
          ) : null}
          <Field label="Authentication code" htmlFor="code">
            <Input id="code" autoComplete="one-time-code" autoFocus required value={code} onChange={(e) => setCode(e.target.value)} mono data-testid="login-totp" />
          </Field>
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="login-submit">
            Verify
          </Button>
          <div className="text-center">
            <button type="button" className={linkClass} onClick={() => setView("lost")} data-testid="login-lost-authenticator">
              Lost your authenticator app?
            </button>
          </div>
        </form>
      )}

      {view === "lost" && (
        <div className="space-y-4" data-testid="login-lost">
          <h1 className="text-lg font-semibold">Lost your authenticator app?</h1>
          {reset?.status === "ready" ? (
            <>
              <p className="text-[13px] text-muted">The waiting period is over. Set up a new authenticator app now to finish the reset and open your vault.</p>
              <ErrorNote error={error} />
              <Button variant="primary" block loading={busy} onClick={() => void startEnrol()} data-testid="login-reset-enroll">
                Set up a new authenticator
              </Button>
            </>
          ) : reset?.status === "pending" ? (
            <p className="text-[13px] text-muted" data-testid="login-reset-status">
              The reset is confirmed and takes effect on {reset.effective_at ? formatWhen(reset.effective_at) : "the date in our email"}. Sign in again after that to set up a new authenticator app. The email we sent has a link to cancel it.
            </p>
          ) : reset?.status === "email_sent" ? (
            <p className="text-[13px] text-muted" data-testid="login-reset-status">
              We emailed a confirmation link to {email.trim().toLowerCase()}. Open it within 24 hours. The reset takes effect 7 days after you confirm.
            </p>
          ) : (
            <>
              <p className="text-[13px] text-muted">
                <strong className="text-fg">Use a backup code.</strong> Your Emergency Kit lists ten of them. Go back and type one in place of the 6-digit code.
              </p>
              <p className="text-[13px] text-muted">
                <strong className="text-fg">No backup code either?</strong> We can reset two-step verification. For your safety it takes 7 days: we email a confirmation link, and after the wait you sign in and set up a new authenticator app. You can cancel at any time.
              </p>
              <ErrorNote error={error} />
              <Button block loading={busy} onClick={() => void requestReset()} data-testid="login-reset-request">
                Email me a reset link
              </Button>
            </>
          )}
          <div className="flex justify-between">
            <button type="button" className={linkClass} onClick={() => setView("code")}>
              Enter a code instead
            </button>
            <button type="button" className={linkClass} onClick={restart}>
              Start over
            </button>
          </div>
        </div>
      )}

      {view === "enroll" && enrol && (
        <form onSubmit={submit} className="space-y-4" data-testid="login-enroll">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold">
              <ShieldCheck className="h-5 w-5 text-silver-strong" strokeWidth={1.5} aria-hidden /> Set up a new authenticator
            </h1>
            <p className="mt-1 text-[13px] text-muted">Scan with Google Authenticator, Authy, or another TOTP app. Your old authenticator and backup codes stop working once you verify.</p>
          </div>
          <div className="flex justify-center rounded border border-line bg-white p-3">
            <QrCode text={enrol.otpauth_uri} label="Two-step verification QR code" />
          </div>
          <div className="text-center">
            <div className="text-[12px] text-muted">Or enter this key manually</div>
            <div className="mt-1 break-all font-mono text-[13px]" data-testid="enroll-secret">
              {enrol.totp_secret}
            </div>
          </div>
          <Field label="6-digit code" htmlFor="enroll-code">
            <Input id="enroll-code" inputMode="numeric" autoComplete="one-time-code" mono required value={code} onChange={(e) => setCode(e.target.value)} data-testid="enroll-totp" />
          </Field>
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="enroll-submit">
            Verify
          </Button>
        </form>
      )}

      {view === "codes" && opened && (
        <div className="space-y-4">
          <div>
            <h1 className="text-lg font-semibold">Your new backup codes</h1>
            <p className="mt-1 text-[13px] text-muted">Two-step verification is set up again. Save these before you open your vault.</p>
          </div>
          <BackupCodes codes={opened.backup_codes} email={opened.email} />
          <ErrorNote error={error} />
          <Button variant="primary" block loading={busy} onClick={() => void run(() => enterVault(opened, email, secretKey))} data-testid="enroll-continue">
            Open my vault
          </Button>
        </div>
      )}

      {view === "forgot" && (
        <form onSubmit={submit} className="space-y-4" data-testid="forgot-form">
          <div>
            <h1 className="text-lg font-semibold">Forgot master password?</h1>
            <p className="mt-1 text-[13px] text-muted">
              We never have your master password, so we cannot reset it. If you created a recovery code in Settings, you can replace the password with it.
            </p>
          </div>
          {forgotSent ? (
            <p className="text-[13px] text-muted" data-testid="forgot-sent">
              If {email.trim().toLowerCase()} has a recovery code, a link is on its way. It works for one hour. Have your recovery code and your authenticator app ready.
            </p>
          ) : (
            <>
              <Field label="Email" htmlFor="forgot-email">
                <Input id="forgot-email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} data-testid="forgot-email" />
              </Field>
              <ErrorNote error={error} />
              <Button type="submit" variant="primary" block loading={busy} data-testid="forgot-submit">
                Email me a recovery link
              </Button>
              <p className="text-[12px] text-muted">
                No recovery code? If your vault is still open on another device, export it there. Otherwise your Personal Vault can't be recovered; an administrator can give a new account access to shared projects again.
              </p>
            </>
          )}
          <div className="text-center">
            <button type="button" className={linkClass} onClick={() => setView("creds")}>
              Back to sign in
            </button>
          </div>
        </form>
      )}
    </AuthLayout>
  );
}

// ---------------------------------------------------------------- signup
type Step = "form" | "secret" | "confirm" | "totp";

function Signup({ onLogin }: { onLogin: () => void }) {
  const invite = new URLSearchParams(location.search).get("invite");
  const [step, setStep] = useState<Step>("form");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState<SignupPending | null>(null);
  const [kitDownloaded, setKitDownloaded] = useState(false);
  const [last4, setLast4] = useState("");
  const [code, setCode] = useState("");
  const [remember, setRemember] = useState(settings.get().rememberSecretKey);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const strength = useStrength(password, [email, email.split("@")[0], "arevei", "vault"]);

  useEffect(() => setError(null), [step]);

  const submitForm = async (ev: FormEvent) => {
    ev.preventDefault();
    setError(null);
    if (!strength || strength.score < 3) return setError("Choose a stronger master password (strength 3 of 4 or better).");
    if (password !== confirm) return setError("Passwords don't match.");
    setBusy(true);
    try {
      const p = await signupStart({ email, password, inviteToken: invite, createOrg: !invite });
      setPending(p);
      setPassword("");
      setConfirm("");
      setStep("secret");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const downloadKit = async () => {
    if (!pending) return;
    const bytes = await buildEmergencyKit({
      email: email.trim().toLowerCase(),
      secretKey: pending.secretKey,
      signInUrl: location.origin,
      createdAt: new Date(),
      backupCodes: pending.backupCodes,
    });
    downloadBytes(bytes, "Arevei-Vault-Emergency-Kit.pdf", "application/pdf");
    setKitDownloaded(true);
  };

  const submitConfirm = (ev: FormEvent) => {
    ev.preventDefault();
    const expected = pending!.secretKey.replace(/-/g, "").slice(-4).toUpperCase();
    if (last4.trim().toUpperCase() !== expected) return setError("That doesn't match the last 4 characters of your Secret Key.");
    setStep("totp");
  };

  const submitTotp = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    setError(null);
    try {
      settings.update({ rememberSecretKey: remember });
      await signupConfirm(pending!, email, code);
      reportSignupConversion();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const stepNo = { form: 1, secret: 2, confirm: 3, totp: 4 }[step];

  return (
    <AuthLayout
      footer={
        step === "form" ? (
          <>
            Already have an account?{" "}
            <button className="text-fg underline underline-offset-2" onClick={onLogin}>
              Sign in
            </button>
          </>
        ) : null
      }
    >
      <div className="mb-5 text-[11px] font-semibold uppercase tracking-wider text-muted">Step {stepNo} of 4</div>

      {step === "form" && (
        <form onSubmit={submitForm} className="space-y-4" data-testid="signup-form">
          <div>
            <h1 className="text-lg font-semibold">{invite ? "Join your organization" : "Create your organization"}</h1>
            <p className="mt-1 text-[13px] text-muted">
              {invite ? "You were invited to Arevei Vault. An admin will approve your account after signup." : "You'll be the owner. Invite your team once you're in."}
            </p>
          </div>
          <Field label="Email" htmlFor="su-email">
            <Input id="su-email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} data-testid="signup-email" />
          </Field>
          <Field label="Master password" htmlFor="su-pw" hint="Long and memorable beats short and complex. A passphrase of 4+ random words works well.">
            <Input id="su-pw" type="password" autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} data-testid="signup-password" />
          </Field>
          <StrengthView strength={strength} />
          <Field label="Confirm master password" htmlFor="su-pw2">
            <Input id="su-pw2" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} data-testid="signup-password-confirm" />
          </Field>
          <p className="text-[12px] text-muted">
            Arevei can't reset your master password. Once you are in, create a recovery code in Settings so a forgotten password can be replaced. Without one, your Personal Vault can't be recovered.
          </p>
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="signup-submit">
            {busy ? "Generating keys…" : "Continue"}
          </Button>
        </form>
      )}

      {step === "secret" && pending && (
        <div className="space-y-5">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold">
              <KeyRound className="h-5 w-5 text-silver-strong" strokeWidth={1.5} aria-hidden /> Your Secret Key
            </h1>
            <p className="mt-1 text-[13px] text-muted">
              Together with your master password, this key encrypts your vault. It's shown only now. Save your Emergency Kit somewhere safe and offline. The kit also lists backup codes for the day you lose your authenticator app.
            </p>
          </div>
          <div className="rounded border border-line bg-bg px-4 py-4 text-center font-mono text-[15px] tracking-wide" data-testid="secret-key">
            {pending.secretKey}
          </div>
          <Button variant="primary" block onClick={() => void downloadKit()} data-testid="download-kit">
            <Download aria-hidden /> Download Emergency Kit (PDF)
          </Button>
          <Button block disabled={!kitDownloaded} onClick={() => setStep("confirm")} data-testid="kit-continue">
            I saved my Emergency Kit
          </Button>
        </div>
      )}

      {step === "confirm" && pending && (
        <form onSubmit={submitConfirm} className="space-y-4">
          <div>
            <h1 className="text-lg font-semibold">Confirm you saved it</h1>
            <p className="mt-1 text-[13px] text-muted">Type the last 4 characters of your Secret Key from the Emergency Kit (ignore the dashes).</p>
          </div>
          <Field label="Last 4 characters" htmlFor="last4">
            <Input id="last4" mono maxLength={4} autoComplete="off" required value={last4} onChange={(e) => setLast4(e.target.value)} data-testid="secret-key-last4" />
          </Field>
          <ErrorNote error={error} />
          <div className="flex gap-2">
            <Button onClick={() => setStep("secret")}>Back</Button>
            <Button type="submit" variant="primary" className="flex-1" data-testid="confirm-last4">
              Continue
            </Button>
          </div>
        </form>
      )}

      {step === "totp" && pending && (
        <form onSubmit={submitTotp} className="space-y-4">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold">
              <ShieldCheck className="h-5 w-5 text-silver-strong" strokeWidth={1.5} aria-hidden /> Set up two-step verification
            </h1>
            <p className="mt-1 text-[13px] text-muted">Required for every account. Scan with Google Authenticator, Authy, or another TOTP app.</p>
          </div>
          <div className="flex justify-center rounded border border-line bg-white p-3">
            <QrCode text={pending.otpauthUri} label="Two-step verification QR code" />
          </div>
          <div className="text-center">
            <div className="text-[12px] text-muted">Or enter this key manually</div>
            <div className="mt-1 break-all font-mono text-[13px]" data-testid="totp-secret">
              {pending.totpSecret}
            </div>
          </div>
          <Field label="6-digit code" htmlFor="totp">
            <Input id="totp" inputMode="numeric" autoComplete="one-time-code" mono required value={code} onChange={(e) => setCode(e.target.value)} data-testid="signup-totp" />
          </Field>
          <div className="flex items-center justify-between gap-3">
            <label className="text-[13px]" htmlFor="remember">
              Remember Secret Key on this device
            </label>
            <Toggle checked={remember} onChange={setRemember} label="Remember Secret Key on this device" />
          </div>
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="signup-totp-submit">
            Verify and open vault
          </Button>
        </form>
      )}
    </AuthLayout>
  );
}
