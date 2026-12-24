import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Download, LifeBuoy, ShieldCheck } from "lucide-react";
import { SecretKeyNeededError, type MfaResetState, type Session, type SignupPending, type TotpEnrolment } from "@arevei/client";
import { Button, Field, Input } from "@arevei/ui";
import { AuthLayout, ErrorNote } from "../components/AuthLayout";
import { BackupCodes, formatWhen } from "../components/BackupCodes";
import { useStrength, StrengthView } from "../components/PasswordStrength";
import { api, deviceName, enterVault, errorMessage, hasShareLink, loginMfa, loginStart, signupConfirm, signupStart } from "../lib/app";
import { reportSignupConversion } from "../lib/conversion";
import { buildEmergencyKit, downloadBytes } from "../lib/emergencyKit";
import { QrCode } from "../lib/qr";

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

/** The public support page (landing/support.html): for anyone who is locked out or stuck. */
export const SUPPORT_URL = "/support";

function HelpLink({ topic }: { topic?: string }) {
  return (
    <p className="text-center text-[12px] text-muted">
      Still stuck?{" "}
      <a className="underline underline-offset-2 hover:text-fg" href={topic ? `${SUPPORT_URL}?topic=${topic}` : SUPPORT_URL} target="_blank" rel="noopener" data-testid="login-get-help">
        Contact support
      </a>
    </p>
  );
}

function Login({ onSignup }: { onSignup: () => void }) {
  // An email or the support page can link straight to the recovery request with #forgot.
  const [view, setView] = useState<LoginView>(() => (location.hash === "#forgot" ? "forgot" : "creds"));
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  // Only an account created while a Secret Key was part of signing in is asked for it, once.
  const [needsKey, setNeedsKey] = useState(false);
  const [secretKey, setSecretKey] = useState("");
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

  /** Runs one step; errors land in the form's error note. */
  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      if (e instanceof SecretKeyNeededError) setNeedsKey(true);
      else setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const submit = (ev: FormEvent) => {
    ev.preventDefault();
    void run(async () => {
      if (view === "creds") {
        const r = await loginStart(email, password, needsKey ? secretKey : undefined);
        setMfa({ token: r.mfaToken, reset: r.mfaReset });
        setCode("");
        // The waiting period is over: go straight to setting up the new authenticator.
        setView(r.mfaReset?.status === "ready" ? "lost" : "code");
      } else if (view === "code") {
        await loginMfa(mfa!.token, code);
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
  const shareLink = useMemo(hasShareLink, []);
  const invite = useMemo(() => new URLSearchParams(location.search).has("invite"), []);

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
          {shareLink ? (
            <p className="text-[13px] text-muted" data-testid="login-share-note">
              Someone shared an item with you. Sign in with the email address the message was sent to, or create an account with it, and the item appears under “Shared with me”.
            </p>
          ) : null}
          {invite ? (
            <p className="text-[13px] text-muted" data-testid="login-invite-note">
              You were invited to a team. Sign in and you will be asked whether to join it with this account.
            </p>
          ) : null}
          <Field label="Email" htmlFor="email">
            <Input id="email" type="email" autoComplete="username" required value={email} onChange={(e) => (setEmail(e.target.value), setNeedsKey(false))} data-testid="login-email" />
          </Field>
          <Field label="Master password" htmlFor="password">
            <Input id="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} data-testid="login-password" />
          </Field>
          {needsKey ? (
            <Field label="Secret Key" htmlFor="sk" hint="This account was created with a Secret Key (AV1-…, in your Emergency Kit). Enter it one last time: after this sign-in your master password and two-step code are enough.">
              <Input id="sk" mono autoFocus autoComplete="off" spellCheck={false} required value={secretKey} onChange={(e) => setSecretKey(e.target.value)} placeholder="AV1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXX" data-testid="login-secret-key" />
            </Field>
          ) : null}
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="login-submit">
            {busy ? "Deriving keys…" : "Sign in"}
          </Button>
          <div className="text-center">
            <button type="button" className={linkClass} onClick={() => (setForgotSent(false), setView("forgot"))} data-testid="login-forgot">
              Forgot master password?
            </button>
          </div>
          <HelpLink />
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
          <HelpLink topic="lost-2fa" />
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
          <Button variant="primary" block loading={busy} onClick={() => void run(() => enterVault(opened))} data-testid="enroll-continue">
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
          <HelpLink topic="forgot-password" />
        </form>
      )}
    </AuthLayout>
  );
}

// ---------------------------------------------------------------- signup
type Step = "form" | "kit" | "totp";

function Signup({ onLogin }: { onLogin: () => void }) {
  const invite = new URLSearchParams(location.search).get("invite");
  const [step, setStep] = useState<Step>("form");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [phone, setPhone] = useState("");
  const [pending, setPending] = useState<SignupPending | null>(null);
  const [kitDownloaded, setKitDownloaded] = useState(false);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const strength = useStrength(password, [email, email.split("@")[0], "arevei", "vault"]);

  useEffect(() => setError(null), [step]);

  const submitForm = async (ev: FormEvent) => {
    ev.preventDefault();
    setError(null);
    if (!strength || strength.score < 3) return setError("Choose a stronger master password (strength 3 of 4 or better).");
    if (password !== confirm) return setError("Passwords don't match.");
    const digits = phone.replace(/\D/g, "");
    if (!phone.trim().startsWith("+") || digits.length < 7 || digits.length > 15) return setError("Enter your phone number with its country code, like +91 98765 43210.");
    setBusy(true);
    try {
      const p = await signupStart({ email, password, inviteToken: invite, createOrg: !invite, phone });
      setPending(p);
      setPassword("");
      setConfirm("");
      setStep("kit");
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
      signInUrl: location.origin,
      createdAt: new Date(),
      backupCodes: pending.backupCodes,
    });
    downloadBytes(bytes, "Arevei-Vault-Emergency-Kit.pdf", "application/pdf");
    setKitDownloaded(true);
  };

  const submitTotp = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signupConfirm(pending!, email, code);
      reportSignupConversion();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const stepNo = { form: 1, kit: 2, totp: 3 }[step];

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
      <div className="mb-5 text-[11px] font-semibold uppercase tracking-wider text-muted">Step {stepNo} of 3</div>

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
          <Field label="Phone number" htmlFor="su-phone" hint="With country code. If you are ever locked out, our support team calls this number to confirm it's you.">
            <Input id="su-phone" type="tel" autoComplete="tel" required placeholder="+91 98765 43210" value={phone} onChange={(e) => setPhone(e.target.value)} data-testid="signup-phone" />
          </Field>
          <Field label="Master password" htmlFor="su-pw" hint="Long and memorable beats short and complex. A passphrase of 4+ random words works well.">
            <Input id="su-pw" type="password" autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} data-testid="signup-password" />
          </Field>
          <StrengthView strength={strength} />
          <Field label="Confirm master password" htmlFor="su-pw2">
            <Input id="su-pw2" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} data-testid="signup-password-confirm" />
          </Field>
          {invite ? (
            <p className="text-[12px] text-muted" data-testid="signup-invite-existing">
              Already have an Arevei Vault account with this email? Choose “Sign in” below instead: you will be asked whether to join the team with it.
            </p>
          ) : null}
          <p className="text-[12px] text-muted">
            Arevei can't reset your master password. Once you are in, create a recovery code in Settings so a forgotten password can be replaced. Without one, your Personal Vault can't be recovered.
          </p>
          <p className="text-[12px] text-muted">
            By creating an account you agree to the{" "}
            <a className="underline underline-offset-2 hover:text-fg" href="/terms" target="_blank" rel="noopener">
              Terms of Service
            </a>{" "}
            and{" "}
            <a className="underline underline-offset-2 hover:text-fg" href="/privacy" target="_blank" rel="noopener">
              Privacy Policy
            </a>
            .
          </p>
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="signup-submit">
            {busy ? "Generating keys…" : "Continue"}
          </Button>
        </form>
      )}

      {step === "kit" && pending && (
        <div className="space-y-5">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold">
              <LifeBuoy className="h-5 w-5 text-silver-strong" strokeWidth={1.5} aria-hidden /> Save your Emergency Kit
            </h1>
            <p className="mt-1 text-[13px] text-muted">
              You sign in with your email, your master password and a code from your authenticator app. These ten backup codes are for the day the app is not at hand: each works once in place of the 6-digit code. They are shown only now, and the kit lists them.
            </p>
          </div>
          <ul className="grid grid-cols-2 gap-x-6 gap-y-1.5 rounded border border-line bg-bg px-4 py-3 font-mono text-[14px]" data-testid="backup-codes">
            {pending.backupCodes.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
          <Button variant="primary" block onClick={() => void downloadKit()} data-testid="download-kit">
            <Download aria-hidden /> Download Emergency Kit (PDF)
          </Button>
          <Button block disabled={!kitDownloaded} onClick={() => setStep("totp")} data-testid="kit-continue">
            I saved my Emergency Kit
          </Button>
        </div>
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
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="signup-totp-submit">
            Verify and open vault
          </Button>
        </form>
      )}
    </AuthLayout>
  );
}
