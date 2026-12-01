/**
 * Screens opened from an emailed link (architecture §9). The token travels in the URL fragment,
 * which the browser never sends to a server. Nothing happens on load: every link needs a click,
 * so a mail scanner that opens it changes nothing.
 */
import { useEffect, useState, type FormEvent } from "react";
import { Download, KeyRound, LifeBuoy, ShieldCheck } from "lucide-react";
import type { RecoveryPending } from "@arevei/client";
import { Button, Field, Input } from "@arevei/ui";
import { AuthLayout, ErrorNote } from "../components/AuthLayout";
import { formatWhen } from "../components/BackupCodes";
import { StrengthView, useStrength } from "../components/PasswordStrength";
import { api, errorMessage, recoveryFinish, recoveryStart } from "../lib/app";
import { buildEmergencyKit, downloadBytes } from "../lib/emergencyKit";
import { toast } from "../lib/toast";

export interface LinkAction {
  kind: "recover" | "mfa-reset-confirm" | "mfa-reset-cancel";
  token: string;
}

export function linkAction(): LinkAction | null {
  const m = /^#(recover|mfa-reset-confirm|mfa-reset-cancel)=([A-Za-z0-9._-]{16,200})$/.exec(location.hash);
  return m ? { kind: m[1] as LinkAction["kind"], token: m[2] } : null;
}

function clearLinkAction(): void {
  history.replaceState(null, "", location.pathname + location.search);
}

export function LinkActionScreen({ action, onDone }: { action: LinkAction; onDone: () => void }) {
  const done = () => {
    clearLinkAction();
    onDone();
  };
  if (action.kind === "recover") return <Recover token={action.token} onDone={done} />;
  return <MfaResetLink action={action} onDone={done} />;
}

// ---------------------------------------------------------------- reset of two-step verification
function MfaResetLink({ action, onDone }: { action: LinkAction; onDone: () => void }) {
  const confirm = action.kind === "mfa-reset-confirm";
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ effectiveAt?: number } | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      if (confirm) {
        const r = await api.mfaResetConfirm(action.token);
        setResult({ effectiveAt: r.effective_at });
      } else {
        await api.mfaResetCancel(action.token);
        setResult({});
      }
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout>
      <div className="space-y-4" data-testid="mfa-reset-link">
        <h1 className="flex items-center gap-2 text-lg font-semibold">
          <ShieldCheck className="h-5 w-5 text-silver-strong" strokeWidth={1.5} aria-hidden />
          {confirm ? "Reset two-step verification" : "Cancel the reset"}
        </h1>
        {result ? (
          <>
            <p className="text-[13px] text-muted" data-testid="mfa-reset-result">
              {confirm
                ? `The reset is confirmed. From ${result.effectiveAt ? formatWhen(result.effectiveAt) : "7 days from now"} you can sign in with your master password and Secret Key, and you will be asked to set up a new authenticator app. We have emailed you a link to cancel it.`
                : "The reset of two-step verification is cancelled. Your authenticator app and backup codes work as before."}
            </p>
            <Button variant="primary" block onClick={onDone}>
              Continue
            </Button>
          </>
        ) : (
          <>
            <p className="text-[13px] text-muted">
              {confirm
                ? "Confirm that you no longer have your authenticator app or a backup code. The reset takes effect 7 days after you confirm. Until then you can cancel it, and signing in with your authenticator app cancels it automatically."
                : "This stops the waiting reset of two-step verification. If you did not ask for the reset, someone knows your master password and Secret Key: tell us after cancelling."}
            </p>
            <ErrorNote error={error} />
            <Button variant="primary" block loading={busy} onClick={() => void run()} data-testid="mfa-reset-link-submit">
              {confirm ? "Confirm the reset" : "Cancel the reset"}
            </Button>
            <Button block onClick={onDone}>
              Not now
            </Button>
          </>
        )}
      </div>
    </AuthLayout>
  );
}

// ---------------------------------------------------------------- forgotten master password
type Step = "form" | "secret" | "confirm";

function Recover({ token, onDone }: { token: string; onDone: () => void }) {
  const [step, setStep] = useState<Step>("form");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [pending, setPending] = useState<RecoveryPending | null>(null);
  const [kitDownloaded, setKitDownloaded] = useState(false);
  const [last4, setLast4] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const strength = useStrength(password, ["arevei", "vault"]);

  useEffect(() => setError(null), [step]);

  const submitForm = async (ev: FormEvent) => {
    ev.preventDefault();
    setError(null);
    if (!strength || strength.score < 3) return setError("Choose a stronger master password (strength 3 of 4 or better).");
    if (password !== confirm) return setError("Passwords don't match.");
    setBusy(true);
    try {
      setPending(await recoveryStart({ token, recoveryCode, code, password }));
      setPassword("");
      setConfirm("");
      setRecoveryCode("");
      setStep("secret");
    } catch (e) {
      const m = errorMessage(e);
      setError(/invalid credentials/i.test(m) ? "The recovery code or the two-step code is not correct." : m);
    } finally {
      setBusy(false);
    }
  };

  const downloadKit = async () => {
    if (!pending) return;
    const bytes = await buildEmergencyKit({ email: pending.email, secretKey: pending.secretKey, signInUrl: location.origin, createdAt: new Date() });
    downloadBytes(bytes, "Arevei-Vault-Emergency-Kit.pdf", "application/pdf");
    setKitDownloaded(true);
  };

  const finish = async (ev: FormEvent) => {
    ev.preventDefault();
    const expected = pending!.secretKey.replace(/-/g, "").slice(-4).toUpperCase();
    if (last4.trim().toUpperCase() !== expected) return setError("That doesn't match the last 4 characters of your new Secret Key.");
    setBusy(true);
    setError(null);
    try {
      await recoveryFinish(pending!);
      toast.info("Your account is recovered. Create a new recovery code in Settings.", 12_000);
      onDone();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout
      footer={
        step === "form" ? (
          <button className="text-fg underline underline-offset-2" onClick={onDone}>
            Back to sign in
          </button>
        ) : null
      }
    >
      {step === "form" && (
        <form onSubmit={submitForm} className="space-y-4" data-testid="recover-form">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold">
              <LifeBuoy className="h-5 w-5 text-silver-strong" strokeWidth={1.5} aria-hidden /> Recover your account
            </h1>
            <p className="mt-1 text-[13px] text-muted">Your recovery code replaces the forgotten master password. Your vault stays encrypted the whole time, and we never see the code's key.</p>
          </div>
          <Field label="Recovery code" htmlFor="rc-code" hint="From your printed recovery page (AVR1-…).">
            <Input id="rc-code" mono autoComplete="off" spellCheck={false} required value={recoveryCode} onChange={(e) => setRecoveryCode(e.target.value)} placeholder="AVR1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXX" data-testid="recover-code" />
          </Field>
          <Field label="Two-step code" htmlFor="rc-totp" hint="6 digits from your authenticator app, or a backup code.">
            <Input id="rc-totp" mono autoComplete="one-time-code" required value={code} onChange={(e) => setCode(e.target.value)} data-testid="recover-totp" />
          </Field>
          <Field label="New master password" htmlFor="rc-pw" hint="Long and memorable beats short and complex.">
            <Input id="rc-pw" type="password" autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} data-testid="recover-password" />
          </Field>
          <StrengthView strength={strength} />
          <Field label="Confirm new master password" htmlFor="rc-pw2">
            <Input id="rc-pw2" type="password" autoComplete="new-password" required value={confirm} onChange={(e) => setConfirm(e.target.value)} data-testid="recover-password-confirm" />
          </Field>
          <ErrorNote error={error} />
          <Button type="submit" variant="primary" block loading={busy} data-testid="recover-submit">
            {busy ? "Deriving keys…" : "Continue"}
          </Button>
        </form>
      )}

      {step === "secret" && pending && (
        <div className="space-y-5">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-semibold">
              <KeyRound className="h-5 w-5 text-silver-strong" strokeWidth={1.5} aria-hidden /> Your new Secret Key
            </h1>
            <p className="mt-1 text-[13px] text-muted">
              Recovery gives {pending.email} a new Secret Key. The old key and the old Emergency Kit stop working. Save the new kit before you continue: nothing has changed yet.
            </p>
          </div>
          <div className="rounded border border-line bg-bg px-4 py-4 text-center font-mono text-[15px] tracking-wide" data-testid="recover-secret-key">
            {pending.secretKey}
          </div>
          <Button variant="primary" block onClick={() => void downloadKit()} data-testid="recover-download-kit">
            <Download aria-hidden /> Download new Emergency Kit (PDF)
          </Button>
          <Button block disabled={!kitDownloaded} onClick={() => setStep("confirm")} data-testid="recover-kit-continue">
            I saved my new Emergency Kit
          </Button>
        </div>
      )}

      {step === "confirm" && pending && (
        <form onSubmit={finish} className="space-y-4">
          <div>
            <h1 className="text-lg font-semibold">Confirm you saved it</h1>
            <p className="mt-1 text-[13px] text-muted">Type the last 4 characters of your new Secret Key (ignore the dashes). This replaces your master password and signs out every other device.</p>
          </div>
          <Field label="Last 4 characters" htmlFor="rc-last4">
            <Input id="rc-last4" mono maxLength={4} autoComplete="off" required value={last4} onChange={(e) => setLast4(e.target.value)} data-testid="recover-last4" />
          </Field>
          <ErrorNote error={error} />
          <div className="flex gap-2">
            <Button onClick={() => setStep("secret")}>Back</Button>
            <Button type="submit" variant="primary" className="flex-1" loading={busy} data-testid="recover-finish">
              Replace master password
            </Button>
          </div>
        </form>
      )}
    </AuthLayout>
  );
}
