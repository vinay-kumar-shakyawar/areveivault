/**
 * Settings → Account recovery (architecture §9): backup codes, moving to a new authenticator,
 * and the optional recovery code. Each change asks for the master password again and proves it
 * to the server, so a stolen session alone cannot make it.
 */
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Download, LifeBuoy } from "lucide-react";
import type { TotpEnrolment } from "@arevei/client";
import { Button, Field, Input, Modal, Status } from "@arevei/ui";
import { BackupCodes, formatWhen } from "../components/BackupCodes";
import { api, errorMessage, hasRememberedSecretKey, newRecoveryCode, passwordProof, refreshSecurity, useApp } from "../lib/app";
import { buildRecoverySheet, downloadBytes } from "../lib/emergencyKit";
import { QrCode } from "../lib/qr";
import { toast } from "../lib/toast";

type Action = "codes" | "totp" | "recovery";

const TITLES: Record<Action, string> = {
  codes: "New backup codes",
  totp: "Move to a new authenticator app",
  recovery: "Recovery code",
};

function Row({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-2 border-b border-line px-4 py-4 last:border-b-0 sm:flex-row sm:items-center sm:justify-between">
      <div>
        <div className="text-[14px]">{label}</div>
        {hint ? <div className="mt-0.5 text-[12px] text-muted">{hint}</div> : null}
      </div>
      <div className="flex flex-none gap-2">{children}</div>
    </div>
  );
}

export async function cancelMfaReset(): Promise<void> {
  try {
    await api.cancelMfaReset();
    await refreshSecurity();
    toast.success("The reset of two-step verification is cancelled.");
  } catch (e) {
    toast.error(errorMessage(e));
  }
}

export function AccountRecoverySection() {
  const { security, session } = useApp();
  const [action, setAction] = useState<Action | null>(null);
  const [removing, setRemoving] = useState(false);

  useEffect(() => {
    void refreshSecurity();
  }, []);

  const removeRecoveryCode = async () => {
    try {
      await api.deleteRecoveryCode();
      await refreshSecurity();
      toast.success("Recovery code removed.");
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setRemoving(false);
    }
  };

  const codes = security?.backup_codes;
  const reset = security?.mfa_reset;
  return (
    <section className="av-card" data-testid="account-recovery">
      <h3 className="flex items-center gap-2 border-b border-line px-4 py-3 text-[14px] font-semibold">
        <LifeBuoy className="h-4 w-4 text-silver-strong" strokeWidth={1.5} aria-hidden /> Account recovery
      </h3>
      {reset ? (
        <Row
          label="A reset of two-step verification is waiting"
          hint={`Takes effect ${reset.effective_at ? formatWhen(reset.effective_at) : "soon"}. If you did not ask for it, cancel it now and tell us: someone knows your master password and Secret Key.`}
        >
          <Button variant="danger" onClick={() => void cancelMfaReset()} data-testid="mfa-reset-cancel">
            Cancel reset
          </Button>
        </Row>
      ) : null}
      <Row
        label="Backup codes"
        hint={codes ? `${codes.remaining} of ${codes.total} left. Each works once in place of the 6-digit code if you lose your authenticator app.` : "For signing in without your authenticator app."}
      >
        {codes && codes.remaining <= 3 ? <Status tone="warning">Running low</Status> : null}
        <Button onClick={() => setAction("codes")} data-testid="backup-codes-new">
          New codes…
        </Button>
      </Row>
      <Row
        label="Authenticator app"
        hint={security?.authenticator_since ? `Set up ${formatWhen(security.authenticator_since)}. Move it before you change phones.` : "Move two-step verification to another app or phone."}
      >
        <Button onClick={() => setAction("totp")} data-testid="totp-change">
          Move to a new app…
        </Button>
      </Row>
      <Row
        label="Recovery code"
        hint={
          security?.recovery_code
            ? `Created ${formatWhen(security.recovery_code.created_at)}. It replaces a forgotten master password.`
            : security && !security.email_enabled
              ? "Not available: this server cannot send the recovery email."
              : "Not set up. Without one, a forgotten master password cannot be replaced and your Personal Vault is lost."
        }
      >
        {security?.recovery_code ? (
          removing ? (
            <Button variant="danger" onClick={() => void removeRecoveryCode()} data-testid="recovery-code-remove-confirm">
              Really remove
            </Button>
          ) : (
            <Button onClick={() => setRemoving(true)} data-testid="recovery-code-remove">
              Remove
            </Button>
          )
        ) : null}
        <Button disabled={!security?.email_enabled} onClick={() => setAction("recovery")} data-testid="recovery-code-new">
          {security?.recovery_code ? "Replace…" : "Create…"}
        </Button>
      </Row>
      <ActionModal action={action} email={session?.email ?? ""} onClose={() => (setAction(null), void refreshSecurity())} />
    </section>
  );
}

function ActionModal({ action, email, onClose }: { action: Action | null; email: string; onClose: () => void }) {
  const [pw, setPw] = useState("");
  const [sk, setSk] = useState("");
  const [needsKey, setNeedsKey] = useState(false);
  const [enrol, setEnrol] = useState<TotpEnrolment | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [recoveryCode, setRecoveryCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setPw("");
    setSk("");
    setEnrol(null);
    setCode("");
    setCodes(null);
    setRecoveryCode(null);
    setError(null);
    if (action) void hasRememberedSecretKey().then((has) => setNeedsKey(!has));
  }, [action]);

  const run = async (ev: FormEvent, fn: () => Promise<void>) => {
    ev.preventDefault();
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

  const authorize = (ev: FormEvent) =>
    run(ev, async () => {
      const proof = await passwordProof(pw, needsKey ? sk : undefined);
      setPw("");
      if (action === "codes") setCodes((await api.regenerateBackupCodes(proof)).backup_codes);
      else if (action === "totp") setEnrol(await api.totpChangeStart(proof));
      else if (action === "recovery") setRecoveryCode(await newRecoveryCode(proof));
    });

  const confirmTotp = (ev: FormEvent) =>
    run(ev, async () => {
      setCodes((await api.totpChangeConfirm({ enroll_token: enrol!.enroll_token, code: code.replace(/\s/g, "") })).backup_codes);
      setEnrol(null);
    });

  const saveRecoverySheet = () =>
    void buildRecoverySheet({ email, recoveryCode: recoveryCode!, signInUrl: location.origin, createdAt: new Date() }).then((b) =>
      downloadBytes(b, "Arevei-Vault-Recovery-Code.pdf", "application/pdf"),
    );

  let body: ReactNode = null;
  if (codes) {
    body = (
      <div className="space-y-4">
        {action === "totp" ? <Status tone="success">Your new authenticator app is set up. The old one no longer works.</Status> : null}
        <BackupCodes codes={codes} email={email} />
      </div>
    );
  } else if (recoveryCode) {
    body = (
      <div className="space-y-4">
        <div className="rounded border border-line bg-bg px-4 py-4 text-center font-mono text-[15px]" data-testid="recovery-code">
          {recoveryCode}
        </div>
        <Status tone="warning">Keep it apart from your Emergency Kit</Status>
        <p className="text-[13px] text-muted">
          This code is shown only now. Anyone who has it, your email inbox and one of your two-step codes can set a new master password, so don't store it with the Emergency Kit, in your email or as a photo. Print the page and keep it somewhere else.
        </p>
        <Button variant="primary" block onClick={saveRecoverySheet} data-testid="recovery-code-download">
          <Download aria-hidden /> Download recovery page (PDF)
        </Button>
      </div>
    );
  } else if (enrol) {
    body = (
      <form className="space-y-4" onSubmit={confirmTotp}>
        <p className="text-[13px] text-muted">Scan this with the new authenticator app, then enter the code it shows. Your current app keeps working until you verify.</p>
        <div className="flex justify-center rounded border border-line bg-white p-3">
          <QrCode text={enrol.otpauth_uri} label="Two-step verification QR code" />
        </div>
        <div className="text-center">
          <div className="text-[12px] text-muted">Or enter this key manually</div>
          <div className="mt-1 break-all font-mono text-[13px]" data-testid="totp-change-secret">
            {enrol.totp_secret}
          </div>
        </div>
        <Field label="6-digit code" htmlFor="tc-code">
          <Input id="tc-code" inputMode="numeric" autoComplete="one-time-code" mono required value={code} onChange={(e) => setCode(e.target.value)} data-testid="totp-change-code" />
        </Field>
        {error ? <Status tone="danger">{error}</Status> : null}
        <Button type="submit" variant="primary" block loading={busy} data-testid="totp-change-submit">
          Verify and switch
        </Button>
      </form>
    );
  } else if (action) {
    body = (
      <form className="space-y-4" onSubmit={authorize}>
        <p className="text-[13px] text-muted">
          {action === "codes"
            ? "This makes ten new backup codes. The codes you have now stop working."
            : action === "totp"
              ? "You will scan a new QR code. The old authenticator and your current backup codes stop working once the new app is verified."
              : "A recovery code lets you set a new master password if you forget this one. It is optional, and it must be stored apart from your Emergency Kit."}
        </p>
        <Field label="Master password" htmlFor="ar-pw">
          <Input id="ar-pw" type="password" autoFocus autoComplete="current-password" required value={pw} onChange={(e) => setPw(e.target.value)} data-testid="recovery-password" />
        </Field>
        {needsKey ? (
          <Field label="Secret Key" htmlFor="ar-sk" hint="Not remembered on this device.">
            <Input id="ar-sk" mono autoComplete="off" spellCheck={false} required value={sk} onChange={(e) => setSk(e.target.value)} data-testid="recovery-secret-key" />
          </Field>
        ) : null}
        {error ? <Status tone="danger">{error}</Status> : null}
        <Button type="submit" variant="primary" block loading={busy} data-testid="recovery-authorize">
          {busy ? "Checking…" : "Continue"}
        </Button>
      </form>
    );
  }

  return (
    <Modal open={!!action} onClose={onClose} title={action ? TITLES[action] : ""} testId="account-recovery-modal">
      {body}
    </Modal>
  );
}
