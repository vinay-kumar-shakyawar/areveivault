import { useEffect, useState, type FormEvent } from "react";
import { Phone, Trash2 } from "lucide-react";
import { Button, Field, Input, Modal, Status } from "@arevei/ui";
import { deleteAccount, errorMessage, refreshSecurity, savePhone, useApp } from "../lib/app";
import { toast } from "../lib/toast";

/** The primary phone number support uses to confirm who someone is when they are locked out. */
export function ContactPhoneSection() {
  const { security } = useApp();
  const [phone, setPhone] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!security) void refreshSecurity();
  }, [security]);
  useEffect(() => setPhone(security?.phone ?? ""), [security?.phone]);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const saved = await savePhone(phone);
      toast.success(saved ? "Phone number saved." : "Phone number removed.");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const unchanged = (security?.phone ?? "") === phone.trim();
  return (
    <section className="av-card">
      <h3 className="flex items-center gap-2 border-b border-line px-4 py-3 text-[14px] font-semibold">
        <Phone className="h-4 w-4 text-silver-strong" strokeWidth={1.5} aria-hidden /> Contact phone
      </h3>
      <form onSubmit={save} className="space-y-3 px-4 py-4">
        <p className="text-[12px] text-muted">
          If you are ever locked out, our support team calls this number to confirm it's you before they help. It is never shown to anyone else.
        </p>
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1">
            <Field label="Phone number" htmlFor="settings-phone">
              <Input id="settings-phone" type="tel" autoComplete="tel" placeholder="+91 98765 43210" value={phone} onChange={(e) => setPhone(e.target.value)} data-testid="settings-phone" />
            </Field>
          </div>
          <Button type="submit" loading={busy} disabled={unchanged} data-testid="settings-phone-save">
            Save
          </Button>
        </div>
        {error ? <Status tone="danger">{error}</Status> : null}
      </form>
    </section>
  );
}

/** "Danger zone": delete the account for good, after typing the email and the master password. */
export function DeleteAccountSection() {
  const { session, sync } = useApp();
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const me = session?.email ?? "";
  const team = ((sync?.members ?? []) as { user_id: string; status: string }[]).filter((m) => m.status !== "disabled" && m.user_id !== session?.user_id).length > 0;

  const close = () => {
    if (busy) return;
    setOpen(false);
    setEmail("");
    setPassword("");
    setError(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await deleteAccount(password, email);
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  return (
    <section className="av-card border-danger/40">
      <h3 className="flex items-center gap-2 border-b border-line px-4 py-3 text-[14px] font-semibold text-danger">
        <Trash2 className="h-4 w-4" strokeWidth={1.5} aria-hidden /> Delete account
      </h3>
      <div className="flex flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
        <p className="text-[12px] text-muted">
          {team
            ? "Deletes your account and your Personal Vault. Projects you worked on stay with your team. This cannot be undone."
            : "Deletes your account and everything in it: every item, project, attachment and share. This cannot be undone."}
        </p>
        <Button variant="danger" className="flex-none" onClick={() => setOpen(true)} data-testid="delete-account-open">
          Delete account…
        </Button>
      </div>

      <Modal
        open={open}
        onClose={close}
        title="Delete your account?"
        testId="delete-account-dialog"
        footer={
          <>
            <Button onClick={close} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" form="delete-account-form" variant="danger" loading={busy} disabled={email.trim().toLowerCase() !== me || !password} data-testid="delete-account-confirm">
              Delete my account for good
            </Button>
          </>
        }
      >
        <form id="delete-account-form" onSubmit={submit} className="space-y-4">
          <ul className="list-disc space-y-1.5 pl-5 text-[13px] text-muted">
            {team ? (
              <>
                <li>Your Personal Vault and everything in it are erased.</li>
                <li>Projects, and the items you added to them, stay with your team. If you are the team's only owner, make someone else an owner first.</li>
              </>
            ) : (
              <li>Every item, project, attachment and share in your account is erased.</li>
            )}
            <li>Items other people shared with you disappear from your list. Their own copies are not touched.</li>
            <li>You are signed out everywhere, including the browser extension. Nobody, including us, can bring the account back.</li>
          </ul>
          <p className="text-[13px]">Want to keep your passwords? Export them first from Tools.</p>
          <Field label={`Type your email (${me}) to confirm`} htmlFor="delete-email">
            <Input id="delete-email" type="email" autoComplete="off" required value={email} onChange={(e) => setEmail(e.target.value)} data-testid="delete-account-email" />
          </Field>
          <Field label="Master password" htmlFor="delete-password">
            <Input id="delete-password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} data-testid="delete-account-password" />
          </Field>
          {error ? <Status tone="danger">{error}</Status> : null}
        </form>
      </Modal>
    </section>
  );
}
