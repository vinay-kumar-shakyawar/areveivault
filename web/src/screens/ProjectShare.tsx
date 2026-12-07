import { useState } from "react";
import { X } from "lucide-react";
import { Avatar, Badge, Button, Field, IconButton, Input, Modal, Select, Status } from "@arevei/ui";
import { errorMessage, shareProject, unshareProject, useApp } from "../lib/app";
import { toast } from "../lib/toast";

/** Share a whole project by email: everything in it, and whatever is added to it later. */
export function ProjectShareDialog({ vaultId, name, open, onClose }: { vaultId: string; name: string; open: boolean; onClose: () => void }) {
  const { sync } = useApp();
  const shares = (sync?.vaultShares ?? []).filter((s) => s.vault_id === vaultId);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"viewer" | "editor">("viewer");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (fn: () => Promise<void>, ok: string) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      toast.success(ok);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} title={`Share project “${name}”`} testId="project-share-dialog">
      <div className="space-y-5">
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            const to = email.trim().toLowerCase();
            void run(async () => {
              await shareProject(vaultId, to, role);
              setEmail("");
            }, `Project shared with ${to}. We sent them an email.`);
          }}
        >
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1">
              <Field label="Email address" htmlFor="pshare-email">
                <Input id="pshare-email" type="email" required autoComplete="off" placeholder="name@example.com" value={email} onChange={(e) => setEmail(e.target.value)} data-testid="project-share-email" />
              </Field>
            </div>
            <Field label="Access" htmlFor="pshare-role">
              <Select id="pshare-role" value={role} onChange={(e) => setRole(e.target.value as "viewer" | "editor")}>
                <option value="viewer">Can view</option>
                <option value="editor">Can edit</option>
              </Select>
            </Field>
            <Button type="submit" variant="primary" loading={busy} data-testid="project-share-submit">
              Share
            </Button>
          </div>
          <p className="text-[12px] text-muted">
            They get every item in this project, and each item added to it later, under “Shared with me”. They do not have to join your team. To let someone add items to the project too, make them a member of it under Admin.
          </p>
          {error ? <Status tone="danger">{error}</Status> : null}
        </form>

        <div>
          <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-muted">Shared with</div>
          {shares.length === 0 ? <div className="text-[13px] text-muted">Nobody outside the project's members yet.</div> : null}
          <div className="divide-y divide-line">
            {shares.map((sh) => (
              <div key={sh.id} className="flex items-center gap-3 py-2.5" data-testid="project-share-row">
                <Avatar name={sh.recipient_email} size={28} />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px]">{sh.recipient_email}</div>
                  <div className="truncate text-[12px] text-muted">
                    {sh.has_account ? "Has access" : "Email sent, waiting for them to create an account"}
                    {sh.shared_by ? ` · shared by ${sh.shared_by}` : ""}
                  </div>
                </div>
                <Badge>{sh.role === "editor" ? "Can edit" : "Can view"}</Badge>
                <IconButton label={`Stop sharing with ${sh.recipient_email}`} disabled={busy} onClick={() => void run(() => unshareProject(vaultId, sh.id), "Access removed")}>
                  <X aria-hidden />
                </IconButton>
              </div>
            ))}
          </div>
        </div>
      </div>
    </Modal>
  );
}
