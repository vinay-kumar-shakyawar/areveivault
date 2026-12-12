import { useCallback, useEffect, useState } from "react";
import { X } from "lucide-react";
import { Avatar, Badge, Button, Field, Input, IconButton, Modal, Select, Status } from "@arevei/ui";
import { rotateVault } from "../lib/admin";
import { api, engine, errorMessage, refresh, shareProject, unshareProject, useApp } from "../lib/app";
import { ShareNoteField } from "./ItemDetail";
import { toast } from "../lib/toast";

interface TeamMember {
  user_id: string;
  email: string;
  status: string;
  cert: unknown;
}

const ROLE_LABEL: Record<string, string> = { manager: "Manager", member: "Can edit", read_only: "Can view", editor: "Can edit", viewer: "Can view" };

/**
 * One place for "who can open this project". Type an email: a colleague from the team becomes
 * a member of the project, anyone else gets its items shared with them. Either way the list
 * below shows everyone who has access and lets it be taken away.
 */
export function ProjectShareDialog({ vaultId, name, open, onClose }: { vaultId: string; name: string; open: boolean; onClose: () => void }) {
  const { sync, session } = useApp();
  const team = ((sync?.members ?? []) as TeamMember[]).filter((m) => m.status === "active" && m.cert);
  const outside = (sync?.vaultShares ?? []).filter((s) => s.vault_id === vaultId);
  const [inside, setInside] = useState<{ user_id: string; role: string; copy_only: boolean }[]>([]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"viewer" | "editor">("viewer");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    if (open)
      void api
        .vaultMembers(vaultId)
        .then(setInside)
        .catch(() => setInside([]));
  }, [vaultId, open]);
  useEffect(load, [load]);

  const emailOf = (id: string) => (sync?.members ?? []).find((m: TeamMember) => m.user_id === id)?.email ?? "A team member";
  const suggestions = team.filter((m) => m.user_id !== session?.user_id && !inside.some((i) => i.user_id === m.user_id)).map((m) => m.email);

  const run = async (fn: () => Promise<string>) => {
    setBusy(true);
    setError(null);
    try {
      toast.success(await fn());
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const share = () =>
    run(async () => {
      const list = [...new Set(email.toLowerCase().split(/[\s,;]+/).filter(Boolean))];
      const bad = list.find((a) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(a));
      if (!list.length || bad) throw new Error(bad ? `“${bad}” is not an email address.` : "Enter an email address.");
      let joined = 0;
      for (const to of list) {
        const colleague = team.find((m) => m.email === to);
        if (colleague) {
          // Someone from the team: a real member of the project, who can also add items to it.
          const has = inside.some((i) => i.user_id === colleague.user_id);
          const grant = has ? null : await engine.call<any>("grant_vault", { vault_id: vaultId, user_id: colleague.user_id });
          await api.putVaultMember(vaultId, colleague.user_id, { role: role === "editor" ? "member" : "read_only", copy_only: false, grant });
          joined++;
        } else {
          // Anyone else, another company included: they get the items and stay outside the team.
          await shareProject(vaultId, to, role, note);
        }
      }
      if (joined) {
        load();
        await refresh();
      }
      setEmail("");
      setNote("");
      const outsiders = list.length - joined;
      return outsiders ? `Shared with ${list.length === 1 ? list[0] : `${list.length} people`}. People outside your team were sent an email.` : `${list.length === 1 ? list[0] : `${list.length} people`} can now open this project from their sidebar.`;
    });

  const removeMember = (userId: string) =>
    run(async () => {
      await api.removeVaultMember(vaultId, userId);
      await refresh(true);
      await rotateVault(vaultId);
      await refresh(true);
      load();
      return "Access removed. Change any password they could see at its source too.";
    });

  return (
    <Modal open={open} onClose={onClose} title={`Share project “${name}”`} wide testId="project-share-dialog">
      <div className="space-y-5">
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void share();
          }}
        >
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1">
              <Field label="Email addresses" htmlFor="pshare-email" hint="One or several, separated by commas.">
                <Input id="pshare-email" type="text" inputMode="email" required autoComplete="off" list="pshare-suggest" placeholder="Start typing a name or email" value={email} onChange={(e) => setEmail(e.target.value)} data-testid="project-share-email" />
              </Field>
              <datalist id="pshare-suggest">
                {suggestions.map((s) => (
                  <option key={s} value={s} />
                ))}
              </datalist>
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
          <ShareNoteField id="project-share-note" value={note} onChange={setNote} title={name} />
          <ul className="list-disc space-y-1 pl-5 text-[12px] text-muted">
            <li>Everything in this project is shared, and whatever is added to it later. Nothing else of yours is.</li>
            <li>
              <strong className="text-fg">Someone from your team</strong> sees the project in their own sidebar.
            </li>
            <li>
              <strong className="text-fg">Someone from another company</strong> stays in their own company: they do not join your team and see nothing else of it. The passwords appear in their vault under “Shared with me”, grouped under your name.
            </li>
          </ul>
          {error ? <Status tone="danger">{error}</Status> : null}
        </form>

        <div>
          <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-muted">Who has access</div>
          {inside.length + outside.length === 0 ? <div className="text-[13px] text-muted">Only you and the team's administrators.</div> : null}
          <div className="divide-y divide-line">
            {inside.map((m) => (
              <div key={m.user_id} className="flex items-center gap-3 py-2.5" data-testid="project-share-row">
                <Avatar name={emailOf(m.user_id)} size={28} />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px]">
                    {emailOf(m.user_id)}
                    {m.user_id === session?.user_id ? " (you)" : ""}
                  </div>
                  <div className="text-[12px] text-muted">Team member</div>
                </div>
                <Badge>{ROLE_LABEL[m.role] ?? m.role}</Badge>
                {m.user_id !== session?.user_id ? (
                  <IconButton label={`Remove ${emailOf(m.user_id)}`} disabled={busy} onClick={() => void removeMember(m.user_id)}>
                    <X aria-hidden />
                  </IconButton>
                ) : null}
              </div>
            ))}
            {outside.map((sh) => (
              <div key={sh.id} className="flex items-center gap-3 py-2.5" data-testid="project-share-row">
                <Avatar name={sh.recipient_email} size={28} />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[13px]">{sh.recipient_email}</div>
                  <div className="truncate text-[12px] text-muted">
                    Outside the team · {sh.has_account ? "has access" : "email sent, waiting for them to create an account"}
                  </div>
                </div>
                <Badge>{ROLE_LABEL[sh.role]}</Badge>
                <IconButton
                  label={`Stop sharing with ${sh.recipient_email}`}
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      await unshareProject(vaultId, sh.id);
                      return "Access removed";
                    })
                  }
                >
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
