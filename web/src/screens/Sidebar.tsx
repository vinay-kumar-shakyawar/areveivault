import { useState } from "react";
import {
  Building2,
  ChevronDown,
  ChevronRight,
  FolderKanban,
  KeySquare,
  Layers,
  Lock,
  Plus,
  ScrollText,
  Settings,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Star,
  Tag,
  Trash2,
  UploadCloud,
  User,
  UserPlus,
  Users,
  UsersRound,
  Wand2,
} from "lucide-react";
import type { ItemSummary, VaultSummary } from "@arevei/client";
import { Button, Field, Input, Logo, Modal } from "@arevei/ui";
import { createClient, createProject, errorMessage, lock, useApp } from "../lib/app";
import { toast } from "../lib/toast";
import { useEngine } from "../lib/hooks";
import { sameView, type View } from "../lib/nav";

interface VaultList {
  vaults: VaultSummary[];
  clients: { id: string; name: string }[];
  org_admin: boolean;
}

export function Sidebar({ view, onNavigate }: { view: View; onNavigate: (v: View) => void }) {
  const { session } = useApp();
  const { data } = useEngine<VaultList>("list_vaults", {});
  const { data: tags } = useEngine<string[]>("list_tags", {});
  const { data: sharedIn } = useEngine<ItemSummary[]>("list_items", { shared: "in" });
  const { data: sharedOut } = useEngine<ItemSummary[]>("list_items", { shared: "out" });
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({});
  const isAdmin = session?.role === "owner" || session?.role === "admin";
  // Creating a client folder or a project right where it will appear.
  const [creating, setCreating] = useState<{ kind: "client" } | { kind: "project"; clientId: string | null; clientName: string | null } | null>(null);
  const [newName, setNewName] = useState("");
  const [busy, setBusy] = useState(false);
  const startCreate = (c: NonNullable<typeof creating>) => (setNewName(""), setCreating(c));
  const create = async () => {
    if (!creating || !newName.trim()) return;
    setBusy(true);
    try {
      if (creating.kind === "client") {
        await createClient(newName);
        toast.success(`Client “${newName.trim()}” created. Add a project to it with the + next to its name.`);
      } else {
        const id = await createProject(newName, creating.clientId);
        toast.success(`Project “${newName.trim()}” created. Add passwords with New, and give people access with Share.`);
        onNavigate({ k: "vault", id });
      }
      setCreating(null);
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const Item = ({ to, icon: Icon, children, count, testId }: { to: View; icon: typeof User; children: React.ReactNode; count?: number; testId?: string }) => (
    <button className="nav-item" aria-current={sameView(view, to) ? "page" : undefined} onClick={() => onNavigate(to)} data-testid={testId}>
      <Icon aria-hidden />
      <span className="min-w-0 flex-1 truncate">{children}</span>
      {count ? <span className="text-[11px] tabular-nums text-muted">{count}</span> : null}
    </button>
  );

  const personal = data?.vaults.find((v) => v.kind === "personal");
  const projects = data?.vaults.filter((v) => v.kind === "project") ?? [];
  const byClient = new Map<string, VaultSummary[]>();
  const unassigned: VaultSummary[] = [];
  for (const p of projects) {
    if (p.client_id) byClient.set(p.client_id, [...(byClient.get(p.client_id) ?? []), p]);
    else unassigned.push(p);
  }
  const clients = (data?.clients ?? []).filter((c) => byClient.has(c.id) || isAdmin);

  return (
    <nav className="flex h-full flex-col" aria-label="Vault navigation">
      <div className="flex h-14 items-center px-4">
        <Logo size={24} gradient />
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto px-2 pb-4">
        <Item to={{ k: "all" }} icon={Layers} testId="nav-all">
          All items
        </Item>
        {personal ? (
          <Item to={{ k: "vault", id: personal.id }} icon={User} count={personal.item_count} testId="nav-personal">
            Personal Vault
          </Item>
        ) : null}
        <Item to={{ k: "favorites" }} icon={Star}>
          Favorites
        </Item>
        <Item to={{ k: "authenticators" }} icon={ShieldCheck}>
          Authenticators
        </Item>

        <div className="section-title">Sharing</div>
        <Item to={{ k: "shared-in" }} icon={UsersRound} count={sharedIn?.length} testId="nav-shared-in">
          Shared with me
        </Item>
        <Item to={{ k: "shared-out" }} icon={Share2} count={sharedOut?.length} testId="nav-shared-out">
          Shared by me
        </Item>

        {clients.length || unassigned.length || isAdmin ? (
          <div className="section-title flex items-center">
            <span className="flex-1">Clients &amp; projects</span>
            {isAdmin ? (
              <button className="av-icon-btn h-6 w-6" aria-label="New client" title="New client" onClick={() => startCreate({ kind: "client" })} data-testid="sidebar-new-client">
                <Plus aria-hidden />
              </button>
            ) : null}
          </div>
        ) : null}
        {isAdmin && !clients.length && !unassigned.length ? (
          <div className="px-3 pb-1 text-[12px] text-muted">A client is a folder. Projects inside it hold the passwords you share with your team. Start with +.</div>
        ) : null}
        {clients.map((c) => {
          const open = !collapsed[c.id];
          const list = byClient.get(c.id) ?? [];
          return (
            <div key={c.id}>
              <div className="flex items-center">
                <button
                  className="av-icon-btn h-7 w-7"
                  aria-label={open ? `Collapse ${c.name}` : `Expand ${c.name}`}
                  aria-expanded={open}
                  onClick={() => setCollapsed({ ...collapsed, [c.id]: open })}
                >
                  {open ? <ChevronDown aria-hidden /> : <ChevronRight aria-hidden />}
                </button>
                <div className="min-w-0 flex-1">
                  <Item to={{ k: "client", id: c.id }} icon={Building2}>
                    {c.name}
                  </Item>
                </div>
                {isAdmin ? (
                  <button
                    className="av-icon-btn h-7 w-7"
                    aria-label={`New project in ${c.name}`}
                    title={`New project in ${c.name}`}
                    onClick={() => startCreate({ kind: "project", clientId: c.id, clientName: c.name })}
                    data-testid={`sidebar-new-project-${c.name}`}
                  >
                    <Plus aria-hidden />
                  </button>
                ) : null}
              </div>
              {open && isAdmin && list.length === 0 ? <div className="pb-1 pl-9 text-[12px] text-muted">No projects yet. Use + to add one.</div> : null}
              {open
                ? list.map((p) => (
                    <div key={p.id} className="pl-7">
                      <Item to={{ k: "vault", id: p.id }} icon={FolderKanban} count={p.item_count} testId={`nav-project-${p.name}`}>
                        {p.name}
                        {!p.unlocked ? <Lock className="ml-1 inline h-3 w-3" aria-label="no key" /> : null}
                      </Item>
                    </div>
                  ))
                : null}
            </div>
          );
        })}
        {unassigned.map((p) => (
          <Item key={p.id} to={{ k: "vault", id: p.id }} icon={FolderKanban} count={p.item_count}>
            {p.name}
          </Item>
        ))}

        {tags && tags.length ? (
          <>
            <div className="section-title">Tags</div>
            {tags.map((t) => (
              <Item key={t} to={{ k: "tag", tag: t }} icon={Tag}>
                {t}
              </Item>
            ))}
          </>
        ) : null}

        <div className="section-title">Tools</div>
        <Item to={{ k: "security" }} icon={ShieldAlert} testId="nav-security">
          Security
        </Item>
        <Item to={{ k: "generator" }} icon={Wand2}>
          Password generator
        </Item>
        <Item to={{ k: "tools" }} icon={UploadCloud} testId="nav-tools">
          Import &amp; export
        </Item>
        <Item to={{ k: "trash" }} icon={Trash2} testId="nav-trash">
          Trash
        </Item>

        {isAdmin ? (
          <>
            <div className="section-title">Admin</div>
            <Item to={{ k: "admin", tab: "members" }} icon={Users} testId="nav-admin-members">
              Members
            </Item>
            <Item to={{ k: "admin", tab: "invites" }} icon={UserPlus} testId="nav-admin-invites">
              Invites
            </Item>
            <Item to={{ k: "admin", tab: "projects" }} icon={KeySquare} testId="nav-admin-projects">
              Clients &amp; projects
            </Item>
            <Item to={{ k: "admin", tab: "audit" }} icon={ScrollText}>
              Audit log
            </Item>
          </>
        ) : null}
      </div>
      <div className="border-t border-line p-2">
        <Item to={{ k: "settings" }} icon={Settings}>
          Settings
        </Item>
        <button className="nav-item" onClick={() => lock()} data-testid="lock-button">
          <Lock aria-hidden />
          Lock now
        </button>
        <nav aria-label="Help and legal" className="flex flex-wrap gap-x-3 gap-y-1 px-3 pb-1 pt-2 text-[12px] text-muted">
          <a className="hover:text-fg" href="/welcome/docs" target="_blank" rel="noopener">
            Help Center
          </a>
          <a className="hover:text-fg" href="/support" target="_blank" rel="noopener">
            Get help
          </a>
          <a className="hover:text-fg" href="/privacy" target="_blank" rel="noopener">
            Privacy
          </a>
          <a className="hover:text-fg" href="/terms" target="_blank" rel="noopener">
            Terms
          </a>
        </nav>
      </div>
      <Modal
        open={!!creating}
        onClose={() => setCreating(null)}
        title={creating?.kind === "client" ? "New client" : `New project${creating?.kind === "project" && creating.clientName ? ` in ${creating.clientName}` : ""}`}
        testId="sidebar-create"
        footer={
          <Button variant="primary" disabled={!newName.trim()} loading={busy} onClick={() => void create()} data-testid="sidebar-create-submit">
            Create
          </Button>
        }
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void create();
          }}
        >
          <Field
            label={creating?.kind === "client" ? "Client name" : "Project name"}
            htmlFor="sidebar-new-name"
            hint={
              creating?.kind === "client"
                ? "A client is a folder, e.g. a company you work for. It holds projects; passwords go into the projects."
                : "A project holds passwords. You choose who can open it with the Share button at the top of the project."
            }
          >
            <Input id="sidebar-new-name" autoFocus value={newName} onChange={(e) => setNewName(e.target.value)} placeholder={creating?.kind === "client" ? "e.g. Ayurooms" : "e.g. Support"} data-testid="sidebar-new-name" />
          </Field>
        </form>
      </Modal>
    </nav>
  );
}
