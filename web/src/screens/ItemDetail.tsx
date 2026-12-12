import { useEffect, useState } from "react";
import {
  ArrowLeft,
  Check,
  Copy,
  ExternalLink,
  FolderInput,
  History,
  Paperclip,
  Pencil,
  RotateCcw,
  Share2,
  Star,
  Trash2,
  Users,
  X,
  XCircle,
} from "lucide-react";
import type { ItemDetail as Detail, VaultSummary } from "@arevei/client";
import { Avatar, Badge, Button, Field, IconButton, Input, Modal, Select, Status, Textarea } from "@arevei/ui";
import { TotpRow, ValueRow, type AuditCtx } from "../components/Secret";
import {
  api,
  audit,
  ConflictError,
  copyItemTo,
  copyText,
  engine,
  errorMessage,
  leaveSharedItem,
  moveItem,
  purgeItem,
  restoreItem,
  saveItem,
  setShareRole,
  shareItem,
  shareSuggestions,
  toggleFavorite,
  trashItem,
  unshareItem,
  useApp,
} from "../lib/app";
import { downloadBytes } from "../lib/emergencyKit";
import { useEngine } from "../lib/hooks";
import { TYPES } from "../lib/itemTypes";
import { parseNotes, RichText } from "../lib/richtext";
import { toast } from "../lib/toast";

const fmt = (t: number | null | undefined) => (t ? new Date(t * 1000).toLocaleString() : "—");
const b64ToBytes = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const bytesToB64 = (b: Uint8Array) => {
  let s = "";
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
};
const safeUrl = (u: string) => {
  const withScheme = /^[a-z]+:\/\//i.test(u) ? u : `https://${u}`;
  return /^https?:\/\//i.test(withScheme) ? withScheme : null;
};

export function ItemDetail({ id, onEdit, onBack, onClosed }: { id: string; onEdit: () => void; onBack: () => void; onClosed: () => void }) {
  const { prefs } = useApp();
  const { data: d, error } = useEngine<Detail>("get_item", { id }, [id]);
  const { data: vaultList } = useEngine<{ vaults: VaultSummary[] }>("list_vaults", {});
  const [moveOpen, setMoveOpen] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [shareOpen, setShareOpen] = useState(false);
  const [copyOpen, setCopyOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (d) audit.record("item_view", d.id, d.vault_id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [d?.id]);

  if (error) return <div className="p-6 text-[13px] text-muted">This item is no longer available.</div>;
  if (!d) return null;

  const it = d.item;
  const data = it.data;
  const T = TYPES[data.type] ?? TYPES.secure_note;
  const ctx: AuditCtx = { itemId: d.id, vaultId: d.vault_id };
  const vault = vaultList?.vaults.find((v) => v.id === d.vault_id);
  const readOnly = d.role === "read_only";
  const copyOnly = d.copy_only;
  const trashed = d.deleted_at !== null;
  const favorite = prefs.favorites.includes(d.id);
  /** Set when the item is someone else's, shared with me. It stays in their vault. */
  const incoming = d.shared_in;
  const shares = d.shares ?? [];

  const run = async (fn: () => Promise<void>, ok?: string) => {
    setBusy(true);
    try {
      await fn();
      if (ok) toast.success(ok);
    } catch (e) {
      toast.error(e instanceof ConflictError ? e.message : errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const toggleCode = (idx: number) =>
    run(async () => {
      const codes = [...(data.codes as any[])];
      const c = codes[idx];
      codes[idx] = { ...c, used: !c.used, used_at: !c.used ? Math.floor(Date.now() / 1000) : undefined };
      await saveItem(d.vault_id, { ...it, data: { ...data, codes } }, d.id);
    });

  const download = (att: { id: string; name: string; mime: string; file_key: string }) =>
    run(async () => {
      const ct = await api.getAttachment(att.id);
      const { data: plain } = await engine.call<{ data: string }>("decrypt_attachment", { attachment_id: att.id, file_key: att.file_key, ciphertext: bytesToB64(ct) });
      downloadBytes(b64ToBytes(plain), att.name, att.mime || "application/octet-stream");
      audit.record("item_copy", d.id, d.vault_id);
    });

  const writable = (vaultList?.vaults ?? []).filter((v) => v.unlocked && v.role !== "read_only" && v.id !== d.vault_id);

  return (
    <div className="flex h-full flex-col" data-testid="item-detail">
      <div className="flex h-14 items-center gap-2 border-b border-line px-3">
        <IconButton label="Back to list" className="lg:hidden" onClick={onBack}>
          <ArrowLeft aria-hidden />
        </IconButton>
        <div className="flex-1" />
        {!trashed ? (
          <>
            <IconButton label={favorite ? "Remove from favorites" : "Add to favorites"} active={favorite} onClick={() => void run(() => toggleFavorite(d.id))}>
              <Star aria-hidden fill={favorite ? "currentColor" : "none"} />
            </IconButton>
            {!readOnly && !incoming ? (
              <>
                <IconButton label="Move to another vault" onClick={() => setMoveOpen(true)}>
                  <FolderInput aria-hidden />
                </IconButton>
                <IconButton label="Move to Trash" onClick={() => void run(async () => (await trashItem(d.id), onClosed()), "Moved to Trash")} data-testid="item-trash">
                  <Trash2 aria-hidden />
                </IconButton>
              </>
            ) : null}
            {d.can_share ? (
              <Button size="sm" onClick={() => setShareOpen(true)} data-testid="item-share">
                <Share2 aria-hidden /> Share{shares.length ? ` (${shares.length})` : ""}
              </Button>
            ) : null}
            {!readOnly ? (
              <Button size="sm" onClick={onEdit} data-testid="item-edit">
                <Pencil aria-hidden /> Edit
              </Button>
            ) : null}
          </>
        ) : !readOnly && !incoming ? (
          <>
            <Button size="sm" onClick={() => void run(() => restoreItem(d.id), "Restored")} disabled={busy} data-testid="item-restore">
              <RotateCcw aria-hidden /> Restore
            </Button>
            <Button size="sm" variant="danger" onClick={() => void run(async () => (await purgeItem(d.id), onClosed()), "Deleted permanently")} disabled={busy} data-testid="item-purge">
              <XCircle aria-hidden /> Delete forever
            </Button>
          </>
        ) : null}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-[720px] space-y-5 p-5 sm:p-6">
          <div className="flex items-start gap-4">
            <Avatar name={it.title} size={48} />
            <div className="min-w-0 flex-1">
              <h1 className="break-words text-xl font-semibold" data-testid="item-title">
                {it.title}
              </h1>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[12px] text-muted">
                <span className="inline-flex items-center gap-1">
                  <T.icon className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden /> {T.label}
                </span>
                <span>·</span>
                <span>{incoming ? "Shared with me" : vault ? (vault.client_name ? `${vault.client_name} / ${vault.name}` : vault.name) : ""}</span>
                {copyOnly ? <Badge>Copy only</Badge> : null}
                {readOnly ? <Badge>{incoming ? "Can view" : "Read only"}</Badge> : null}
                {incoming && !readOnly ? <Badge>Can edit</Badge> : null}
                {!incoming && shares.length ? <Badge>Shared with {shares.length}</Badge> : null}
              </div>
            </div>
          </div>

          {trashed ? <Status tone="warning">In Trash since {fmt(d.deleted_at)}. Restore it to use it again.</Status> : null}

          {incoming ? (
            <section className="av-card flex flex-wrap items-center gap-3 px-4 py-3" data-testid="shared-in-note">
              <Users className="h-4 w-4 flex-none text-muted" strokeWidth={1.5} aria-hidden />
              <div className="min-w-0 flex-1 text-[13px]">
                <div>
                  Shared with you by <strong data-testid="shared-in-by">{incoming.shared_by}</strong>
                </div>
                <div className="text-[12px] text-muted">
                  {incoming.role === "editor" ? "You can view and edit it." : "You can view it."} Shared {fmt(incoming.shared_at)}.
                </div>
                {incoming.note ? (
                  <blockquote className="mt-2 whitespace-pre-wrap border-l-2 border-line pl-3 text-[13px] text-fg" data-testid="shared-in-message">
                    {incoming.note}
                  </blockquote>
                ) : null}
              </div>
              <Button size="sm" disabled={busy} onClick={() => setCopyOpen(true)} data-testid="shared-in-copy">
                Save a copy
              </Button>
              <Button
                size="sm"
                disabled={busy}
                title="Takes it off your list only. Nothing is deleted, so it does not go to Trash: the owner still has it and can share it again."
                onClick={() =>
                  void run(
                    async () => (await leaveSharedItem(incoming.share_id), onClosed()),
                    "Removed from your list. Nothing was deleted: the owner still has the item and can share it with you again.",
                  )
                }
                data-testid="shared-in-leave"
              >
                Remove from my list
              </Button>
            </section>
          ) : null}

          {!incoming && shares.length ? (
            <section className="av-card overflow-hidden" data-testid="shared-with">
              <div className="flex items-center gap-2 border-b border-line px-4 py-2 text-[12px] text-muted">
                <Users className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden />
                Shared with {shares.length} {shares.length === 1 ? "person" : "people"}
                <span className="flex-1" />
                {d.can_share ? (
                  <button className="underline underline-offset-2 hover:text-fg" onClick={() => setShareOpen(true)}>
                    Manage
                  </button>
                ) : null}
              </div>
              {shares.map((sh) => (
                <div key={sh.id} className="flex items-center gap-3 border-b border-line px-4 py-2.5 last:border-b-0">
                  <Avatar name={sh.recipient_email} size={28} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px]">{sh.recipient_email}</div>
                    <div className="truncate text-[12px] text-muted">
                      {shareStatus(sh)}
                      {sh.shared_by ? ` · shared by ${sh.shared_by}` : ""} · {fmt(sh.created_at)}
                    </div>
                  </div>
                  <Badge>{sh.role === "editor" ? "Can edit" : "Can view"}</Badge>
                </div>
              ))}
            </section>
          ) : null}

          <section className="av-card overflow-hidden">
            {T.fields.map((f) => {
              const raw = data[f.key];
              const value = raw === null || raw === undefined ? "" : String(raw);
              return (
                <ValueRow
                  key={f.key}
                  label={f.label}
                  value={value}
                  secret={f.kind === "secret" || f.kind === "secretarea"}
                  mono={f.mono}
                  multiline={f.kind === "textarea" || f.kind === "secretarea"}
                  copyOnly={copyOnly}
                  ctx={ctx}
                  testId={`field-${f.key}`}
                />
              );
            })}
            {data.type === "login" && data.totp ? <TotpRow ctx={ctx} /> : null}
            {data.type === "authenticator" && data.secret ? <TotpRow ctx={ctx} /> : null}
          </section>

          {data.type === "login" && Array.isArray(data.urls) && data.urls.some((u: any) => u.url) ? (
            <section className="av-card overflow-hidden">
              {data.urls
                .filter((u: any) => u.url)
                .map((u: any, i: number) => {
                  const href = safeUrl(u.url);
                  return (
                    <div key={i} className="flex items-center gap-3 border-b border-line px-4 py-3 last:border-b-0">
                      <div className="min-w-0 flex-1">
                        <div className="text-[12px] text-muted">Website{u.match_mode && u.match_mode !== "domain" ? ` · match ${u.match_mode}` : ""}</div>
                        <div className="truncate text-[14px]">{u.url}</div>
                      </div>
                      {href ? (
                        <a className="av-icon-btn" href={href} target="_blank" rel="noopener noreferrer" aria-label={`Open ${u.url}`}>
                          <ExternalLink aria-hidden />
                        </a>
                      ) : null}
                    </div>
                  );
                })}
            </section>
          ) : null}

          {data.type === "recovery_codes" ? (
            <section className="av-card overflow-hidden">
              <div className="border-b border-line px-4 py-2 text-[12px] text-muted">
                {(data.codes as any[]).filter((c) => !c.used).length} of {(data.codes as any[]).length} codes unused
              </div>
              {(data.codes as any[]).map((c, i) => (
                <div key={i} className="flex items-center gap-3 border-b border-line px-4 py-2 last:border-b-0">
                  <span className={`flex-1 font-mono text-[13px] ${c.used ? "text-muted line-through" : ""}`}>{copyOnly && !c.used ? "••••••••" : c.code}</span>
                  {c.used ? <Badge>Used</Badge> : null}
                  {!c.used ? <ValueCopy value={c.code} ctx={ctx} /> : null}
                  {!readOnly ? (
                    <IconButton label={c.used ? "Mark unused" : "Mark used"} onClick={() => void toggleCode(i)} disabled={busy}>
                      {c.used ? <RotateCcw aria-hidden /> : <Check aria-hidden />}
                    </IconButton>
                  ) : null}
                </div>
              ))}
            </section>
          ) : null}

          {it.custom_fields && it.custom_fields.length ? (
            <section className="av-card overflow-hidden">
              {it.custom_fields.map((f, i) => (
                <ValueRow key={i} label={f.name || "Field"} value={f.value} secret={f.kind === "hidden"} copyOnly={copyOnly} ctx={ctx} />
              ))}
            </section>
          ) : null}

          {it.attachments && it.attachments.length ? (
            <section className="av-card overflow-hidden">
              {it.attachments.map((a) => (
                <div key={a.id} className="flex items-center gap-3 border-b border-line px-4 py-3 last:border-b-0">
                  <Paperclip className="h-4 w-4 text-muted" strokeWidth={1.5} aria-hidden />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[14px]">{a.name}</div>
                    <div className="text-[12px] text-muted">{(a.size / 1024).toFixed(1)} KB</div>
                  </div>
                  <Button size="sm" onClick={() => void download(a)} disabled={busy}>
                    Download
                  </Button>
                </div>
              ))}
            </section>
          ) : null}

          {it.notes ? (
            <section className="av-card p-4">
              <div className="mb-2 text-[12px] text-muted">Notes</div>
              <RichText doc={parseNotes(it.notes)} />
            </section>
          ) : null}

          {it.tags && it.tags.length ? (
            <div className="flex flex-wrap gap-1.5">
              {it.tags.map((t) => (
                <Badge key={t}>#{t}</Badge>
              ))}
            </div>
          ) : null}

          {it.expires_at ? <ExpiryNote date={it.expires_at} /> : null}

          {it.password_history && it.password_history.length ? (
            <section>
              <button className="flex items-center gap-2 text-[13px] text-muted hover:text-fg" onClick={() => setHistoryOpen(!historyOpen)} aria-expanded={historyOpen}>
                <History className="h-4 w-4" strokeWidth={1.5} aria-hidden /> Password history ({it.password_history.length})
              </button>
              {historyOpen ? (
                <div className="av-card mt-2 overflow-hidden">
                  {it.password_history.map((h, i) => (
                    <ValueRow key={i} label={`Replaced ${fmt(h.replaced_at)}`} value={h.value} secret copyOnly={copyOnly} ctx={ctx} />
                  ))}
                </div>
              ) : null}
            </section>
          ) : null}

          <dl className="grid grid-cols-[auto,1fr] gap-x-4 gap-y-1 text-[12px] text-muted">
            <dt>Created</dt>
            <dd>
              {fmt(d.created_at)}
              {d.created_by ? ` by ${d.created_by}` : ""}
            </dd>
            <dt>Updated</dt>
            <dd>
              {fmt(d.updated_at)}
              {d.updated_by ? ` by ${d.updated_by}` : ""}
            </dd>
            <dt>Version</dt>
            <dd>{d.version}</dd>
          </dl>
        </div>
      </div>

      <Modal open={shareOpen} onClose={() => setShareOpen(false)} title={`Share “${it.title}”`} testId="share-dialog">
        <SharePanel itemId={d.id} shares={shares} title={d.item.title} />
      </Modal>

      <Modal open={copyOpen} onClose={() => setCopyOpen(false)} title="Save a copy to my vault">
        <MoveForm
          vaults={(vaultList?.vaults ?? []).filter((v) => v.unlocked && v.role !== "read_only")}
          note="A copy of this item is added to the vault or project you choose. It is yours: later changes by the owner do not reach the copy. Attached files are not copied."
          action="Save copy"
          onMove={(to) =>
            void run(async () => {
              await copyItemTo(d.id, to);
              setCopyOpen(false);
            }, "Copy saved")
          }
        />
      </Modal>

      <Modal open={moveOpen} onClose={() => setMoveOpen(false)} title="Move item">
        <MoveForm
          vaults={writable}
          onMove={(to) =>
            void run(async () => {
              await moveItem(d.id, to);
              setMoveOpen(false);
            }, "Item moved")
          }
        />
      </Modal>
    </div>
  );
}

type Share = Detail["shares"][number];

export const NOTE_MAX = 500;

/**
 * The optional message that goes with a share. It is emailed to the recipient and shown under
 * "Shared with me", so it travels as plain text: the hint says never to put a secret in it.
 */
export function ShareNoteField({ id, value, onChange, title }: { id: string; value: string; onChange: (v: string) => void; title?: string }) {
  const insertTitle = () => onChange((value.trim() ? `${value.trim()} ` : "") + (title ?? "").slice(0, NOTE_MAX));
  return (
    <Field
      label={
        <span className="flex items-center justify-between gap-2">
          <span>Note for the recipient (optional)</span>
          {title ? (
            <button type="button" className="text-[12px] font-normal text-muted underline underline-offset-2 hover:text-fg" onClick={insertTitle} data-testid={`${id}-insert-title`}>
              Add its name
            </button>
          ) : null}
        </span>
      }
      htmlFor={id}
      hint={`Tell them what this is for, e.g. "Admin login for the Acme website". It is sent in the email and is not encrypted, so never put a password here. ${value.length}/${NOTE_MAX}`}
    >
      <Textarea id={id} rows={2} maxLength={NOTE_MAX} value={value} onChange={(e) => onChange(e.target.value)} placeholder="What is this, and what should they do with it?" data-testid={id} />
    </Field>
  );
}

/** Where a share stands, in the sharer's words. */
function shareStatus(sh: Share): string {
  if (!sh.recipient_id) return "Email sent, waiting for them to accept";
  return sh.key_version > 0 ? "Has access" : "Accepted, access is being set up";
}

/** Who can open this one item, Google-Drive style: add people by email, change or remove access. */
function SharePanel({ itemId, shares, title }: { itemId: string; shares: Share[]; title?: string }) {
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"viewer" | "editor">("viewer");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = async (fn: () => Promise<void>, ok?: string) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      if (ok) toast.success(ok);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-5">
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          const to = email.trim().toLowerCase();
          void run(async () => {
            await shareItem(itemId, to, role, note);
            setEmail("");
            setNote("");
          }, `Shared with ${to}. We sent them an email.`);
        }}
        data-testid="share-form"
      >
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1">
            <Field label="Email address" htmlFor="share-email">
              <Input id="share-email" type="email" required autoComplete="off" list="share-suggest" placeholder="Start typing a name or email" value={email} onChange={(e) => setEmail(e.target.value)} data-testid="share-email" />
            </Field>
            <datalist id="share-suggest">
              {shareSuggestions()
                .filter((s) => !shares.some((x) => x.recipient_email === s))
                .map((s) => (
                  <option key={s} value={s} />
                ))}
            </datalist>
          </div>
          <Field label="Access" htmlFor="share-role">
            <Select id="share-role" value={role} onChange={(e) => setRole(e.target.value as "viewer" | "editor")} data-testid="share-role">
              <option value="viewer">Can view</option>
              <option value="editor">Can edit</option>
            </Select>
          </Field>
          <Button type="submit" variant="primary" loading={busy} data-testid="share-submit">
            Share
          </Button>
        </div>
        <ShareNoteField id="share-note" value={note} onChange={setNote} title={title} />
        <p className="text-[12px] text-muted">
          Only this item is shared, not the vault it is in. They get an email saying you shared it. Someone without an Arevei Vault account can create one with that address to open it.
        </p>
        {error ? <Status tone="danger">{error}</Status> : null}
      </form>

      <div>
        <div className="mb-2 text-[12px] font-semibold uppercase tracking-wider text-muted">People with access</div>
        {shares.length === 0 ? <div className="text-[13px] text-muted">Only you and the members of its vault.</div> : null}
        <div className="divide-y divide-line">
          {shares.map((sh) => (
            <div key={sh.id} className="flex items-center gap-3 py-2.5" data-testid="share-row" data-share-email={sh.recipient_email}>
              <Avatar name={sh.recipient_email} size={28} />
              <div className="min-w-0 flex-1">
                <div className="truncate text-[13px]">{sh.recipient_email}</div>
                <div className="truncate text-[12px] text-muted">
                  {shareStatus(sh)}
                  {sh.shared_by ? ` · shared by ${sh.shared_by}` : ""}
                </div>
                {sh.note ? <div className="truncate text-[12px] italic text-muted" title={sh.note}>“{sh.note}”</div> : null}
              </div>
              <Select
                aria-label={`Access for ${sh.recipient_email}`}
                value={sh.role}
                disabled={busy}
                onChange={(e) => void run(() => setShareRole(itemId, sh.id, e.target.value as "viewer" | "editor"), "Access updated")}
              >
                <option value="viewer">Can view</option>
                <option value="editor">Can edit</option>
              </Select>
              <IconButton label={`Stop sharing with ${sh.recipient_email}`} disabled={busy} onClick={() => void run(() => unshareItem(itemId, sh.id), "Access removed")} data-testid="share-remove">
                <X aria-hidden />
              </IconButton>
            </div>
          ))}
        </div>
        {shares.length ? (
          <p className="mt-3 text-[12px] text-muted">
            Removing someone stops them from opening the item from now on. If it holds a password they have already seen, change that password too.
          </p>
        ) : null}
      </div>
    </div>
  );
}

function ValueCopy({ value, ctx }: { value: string; ctx: AuditCtx }) {
  return (
    <IconButton label="Copy code" onClick={() => void copyText(value, "Recovery code", ctx)}>
      <Copy aria-hidden />
    </IconButton>
  );
}

function ExpiryNote({ date }: { date: string }) {
  const days = Math.round((new Date(date + "T00:00:00").getTime() - Date.now()) / 86_400_000);
  if (Number.isNaN(days)) return null;
  if (days < 0) return <Status tone="danger">Expired {-days} days ago ({date})</Status>;
  if (days <= 30) return <Status tone="warning">Expires in {days} days ({date})</Status>;
  return <Status tone="neutral">Expires {date}</Status>;
}

export function MoveForm({ vaults, onMove, note, action }: { vaults: VaultSummary[]; onMove: (id: string) => void; note?: string; action?: string }) {
  const [to, setTo] = useState(vaults[0]?.id ?? "");
  if (!vaults.length) return <p className="text-[13px] text-muted">There are no other vaults you can write to.</p>;
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-muted">{note ?? "The item is re-encrypted with the destination vault's key. Members of the current vault lose access to it."}</p>
      <Select value={to} onChange={(e) => setTo(e.target.value)} aria-label="Destination vault">
        {vaults.map((v) => (
          <option key={v.id} value={v.id}>
            {v.client_name ? `${v.client_name} / ${v.name}` : v.name}
          </option>
        ))}
      </Select>
      <Button variant="primary" block onClick={() => onMove(to)}>
        {action ?? "Move"}
      </Button>
    </div>
  );
}
