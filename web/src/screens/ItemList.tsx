import { Fragment, useMemo, useState } from "react";
import { CheckSquare, FolderInput, Search, Square, Star, Trash2, Users } from "lucide-react";
import type { ItemSummary, VaultSummary } from "@arevei/client";
import { Avatar, Button, Input, Modal, Status } from "@arevei/ui";
import { moveItems, useApp } from "../lib/app";
import { toast } from "../lib/toast";
import { MoveForm } from "./ItemDetail";
import { useEngine } from "../lib/hooks";
import { TYPES } from "../lib/itemTypes";
import type { View } from "../lib/nav";

export function listArgs(view: View, favorites: string[]): Record<string, unknown> {
  switch (view.k) {
    case "vault":
      return { vault_id: view.id };
    case "client":
      return { client_id: view.id };
    case "favorites":
      return { ids: favorites };
    case "tag":
      return { tag: view.tag };
    case "trash":
      return { trash: true };
    case "shared-in":
      return { shared: "in" };
    case "shared-out":
      return { shared: "out" };
    default:
      return {};
  }
}

export function viewTitle(view: View, vaults: VaultSummary[] | undefined, clients: { id: string; name: string }[] | undefined): string {
  switch (view.k) {
    case "all":
      return "All items";
    case "vault": {
      const v = vaults?.find((x) => x.id === view.id);
      return v ? (v.client_name ? `${v.client_name} / ${v.name}` : v.name) : "Vault";
    }
    case "client":
      return clients?.find((c) => c.id === view.id)?.name ?? "Client";
    case "favorites":
      return "Favorites";
    case "shared-in":
      return "Shared with me";
    case "shared-out":
      return "Shared by me";
    case "authenticators":
      return "Authenticators";
    case "tag":
      return `#${view.tag}`;
    case "trash":
      return "Trash";
    default:
      return "";
  }
}

export function ItemList({
  view,
  selectedId,
  onSelect,
  header,
}: {
  view: View;
  selectedId: string | null;
  onSelect: (id: string) => void;
  header: React.ReactNode;
}) {
  const { prefs } = useApp();
  const [query, setQuery] = useState("");
  const args = useMemo(() => ({ ...listArgs(view, prefs.favorites), query }), [view, prefs.favorites, query]);
  const { data, loading } = useEngine<ItemSummary[]>("list_items", args);
  let items = data ?? [];
  if (view.k === "authenticators") items = items.filter((i) => i.type === "authenticator" || i.has_totp);
  // Shared with me: one group per person who shared, like folders by sender.
  const bySender = view.k === "shared-in";
  if (bySender) items = [...items].sort((a, b) => (a.shared_by ?? "").localeCompare(b.shared_by ?? "") || a.title.localeCompare(b.title));
  const fav = new Set(prefs.favorites);
  // Choosing several items to move in one go.
  const [picking, setPicking] = useState(false);
  const [picked, setPicked] = useState<string[]>([]);
  const [moveOpen, setMoveOpen] = useState(false);
  const { data: vaultList } = useEngine<{ vaults: VaultSummary[] }>("list_vaults", {});
  const canPick = view.k !== "trash" && view.k !== "shared-in";
  const movable = items.filter((i) => !i.shared_in && !i.deleted_at);
  const stopPicking = () => (setPicking(false), setPicked([]));
  const toggle = (id: string) => setPicked(picked.includes(id) ? picked.filter((x) => x !== id) : [...picked, id]);

  return (
    <div className="flex h-full flex-col">
      {header}
      <div className="border-b border-line p-3">
        <label className="relative block">
          <span className="sr-only">Filter this list</span>
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" strokeWidth={1.5} aria-hidden />
          <Input className="pl-8" placeholder="Filter" value={query} onChange={(e) => setQuery(e.target.value)} data-testid="list-filter" />
        </label>
      </div>
      {canPick && movable.length ? (
        <div className="flex items-center gap-2 border-b border-line px-3 py-2 text-[12px] text-muted">
          {picking ? (
            <>
              <button className="underline underline-offset-2 hover:text-fg" onClick={() => setPicked(picked.length === movable.length ? [] : movable.map((i) => i.id))}>
                {picked.length === movable.length ? "Clear" : "Select all"}
              </button>
              <span className="flex-1">{picked.length} selected</span>
              <Button size="sm" disabled={!picked.length} onClick={() => setMoveOpen(true)} data-testid="bulk-move">
                <FolderInput aria-hidden /> Move
              </Button>
              <Button size="sm" onClick={stopPicking}>
                Done
              </Button>
            </>
          ) : (
            <button className="underline underline-offset-2 hover:text-fg" onClick={() => setPicking(true)} data-testid="bulk-select">
              Select several to move
            </button>
          )}
        </div>
      ) : null}
      {view.k === "trash" ? (
        <div className="border-b border-line px-4 py-2 text-[12px] text-muted">
          <Status tone="neutral">Items in Trash are permanently deleted after 30 days.</Status>
        </div>
      ) : null}
      <div className="min-h-0 flex-1 overflow-y-auto" role="listbox" aria-label="Items" data-testid="item-list">
        {!loading && items.length === 0 ? (
          <div className="px-6 py-16 text-center text-[13px] text-muted">{query
              ? "No matches."
              : view.k === "trash"
                ? "Trash is empty."
                : view.k === "shared-in"
                  ? "Nothing has been shared with you yet."
                  : view.k === "shared-out"
                    ? "You have not shared anything yet. Open an item and choose Share."
                    : "No items yet."}</div>
        ) : null}
        {items.map((it, idx) => {
          const T = TYPES[it.type] ?? TYPES.secure_note;
          const header = bySender && (idx === 0 || items[idx - 1].shared_by !== it.shared_by);
          return (
            <Fragment key={it.id}>
              {header ? (
                <div className="border-b border-line bg-surface px-4 py-1.5 text-[11px] font-semibold uppercase tracking-wider text-muted" data-testid="shared-in-group">
                  From {it.shared_by ?? "someone"} · {items.filter((x) => x.shared_by === it.shared_by).length}
                </div>
              ) : null}
            <button
              role="option"
              aria-selected={it.id === selectedId}
              className="row-item"
              onClick={() => (picking ? (it.shared_in ? undefined : toggle(it.id)) : onSelect(it.id))}
              data-testid="item-row"
              data-item-title={it.title}
            >
              {picking && !it.shared_in ? (
                picked.includes(it.id) ? (
                  <CheckSquare className="h-4 w-4 flex-none text-fg" strokeWidth={1.75} aria-label="Selected" />
                ) : (
                  <Square className="h-4 w-4 flex-none text-muted" strokeWidth={1.5} aria-label="Not selected" />
                )
              ) : null}
              <Avatar name={it.title} size={32} />
              <span className="min-w-0 flex-1">
                <span className="flex items-center gap-1.5">
                  <span className="truncate text-[13px] font-medium text-fg">{it.title}</span>
                  {fav.has(it.id) ? <Star className="h-3 w-3 flex-none text-silver-strong" strokeWidth={1.5} aria-label="Favorite" /> : null}
                  {it.shared_in || it.share_count > 0 ? (
                    <span className="inline-flex flex-none items-center gap-0.5 text-[11px] tabular-nums text-muted" data-testid="item-shared-badge">
                      <Users className="h-3 w-3" strokeWidth={1.5} aria-label={it.shared_in ? "Shared with me" : `Shared with ${it.share_count}`} />
                      {it.shared_in ? null : it.share_count}
                    </span>
                  ) : null}
                </span>
                <span className="block truncate text-[12px] text-muted">
                  {it.shared_in && it.shared_by ? `Shared by ${it.shared_by}` : it.subtitle || it.host || T.label}
                </span>
              </span>
              {it.deleted_at ? <Trash2 className="h-4 w-4 text-muted" strokeWidth={1.5} aria-hidden /> : <T.icon className="h-4 w-4 flex-none text-muted" strokeWidth={1.5} aria-hidden />}
            </button>
            </Fragment>
          );
        })}
      </div>
      <Modal open={moveOpen} onClose={() => setMoveOpen(false)} title={`Move ${picked.length} ${picked.length === 1 ? "item" : "items"}`}>
        <MoveForm
          vaults={(vaultList?.vaults ?? []).filter((v) => v.unlocked && v.role !== "read_only")}
          note="The items are re-encrypted with the destination's key. Items already there stay where they are."
          onMove={(to) => {
            const ids = picked.filter((id) => items.find((i) => i.id === id)?.vault_id !== to);
            setMoveOpen(false);
            stopPicking();
            void moveItems(ids, to).then((failed) =>
              failed ? toast.error(`${failed} of ${ids.length} items could not be moved (no write access to them).`) : toast.success(`${ids.length} ${ids.length === 1 ? "item" : "items"} moved`),
            );
          }}
        />
      </Modal>
    </div>
  );
}
