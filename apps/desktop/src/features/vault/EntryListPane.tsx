import {
  FilterIcon,
  SearchXIcon,
  StarIcon,
  Trash2Icon,
  TriangleAlertIcon,
  VaultIcon,
  XIcon,
} from "lucide-react";
import type * as React from "react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { ConfirmDialog } from "@/components/common/ConfirmDialog";
import { EmptyState } from "@/components/common/EmptyState";
import { shortcut } from "@/components/common/platform";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import type { EntrySummary, NamedCount } from "@/lib/contract";
import { cn } from "@/lib/utils";
import { errorText } from "./errors";
import { useFocusTarget } from "./hooks";
import { Monogram } from "./Monogram";
import { useVault, useVaultStore, viewNames } from "./store";

const ROW = 60;
const OVERSCAN = 6;
const optionId = (id: string) => `entry-${id}`;

const entriesText = (count: number) => (count === 1 ? "1 entry" : `${count} entries`);

/** The second line of an entry: who and where, or what it is. */
export function entryHint(entry: EntrySummary) {
  return entry.kind === "note" ? "Secure note" : entry.username || entry.host || "No username";
}

function Option({
  entry,
  index,
  total,
  selected,
  onSelect,
}: {
  entry: EntrySummary;
  index: number;
  total: number;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    // The listbox owns focus and keys; see aria-activedescendant there.
    // biome-ignore lint/a11y/useFocusableInteractive: focus stays on the listbox
    // biome-ignore lint/a11y/useKeyWithClickEvents: the listbox handles keys
    <div
      id={optionId(entry.id)}
      role="option"
      aria-selected={selected}
      aria-setsize={total}
      aria-posinset={index + 1}
      onClick={onSelect}
      style={{ height: ROW, transform: `translateY(${index * ROW}px)` }}
      className={cn(
        "absolute inset-x-2 top-0 flex items-center gap-3 rounded-md border border-transparent px-2.5",
        selected
          ? "border-primary/40 bg-accent text-accent-foreground group-focus-visible/list:border-ring group-focus-visible/list:ring-1 group-focus-visible/list:ring-ring"
          : "hover:bg-muted",
      )}
    >
      <Monogram title={entry.title} kind={entry.kind} />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-medium">{entry.title}</span>
        <span className={cn("block truncate text-xs leading-5", !selected && "text-muted-foreground")}>
          {entryHint(entry)}
        </span>
      </span>
      {entry.favorite && (
        <span className="shrink-0">
          <StarIcon aria-hidden className="size-3.5 fill-current text-emerald" />
          <span className="sr-only">Favorite</span>
        </span>
      )}
    </div>
  );
}

function EntryListbox({ entries, label }: { entries: EntrySummary[]; label: string }) {
  const store = useVaultStore();
  const selected = useVault((state) => state.selected);
  const query = useVault((state) => state.query);
  const list = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  // Used until the first measurement.
  const [height, setHeight] = useState(600);
  useFocusTarget("list", list);

  useLayoutEffect(() => {
    const element = list.current;
    if (!element) return;
    const measure = () => element.clientHeight > 0 && setHeight(element.clientHeight);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const scrollTo = (value: number) => {
    if (list.current) list.current.scrollTop = value;
    setTop(value);
  };
  const latest = useRef({ entries, top, height, scrollTo });
  useEffect(() => {
    latest.current = { entries, top, height, scrollTo };
  });

  // A different view or search starts at the top; a changed entry does not.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the query changes
  useEffect(() => latest.current.scrollTo(0), [query]);
  // Bring the selection into sight, also when it was made elsewhere.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the selection or the list changes
  useEffect(() => {
    const { entries, top, height, scrollTo } = latest.current;
    const at = entries.findIndex((entry) => entry.id === selected) * ROW;
    if (at < 0) return;
    if (at < top) scrollTo(at);
    else if (at + ROW > top + height) scrollTo(at + ROW - height);
  }, [selected, entries]);

  const current = entries.findIndex((entry) => entry.id === selected);
  const first = Math.max(0, Math.min(Math.floor(top / ROW), entries.length - 1) - OVERSCAN);
  const last = Math.min(entries.length, Math.ceil((top + height) / ROW) + OVERSCAN);
  const rows = Array.from({ length: Math.max(0, last - first) }, (_, offset) => first + offset);
  // The active option must exist even when it is scrolled out of sight.
  if (current >= 0 && (current < first || current >= last)) rows.push(current);

  const pick = (index: number, open: boolean) => {
    const entry = entries[Math.max(0, Math.min(index, entries.length - 1))];
    if (!entry) return;
    const { guard, select, focusOn } = store.getState();
    guard(() => {
      select(entry.id, { open });
      // At narrow widths the detail has just replaced the list.
      if (open) requestAnimationFrame(() => list.current?.checkVisibility?.() === false && focusOn("detail"));
    });
  };
  const onKeyDown = (event: React.KeyboardEvent) => {
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    const page = Math.max(1, Math.floor(height / ROW) - 1);
    const moves: Record<string, number> = {
      ArrowDown: current + 1,
      ArrowUp: current < 0 ? entries.length - 1 : current - 1,
      PageDown: current + page,
      PageUp: current - page,
      Home: 0,
      End: entries.length - 1,
    };
    const move = moves[event.key];
    if (move !== undefined) {
      event.preventDefault();
      pick(move, false);
    } else if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      if (current < 0) return pick(0, false);
      store.getState().guard(() => {
        store.getState().select(selected, { open: true });
        store.getState().focusOn("detail");
      });
    }
  };

  return (
    <div
      ref={list}
      role="listbox"
      tabIndex={0}
      aria-label={label}
      aria-activedescendant={current >= 0 && selected ? optionId(selected) : undefined}
      onKeyDown={onKeyDown}
      onScroll={(event) => {
        const { scrollTop } = event.currentTarget;
        // Draw the new rows in this frame; a fast scroll would show a gap otherwise.
        flushSync(() => setTop(scrollTop));
      }}
      className="group/list relative min-h-0 flex-1 overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin] outline-none focus-visible:shadow-[inset_0_0_0_2px_var(--ring)]"
    >
      <div role="presentation" style={{ height: entries.length * ROW }} />
      {rows.map((index) => {
        const entry = entries[index];
        return (
          entry && (
            <Option
              key={entry.id}
              entry={entry}
              index={index}
              total={entries.length}
              selected={index === current}
              onSelect={() => pick(index, true)}
            />
          )
        );
      })}
    </div>
  );
}

const ANY = "any";

function FilterMenu({ categories, tags }: { categories: NamedCount[]; tags: NamedCount[] }) {
  const store = useVaultStore();
  const query = useVault((state) => state.query);
  const { refine } = store.getState();
  const group = (kind: "category" | "tag", title: string, names: NamedCount[]) =>
    names.length > 0 && (
      <DropdownMenuRadioGroup
        aria-label={title}
        value={query[kind] === null ? ANY : `=${query[kind]}`}
        onValueChange={(value) => refine({ [kind]: value === ANY ? null : value.slice(1) })}
      >
        <DropdownMenuLabel className="text-muted-foreground text-xs">{title}</DropdownMenuLabel>
        <DropdownMenuRadioItem value={ANY}>Any</DropdownMenuRadioItem>
        {names.map(({ name }) => (
          <DropdownMenuRadioItem key={name} value={`=${name}`}>
            <span className="max-w-56 truncate">{name}</span>
          </DropdownMenuRadioItem>
        ))}
      </DropdownMenuRadioGroup>
    );
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon-sm" aria-label="Filter by category or tag" title="Filter">
          <FilterIcon />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="end"
        className="max-h-96 [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin]"
      >
        {group("category", "Category", categories)}
        {categories.length > 0 && tags.length > 0 && <DropdownMenuSeparator />}
        {group("tag", "Tag", tags)}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function EmptyTrash({ count }: { count: number }) {
  const store = useVaultStore();
  const [asking, setAsking] = useState(false);
  return (
    <>
      <Button variant="ghost" size="sm" className="text-destructive" onClick={() => setAsking(true)}>
        Empty trash
      </Button>
      <ConfirmDialog
        open={asking}
        title="Empty the trash?"
        action={count === 1 ? "Delete 1 entry" : `Delete ${count} entries`}
        destructive
        onAnswer={(agreed) => {
          setAsking(false);
          if (agreed) store.getState().guard(() => void store.getState().emptyTrash());
        }}
      >
        {entriesText(count)} in the trash will be removed from this vault, including any your search does not
        show. This cannot be undone. Backups you made earlier still contain them.
      </ConfirmDialog>
    </>
  );
}

function NothingHere() {
  const store = useVaultStore();
  const query = useVault((state) => state.query);
  const overview = useVault((state) => state.overview);
  const { browse, create } = store.getState();
  const filtered = query.text.trim() !== "" || query.category !== null || query.tag !== null;
  if (filtered)
    return (
      <EmptyState
        icon={SearchXIcon}
        title="No matching entries"
        actions={
          <>
            {(query.view !== "all" || query.category || query.tag) && query.text.trim() && (
              <Button size="sm" variant="outline" onClick={() => browse({ text: query.text })}>
                Search all entries
              </Button>
            )}
            <Button size="sm" variant="outline" onClick={() => browse({ view: query.view })}>
              Clear search and filters
            </Button>
          </>
        }
      >
        Search looks at titles, usernames, URLs, categories and tags. It does not read passwords or notes.
      </EmptyState>
    );
  if (query.view === "trash")
    return (
      <EmptyState icon={Trash2Icon} title="Trash is empty">
        Entries you move to the trash stay here until you delete them permanently.
      </EmptyState>
    );
  if (query.view === "favorites")
    return (
      <EmptyState icon={StarIcon} title="No favorites yet">
        Open an entry and press the star to keep it here.
      </EmptyState>
    );
  const note = query.view === "notes";
  const empty = overview !== null && overview.logins + overview.notes === 0;
  return (
    <EmptyState
      icon={VaultIcon}
      title={empty ? "Your vault is empty" : note ? "No secure notes yet" : "No logins yet"}
      actions={
        <>
          {!note && (
            <Button size="sm" onClick={() => create("login")}>
              New login
            </Button>
          )}
          {(note || empty) && (
            <Button size="sm" variant={note ? "default" : "outline"} onClick={() => create("note")}>
              New secure note
            </Button>
          )}
        </>
      }
    >
      {note
        ? "Keep recovery codes, serial numbers or anything else that is not a login."
        : `Add a login to begin. ${shortcut("N")} works from anywhere.`}
    </EmptyState>
  );
}

function Chip({ kind, name }: { kind: "category" | "tag"; name: string }) {
  const store = useVaultStore();
  return (
    <button
      type="button"
      aria-label={`Clear ${kind} filter: ${name}`}
      onClick={() => {
        store.getState().refine({ [kind]: null });
        store.getState().focusOn("list");
      }}
      className="flex max-w-full min-w-0 items-center gap-1 rounded-sm bg-secondary px-2 py-1 text-secondary-foreground text-xs outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
    >
      <span className="truncate">{name}</span>
      <XIcon aria-hidden className="size-3 shrink-0" />
    </button>
  );
}

export function EntryListPane() {
  const store = useVaultStore();
  const list = useVault((state) => state.list);
  const busy = useVault((state) => state.listBusy);
  const error = useVault((state) => state.listError);
  const query = useVault((state) => state.query);
  const trashed = useVault((state) => state.overview?.trashed ?? 0);
  const { refresh } = store.getState();
  // Without a list to focus, the pane itself takes focus.
  const pane = useRef<HTMLDivElement>(null);
  const focus = useVault((state) => state.focus);
  const empty = list?.entries.length === 0;
  useEffect(() => {
    if (focus?.target !== "list" || !empty) return;
    pane.current?.focus();
    store.setState({ focus: null });
  }, [store, focus, empty]);

  return (
    <div ref={pane} tabIndex={-1} aria-busy={busy} className="flex min-h-0 flex-1 flex-col outline-none">
      <div className="flex min-h-12 shrink-0 items-center gap-1 pr-2 pl-4">
        <div className="mr-auto min-w-0">
          <h1 className="truncate font-semibold">{viewNames[query.view]}</h1>
        </div>
        {list && !error && (
          <p role="status" className="mr-1 shrink-0 text-muted-foreground text-xs tabular-nums">
            {entriesText(list.entries.length)}
          </p>
        )}
        {query.view === "trash" && trashed > 0 && <EmptyTrash count={trashed} />}
        {list && (list.categories.length > 0 || list.tags.length > 0) && (
          <FilterMenu categories={list.categories} tags={list.tags} />
        )}
      </div>
      {(query.category || query.tag) && (
        <div className="flex flex-wrap gap-1.5 px-4 pb-2">
          {query.category && <Chip kind="category" name={query.category} />}
          {query.tag && <Chip kind="tag" name={query.tag} />}
        </div>
      )}
      {error && (
        <EmptyState
          icon={TriangleAlertIcon}
          title="The entries could not be loaded"
          actions={
            <Button size="sm" variant="outline" onClick={refresh}>
              Try again
            </Button>
          }
        >
          {errorText(error)}
        </EmptyState>
      )}
      {!error && !list && (
        <div role="status" aria-label="Loading entries" className="animate-in space-y-4 px-4 pt-3">
          {["w-32", "w-40", "w-24", "w-36", "w-28"].map((width) => (
            <div key={width} className="flex items-center gap-3">
              <Skeleton className="size-9" />
              <Skeleton className={cn("h-4", width)} />
            </div>
          ))}
        </div>
      )}
      {!error && list && !empty && <EntryListbox entries={list.entries} label={viewNames[query.view]} />}
      {!error && empty && (
        <div className="flex min-h-0 flex-1 overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin]">
          <NothingHere />
        </div>
      )}
    </div>
  );
}
