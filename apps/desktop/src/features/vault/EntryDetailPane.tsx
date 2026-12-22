import {
  ArrowLeftIcon,
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  EyeIcon,
  EyeOffIcon,
  KeyRoundIcon,
  PencilIcon,
  RotateCcwIcon,
  StarIcon,
  Trash2Icon,
} from "lucide-react";
import type * as React from "react";
import { useEffect, useRef, useState } from "react";
import { ConfirmDialog } from "@/components/common/ConfirmDialog";
import { EmptyState } from "@/components/common/EmptyState";
import { IconButton } from "@/components/common/IconButton";
import { shortcut } from "@/components/common/platform";
import { SecretText } from "@/components/common/SecretText";
import { REVEAL_SECONDS } from "@/components/common/use-conceal";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import type { EntryDetail, FieldRef } from "@/lib/contract";
import { cn } from "@/lib/utils";
import { errorText } from "./errors";
import { inSentence, useFocusTarget, useReveal } from "./hooks";
import { Monogram } from "./Monogram";
import { useVault, useVaultStore } from "./store";

const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

function Time({ seconds }: { seconds: number }) {
  const date = new Date(seconds * 1000);
  return <time dateTime={date.toISOString()}>{dateFormat.format(date)}</time>;
}

function CopyButton({ id, field, label }: { id: string; field: FieldRef; label: string }) {
  const store = useVaultStore();
  const [copied, setCopied] = useState(0);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(0), 2000);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <IconButton
      label={`Copy ${inSentence(label)}`}
      hint={field.kind === "password" ? shortcut("C", true) : undefined}
      onClick={async () => {
        if (await store.getState().copy(id, field, label)) setCopied((count) => count + 1);
      }}
    >
      {copied ? <CheckIcon className="text-emerald" /> : <CopyIcon />}
    </IconButton>
  );
}

function Row({
  label,
  actions,
  children,
}: {
  label: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-x-3 border-b py-3 last:border-b-0">
      <dt className="col-start-1 text-xs text-muted-foreground">{label}</dt>
      <dd className="col-start-1 mt-1 min-w-0 leading-6">{children}</dd>
      {actions && <dd className="col-start-2 row-span-2 row-start-1 flex gap-0.5 self-center">{actions}</dd>}
    </div>
  );
}

function PlainRow({
  id,
  field,
  label,
  value,
}: {
  id: string;
  field: FieldRef;
  label: string;
  value: string;
}) {
  return (
    <Row label={label} actions={value && <CopyButton id={id} field={field} label={label} />}>
      <span className="selectable break-words whitespace-pre-wrap">{value}</span>
    </Row>
  );
}

function SecretRow({
  id,
  field,
  label,
  caption = label,
  prose = false,
}: {
  id: string;
  field: FieldRef;
  label: string;
  caption?: React.ReactNode;
  /** Long text instead of a credential. */
  prose?: boolean;
}) {
  const { value, reveal, hide } = useReveal(id, field);
  const shown = value !== null;
  return (
    <Row
      label={caption}
      actions={
        <>
          <IconButton
            label={`${shown ? "Hide" : "Reveal"} ${inSentence(label)}`}
            onClick={shown ? hide : reveal}
          >
            {shown ? <EyeOffIcon /> : <EyeIcon />}
          </IconButton>
          <CopyButton id={id} field={field} label={label} />
        </>
      }
    >
      {!shown && (
        <span className={prose ? "text-muted-foreground" : "font-mono tracking-widest text-muted-foreground"}>
          <span className={prose ? undefined : "sr-only"}>Hidden</span>
          {!prose && <span aria-hidden>••••••••••••</span>}
        </span>
      )}
      {shown &&
        (prose ? (
          <span className="selectable block break-words whitespace-pre-wrap">{value}</span>
        ) : (
          <SecretText value={value} className="text-base" />
        ))}
      <span role="status" className={shown ? "mt-1 block text-xs text-muted-foreground" : "sr-only"}>
        {shown && `Hides after ${REVEAL_SECONDS} seconds`}
      </span>
    </Row>
  );
}

function History({ entry }: { entry: EntryDetail }) {
  const store = useVaultStore();
  const [open, setOpen] = useState(false);
  const [asking, setAsking] = useState(false);
  if (entry.history.length === 0) return null;
  return (
    <section className="mt-6">
      <h3>
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
          className="-mx-2 flex items-center gap-1.5 rounded-md px-2 py-1 font-medium outline-none hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring"
        >
          <ChevronDownIcon aria-hidden className={cn("size-4 transition-transform", !open && "-rotate-90")} />
          Previous passwords
          <span className="font-normal text-muted-foreground tabular-nums">{entry.history.length}</span>
        </button>
      </h3>
      {open && (
        <dl className="mt-1">
          {entry.history.map(({ index, replacedAt }) => (
            <SecretRow
              key={index}
              id={entry.id}
              field={{ kind: "history", index, revision: entry.revision }}
              label={`Previous password ${index + 1}`}
              caption={
                <>
                  Replaced <Time seconds={replacedAt} />
                </>
              }
            />
          ))}
        </dl>
      )}
      {open && (
        <Button size="sm" variant="outline" className="mt-2 text-destructive" onClick={() => setAsking(true)}>
          Delete previous passwords
        </Button>
      )}
      <ConfirmDialog
        open={asking}
        title="Delete the previous passwords?"
        action="Delete previous passwords"
        destructive
        onAnswer={(agreed) => {
          setAsking(false);
          if (agreed) void store.getState().clearHistory(entry.id);
        }}
      >
        The previous passwords of “{entry.title}” will be removed from this vault. The current password stays.
        This cannot be undone. Backups you made earlier still contain them.
      </ConfirmDialog>
    </section>
  );
}

function FilterLink({ children, onClick }: { children: string; onClick: () => void }) {
  return (
    <button
      type="button"
      title={`Show entries in ${children}`}
      onClick={onClick}
      className="max-w-full truncate rounded-sm bg-secondary px-2 py-0.5 text-secondary-foreground text-xs leading-5 outline-none hover:bg-accent hover:text-accent-foreground focus-visible:ring-2 focus-visible:ring-ring"
    >
      {children}
    </button>
  );
}

function TrashActions({ entry }: { entry: EntryDetail }) {
  const store = useVaultStore();
  const [asking, setAsking] = useState(false);
  return (
    <div className="mb-6 flex flex-wrap items-center gap-2 rounded-md bg-muted px-3 py-2.5">
      <p className="mr-auto">
        In trash
        {entry.trashedAt !== null && (
          <>
            {" "}
            since <Time seconds={entry.trashedAt} />
          </>
        )}
      </p>
      <Button size="sm" variant="outline" onClick={() => store.getState().restore(entry.id)}>
        <RotateCcwIcon />
        Restore
      </Button>
      <Button size="sm" variant="outline" className="text-destructive" onClick={() => setAsking(true)}>
        Delete permanently
      </Button>
      <ConfirmDialog
        open={asking}
        title="Delete this entry permanently?"
        action="Delete permanently"
        destructive
        onAnswer={(agreed) => {
          setAsking(false);
          if (agreed) void store.getState().purge(entry.id);
        }}
      >
        “{entry.title}” and any previous passwords will be removed from this vault. This cannot be undone.
        Backups you made earlier still contain it.
      </ConfirmDialog>
    </div>
  );
}

function Detail({ entry }: { entry: EntryDetail }) {
  const store = useVaultStore();
  const heading = useRef<HTMLHeadingElement>(null);
  useFocusTarget("detail", heading);
  const { id } = entry;
  const { browse } = store.getState();
  const note = entry.kind === "note";
  const notes = entry.hasNotes && (
    <SecretRow id={id} field={{ kind: "notes" }} label={note ? "Note" : "Notes"} prose />
  );
  return (
    <article className="mx-auto w-full max-w-2xl px-6 pt-2 pb-20" aria-labelledby="entry-title">
      {entry.trashedAt !== null && <TrashActions entry={entry} />}
      <header className="mb-5 flex items-center gap-4">
        <Monogram title={entry.title} kind={entry.kind} large />
        <div className="min-w-0">
          <h2
            id="entry-title"
            ref={heading}
            tabIndex={-1}
            className="selectable text-xl leading-7 font-semibold tracking-tight text-balance break-words outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-4 focus-visible:ring-offset-surface rounded-sm"
          >
            {entry.title}
          </h2>
          <p className="text-muted-foreground">
            {note ? "Secure note" : "Login"}
            {entry.favorite && " · Favorite"}
          </p>
        </div>
      </header>

      <dl className="border-t">
        {note && notes}
        {entry.username && (
          <PlainRow id={id} field={{ kind: "username" }} label="Username" value={entry.username} />
        )}
        {entry.hasPassword && <SecretRow id={id} field={{ kind: "password" }} label="Password" />}
        {!note && !entry.hasPassword && (
          <Row label="Password">
            <span className="text-muted-foreground">None saved</span>
          </Row>
        )}
        {entry.url && <PlainRow id={id} field={{ kind: "url" }} label="URL" value={entry.url} />}
        {entry.customFields.map(({ name, hidden, value }) => {
          const field: FieldRef = { kind: "custom", name };
          return hidden ? (
            <SecretRow key={name} id={id} field={field} label={name} />
          ) : (
            <PlainRow key={name} id={id} field={field} label={name} value={value ?? ""} />
          );
        })}
        {!note && notes}
        {(entry.category || entry.tags.length > 0) && (
          <Row label={entry.category ? (entry.tags.length ? "Category and tags" : "Category") : "Tags"}>
            <span className="flex flex-wrap items-center gap-1.5">
              {entry.category && (
                <FilterLink onClick={() => browse({ category: entry.category })}>{entry.category}</FilterLink>
              )}
              {entry.category && entry.tags.length > 0 && <span aria-hidden className="h-4 border-l" />}
              {entry.tags.map((tag) => (
                <FilterLink key={tag} onClick={() => browse({ tag })}>
                  {tag}
                </FilterLink>
              ))}
            </span>
          </Row>
        )}
      </dl>
      <History entry={entry} />
      <p className="mt-6 text-muted-foreground text-xs leading-5 tabular-nums">
        Changed <Time seconds={entry.modified} />
        <br />
        Created <Time seconds={entry.created} />
      </p>
    </article>
  );
}

export function EntryDetailPane() {
  const store = useVaultStore();
  const selected = useVault((state) => state.selected);
  const entry = useVault((state) => state.detail);
  const error = useVault((state) => state.detailError);
  const { back, edit, setFavorite, trash, select, create } = store.getState();

  if (selected === null)
    return (
      <EmptyState
        icon={KeyRoundIcon}
        title="No entry selected"
        actions={
          <Button variant="outline" size="sm" onClick={() => create("login")}>
            New login
          </Button>
        }
      >
        Choose an entry to see its details.
      </EmptyState>
    );

  return (
    <>
      <div className="flex h-12 shrink-0 items-center gap-0.5 px-3">
        <IconButton label="Back to list" className="@2xl:hidden" onClick={back}>
          <ArrowLeftIcon />
        </IconButton>
        {entry?.trashedAt === null && (
          <div className="ml-auto flex gap-0.5">
            <IconButton
              label={entry.favorite ? "Remove from favorites" : "Add to favorites"}
              onClick={() => setFavorite(entry.id, !entry.favorite)}
            >
              <StarIcon className={entry.favorite ? "fill-current text-emerald" : undefined} />
            </IconButton>
            <IconButton label="Edit" hint={shortcut("E")} onClick={edit}>
              <PencilIcon />
            </IconButton>
            <IconButton label="Move to trash" onClick={() => trash(entry.id)}>
              <Trash2Icon />
            </IconButton>
          </div>
        )}
      </div>
      <div className="relative flex min-h-0 flex-1 flex-col overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin]">
        {entry && <Detail key={`${entry.id}/${entry.revision}`} entry={entry} />}
        {!entry && !error && (
          <div
            role="status"
            aria-label="Loading entry"
            className="mx-auto w-full max-w-2xl animate-in space-y-4 px-6 pt-2"
          >
            <div className="flex items-center gap-4">
              <Skeleton className="size-12" />
              <Skeleton className="h-6 w-48" />
            </div>
            <Skeleton className="h-12" />
            <Skeleton className="h-12" />
          </div>
        )}
        {error && (
          <EmptyState
            icon={KeyRoundIcon}
            title="This entry could not be shown"
            actions={
              <Button variant="outline" size="sm" onClick={() => select(selected)}>
                Try again
              </Button>
            }
          >
            {errorText(error)}
          </EmptyState>
        )}
      </div>
    </>
  );
}
