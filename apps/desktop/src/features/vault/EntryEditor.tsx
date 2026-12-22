import { DicesIcon, PlusIcon, XIcon } from "lucide-react";
import type * as React from "react";
import { useEffect, useId, useRef, useState } from "react";
import { flushSync } from "react-dom";
import { IconButton } from "@/components/common/IconButton";
import { moveFocus } from "@/components/common/move-focus";
import { modifierHeld, shortcut } from "@/components/common/platform";
import { useConceal } from "@/components/common/use-conceal";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { defaultsFrom, GeneratorControls, optionProblem } from "@/features/generator/GeneratorControls";
import { api, type FieldRef, toAppError } from "@/lib/contract";
import { cn } from "@/lib/utils";
import { useSession } from "@/state/session";
import {
  type CustomRow,
  type Draft,
  draftOf,
  MAX_CUSTOM_FIELDS,
  type Problems,
  problemsFrom,
  problemsIn,
  type SecretField,
  toEntryDraft,
} from "./draft";
import { errorText } from "./errors";
import { inSentence, useFocusTarget } from "./hooks";
import { SecretInput, SecretTextarea } from "./SecretInput";
import { type EditorTarget, useVault, useVaultStore } from "./store";

const plain = {
  className: "text-sm",
  autoComplete: "off",
  autoCapitalize: "off",
  autoCorrect: "off",
  spellCheck: false,
} as const;

function Problem({ id, children }: { id: string; children?: string }) {
  if (!children) return null;
  return (
    <p id={id} className="mt-1.5 text-destructive">
      {children}
    </p>
  );
}

function TextField({
  label,
  value,
  problem,
  onChange,
  ...props
}: Omit<React.ComponentProps<typeof Input>, "onChange" | "value"> & {
  label: string;
  value: string;
  problem?: string;
  onChange: (value: string) => void;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block font-medium">
        {label}
      </label>
      <Input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        aria-invalid={problem !== undefined}
        aria-describedby={problem && `${id}-problem`}
        {...plain}
        {...props}
      />
      <Problem id={`${id}-problem`}>{problem}</Problem>
    </div>
  );
}

/** Stands in for a stored secret that has not been loaded into the editor. */
function StoredSecret({
  id,
  field,
  label,
  onLoad,
  onReplace,
  children,
}: {
  id: string;
  field: FieldRef;
  label: string;
  onLoad: (value: string) => void;
  onReplace: () => void;
  children?: React.ReactNode;
}) {
  const store = useVaultStore();
  const request = useRef(0);
  const [pending, setPending] = useState<number | null>(null);
  const cancel = () => {
    request.current++;
    setPending(null);
  };
  useConceal(pending, cancel);
  useEffect(
    () => () => {
      request.current++;
    },
    [],
  );
  const load = async () => {
    const current = ++request.current;
    setPending(current);
    try {
      const value = await api.reveal(id, field);
      if (current === request.current) onLoad(value);
    } catch (error) {
      if (current !== request.current) return;
      cancel();
      const { fail, notify } = store.getState();
      notify({ text: errorText(fail(error)), tone: "error" });
    }
  };
  const name = inSentence(label);
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-md bg-muted px-3 py-2">
      <span className="mr-auto text-muted-foreground">Saved, not shown</span>
      <Button type="button" size="sm" variant="outline" aria-label={`Reveal and edit ${name}`} onClick={load}>
        Reveal and edit
      </Button>
      <Button type="button" size="sm" variant="outline" aria-label={`Replace ${name}`} onClick={onReplace}>
        Replace
      </Button>
      {children}
    </div>
  );
}

function KeepStored({ label, empty, onKeep }: { label: string; empty: boolean; onKeep: () => void }) {
  const name = inSentence(label);
  return (
    <p className="mt-1.5 flex flex-wrap items-center gap-x-2 text-muted-foreground">
      {empty && (
        <span>
          {label === "Password"
            ? "Saving this empty leaves the login without a password. The saved one moves to Previous passwords."
            : `Saving this empty removes the saved ${name}.`}
        </span>
      )}
      <Button type="button" variant="link" className="h-6 px-0" onClick={onKeep}>
        Keep the saved {name}
      </Button>
    </p>
  );
}

function PasswordField({
  entryId,
  field,
  problem,
  onChange,
}: {
  /** Set when a stored password exists. */
  entryId: string | null;
  field: SecretField;
  problem?: string;
  onChange: (field: SecretField) => void;
}) {
  const id = useId();
  const store = useVaultStore();
  const [options, setOptions] = useState(() => defaultsFrom(useSession.getState().settings));
  const [generating, setGenerating] = useState(false);
  const [shownFor, setShownFor] = useState<number | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const generateButton = useRef<HTMLButtonElement>(null);
  const toInput = (change: () => void) => moveFocus(box.current, change, () => document.getElementById(id));

  const generate = async () => {
    setGenerating(true);
    if (optionProblem(options)) return;
    try {
      const value = await api.generate(options);
      if (!box.current) return;
      const show = () => {
        onChange({ mode: "set", value, changed: true });
        setShownFor(Date.now());
      };
      if (field.mode === "keep") toInput(show);
      else show();
    } catch (error) {
      const { fail, notify } = store.getState();
      notify({ text: errorText(fail(error)), tone: "error" });
    }
  };

  return (
    <div ref={box}>
      <label htmlFor={id} className="mb-1.5 block font-medium">
        Password
      </label>
      {field.mode === "keep" && entryId !== null ? (
        <StoredSecret
          id={entryId}
          field={{ kind: "password" }}
          label="Password"
          onLoad={(value) =>
            toInput(() => {
              onChange({ mode: "set", value, changed: false });
              setShownFor(Date.now());
            })
          }
          onReplace={() =>
            toInput(() => {
              setShownFor(null);
              onChange({ mode: "set", value: "", changed: true });
            })
          }
        >
          <Button type="button" size="sm" variant="outline" onClick={generate}>
            <DicesIcon />
            Generate new
          </Button>
        </StoredSecret>
      ) : (
        <div className="flex gap-2">
          <div className="min-w-0 flex-1">
            <SecretInput
              id={id}
              label="Password"
              value={field.mode === "set" ? field.value : ""}
              shownFor={shownFor}
              invalid={problem !== undefined}
              describedBy={problem && `${id}-problem`}
              onChange={(value) => onChange({ mode: "set", value, changed: true })}
            />
          </div>
          <Button
            ref={generateButton}
            type="button"
            variant="outline"
            aria-expanded={generating}
            onClick={generate}
          >
            <DicesIcon />
            Generate
          </Button>
        </div>
      )}
      <Problem id={`${id}-problem`}>{problem}</Problem>
      {field.mode === "set" && entryId !== null && (
        <KeepStored
          label="Password"
          empty={field.changed && field.value === ""}
          onKeep={() =>
            moveFocus(
              box.current,
              () => {
                setGenerating(false);
                onChange({ mode: "keep" });
              },
              () => box.current?.querySelector("button"),
            )
          }
        />
      )}
      {generating && field.mode === "set" && (
        <section aria-label="Password generator" className="mt-3 border-l-2 pl-4">
          <GeneratorControls options={options} onChange={setOptions} />
          <div className="mt-3 flex gap-2">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={optionProblem(options) !== null}
              onClick={generate}
            >
              Generate again
            </Button>
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() =>
                moveFocus(
                  box.current,
                  () => setGenerating(false),
                  () => generateButton.current,
                )
              }
            >
              Close generator
            </Button>
          </div>
        </section>
      )}
    </div>
  );
}

function NotesField({
  label,
  entryId,
  field,
  problem,
  onChange,
}: {
  label: string;
  entryId: string | null;
  field: SecretField;
  problem?: string;
  onChange: (field: SecretField) => void;
}) {
  const id = useId();
  const box = useRef<HTMLDivElement>(null);
  /** Set while a stored text is on screen. A text the user writes anew stays. */
  const [revealed, setRevealed] = useState<number | null>(null);
  const [covered, setCovered] = useState(false);
  const toInput = (change: () => void) => moveFocus(box.current, change, () => document.getElementById(id));
  const toButton = (change: () => void) =>
    moveFocus(box.current, change, () => box.current?.querySelector("button"));
  // A text area cannot be masked, so it is taken away. The draft keeps the text.
  // There is no time limit, because that would interrupt the writing.
  useConceal(
    revealed,
    () => {
      const cover = () => {
        setRevealed(null);
        setCovered(true);
      };
      if (box.current?.contains(document.activeElement)) toButton(cover);
      else flushSync(cover);
    },
    null,
  );
  return (
    <div ref={box}>
      <label htmlFor={id} className="mb-1.5 block font-medium">
        {label}
      </label>
      {field.mode === "set" && covered ? (
        <div className="flex flex-wrap items-center gap-2 rounded-md bg-muted px-3 py-2">
          <span className="mr-auto text-muted-foreground">
            Hidden while you were away.{field.changed && " Your changes are still here, not saved yet."}
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() =>
              toInput(() => {
                setCovered(false);
                setRevealed(Date.now());
              })
            }
          >
            Show {inSentence(label)}
          </Button>
        </div>
      ) : field.mode === "keep" && entryId !== null ? (
        <StoredSecret
          id={entryId}
          field={{ kind: "notes" }}
          label={label}
          onLoad={(value) =>
            toInput(() => {
              setRevealed(Date.now());
              onChange({ mode: "set", value, changed: false });
            })
          }
          onReplace={() => toInput(() => onChange({ mode: "set", value: "", changed: true }))}
        />
      ) : (
        <SecretTextarea
          id={id}
          value={field.mode === "set" ? field.value : ""}
          invalid={problem !== undefined}
          describedBy={problem && `${id}-problem`}
          onChange={(value) => onChange({ mode: "set", value, changed: true })}
        />
      )}
      <Problem id={`${id}-problem`}>{problem}</Problem>
      {field.mode === "set" && entryId !== null && (
        <KeepStored
          label={label}
          empty={field.changed && field.value === ""}
          onKeep={() =>
            toButton(() => {
              setRevealed(null);
              setCovered(false);
              onChange({ mode: "keep" });
            })
          }
        />
      )}
    </div>
  );
}

function TagsField({
  tags,
  suggestions,
  problem,
  onTyping,
  onChange,
}: {
  tags: string[];
  suggestions: string[];
  problem?: string;
  /** Text that is not a tag yet is already an unsaved change. */
  onTyping: () => void;
  onChange: (tags: string[]) => void;
}) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [text, setText] = useState("");
  const add = (value: string) => {
    const added = value.split(",").flatMap((tag) => tag.trim() || []);
    if (added.length > 0) onChange([...new Set([...tags, ...added])]);
    setText("");
  };
  return (
    <div>
      <label htmlFor={id} className="mb-1.5 block font-medium">
        Tags
      </label>
      {tags.length > 0 && (
        <ul className="mb-2 flex flex-wrap gap-1.5">
          {tags.map((tag) => (
            <li
              key={tag}
              className="flex max-w-full items-center rounded-sm bg-secondary pl-2 text-secondary-foreground text-xs"
            >
              <span className="truncate">{tag}</span>
              <button
                type="button"
                aria-label={`Remove tag ${tag}`}
                onClick={() => {
                  onChange(tags.filter((other) => other !== tag));
                  input.current?.focus();
                }}
                className="grid size-6 shrink-0 place-items-center rounded-sm outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
              >
                <XIcon aria-hidden className="size-3" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <Input
        ref={input}
        id={id}
        list={`${id}-known`}
        value={text}
        placeholder="Type a tag and press Enter"
        aria-invalid={problem !== undefined}
        aria-describedby={problem && `${id}-problem`}
        onChange={(event) =>
          event.target.value.includes(",") ? add(event.target.value) : setText(event.target.value)
        }
        onInput={onTyping}
        onBlur={() => add(text)}
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing) return;
          // Ctrl+S saves right after this event, so the typed tag must be in the draft by then.
          if (modifierHeld(event.nativeEvent) && event.key.toLowerCase() === "s") flushSync(() => add(text));
          else if (event.key === "Enter" && text.trim()) {
            event.preventDefault();
            add(text);
          } else if (event.key === "Backspace" && text === "" && tags.length > 0) onChange(tags.slice(0, -1));
        }}
        {...plain}
      />
      <datalist id={`${id}-known`}>
        {suggestions
          .filter((tag) => !tags.includes(tag))
          .map((tag) => (
            <option key={tag} value={tag} />
          ))}
      </datalist>
      <Problem id={`${id}-problem`}>{problem}</Problem>
    </div>
  );
}

function CustomField({
  row,
  entryId,
  problems,
  onChange,
  onRemove,
}: {
  row: CustomRow;
  entryId: string | null;
  problems: Problems;
  onChange: (row: CustomRow) => void;
  onRemove: () => void;
}) {
  const id = useId();
  const [shownFor, setShownFor] = useState<number | null>(null);
  const box = useRef<HTMLFieldSetElement>(null);
  const toInput = (change: () => void) =>
    moveFocus(box.current, change, () => document.getElementById(`${id}-value`));
  const label = row.name.trim() || "New field";
  // The stored value is found by name and kind, so both wait until it is loaded.
  const kept = row.value.mode === "keep" && entryId !== null && row.stored !== null;
  const nameProblem = problems[`name-${row.key}`];
  const valueProblem = problems[`value-${row.key}`];
  const setValue = (value: string, changed = true) =>
    onChange({ ...row, value: { mode: "set", value, changed } });
  return (
    <fieldset ref={box} className="border-l-2 pl-4">
      <legend className="sr-only">{label}</legend>
      <div className="flex items-end gap-2">
        <div className="min-w-0 flex-1">
          <label htmlFor={`${id}-name`} className="mb-1.5 block text-muted-foreground text-xs">
            Field name
          </label>
          <Input
            id={`${id}-name`}
            data-field-name
            value={row.name}
            readOnly={kept}
            aria-invalid={nameProblem !== undefined}
            aria-describedby={`${id}-help`}
            onChange={(event) => onChange({ ...row, name: event.target.value })}
            {...plain}
            className={cn("text-sm", kept && "text-muted-foreground")}
          />
        </div>
        <span className="flex h-9 items-center gap-2">
          <Checkbox
            id={`${id}-hidden`}
            checked={row.hidden}
            disabled={kept}
            onCheckedChange={(checked) => {
              setShownFor(null);
              onChange({ ...row, hidden: checked === true });
            }}
          />
          <label htmlFor={`${id}-hidden`}>Hidden</label>
        </span>
        <IconButton label={`Remove field ${label}`} size="icon" data-remove-field onClick={onRemove}>
          <XIcon />
        </IconButton>
      </div>
      <p
        id={`${id}-help`}
        className={cn("mt-1.5", nameProblem ? "text-destructive" : "text-muted-foreground")}
      >
        {nameProblem ?? (kept ? "Reveal or replace the value to rename this field." : null)}
      </p>
      <div className="mt-2">
        {kept && row.stored ? (
          <StoredSecret
            id={entryId}
            field={{ kind: "custom", name: row.stored.name }}
            label={label}
            onLoad={(value) =>
              toInput(() => {
                setValue(value, false);
                setShownFor(Date.now());
              })
            }
            onReplace={() =>
              toInput(() => {
                setShownFor(null);
                setValue("");
              })
            }
          />
        ) : (
          <>
            <label htmlFor={`${id}-value`} className="mb-1.5 block text-muted-foreground text-xs">
              Value
            </label>
            {row.hidden ? (
              <SecretInput
                id={`${id}-value`}
                label={label}
                value={row.value.mode === "set" ? row.value.value : ""}
                shownFor={shownFor}
                invalid={valueProblem !== undefined}
                describedBy={valueProblem && `${id}-value-problem`}
                onChange={(value) => setValue(value)}
              />
            ) : (
              <Input
                id={`${id}-value`}
                value={row.value.mode === "set" ? row.value.value : ""}
                aria-invalid={valueProblem !== undefined}
                aria-describedby={valueProblem && `${id}-value-problem`}
                onChange={(event) => setValue(event.target.value)}
                {...plain}
              />
            )}
            <Problem id={`${id}-value-problem`}>{valueProblem}</Problem>
          </>
        )}
      </div>
    </fieldset>
  );
}

type Blocked = "changed" | "trashed" | "deleted" | null;

/** Mount with a new key for each target. Unmounting drops every typed secret. */
export function EntryEditor({ target }: { target: EditorTarget }) {
  const { entry, kind } = target;
  const store = useVaultStore();
  const list = useVault((state) => state.list);
  const [draft, setDraft] = useState<Draft>(() => draftOf(entry, store.getState().query));
  const [problems, setProblems] = useState<Problems>({});
  const [blocked, setBlocked] = useState<Blocked>(null);
  const [saving, setSaving] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const title = useRef<HTMLInputElement>(null);
  const nextKey = useRef(1000);
  const addField = useRef<HTMLButtonElement>(null);
  const favoriteId = useId();
  useFocusTarget("editor", title);

  const patch = (change: Partial<Draft>) => {
    setDraft((draft) => ({ ...draft, ...change }));
    store.getState().setDirty(true);
  };
  /** Loading a stored secret into the form is not a change to it. */
  const patchSecret = (name: "password" | "notes", field: SecretField) =>
    field.mode === "set" && !field.changed
      ? setDraft((draft) => ({ ...draft, [name]: field }))
      : patch({ [name]: field });
  const patchRow = (row: CustomRow) => {
    const before = draft.custom.find(({ key }) => key === row.key);
    const loaded = before?.value.mode === "keep" && row.value.mode === "set" && !row.value.changed;
    setDraft((draft) => ({
      ...draft,
      custom: draft.custom.map((other) => (other.key === row.key ? row : other)),
    }));
    if (!loaded) store.getState().setDirty(true);
  };

  /** Focus goes to the button that removes the next field, or the one before, or to "Add field". */
  const removeRow = (removed: number) => {
    const at = draft.custom.findIndex(({ key }) => key === removed);
    moveFocus(
      form.current,
      () => patch({ custom: draft.custom.filter(({ key }) => key !== removed) }),
      () => {
        const left = form.current?.querySelectorAll<HTMLElement>("[data-remove-field]");
        return left?.[Math.min(at, left.length - 1)] ?? addField.current;
      },
    );
  };

  // Go to the first field that needs attention, once the form is not inert any more.
  useEffect(() => {
    if (saving) return;
    if (blocked || Object.keys(problems).length > 0)
      form.current?.querySelector<HTMLElement>('[aria-invalid="true"], [role="alert"]')?.focus();
  }, [problems, blocked, saving]);
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (!modifierHeld(event) || event.shiftKey || event.key.toLowerCase() !== "s") return;
      event.preventDefault();
      if (!document.querySelector('[role="alertdialog"], [role="dialog"]')) form.current?.requestSubmit();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  /** The entry behind this editor is gone, so nothing may show it once the editor closes. */
  const deleted = () => {
    store.setState({ selected: null, detail: null });
    setBlocked("deleted");
  };
  /** Find out what a conflict means for this entry. Nothing has been saved. */
  const explainConflict = async () => {
    void store.getState().refresh();
    if (!entry) {
      setProblems({
        form: "Another program changed the vault, so this entry was not saved yet. Save it again.",
      });
      return;
    }
    try {
      const current = await api.entry(entry.id);
      // Leaving the editor must not bring back the outdated entry.
      store.setState({ detail: current });
      if (current.revision === entry.revision)
        setProblems({
          form: "Another program changed the vault, but not this entry. Your changes are not saved yet. Save them again.",
        });
      else setBlocked(current.trashedAt === null ? "changed" : "trashed");
    } catch (error) {
      const failure = store.getState().fail(error);
      if (failure.code === "notFound") deleted();
      else setProblems({ form: errorText(failure) });
    }
  };

  const save = async () => {
    if (saving) return;
    const found = problemsIn(draft, kind);
    setProblems(found);
    if (Object.keys(found).length > 0) return;
    setSaving(true);
    try {
      const saved = await store.getState().save(toEntryDraft(draft, kind, entry), target.key);
      await store.getState().saved(saved, target.key);
    } catch (error) {
      const failure = store.getState().fail(toAppError(error));
      if (failure.code === "conflict") await explainConflict();
      else if (failure.code === "notFound") {
        deleted();
        void store.getState().refresh();
      } else if (failure.code === "invalidInput") setProblems(problemsFrom(failure));
      else setProblems({ form: `${errorText(failure)} Your changes are not saved.` });
    } finally {
      setSaving(false);
    }
  };

  const cancel = () => {
    const { guard, focusOn, selected } = store.getState();
    guard(() => focusOn(selected === null ? "list" : "detail"));
  };

  const login = kind === "login";
  const heading = `${entry ? "Edit" : "New"} ${login ? "login" : "secure note"}`;
  const notes = (
    <NotesField
      label={login ? "Notes" : "Note"}
      entryId={entry?.hasNotes ? entry.id : null}
      field={draft.notes}
      problem={problems.notes}
      onChange={(field) => patchSecret("notes", field)}
    />
  );

  return (
    <form
      ref={form}
      aria-label={heading}
      aria-busy={saving}
      noValidate
      autoComplete="off"
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
      className="flex min-h-0 flex-1 flex-col"
    >
      <div className="flex min-h-12 shrink-0 items-center gap-2 border-b px-4">
        <h2 className="mr-auto truncate font-semibold">{heading}</h2>
        <Button type="button" size="sm" variant="ghost" onClick={cancel}>
          Cancel
        </Button>
        <Button type="submit" size="sm" title={shortcut("S")} disabled={blocked !== null || saving}>
          {saving ? "Saving…" : "Save"}
        </Button>
      </div>
      <div
        inert={saving}
        className="relative min-h-0 flex-1 overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin]"
      >
        <div className="mx-auto max-w-2xl space-y-5 px-6 pt-5 pb-20">
          {(problems.form || blocked) && (
            <div
              role="alert"
              tabIndex={-1}
              className="rounded-md border border-warning bg-muted px-3 py-2.5 outline-none"
            >
              {blocked === "changed" && (
                <>
                  <p className="font-medium">This entry changed after you opened it.</p>
                  <p className="mt-1">
                    Your changes were not saved. Loading the current version discards them; copy anything you
                    want to keep first.
                  </p>
                  <Button
                    type="button"
                    size="sm"
                    className="mt-3"
                    onClick={() => store.getState().reloadEditor()}
                  >
                    Load current version
                  </Button>
                </>
              )}
              {blocked === "trashed" && (
                <>
                  <p className="font-medium">This entry was moved to the trash after you opened it.</p>
                  <p className="mt-1">
                    Your changes were not saved. Restore the entry to edit it. Showing it discards your
                    changes; copy anything you want to keep first.
                  </p>
                  <Button
                    type="button"
                    size="sm"
                    className="mt-3"
                    onClick={() => store.getState().reloadEditor()}
                  >
                    Show it in the trash
                  </Button>
                </>
              )}
              {blocked === "deleted" && (
                <>
                  <p className="font-medium">This entry is no longer in the vault.</p>
                  <p className="mt-1">
                    Your changes were not saved. Copy anything you want to keep, then cancel and create a new
                    entry.
                  </p>
                </>
              )}
              {!blocked && problems.form}
            </div>
          )}
          <TextField
            ref={title}
            label="Title"
            value={draft.title}
            problem={problems.title}
            onChange={(title) => patch({ title })}
          />
          {login && (
            <>
              <TextField
                label="Username"
                value={draft.username}
                problem={problems.username}
                onChange={(username) => patch({ username })}
              />
              <PasswordField
                entryId={entry?.hasPassword ? entry.id : null}
                field={draft.password}
                problem={problems.password}
                onChange={(field) => patchSecret("password", field)}
              />
              <TextField
                label="URL"
                inputMode="url"
                value={draft.url}
                problem={problems.url}
                onChange={(url) => patch({ url })}
              />
            </>
          )}
          {!login && notes}
          <TextField
            label="Category"
            list="known-categories"
            value={draft.category}
            problem={problems.category}
            onChange={(category) => patch({ category })}
          />
          <datalist id="known-categories">
            {list?.categories.map(({ name }) => (
              <option key={name} value={name} />
            ))}
          </datalist>
          <TagsField
            tags={draft.tags}
            suggestions={list?.tags.map(({ name }) => name) ?? []}
            problem={problems.tags}
            onTyping={() => store.getState().setDirty(true)}
            onChange={(tags) => patch({ tags })}
          />
          <div className="flex items-center gap-2.5">
            <Checkbox
              id={favoriteId}
              checked={draft.favorite}
              onCheckedChange={(checked) => patch({ favorite: checked === true })}
            />
            <label htmlFor={favoriteId}>Favorite</label>
          </div>
          {login && notes}
          <section aria-label="Custom fields" className="space-y-4">
            <h3 className="font-medium">Custom fields</h3>
            {draft.custom.map((row) => (
              <CustomField
                key={row.key}
                row={row}
                entryId={entry?.id ?? null}
                problems={problems}
                onChange={patchRow}
                onRemove={() => removeRow(row.key)}
              />
            ))}
            {problems.customFields && (
              <p role="alert" tabIndex={-1} className="text-destructive outline-none">
                {problems.customFields}
              </p>
            )}
            <Button
              ref={addField}
              type="button"
              size="sm"
              variant="outline"
              disabled={draft.custom.length >= MAX_CUSTOM_FIELDS}
              onClick={() => {
                const key = nextKey.current++;
                patch({
                  custom: [
                    ...draft.custom,
                    {
                      key,
                      name: "",
                      hidden: false,
                      stored: null,
                      value: { mode: "set", value: "", changed: false },
                    },
                  ],
                });
                requestAnimationFrame(() => {
                  const names = form.current?.querySelectorAll<HTMLElement>("[data-field-name]");
                  names?.[names.length - 1]?.focus();
                });
              }}
            >
              <PlusIcon />
              Add field
            </Button>
          </section>
        </div>
      </div>
    </form>
  );
}
