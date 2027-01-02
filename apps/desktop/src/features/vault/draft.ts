import type { AppError, EntryDetail, EntryDraft, EntryKind, SecretEdit } from "@/lib/contract";

/**
 * A secret in the editor. `keep` has not been loaded. After `reveal` it holds
 * the stored value but is still saved as `keep` until the user changes it.
 */
export type SecretField = { mode: "keep" } | { mode: "set"; value: string; changed: boolean };

export interface CustomRow {
  key: number;
  name: string;
  hidden: boolean;
  value: SecretField;
  /** The stored field behind this row, or null for a new one. */
  stored: { name: string; hidden: boolean } | null;
}

export interface Draft {
  title: string;
  username: string;
  url: string;
  category: string;
  tags: string[];
  favorite: boolean;
  password: SecretField;
  notes: SecretField;
  custom: CustomRow[];
}

export const EMPTY_SECRET: SecretField = { mode: "set", value: "", changed: false };

export function draftOf(
  entry: EntryDetail | null,
  preset: { category: string | null; tag: string | null },
): Draft {
  if (!entry)
    return {
      title: "",
      username: "",
      url: "",
      category: preset.category ?? "",
      tags: preset.tag === null ? [] : [preset.tag],
      favorite: false,
      password: EMPTY_SECRET,
      notes: EMPTY_SECRET,
      custom: [],
    };
  return {
    title: entry.title,
    username: entry.username,
    url: entry.url,
    category: entry.category ?? "",
    tags: entry.tags,
    favorite: entry.favorite,
    password: entry.hasPassword ? { mode: "keep" } : EMPTY_SECRET,
    notes: entry.hasNotes ? { mode: "keep" } : EMPTY_SECRET,
    custom: entry.customFields.map(({ name, hidden, value }, index) => ({
      key: index,
      name,
      hidden,
      stored: { name, hidden },
      value: value === null ? { mode: "keep" } : { mode: "set", value, changed: false },
    })),
  };
}

const edit = (field: SecretField): SecretEdit =>
  field.mode === "set" && field.changed ? { action: "set", value: field.value } : { action: "keep" };

/** Tidy only what the user typed. A stored text may have outer spaces, and losing them would be a silent change. */
const typed = (text: string, stored: string | null | undefined) => (text === stored ? text : text.trim());

/** The name a row is saved under: an unedited one stays exactly as stored, because `keep` finds the field by it. */
const rowName = ({ name, stored }: CustomRow) => typed(name, stored?.name);

/** `keep` names the stored field, so it is only right while name and kind are the stored ones. */
function customEdit(row: CustomRow): SecretEdit {
  const { hidden, value, stored } = row;
  if (value.mode === "keep") return { action: "keep" };
  const same = stored?.name === rowName(row) && stored.hidden === hidden;
  return same && !value.changed ? { action: "keep" } : { action: "set", value: value.value };
}

export function toEntryDraft(draft: Draft, kind: EntryKind, entry: EntryDetail | null): EntryDraft {
  const login = kind === "login";
  return {
    id: entry?.id ?? null,
    revision: entry?.revision ?? null,
    kind,
    title: typed(draft.title, entry?.title),
    username: login ? typed(draft.username, entry?.username) : "",
    url: login ? typed(draft.url, entry?.url) : "",
    category: typed(draft.category, entry?.category) || null,
    tags: draft.tags,
    favorite: draft.favorite,
    password: login ? edit(draft.password) : { action: "keep" },
    notes: edit(draft.notes),
    customFields: draft.custom.map((row) => ({
      name: rowName(row),
      hidden: row.hidden,
      value: customEdit(row),
    })),
  };
}

/** Messages by field: "title", "customFields", "form", or "name-3" for one custom row. */
export type Problems = Record<string, string>;

const KIB = 1024;
const bytes = (text: string) => new TextEncoder().encode(text).length;
const secretBytes = (field: SecretField) => (field.mode === "set" ? bytes(field.value) : 0);

export const MAX_TAGS = 64;
export const MAX_CUSTOM_FIELDS = 32;

/** The limits of vault-core, checked early so that the message is specific. */
export function problemsIn(draft: Draft, kind: EntryKind): Problems {
  const problems: Problems = {};
  const title = draft.title.trim();
  if (!title) problems.title = "Enter a title.";
  else if ([...title].length > 256) problems.title = "Use at most 256 characters.";
  if (kind === "login") {
    if (bytes(draft.username) > KIB) problems.username = "This username is too long.";
    if (bytes(draft.url) > 4 * KIB) problems.url = "This URL is too long.";
    if (secretBytes(draft.password) > 4 * KIB) problems.password = "This password is too long.";
    const hasPassword = draft.password.mode === "keep" || draft.password.value !== "";
    if (!draft.username.trim() && !draft.url.trim() && !hasPassword)
      problems.username = "Enter a username, a password or a URL. For anything else, use a secure note.";
  }
  if (bytes(draft.category.trim()) > 64) problems.category = "This category name is too long.";
  if (draft.tags.length > MAX_TAGS) problems.tags = `Use at most ${MAX_TAGS} tags.`;
  else if (draft.tags.some((tag) => bytes(tag) > 64)) problems.tags = "One of these tags is too long.";
  if (secretBytes(draft.notes) > 32 * KIB) problems.notes = "These notes are too long.";
  const names = new Set<string>();
  for (const row of draft.custom) {
    const name = rowName(row);
    if (!name) problems[`name-${row.key}`] = "Enter a name, or remove this field.";
    else if ([...name].length > 64) problems[`name-${row.key}`] = "Use at most 64 characters.";
    else if (names.has(name)) problems[`name-${row.key}`] = "Another field has this name.";
    names.add(name);
    if (secretBytes(row.value) > 32 * KIB) problems[`value-${row.key}`] = "This value is too long.";
  }
  return problems;
}

/** Place an error from the service next to the field it names. */
export function problemsFrom(error: AppError): Problems {
  const field = (error.field ?? "").toLowerCase().replace(/[^a-z]/g, "");
  if (field.startsWith("custom")) return { customFields: "Check the names and values of these fields." };
  if (field === "tag" || field === "tags") return { tags: "Check these tags." };
  const known: Problems = {
    title: "Check this title.",
    username: "Check this username.",
    url: "Check this URL.",
    category: "Check this category.",
    password: "Check this password.",
    notes: "Check these notes.",
  };
  const message = known[field];
  return message
    ? { [field]: message }
    : {
        form: "LorexisVault did not accept this entry. Check its fields. An entry can hold at most 64 KB in total.",
      };
}
