// The interface's view of the Rust commands. Mirrors crates/vault-app/src/model.rs
// and apps/desktop/src-tauri/src/lib.rs. Change all three together.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type ErrorCode =
  | "locked"
  | "nothingChosen"
  | "wrongPassphrase"
  | "wrongRecoveryPassphrase"
  | "weakPassphrase"
  | "notFound"
  | "conflict"
  | "busy"
  | "dialogOpen"
  | "alreadyExists"
  | "unsupportedFile"
  | "damaged"
  | "invalidInput"
  | "io"
  | "clipboard"
  | "internal";

export interface AppError {
  code: ErrorCode;
  field?: string;
}

export interface AppInfo {
  version: string;
  experimental: boolean;
}

export type SessionPhase = "noVault" | "locked" | "unlocked";
export interface VaultRef {
  name: string;
  location: string;
}
export interface SessionView {
  phase: SessionPhase;
  vault: VaultRef | null;
}
/** `changed`: another program changed the passphrase or key, or replaced the file. */
export type LockReason = "user" | "idle" | "sleep" | "changed";

export type EntryKind = "login" | "note";
export type View = "all" | "logins" | "notes" | "favorites" | "trash";
export interface ListQuery {
  view: View;
  text: string;
  category: string | null;
  tag: string | null;
}
export interface EntrySummary {
  id: string;
  kind: EntryKind;
  title: string;
  username: string;
  host: string | null;
  category: string | null;
  favorite: boolean;
  modified: number;
}
export interface NamedCount {
  name: string;
  count: number;
}
export interface EntryList {
  entries: EntrySummary[];
  categories: NamedCount[];
  tags: NamedCount[];
}
export interface Overview {
  logins: number;
  notes: number;
  favorites: number;
  trashed: number;
  withoutPassword: EntrySummary[];
  shortPasswords: EntrySummary[];
  reusedPasswords: { entries: EntrySummary[] }[];
  recent: EntrySummary[];
}
export interface EntryDetail {
  id: string;
  kind: EntryKind;
  revision: string;
  title: string;
  username: string;
  url: string;
  category: string | null;
  tags: string[];
  favorite: boolean;
  hasPassword: boolean;
  hasNotes: boolean;
  customFields: { name: string; hidden: boolean; value: string | null }[];
  history: { index: number; replacedAt: number }[];
  created: number;
  modified: number;
  trashedAt: number | null;
  /** Only in the answer to a save: the replaced password did not fit, so all former ones are gone. */
  historyDropped: boolean;
}
export type FieldRef =
  | { kind: "username" | "url" | "password" | "notes" }
  | { kind: "custom"; name: string }
  | { kind: "history"; index: number; revision: string };
export type SecretEdit = { action: "keep" } | { action: "set"; value: string };
export interface EntryDraft {
  id: string | null;
  revision: string | null;
  kind: EntryKind;
  title: string;
  username: string;
  url: string;
  category: string | null;
  tags: string[];
  favorite: boolean;
  password: SecretEdit;
  notes: SecretEdit;
  customFields: { name: string; hidden: boolean; value: SecretEdit }[];
}
export interface GeneratorOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
}
export type Theme = "system" | "light" | "dark";
export interface Settings {
  theme: Theme;
  /** 1 to 120. */
  autoLockMinutes: number;
  /** 10 to 300. */
  clipboardSeconds: number;
  lockOnMinimize: boolean;
  hideFromCapture: boolean;
  generator: GeneratorOptions;
}
export interface PackageInfo {
  file: VaultRef;
  records: number;
}
/**
 * `removed`: the copied value is gone. `replaced`: something else had already
 * taken its place. `nothing`: no copied value was waiting. `failed`: another
 * program holds the clipboard, and the value may still be there.
 */
export type ClipboardResult = "removed" | "replaced" | "nothing" | "failed";
export interface Copied {
  clearsInSeconds: number;
}

// A command that opens a native dialog resolves to null when the user cancels.
export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),

  session: () => invoke<SessionView>("session_get"),
  /** Pick where the new vault goes. Rust keeps the path for vaultCreate. */
  vaultChooseNew: () => invoke<VaultRef | null>("vault_choose_new"),
  vaultCreate: (passphrase: string) => invoke<SessionView>("vault_create", { passphrase }),
  /** Pick an existing vault or backup file and select it, locked. */
  vaultOpen: () => invoke<SessionView | null>("vault_open"),
  vaultClose: () => invoke<SessionView>("vault_close"),
  unlock: (passphrase: string) => invoke<SessionView>("session_unlock", { passphrase }),
  lock: () => invoke<void>("session_lock"),
  /** Report user activity. Call at most every few seconds. */
  touch: () => invoke<void>("session_touch"),

  list: (query: ListQuery) => invoke<EntryList>("entry_list", { query }),
  overview: () => invoke<Overview>("vault_overview"),
  entry: (id: string) => invoke<EntryDetail>("entry_get", { id }),
  /** Only in direct response to a user action. */
  reveal: (id: string, field: FieldRef) => invoke<string>("entry_reveal", { id, field }),
  copy: (id: string, field: FieldRef) => invoke<Copied>("entry_copy", { id, field }),
  save: (draft: EntryDraft) => invoke<EntryDetail>("entry_save", { draft }),
  setFavorite: (id: string, favorite: boolean) => invoke<EntryDetail>("entry_set_favorite", { id, favorite }),
  trash: (id: string) => invoke<void>("entry_trash", { id }),
  untrash: (id: string) => invoke<EntryDetail>("entry_untrash", { id }),
  purge: (id: string) => invoke<void>("entry_purge", { id }),
  /** Delete the former passwords. Earlier backups keep them. */
  clearHistory: (id: string) => invoke<EntryDetail>("entry_clear_history", { id }),
  emptyTrash: () => invoke<number>("trash_empty"),

  generate: (options: GeneratorOptions) => invoke<string>("password_generate", { options }),
  /** Copy a password the generator just showed. */
  copyGenerated: (value: string) => invoke<Copied>("password_copy", { value }),
  clearClipboard: () => invoke<Exclude<ClipboardResult, "failed">>("clipboard_clear"),

  changePassphrase: (current: string, next: string) =>
    invoke<void>("vault_change_passphrase", { current, next }),
  rotateKey: (passphrase: string) => invoke<void>("vault_rotate_key", { passphrase }),
  /** These two open a save dialog first. */
  backUp: (passphrase: string) => invoke<PackageInfo | null>("vault_back_up", { passphrase }),
  exportRecovery: (passphrase: string, recovery: string) =>
    invoke<PackageInfo | null>("recovery_export", { passphrase, recovery }),
  /** Pick a package. Rust keeps the path for the next two commands. */
  recoveryChoose: () => invoke<VaultRef | null>("recovery_choose"),
  recoveryVerify: (recovery: string, passphrase: string) =>
    invoke<PackageInfo>("recovery_verify", { recovery, passphrase }),
  /** Opens a save dialog for the new vault, then selects it, locked. */
  recoveryRestore: (recovery: string, passphrase: string) =>
    invoke<PackageInfo | null>("recovery_restore", { recovery, passphrase }),

  settings: () => invoke<Settings>("settings_get"),
  setSettings: (settings: Settings) => invoke<Settings>("settings_set", { settings }),
};

export const events = {
  /** The session ended in Rust. Drop all vault state at once. */
  onLocked: (run: (reason: LockReason) => void): Promise<UnlistenFn> =>
    listen<LockReason>("session-locked", (event) => run(event.payload)),
  /** The clipboard limit passed. After "failed" Rust keeps trying and reports how it ended. */
  onClipboard: (run: (result: ClipboardResult) => void): Promise<UnlistenFn> =>
    listen<ClipboardResult>("clipboard-clear", (event) => run(event.payload)),
};

export function toAppError(error: unknown): AppError {
  if (typeof error === "object" && error !== null && "code" in error) return error as AppError;
  return { code: "internal" };
}
