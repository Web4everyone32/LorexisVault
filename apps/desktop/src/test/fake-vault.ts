// A stateful stand-in for the Rust commands, for tests and for looking at the
// interface in a browser. Synthetic data only. Nothing in the application
// imports it.
import type {
  AppError,
  EntryDetail,
  EntryDraft,
  EntrySummary,
  FieldRef,
  ListQuery,
  NamedCount,
  Settings,
} from "@/lib/contract";

export interface StoredEntry {
  id: string;
  revision: number;
  title: string;
  username: string;
  url: string;
  category: string | null;
  tags: string[];
  favorite: boolean;
  password: string;
  notes: string;
  customFields: { name: string; hidden: boolean; value: string }[];
  history: { password: string; replacedAt: number }[];
  created: number;
  modified: number;
  trashedAt: number | null;
}

type Args = Record<string, unknown>;
type Handler = (args: Args) => unknown;

export const NOW = 1_790_000_000;

export function stored(id: string, over: Partial<StoredEntry> = {}): StoredEntry {
  return {
    id,
    revision: 1,
    title: id,
    username: "",
    url: "",
    category: null,
    tags: [],
    favorite: false,
    password: "",
    notes: "",
    customFields: [],
    history: [],
    created: NOW - 86_400 * 90,
    modified: NOW - 86_400,
    trashedAt: null,
    ...over,
  };
}

const kindOf = (entry: StoredEntry) =>
  entry.username || entry.url || entry.password ? ("login" as const) : ("note" as const);

const hostOf = (url: string) => /^https?:\/\/([^/:]+)/.exec(url)?.[1] ?? null;

function summary(entry: StoredEntry): EntrySummary {
  const { id, title, username, category, favorite, modified } = entry;
  return { id, kind: kindOf(entry), title, username, host: hostOf(entry.url), category, favorite, modified };
}

function detail(entry: StoredEntry): EntryDetail {
  return {
    ...summary(entry),
    revision: String(entry.revision),
    url: entry.url,
    tags: [...entry.tags],
    hasPassword: entry.password !== "",
    hasNotes: entry.notes !== "",
    customFields: entry.customFields.map(({ name, hidden, value }) => ({
      name,
      hidden,
      value: hidden ? null : value,
    })),
    history: entry.history.map(({ replacedAt }, index) => ({ index, replacedAt })),
    created: entry.created,
    trashedAt: entry.trashedAt,
    historyDropped: false,
  };
}

const fail = (code: AppError["code"], field?: string): never => {
  throw { code, field } satisfies AppError;
};

function counted(names: string[]): NamedCount[] {
  const counts = new Map<string, number>();
  for (const name of names) counts.set(name, (counts.get(name) ?? 0) + 1);
  return [...counts].map(([name, count]) => ({ name, count })).sort((a, b) => a.name.localeCompare(b.name));
}

export class FakeVault {
  calls: { command: string; args: Args }[] = [];
  /** Replace the answer to one command. */
  overrides = new Map<string, Handler>();
  phase: "locked" | "unlocked" = "unlocked";
  settings: Settings = {
    theme: "dark",
    autoLockMinutes: 5,
    clipboardSeconds: 30,
    lockOnMinimize: false,
    hideFromCapture: true,
    generator: { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true },
  };
  private listeners = new Map<string, number[]>();
  private callbacks = new Map<number, (event: unknown) => void>();
  private next = 1;

  constructor(public entries: StoredEntry[] = []) {}

  /** Stand in for the bridge that Tauri adds to the window. */
  install() {
    Object.assign(window, {
      __TAURI_INTERNALS__: {
        invoke: (command: string, args: Args = {}) => this.invoke(command, args),
        transformCallback: (run: (event: unknown) => void) => {
          this.callbacks.set(this.next, run);
          return this.next++;
        },
      },
      __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener: () => undefined },
    });
  }

  emit(event: string, payload?: unknown) {
    for (const id of this.listeners.get(event) ?? []) this.callbacks.get(id)?.({ event, id, payload });
  }

  called(command: string) {
    return this.calls.filter((call) => call.command === command).map((call) => call.args);
  }

  get(id: string): StoredEntry {
    return this.entries.find((entry) => entry.id === id) ?? fail("notFound");
  }

  async invoke(command: string, args: Args): Promise<unknown> {
    this.calls.push({ command, args });
    const override = this.overrides.get(command);
    if (override) return override(args);
    const id = args.id as string;
    switch (command) {
      case "plugin:event|listen": {
        const name = args.event as string;
        this.listeners.set(name, [...(this.listeners.get(name) ?? []), args.handler as number]);
        return this.next++;
      }
      case "app_info":
        return { version: "0.1.0", experimental: true };
      case "session_get":
        return { phase: this.phase, vault: { name: "Personal", location: "Documents" } };
      case "settings_get":
        return this.settings;
      case "session_lock":
        this.phase = "locked";
        this.emit("session-locked", "user");
        return undefined;
      case "entry_list":
        return this.list(args.query as ListQuery);
      case "vault_overview":
        return this.overview();
      case "entry_get":
        return detail(this.get(id));
      case "entry_reveal":
        return this.value(id, args.field as FieldRef);
      case "entry_copy":
        this.value(id, args.field as FieldRef);
        return { clearsInSeconds: this.settings.clipboardSeconds };
      case "password_copy":
        return { clearsInSeconds: this.settings.clipboardSeconds };
      case "entry_save":
        return this.save(args.draft as EntryDraft);
      case "entry_set_favorite": {
        const entry = this.get(id);
        entry.favorite = args.favorite as boolean;
        entry.revision++;
        return detail(entry);
      }
      case "entry_clear_history": {
        const entry = this.get(id);
        entry.history = [];
        entry.revision++;
        return detail(entry);
      }
      case "clipboard_clear":
        return "removed";
      case "entry_trash":
        this.get(id).trashedAt = NOW;
        this.get(id).revision++;
        return undefined;
      case "entry_untrash":
        this.get(id).trashedAt = null;
        this.get(id).revision++;
        return detail(this.get(id));
      case "entry_purge":
        this.entries = this.entries.filter((entry) => entry !== this.get(id));
        return undefined;
      case "trash_empty": {
        const kept = this.entries.filter((entry) => entry.trashedAt === null);
        const removed = this.entries.length - kept.length;
        this.entries = kept;
        return removed;
      }
      case "password_generate": {
        const { length } = args.options as { length: number };
        return "Kx7#mQ2v!Rt9_Zp4&Wn6".repeat(7).slice(0, length);
      }
      default:
        return undefined;
    }
  }

  private list({ view, text, category, tag }: ListQuery) {
    const live = this.entries.filter((entry) => entry.trashedAt === null);
    const needle = text.trim().toLowerCase();
    const entries = (view === "trash" ? this.entries.filter((entry) => entry.trashedAt !== null) : live)
      .filter((entry) => view !== "logins" || kindOf(entry) === "login")
      .filter((entry) => view !== "notes" || kindOf(entry) === "note")
      .filter((entry) => view !== "favorites" || entry.favorite)
      .filter((entry) => category === null || entry.category === category)
      .filter((entry) => tag === null || entry.tags.includes(tag))
      .filter((entry) =>
        [entry.title, entry.username, entry.url, entry.category ?? "", ...entry.tags].some((value) =>
          value.toLowerCase().includes(needle),
        ),
      )
      .sort((a, b) => a.title.toLowerCase().localeCompare(b.title.toLowerCase()))
      .map(summary);
    return {
      entries,
      categories: counted(live.flatMap((entry) => entry.category ?? [])),
      tags: counted(live.flatMap((entry) => entry.tags)),
    };
  }

  private overview() {
    const live = this.entries.filter((entry) => entry.trashedAt === null);
    const logins = live.filter((entry) => kindOf(entry) === "login");
    const shared = new Map<string, StoredEntry[]>();
    for (const entry of logins)
      if (entry.password) shared.set(entry.password, [...(shared.get(entry.password) ?? []), entry]);
    return {
      logins: logins.length,
      notes: live.length - logins.length,
      favorites: live.filter((entry) => entry.favorite).length,
      trashed: this.entries.length - live.length,
      withoutPassword: logins.filter((entry) => !entry.password).map(summary),
      shortPasswords: logins.filter((entry) => entry.password && entry.password.length < 12).map(summary),
      reusedPasswords: [...shared.values()]
        .filter((group) => group.length > 1)
        .map((group) => ({ entries: group.map(summary) })),
      recent: [...live]
        .sort((a, b) => b.modified - a.modified)
        .slice(0, 6)
        .map(summary),
    };
  }

  private value(id: string, field: FieldRef): string {
    const entry = this.get(id);
    switch (field.kind) {
      case "custom":
        return entry.customFields.find(({ name }) => name === field.name)?.value ?? fail("notFound");
      case "history":
        if (field.revision !== String(entry.revision)) fail("conflict");
        return entry.history[field.index]?.password ?? fail("notFound");
      default:
        return entry[field.kind];
    }
  }

  private save(draft: EntryDraft): EntryDetail {
    if (!draft.title.trim()) fail("invalidInput", "title");
    const old = draft.id === null ? null : this.get(draft.id);
    if (old && String(old.revision) !== draft.revision) fail("conflict");
    const password = draft.password.action === "set" ? draft.password.value : (old?.password ?? "");
    const customFields = draft.customFields
      .map(({ name, hidden, value }) => {
        if (value.action === "set") return { name, hidden, value: value.value };
        const kept = old?.customFields.find((field) => field.name === name);
        return kept && kept.hidden === hidden ? kept : fail("invalidInput", "customFields");
      })
      .sort((a, b) => a.name.localeCompare(b.name));
    const entry = stored(old?.id ?? `new-${this.next++}`, {
      ...old,
      revision: (old?.revision ?? 0) + 1,
      title: draft.title,
      username: draft.username,
      url: draft.url,
      category: draft.category,
      tags: [...draft.tags].sort(),
      favorite: draft.favorite,
      password,
      notes: draft.notes.action === "set" ? draft.notes.value : (old?.notes ?? ""),
      customFields,
      history:
        old?.password && old.password !== password
          ? [{ password: old.password, replacedAt: NOW }, ...old.history]
          : (old?.history ?? []),
      created: old?.created ?? NOW,
      modified: NOW,
    });
    if (draft.kind !== kindOf(entry)) fail("invalidInput", "kind");
    this.entries = [...this.entries.filter(({ id }) => id !== entry.id), entry];
    return detail(entry);
  }
}

/** A small vault that shows every feature. */
export function sampleEntries(): StoredEntry[] {
  const day = 86_400;
  const login = (id: string, title: string, username: string, url: string, over: Partial<StoredEntry> = {}) =>
    stored(id, { title, username, url, password: `Synth-${id}-pass-2k9!`, ...over });
  return [
    login("e01", "Birchwood Bank", "m.okafor", "https://bank.birchwood.example/signin", {
      category: "Finance",
      tags: ["household", "two-person"],
      favorite: true,
      password: "vR7!q0Lw#92nTzO1-Kd",
      notes: "Branch code 041.\nAsk for the business desk, not the general line.",
      customFields: [
        { name: "Customer number", hidden: false, value: "4471 0092 18" },
        { name: "Telephone PIN", hidden: true, value: "synthetic-pin-8841" },
      ],
      history: [
        { password: "synthetic-old-one-77", replacedAt: NOW - day * 40 },
        { password: "synthetic-old-two-12", replacedAt: NOW - day * 300 },
      ],
      created: NOW - day * 420,
      modified: NOW - day * 2,
    }),
    login("e02", "Cobalt Cloud console", "ops@cobalt.example", "https://console.cobalt.example", {
      category: "Work",
      tags: ["infrastructure"],
      favorite: true,
      modified: NOW - day * 5,
    }),
    login("e03", "Fern & Fable library", "marlowe", "https://library.example", {
      category: "Reading",
      password: "fern2019",
      modified: NOW - day * 12,
    }),
    login("e04", "Harbour ferry pass", "marlowe@mail.example", "https://ferry.example/account", {
      category: "Travel",
      tags: ["household"],
      password: "",
    }),
    login("e05", "Kestrel mail", "marlowe@mail.example", "https://mail.example", {
      category: "Personal",
      favorite: true,
      password: "shared-synthetic-secret",
      modified: NOW - 3600 * 3,
    }),
    login("e06", "Kestrel calendar", "marlowe@mail.example", "https://calendar.example", {
      category: "Personal",
      password: "shared-synthetic-secret",
    }),
    stored("e07", {
      title: "Home network",
      notes: "Router admin is on the label under the shelf.",
      category: "Household",
      tags: ["household"],
      modified: NOW - day * 8,
    }),
    stored("e08", { title: "Passport renewal", notes: "Synthetic reference 00-1182", category: "Travel" }),
    login(
      "e09",
      "Registry of Unusually Long Organisation Names and Affiliated Societies",
      "a.very.long.username.that.keeps.going@subdomain.organisation.example",
      "https://registry.organisation.example",
      {
        category: "Work",
        tags: ["infrastructure", "two-person"],
      },
    ),
    login("e10", "Tidewater energy", "88120034", "https://tidewater.example", { category: "Household" }),
    login("e11", "Volt transit card", "marlowe", "https://volt.example", { category: "Travel" }),
    login("e12", "Zephyr hosting", "root", "ssh://zephyr.example", {
      category: "Work",
      tags: ["infrastructure"],
    }),
    login("e13", "Old forum account", "marlowe_old", "https://forum.example", { trashedAt: NOW - day * 3 }),
    login("e14", "Closed shop", "marlowe", "https://shop.example", { trashedAt: NOW - day * 9 }),
  ];
}
