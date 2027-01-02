import { createContext, useContext } from "react";
import { createStore, useStore } from "zustand";
import {
  type AppError,
  api,
  type ClipboardResult,
  type EntryDetail,
  type EntryDraft,
  type EntryKind,
  type EntryList,
  type FieldRef,
  type ListQuery,
  type Overview,
  toAppError,
  type View,
} from "@/lib/contract";
import { useSession } from "@/state/session";
import { errorText } from "./errors";

const SEARCH_DELAY = 150;

export const EVERYTHING: ListQuery = { view: "all", text: "", category: null, tag: null };

export interface Notice {
  id: number;
  text: string;
  tone: "info" | "error";
  /** Set after a copy: when the clipboard is due to be cleared. */
  clearsAt?: number;
  undo?: () => void;
}

const clearedText: Record<Exclude<ClipboardResult, "failed">, string> = {
  removed: "Clipboard cleared.",
  replaced: "The copied value was no longer on the clipboard.",
  nothing: "No copied value was waiting to be cleared.",
};

export interface EditorTarget {
  key: number;
  kind: EntryKind;
  /** Null for a new entry. */
  entry: EntryDetail | null;
}

export type FocusTarget = "list" | "detail" | "editor" | "search";

/**
 * Vault data of one unlocked session. The workspace creates the store and
 * drops it when it unmounts. It never holds a secret: revealed and edited
 * values stay in the component that shows them.
 */
export interface VaultState {
  query: ListQuery;
  list: EntryList | null;
  listBusy: boolean;
  listError: AppError | null;
  overview: Overview | null;
  overviewError: AppError | null;
  selected: string | null;
  detail: EntryDetail | null;
  detailError: AppError | null;
  /** At narrow widths, whether the detail covers the list. */
  detailOpen: boolean;
  editor: EditorTarget | null;
  /** The editor holds changes that are not saved. */
  dirty: boolean;
  /** What to do once the user agrees to discard those changes. */
  leaving: (() => void) | null;
  notice: Notice | null;
  focus: { target: FocusTarget; tick: number } | null;

  start: () => () => void;
  /** Run now, or after the user agrees to discard unsaved changes. */
  guard: (action: () => void) => void;
  answerLeaving: (discard: boolean) => void;
  focusOn: (target: FocusTarget) => void;
  notify: (notice: Omit<Notice, "id"> | null) => void;
  fail: (error: unknown) => AppError;

  refresh: () => Promise<void>;
  browse: (query: Partial<ListQuery>) => void;
  /** Narrow the current view by category or tag. */
  refine: (query: Pick<Partial<ListQuery>, "category" | "tag">) => void;
  search: (text: string) => void;
  select: (id: string | null, options?: { open?: boolean }) => void;
  back: () => void;
  /** Fetch the selected entry again, since other pages can change the vault. */
  reloadDetail: () => void;

  create: (kind: EntryKind) => void;
  /** Open the editor, after the answer to any change that is still on its way. */
  edit: () => Promise<void>;
  closeEditor: () => void;
  setDirty: (dirty: boolean) => void;
  saved: (entry: EntryDetail, editorKey: number) => Promise<void>;
  /** Replace the open editor with the stored state of its entry. */
  reloadEditor: () => Promise<void>;

  /** Save, and hold back editing until the answer brings the new revision. */
  save: (draft: EntryDraft, editorKey: number) => Promise<EntryDetail>;
  clearHistory: (id: string) => Promise<void>;
  /** A copy succeeded and will be cleared after so many seconds. */
  copied: (text: string, clearsInSeconds: number) => void;
  clipboardCleared: (result: ClipboardResult) => void;
  clearClipboard: () => Promise<void>;
  /** A reveal or a copy failed. An entry that changed meanwhile is loaded again. */
  failedRead: (error: unknown, what: "shown" | "copied") => void;
  copy: (id: string, field: FieldRef, label: string) => Promise<boolean>;
  copyPassword: () => void;
  setFavorite: (id: string, favorite: boolean) => Promise<void>;
  trash: (id: string) => Promise<void>;
  restore: (id: string) => Promise<void>;
  purge: (id: string) => Promise<void>;
  emptyTrash: () => Promise<void>;
  lock: () => Promise<void>;
}

export type VaultStore = ReturnType<typeof createVaultStore>;

export function createVaultStore() {
  let running = false;
  let counter = 0;
  let listRequest = 0;
  let overviewRequest = 0;
  let detailRequest = 0;
  let searchTimer: number | undefined;
  /** Settles, without failing, once every change on its way has been answered. */
  let changing: Promise<unknown> | null = null;

  const store = createStore<VaultState>()((set, get) => {
    async function loadList() {
      clearTimeout(searchTimer);
      const request = ++listRequest;
      set({ listBusy: true });
      try {
        const query = get().query;
        const list = await api.list(query);
        if (request !== listRequest || !running) return;
        // A filter whose last entry is gone would leave the user in a dead end.
        const known = (name: string | null, names: { name: string }[]) =>
          name === null || names.some((item) => item.name === name);
        if (!known(query.category, list.categories) || !known(query.tag, list.tags)) {
          set({ query: { ...query, category: null, tag: null } });
          return await loadList();
        }
        const { selected, editor } = get();
        const gone = selected !== null && !editor && !list.entries.some((entry) => entry.id === selected);
        set({ list, listBusy: false, listError: null });
        if (gone) clearSelection();
      } catch (error) {
        if (request === listRequest && running) set({ listBusy: false, listError: get().fail(error) });
      }
    }

    async function loadOverview() {
      const request = ++overviewRequest;
      try {
        const overview = await api.overview();
        if (request !== overviewRequest || !running) return;
        // Reading a field turns a malformed answer into the error state.
        set({ overview: overview.recent && overview, overviewError: null });
      } catch (error) {
        if (request === overviewRequest && running) set({ overviewError: toAppError(error) });
      }
    }

    async function loadDetail(id: string) {
      const request = ++detailRequest;
      set({ detail: null, detailError: null });
      try {
        const detail = await api.entry(id);
        if (request === detailRequest && running) set({ detail });
      } catch (error) {
        if (request === detailRequest && running) set({ detailError: get().fail(error) });
      }
    }

    function clearSelection() {
      detailRequest++;
      set({ selected: null, detail: null, detailError: null, detailOpen: false });
    }

    /** Load the selected entry again. Its controls are replaced, so focus goes to its title. */
    async function reloadSelected() {
      const { selected } = get();
      if (selected === null) return;
      await loadDetail(selected);
      if (running && get().selected === selected) get().focusOn("detail");
    }

    /** The answer to a change is newer than any detail still on its way. */
    function showChanged(detail: EntryDetail) {
      if (!running || get().selected !== detail.id) return;
      detailRequest++;
      set({ detail, detailError: null });
    }

    function track<T>(work: Promise<T>): Promise<T> {
      const all: Promise<unknown> = Promise.allSettled([changing, work]).then(() => {
        if (changing === all) changing = null;
      });
      changing = all;
      return work;
    }

    async function perform(run: () => Promise<Omit<Notice, "id" | "tone"> | undefined>, focusList: boolean) {
      try {
        const done = await run();
        if (!running) return;
        if (done) get().notify({ ...done, tone: "info" });
        if (focusList) clearSelection();
      } catch (error) {
        if (!running) return;
        const { code } = get().fail(error);
        get().notify({ text: errorText(toAppError(error)), tone: "error" });
        if (code === "conflict" || code === "notFound") await reloadSelected();
      }
    }

    /** Make a change, then show what the vault holds, also after a failure. */
    async function change(run: () => Promise<Omit<Notice, "id" | "tone"> | undefined>, focusList = false) {
      await track(perform(run, focusList));
      if (!running) return;
      await get().refresh();
      if (focusList && running) get().focusOn("list");
    }

    function openEditor(kind: EntryKind, entry: EntryDetail | null) {
      set({ editor: { key: ++counter, kind, entry }, dirty: false, detailOpen: true });
      get().focusOn("editor");
    }

    return {
      query: EVERYTHING,
      list: null,
      listBusy: false,
      listError: null,
      overview: null,
      overviewError: null,
      selected: null,
      detail: null,
      detailError: null,
      detailOpen: false,
      editor: null,
      dirty: false,
      leaving: null,
      notice: null,
      focus: null,

      start: () => {
        running = true;
        void get().refresh();
        return () => {
          running = false;
          clearTimeout(searchTimer);
        };
      },

      guard: (action) => {
        const { editor, dirty } = get();
        if (editor && dirty) {
          set({ leaving: action });
          return;
        }
        if (editor) get().closeEditor();
        action();
      },
      answerLeaving: (discard) => {
        const action = get().leaving;
        set({ leaving: null });
        if (!discard || !action) return;
        get().closeEditor();
        action();
      },
      focusOn: (target) => set({ focus: { target, tick: ++counter } }),
      notify: (notice) => set({ notice: notice && { ...notice, id: ++counter } }),
      fail: (cause) => {
        const error = toAppError(cause);
        // Either error can mean that the session has ended, so ask the service.
        const maybeLocked = error.code === "locked" || error.code === "conflict";
        if (maybeLocked && useSession.getState().session?.phase === "unlocked") {
          api
            .session()
            .then((session) => {
              if (session.phase === "unlocked") return;
              if (useSession.getState().session?.phase === "unlocked")
                useSession.getState().setSession(session);
            })
            .catch(() => undefined);
        }
        return error;
      },

      refresh: async () => {
        await Promise.all([loadList(), loadOverview()]);
      },
      browse: (query) => {
        set({ query: { ...EVERYTHING, ...query }, detailOpen: false });
        void loadList();
      },
      refine: (query) => {
        set((state) => ({ query: { ...state.query, ...query } }));
        void loadList();
      },
      search: (text) => {
        set((state) => ({
          query: { ...state.query, text },
          detailOpen: state.editor ? state.detailOpen : false,
        }));
        clearTimeout(searchTimer);
        // Answers to the previous text no longer count.
        listRequest++;
        searchTimer = window.setTimeout(loadList, SEARCH_DELAY);
      },
      select: (id, { open = false } = {}) => {
        if (id === null) return clearSelection();
        const changed = id !== get().selected;
        set((state) => ({ selected: id, detailOpen: open || state.detailOpen, focus: null }));
        if (changed || get().detailError) void loadDetail(id);
      },
      reloadDetail: () => {
        const { selected, editor } = get();
        if (selected !== null && !editor) void loadDetail(selected);
      },
      back: () => {
        set({ detailOpen: false });
        get().focusOn("list");
      },

      create: (kind) =>
        get().guard(() => {
          useSession.getState().setPage("vault");
          openEditor(kind, null);
        }),
      edit: async () => {
        const { selected } = get();
        // Its answer has the revision to edit. The one shown now would only cause a conflict.
        while (changing) await changing;
        const { detail, editor } = get();
        if (!running || get().selected !== selected || useSession.getState().page !== "vault") return;
        if (detail && !editor && detail.trashedAt === null) openEditor(detail.kind, detail);
      },
      closeEditor: () =>
        set((state) => ({
          editor: null,
          dirty: false,
          detailOpen: state.detailOpen && state.selected !== null,
        })),
      setDirty: (dirty) => {
        if (get().dirty !== dirty) set({ dirty });
      },
      saved: async (entry, editorKey) => {
        if (!running) return;
        if (entry.historyDropped)
          // The tone of an error, because it stays until it is dismissed.
          get().notify({
            text: "Saved. The old password did not fit into this entry, so it was not kept, and all previous passwords are gone.",
            tone: "error",
          });
        else get().notify({ text: "Saved.", tone: "info" });
        if (get().editor?.key !== editorKey) return get().refresh();
        detailRequest++;
        set({
          editor: null,
          dirty: false,
          leaving: null,
          selected: entry.id,
          detail: entry,
          detailError: null,
          detailOpen: true,
        });
        get().focusOn("detail");
        // Keep the entry in sight if the current filter would hide it.
        const { query } = get();
        const visible = await api.list(query).then(
          (list) => list.entries.some(({ id }) => id === entry.id),
          () => true,
        );
        if (!running) return;
        if (!visible) set({ query: EVERYTHING });
        await get().refresh();
      },
      reloadEditor: async () => {
        const target = get().editor?.entry;
        if (!target) return;
        const before = get().editor?.key;
        void get().refresh();
        try {
          const entry = await api.entry(target.id);
          if (!running || get().editor?.key !== before) return;
          if (entry.trashedAt !== null) {
            detailRequest++;
            set({
              editor: null,
              dirty: false,
              query: { ...EVERYTHING, view: "trash" },
              selected: entry.id,
              detail: entry,
              detailError: null,
              detailOpen: true,
            });
            get().notify({ text: "This entry is in the trash now. Restore it to edit it.", tone: "info" });
            get().focusOn("detail");
            return await get().refresh();
          }
          set({ detail: entry });
          openEditor(entry.kind, entry);
        } catch (error) {
          if (!running || get().editor?.key !== before) return;
          const { code } = get().fail(error);
          if (code === "notFound") {
            set({ editor: null, dirty: false });
            clearSelection();
            get().focusOn("list");
          }
          get().notify({ text: errorText(toAppError(error)), tone: "error" });
        }
      },

      save: (draft, editorKey) =>
        track(
          api.save(draft).then((entry) => {
            // The editor may have been closed meanwhile; what is shown must still be current.
            if (get().editor?.key !== editorKey) showChanged(entry);
            return entry;
          }),
        ),
      clearHistory: (id) =>
        change(async () => {
          showChanged(await api.clearHistory(id));
          if (running && get().selected === id) get().focusOn("detail");
          return { text: "Previous passwords deleted." };
        }),
      copied: (text, clearsInSeconds) => {
        // The new value took the place of any that could not be cleared.
        useSession.setState({ clipboardFailed: false });
        get().notify({ text, tone: "info", clearsAt: Date.now() + clearsInSeconds * 1000 });
      },
      clipboardCleared: (result) => {
        const { notice } = get();
        useSession.setState({ clipboardFailed: result === "failed" });
        // Another message, perhaps with an undo, is worth more than this one.
        if (notice !== null && notice.clearsAt === undefined) return;
        get().notify(result === "failed" ? null : { text: clearedText[result], tone: "info" });
      },
      clearClipboard: async () => {
        try {
          const result = await api.clearClipboard();
          useSession.setState({ clipboardFailed: false });
          if (!running) return;
          // Asked for, so it is answered whatever is on screen.
          get().notify({ text: clearedText[result], tone: "info" });
        } catch (error) {
          // The unlock screen shows it if a lock came first.
          if (toAppError(error).code === "clipboard") useSession.setState({ clipboardFailed: true });
          if (!running) return;
          const failure = get().fail(error);
          if (failure.code === "clipboard") get().clipboardCleared("failed");
          else get().notify({ text: errorText(failure), tone: "error" });
        }
      },
      failedRead: (cause, what) => {
        const error = get().fail(cause);
        if (error.code !== "conflict") {
          get().notify({ text: errorText(error), tone: "error" });
          return;
        }
        get().notify({
          text: `This entry changed, so nothing was ${what}. Its current version is loaded.`,
          tone: "error",
        });
        void track(reloadSelected());
        void get().refresh();
      },
      copy: async (id, field, label) => {
        try {
          const { clearsInSeconds } = await api.copy(id, field);
          if (!running) return false;
          get().copied(`${label} copied.`, clearsInSeconds);
          return true;
        } catch (error) {
          if (running) get().failedRead(error, "copied");
          return false;
        }
      },
      copyPassword: () => {
        const { detail, editor } = get();
        if (!detail || editor || detail.kind === "note") return;
        if (detail.hasPassword) void get().copy(detail.id, { kind: "password" }, "Password");
        else get().notify({ text: "This login has no password.", tone: "info" });
      },
      setFavorite: (id, favorite) =>
        change(
          async () => {
            showChanged(await api.setFavorite(id, favorite));
            return { text: favorite ? "Added to favorites." : "Removed from favorites." };
          },
          !favorite && get().query.view === "favorites",
        ),
      trash: (id) =>
        change(async () => {
          await api.trash(id);
          return {
            text: "Moved to trash.",
            undo: () =>
              void change(async () => {
                await api.untrash(id);
                return { text: "Restored." };
              }),
          };
        }, true),
      restore: (id) =>
        change(async () => {
          await api.untrash(id);
          return { text: "Restored." };
        }, true),
      purge: (id) =>
        change(async () => {
          await api.purge(id);
          return { text: "Deleted permanently." };
        }, true),
      emptyTrash: () =>
        change(async () => {
          const removed = await api.emptyTrash();
          return {
            text: removed === 1 ? "1 entry deleted permanently." : `${removed} entries deleted permanently.`,
          };
        }, true),
      lock: async () => {
        try {
          await api.lock();
          // The event normally did this already.
          if (useSession.getState().session?.phase === "unlocked") useSession.getState().locked("user");
        } catch (error) {
          get().notify({
            text: `The vault is still unlocked. ${errorText(toAppError(error))}`,
            tone: "error",
          });
        }
      },
    };
  });
  // The unlock screen says so when a lock dropped unsaved changes.
  store.subscribe(({ dirty }, before) => {
    if (dirty !== before.dirty) useSession.getState().setUnsaved(dirty);
  });
  return store;
}

export const VaultContext = createContext<VaultStore | null>(null);

export function useVaultStore(): VaultStore {
  const store = useContext(VaultContext);
  if (!store) throw new Error("no vault store");
  return store;
}

export function useVault<T>(selector: (state: VaultState) => T): T {
  return useStore(useVaultStore(), selector);
}

export const viewNames: Record<View, string> = {
  all: "All entries",
  logins: "Logins",
  notes: "Secure notes",
  favorites: "Favorites",
  trash: "Trash",
};
