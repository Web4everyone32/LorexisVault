import { create } from "zustand";
import { type AppInfo, api, type LockReason, type SessionView, type Settings } from "@/lib/contract";

/** Pages of the unlocked application. */
export type Page = "overview" | "vault" | "generator" | "recovery" | "settings";

interface SessionState {
  info: AppInfo | null;
  /** Null until the service has answered. */
  session: SessionView | null;
  settings: Settings | null;
  /** Why the last session ended, for the lock screen. */
  lockReason: LockReason | null;
  /**
   * An entry has changes that are not saved. It keeps its value when the vault
   * locks, so the unlock screen can say that they are gone.
   */
  unsaved: boolean;
  /** A copied value could not be removed. Outlives a lock, as the value may. */
  clipboardFailed: boolean;
  page: Page;
  load: () => Promise<void>;
  setSession: (session: SessionView) => void;
  setSettings: (settings: Settings) => void;
  setPage: (page: Page) => void;
  /** Say whether an entry has unsaved changes. Ignored once the vault is locked. */
  setUnsaved: (unsaved: boolean) => void;
  /** The service ended the session. */
  locked: (reason: LockReason) => void;
}

/**
 * Non-secret application state, held in memory only. Never add an entry, a
 * passphrase or a persistence middleware here. Everything below the unlocked
 * workspace is unmounted when the phase changes, so vault data must live in
 * component state or in a store created by the workspace.
 */
export const useSession = create<SessionState>()((set) => ({
  info: null,
  session: null,
  settings: null,
  lockReason: null,
  unsaved: false,
  clipboardFailed: false,
  page: "vault",
  load: async () => {
    const [info, session, settings] = await Promise.all([api.appInfo(), api.session(), api.settings()]);
    set({ info, session, settings });
  },
  setSession: (session) =>
    set((state) => {
      const now = state.session;
      const same =
        now?.vault?.name === session.vault?.name && now?.vault?.location === session.vault?.location;
      // Only opening a vault or moving to another makes the last lock old news.
      // The event with its reason can arrive before or after this answer.
      const news = same && (session.phase === "locked" || session.phase === now?.phase);
      return news ? { session, page: "vault" } : { session, page: "vault", lockReason: null, unsaved: false };
    }),
  setSettings: (settings) => set({ settings }),
  setPage: (page) => set({ page }),
  setUnsaved: (unsaved) => set((state) => (state.session?.phase === "unlocked" ? { unsaved } : {})),
  locked: (lockReason) =>
    set((state) => ({
      lockReason,
      page: "vault",
      session: state.session && { ...state.session, phase: "locked" },
    })),
}));
