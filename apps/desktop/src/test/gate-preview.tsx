// Development only: the gate, settings and recovery screens on synthetic data,
// without Rust. Not reachable from index.html, so it is never bundled.
//   npx vite --port 1432
//   http://localhost:1432/src/test/gate-preview.html?view=settings&theme=light
// view: gate, settings, recovery. phase: noVault, locked. reason: idle, sleep, user.
// delay: milliseconds that a key derivation takes. fail: refuse to save settings.
import { mockIPC } from "@tauri-apps/api/mocks";
import { createRoot } from "react-dom/client";
import { App } from "@/App";
import { JobStatus } from "@/components/form/JobStatus";
import { TooltipProvider } from "@/components/ui/tooltip";
import { RecoveryPage } from "@/features/recovery/RecoveryPage";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { useTheme } from "@/hooks/use-theme";
import type { ErrorCode, LockReason, SessionView, Settings, Theme } from "@/lib/contract";
import { useSession } from "@/state/session";
import "@/app.css";

const query = new URLSearchParams(location.search);
const vault = { name: "Personal.lvault", location: "C:\\Users\\sample\\Documents" };
const packed = { name: "Personal-2026-12.age", location: "E:\\Copies" };
let session: SessionView =
  query.get("phase") === "locked" ? { phase: "locked", vault } : { phase: "noVault", vault: null };
let settings: Settings = {
  theme: (query.get("theme") ?? "dark") as Theme,
  autoLockMinutes: 5,
  clipboardSeconds: 30,
  lockOnMinimize: false,
  hideFromCapture: true,
  generator: { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true },
};
const slow = () => new Promise((resolve) => setTimeout(resolve, Number(query.get("delay") ?? 1500)));
const fail = (code: ErrorCode) => Promise.reject({ code });

/** Any passphrase starting with "wrong" is refused. */
mockIPC(
  async (command, args) => {
    const values = args as Record<string, unknown>;
    const wrong = (key: string) => String(values[key]).startsWith("wrong");
    switch (command) {
      case "app_info":
        return { version: "0.0.0", experimental: true };
      case "session_get":
        return session;
      case "vault_choose_new":
        return vault;
      case "vault_open":
        session = { phase: "locked", vault };
        return session;
      case "vault_close":
        session = { phase: "noVault", vault: null };
        return session;
      case "vault_create":
      case "session_unlock":
        await slow();
        if (wrong("passphrase")) return fail("wrongPassphrase");
        session = { phase: "unlocked", vault };
        return session;
      case "recovery_choose":
        return packed;
      case "recovery_restore":
      case "recovery_verify":
        await slow();
        if (wrong("recovery")) return fail("wrongRecoveryPassphrase");
        if (wrong("passphrase")) return fail("wrongPassphrase");
        if (command === "recovery_restore") session = { phase: "locked", vault };
        return { file: command === "recovery_restore" ? vault : packed, records: 12 };
      case "vault_back_up":
      case "recovery_export":
      case "vault_rotate_key":
        await slow();
        return wrong("passphrase") ? fail("wrongPassphrase") : { file: packed, records: 12 };
      case "vault_change_passphrase":
        await slow();
        return wrong("current") ? fail("wrongPassphrase") : null;
      case "settings_get":
        return settings;
      case "settings_set":
        if (query.has("fail")) return fail("io");
        settings = values.settings as Settings;
        return settings;
      default:
        return null;
    }
  },
  { shouldMockEvents: true },
);

/** The pane that the workspace would provide. */
function Pane() {
  const theme = useSession((state) => state.settings?.theme);
  useTheme(theme ?? "system");
  return (
    <TooltipProvider>
      <div className="flex h-full flex-col">
        <JobStatus />
        <div className="flex min-h-0 flex-1">
          <div className="hidden w-56 shrink-0 border-r bg-sidebar sm:block" />
          <main className="min-w-0 flex-1 overflow-y-auto">
            {query.get("view") === "recovery" ? <RecoveryPage /> : <SettingsPage />}
          </main>
        </div>
      </div>
    </TooltipProvider>
  );
}

const root = document.getElementById("root");
if (!root) throw new Error("missing root element");
if ((query.get("view") ?? "gate") === "gate") {
  createRoot(root).render(<App />);
  const reason = query.get("reason") as LockReason | null;
  if (reason) setTimeout(() => useSession.getState().locked(reason), 300);
} else {
  await useSession.getState().load();
  createRoot(root).render(<Pane />);
}
