import { useEffect, useState } from "react";
import { modifierHeld } from "@/components/common/platform";
import { JobStatus } from "@/components/form/JobStatus";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Gate } from "@/features/gate/Gate";
import { Workspace } from "@/features/shell/Workspace";
import { useTheme } from "@/hooks/use-theme";
import { events } from "@/lib/contract";
import { useSession } from "@/state/session";

/**
 * Stop the webview from reloading, which would drop unsaved work, and from
 * printing, which would put the vault on paper or in a file. Zoom stays.
 */
function blockBrowserKeys(event: KeyboardEvent) {
  const is = (letter: string) =>
    // The key's position decides only where the layout has no Latin letters.
    /^[a-z]$/i.test(event.key)
      ? event.key.toLowerCase() === letter
      : event.code === `Key${letter.toUpperCase()}`;
  const reload = event.key === "F5" || event.key === "BrowserRefresh";
  if (reload || (modifierHeld(event) && (is("r") || is("p")))) event.preventDefault();
}

/** The webview's own menu can reload and print. Text fields keep theirs, for pasting. */
function blockBrowserMenu(event: MouseEvent) {
  if (!(event.target instanceof Element && event.target.closest("input, textarea"))) event.preventDefault();
}

export function App() {
  const phase = useSession((state) => state.session?.phase);
  const vault = useSession((state) => state.session?.vault);
  const [failed, setFailed] = useState(false);
  useTheme(useSession((state) => state.settings?.theme ?? "system"));

  useEffect(() => {
    window.addEventListener("keydown", blockBrowserKeys, { capture: true });
    window.addEventListener("contextmenu", blockBrowserMenu);
    return () => {
      window.removeEventListener("keydown", blockBrowserKeys, { capture: true });
      window.removeEventListener("contextmenu", blockBrowserMenu);
    };
  }, []);

  useEffect(() => {
    const { load, locked } = useSession.getState();
    // Listen first, so no lock is missed between loading and listening.
    const listening = events.onLocked(locked);
    // The workspace also reports results, but it is gone once the vault locks.
    const clipboard = events.onClipboard((result) =>
      useSession.setState({ clipboardFailed: result === "failed" }),
    );
    Promise.all([listening, clipboard])
      .then(load)
      .catch(() => setFailed(true));
    return () => {
      for (const each of [listening, clipboard]) each.then((stop) => stop()).catch(() => undefined);
    };
  }, []);

  if (failed) {
    return (
      <main role="alert" className="grid h-full place-items-center p-8 text-center">
        <p>LorexisVault could not start its vault service. Close the application and open it again.</p>
      </main>
    );
  }
  if (!phase) return <main aria-busy="true" className="h-full" />;
  // A new key unmounts everything that held vault data.
  return (
    <TooltipProvider delayDuration={400}>
      {phase === "unlocked" ? (
        <div className="flex h-full flex-col">
          <JobStatus />
          <div className="min-h-0 flex-1">
            <Workspace key={`${vault?.location}/${vault?.name}`} />
          </div>
        </div>
      ) : (
        <Gate key={phase} />
      )}
    </TooltipProvider>
  );
}
