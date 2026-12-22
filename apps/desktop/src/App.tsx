import { useEffect, useState } from "react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Gate } from "@/features/gate/Gate";
import { Workspace } from "@/features/shell/Workspace";
import { useTheme } from "@/hooks/use-theme";
import { events } from "@/lib/contract";
import { useSession } from "@/state/session";

export function App() {
  const phase = useSession((state) => state.session?.phase);
  const vault = useSession((state) => state.session?.vault);
  const [failed, setFailed] = useState(false);
  useTheme(useSession((state) => state.settings?.theme ?? "system"));

  useEffect(() => {
    const { load, locked } = useSession.getState();
    // Listen first, so no lock is missed between loading and listening.
    const listening = events.onLocked(locked);
    listening.then(load).catch(() => setFailed(true));
    return () => {
      listening.then((stop) => stop()).catch(() => undefined);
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
      {phase === "unlocked" ? <Workspace key={`${vault?.location}/${vault?.name}`} /> : <Gate key={phase} />}
    </TooltipProvider>
  );
}
