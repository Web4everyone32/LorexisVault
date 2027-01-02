import { useState } from "react";
import { ClipboardFailure } from "@/components/common/ClipboardFailure";
import { useTask } from "@/components/form/use-form";
import { CreateVault } from "@/features/gate/CreateVault";
import { RestoreVault } from "@/features/gate/RestoreVault";
import { Mark, Scene } from "@/features/gate/Scene";
import { UnlockVault } from "@/features/gate/UnlockVault";
import { Welcome } from "@/features/gate/Welcome";
import { api } from "@/lib/contract";
import { useSession } from "@/state/session";

/** Everything before a vault is unlocked: welcome, create, restore and unlock. */
export function Gate() {
  const locked = useSession((state) => state.session?.phase === "locked");
  const info = useSession((state) => state.info);
  const [screen, setScreen] = useState<"welcome" | "create" | "restore">("welcome");
  const [cameFrom, setCameFrom] = useState<"create" | "restore" | null>(null);
  const task = useTask();
  const clipboardFailed = useSession((state) => state.clipboardFailed);
  // A refusal leaves the message, and the service goes on trying either way.
  const clearClipboard = () =>
    api.clearClipboard().then(
      () => useSession.setState({ clipboardFailed: false }),
      () => undefined,
    );
  const back = () => {
    setCameFrom(screen === "welcome" ? null : screen);
    setScreen("welcome");
  };

  return (
    <main aria-label="Welcome and unlock" className="flex h-full bg-background">
      <div className="hidden w-[38%] max-w-xl shrink-0 overflow-hidden border-r bg-sidebar md:block">
        <Scene aligned={task.busy === "work"} className="size-full" />
      </div>
      <div className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto flex min-h-full max-w-[34rem] flex-col px-6 py-8 sm:px-10 [@media(max-height:600px)]:py-5">
          <div className="flex items-center gap-2.5 font-medium">
            <Mark className="h-6 w-5 md:hidden" />
            LorexisVault
          </div>
          {clipboardFailed && (
            <div className="mt-4">
              <ClipboardFailure onRetry={clearClipboard} />
            </div>
          )}
          <div className="my-auto py-8 [@media(max-height:600px)]:py-4">
            {locked ? (
              <UnlockVault task={task} />
            ) : screen === "create" ? (
              <CreateVault task={task} onBack={back} />
            ) : screen === "restore" ? (
              <RestoreVault task={task} onBack={back} />
            ) : (
              <Welcome task={task} cameFrom={cameFrom} onGo={setScreen} />
            )}
          </div>
          {info?.experimental && (
            <footer className="border-t pt-4 text-muted-foreground leading-relaxed">
              <strong className="font-medium text-warning">Experimental build {info.version}.</strong> It has
              not had an independent security audit. Keep another copy of anything important.
            </footer>
          )}
        </div>
      </div>
    </main>
  );
}
