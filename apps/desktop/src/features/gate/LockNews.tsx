import { useEffect, useState } from "react";
import { JobResult } from "@/components/form/JobResult";
import { jobs, useVaultJob, vaultKey } from "@/components/form/vault-job";
import { lockMessage } from "@/lib/messages";
import { useSession } from "@/state/session";

/** Why the vault is locked, and what became of work that the lock overtook. */
export function LockNews() {
  const vault = useSession((state) => vaultKey(state.session?.vault));
  const reason = useSession((state) => state.lockReason);
  const draftLost = useSession((state) => state.unsaved);
  const locksOnMinimize = useSession((state) => state.settings?.lockOnMinimize ?? false);
  const job = useVaultJob();
  // A live region is read only when it changes after it exists.
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);

  const mine = job.vault !== null && job.vault === vault;
  const running = mine && job.busy === "work" && job.action;
  const ended = mine && !job.busy ? job.outcome : null;
  // Another program may have set a passphrase since, so this vault's own last
  // operation cannot say which one applies or that the latest version is open.
  const changedElsewhere = reason === "changed";
  const outcome =
    ended && changedElsewhere && !ended.ok && job.action
      ? {
          ...ended,
          text: ended.uncertain
            ? "Your own last operation may not have been completed."
            : jobs[job.action].failed,
        }
      : ended;
  return (
    <div role="status" aria-label="Lock status" className="mb-4 grid gap-2 leading-snug empty:mb-0">
      {ready && reason && <p className="text-emerald">{lockMessage(reason, locksOnMinimize)}</p>}
      {ready && draftLost && (
        <p className="text-warning">
          You were editing an entry when the vault locked. Check it after unlocking, because its last changes
          may be gone.
        </p>
      )}
      {ready && running && (
        <p className="text-muted-foreground">
          {jobs[running].running} This was still running when the vault locked.
          {running === "passphrase" && " Wait here to see which passphrase applies."}
        </p>
      )}
      {ready && outcome && <JobResult outcome={outcome} />}
      {ready && outcome && !outcome.uncertain && !changedElsewhere && job.action === "passphrase" && (
        <p className="font-medium">
          {outcome.ok ? "Unlock with the new passphrase." : "Unlock with the old passphrase."}
        </p>
      )}
    </div>
  );
}
