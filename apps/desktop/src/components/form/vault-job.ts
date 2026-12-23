import { create } from "zustand";
import type { Busy, Task } from "@/components/form/use-form";
import type { AppError, PackageInfo, VaultRef } from "@/lib/contract";
import { type Page, useSession } from "@/state/session";

export type JobAction = "passphrase" | "rotate" | "backUp" | "export" | "verify";

export interface JobOutcome {
  ok: boolean;
  text: string;
  /** A failure that may still have changed the file. */
  uncertain?: boolean;
  /** The file that was written or checked. */
  info?: PackageInfo;
}

interface VaultJob {
  busy: Busy;
  action: JobAction | null;
  /** The vault it was started for. */
  vault: string | null;
  outcome: JobOutcome | null;
}

const none: VaultJob = { busy: null, action: null, vault: null, outcome: null };

/**
 * The one long operation on the open vault and how it ended. It lives outside
 * the pages because the operation goes on when the user leaves the page or the
 * vault locks. Never put a passphrase or an entry here.
 */
export const useVaultJob = create<VaultJob>()(() => none);

export const vaultKey = (vault: VaultRef | null | undefined) =>
  vault ? `${vault.location}/${vault.name}` : null;

export const jobs: Record<JobAction, { page: Page; running: string; done: string; failed: string }> = {
  passphrase: {
    page: "settings",
    running: "Changing the vault passphrase.",
    done: "Passphrase changed. Older copies still open with the old one, so make a new backup and delete copies you no longer want.",
    failed: "The vault passphrase was not changed.",
  },
  rotate: {
    page: "settings",
    running: "Replacing the vault key.",
    done: "Key replaced and every entry encrypted again. Older copies still use the old key, so make a new backup.",
    failed: "The vault key was not replaced.",
  },
  backUp: {
    page: "recovery",
    running: "Saving an encrypted backup.",
    done: "Backup saved and checked. It opens with the vault passphrase you just used.",
    failed: "No backup was saved.",
  },
  export: {
    page: "recovery",
    running: "Exporting a recovery package.",
    done: "Package saved and checked. Keep the recovery passphrase somewhere other than next to the package.",
    failed: "No recovery package was saved.",
  },
  verify: {
    page: "recovery",
    running: "Checking a recovery package.",
    done: "The package opens with both passphrases.",
    failed: "The package could not be confirmed.",
  },
};

export const clearOutcome = () => useVaultJob.setState({ outcome: null });

export function jobDone(action: JobAction, info?: PackageInfo): void {
  useVaultJob.setState({ outcome: { ok: true, text: jobs[action].done, info } });
}

/** `text` says why. Some errors cannot rule out that a change reached the file. */
export function jobFailed(action: JobAction, { code }: AppError, text: string): void {
  const uncertain = code === "io" || code === "internal" || code === "damaged";
  const what =
    uncertain && action === "passphrase"
      ? "The passphrase change did not finish cleanly. Unlock with the old passphrase, and if that fails, with the new one."
      : uncertain && action === "rotate"
        ? "The key replacement did not finish cleanly. Your passphrase is the same."
        : jobs[action].failed;
  useVaultJob.setState({ outcome: { ok: false, uncertain, text: `${what} ${text}` } });
}

async function run(action: JobAction, kind: "dialog" | "work", work: () => Promise<void>) {
  if (useVaultJob.getState().busy) return;
  const vault = vaultKey(useSession.getState().session?.vault);
  // Choosing a file is not a new operation, so an earlier result stays.
  useVaultJob.setState(kind === "work" ? { busy: kind, action, vault, outcome: null } : { busy: kind });
  try {
    await work();
  } finally {
    useVaultJob.setState({ busy: null });
  }
}

const runners: Record<JobAction, Task["run"]> = {
  passphrase: (kind, work) => run("passphrase", kind, work),
  rotate: (kind, work) => run("rotate", kind, work),
  backUp: (kind, work) => run("backUp", kind, work),
  export: (kind, work) => run("export", kind, work),
  verify: (kind, work) => run("verify", kind, work),
};

/** Like useTask, for an operation that outlives its page. */
export function useVaultTask(action: JobAction): Task {
  return { busy: useVaultJob((state) => state.busy), run: runners[action] };
}

/** What the row of one action shows: whether it runs, and how it last ended. */
export function useJobRow(action: JobAction) {
  const { busy, action: current, outcome } = useVaultJob();
  const mine = current === action;
  return {
    busy: busy !== null,
    running: mine && busy === "work",
    outcome: mine ? outcome : null,
  };
}
