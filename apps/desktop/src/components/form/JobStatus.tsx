import { LoaderCircle, X } from "lucide-react";
import { useEffect, useRef } from "react";
import { JobResult } from "@/components/form/JobResult";
import { clearOutcome, jobs, useVaultJob, vaultKey } from "@/components/form/vault-job";
import { Button } from "@/components/ui/button";
import { useSession } from "@/state/session";

/**
 * A strip above the workspace that follows a long operation while the user is
 * on another page. On its own page the row there shows the same. It takes no
 * focus, so it never interrupts typing.
 */
export function JobStatus() {
  const { busy, action, vault, outcome } = useVaultJob();
  const page = useSession((state) => state.page);
  const current = useSession((state) => vaultKey(state.session?.vault));
  const strip = useRef<HTMLDivElement>(null);
  const previous = useRef(page);
  const home = action && jobs[action].page;

  // The unlock screen has already shown what ended while the vault was locked.
  useEffect(clearOutcome, []);
  // Leaving the page that showed the result means it has been seen.
  useEffect(() => {
    if (previous.current !== page && previous.current === home) clearOutcome();
    previous.current = page;
  }, [page, home]);

  const away = action !== null && home !== page;
  const running = away && busy === "work";
  const ended = away && !busy && vault === current ? outcome : null;
  return (
    <div
      ref={strip}
      className="flex shrink-0 items-start gap-4 bg-surface-raised has-[p]:border-b has-[p]:px-5 has-[p]:py-2.5"
    >
      <div className="min-w-0 flex-1">
        <div role="status" aria-label="Vault operation">
          {running && (
            <p className="flex items-center gap-2.5 text-muted-foreground">
              <LoaderCircle aria-hidden className="size-4 shrink-0 animate-spin" />
              {jobs[action].running}
            </p>
          )}
          {ended?.ok && <JobResult outcome={ended} />}
        </div>
        {ended && !ended.ok && (
          <div role="alert">
            <JobResult outcome={ended} />
          </div>
        )}
      </div>
      {ended && (
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          aria-label="Dismiss"
          onClick={() => {
            clearOutcome();
            // The button goes away, so hand focus to the page.
            const main = strip.current?.parentElement?.querySelector("main");
            if (!main) return;
            main.tabIndex = -1;
            main.focus({ preventScroll: true });
          }}
        >
          <X aria-hidden />
        </Button>
      )}
    </div>
  );
}
