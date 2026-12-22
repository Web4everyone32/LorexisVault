import { TriangleAlertIcon } from "lucide-react";
import { Button } from "@/components/ui/button";

/** Stays until the value is gone, so it cannot be dismissed. */
export function ClipboardFailure({ onRetry }: { onRetry: () => void }) {
  return (
    <div className="pointer-events-auto flex max-w-lg animate-in items-center gap-2 rounded-lg border border-warning bg-popover py-1.5 pr-1.5 pl-3 text-popover-foreground shadow-lg">
      <TriangleAlertIcon aria-hidden className="size-4 shrink-0 text-warning" />
      <p role="alert" className="py-1">
        The clipboard could not be cleared. Another program may be using it, and the copied value may still be
        there. LorexisVault keeps trying.
      </p>
      <Button size="sm" variant="ghost" onClick={onRetry}>
        Try now
      </Button>
    </div>
  );
}
