import { LoaderCircle } from "lucide-react";
import type { ComponentProps } from "react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * A button that stays focusable while work runs: a disabled one would drop
 * keyboard focus. Handlers must ignore clicks while busy, as useTask does.
 */
export function BusyButton({
  busy,
  spinning,
  className,
  children,
  ...props
}: ComponentProps<typeof Button> & { busy: boolean; spinning?: boolean }) {
  return (
    <Button
      type="button"
      aria-disabled={busy || undefined}
      className={cn("aria-disabled:cursor-default aria-disabled:opacity-60", className)}
      {...props}
    >
      {spinning && <LoaderCircle aria-hidden className="animate-spin" />}
      {children}
    </Button>
  );
}
