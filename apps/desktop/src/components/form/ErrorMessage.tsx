import { CircleAlert } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

/** Error text for one field. Link it with aria-describedby. */
export function FieldError({ id, children }: { id: string; children: ReactNode }) {
  return (
    <p id={id} className="flex gap-2 text-destructive leading-snug">
      <CircleAlert aria-hidden className="mt-0.5 size-3.5 shrink-0" />
      <span>{children}</span>
    </p>
  );
}

/** An error that belongs to a whole form or screen. Announced when it appears. */
export function FormError({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <div role="alert" className={cn(!children && "hidden", className)}>
      {children && (
        <p className="flex gap-2.5 rounded-md border border-destructive/50 bg-destructive/8 px-3 py-2.5 leading-snug">
          <CircleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-destructive" />
          <span>{children}</span>
        </p>
      )}
    </div>
  );
}
