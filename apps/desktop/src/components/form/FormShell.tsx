import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

interface Props {
  label: string;
  busy: boolean;
  /** Shown and announced while busy. */
  progress: string;
  onSubmit: () => void;
  className?: string;
  children: ReactNode;
}

/** A form that never submits natively and reports slow work politely. */
export function FormShell({ label, busy, progress, onSubmit, className, children }: Props) {
  return (
    <form
      noValidate
      autoComplete="off"
      aria-label={label}
      aria-busy={busy}
      className={cn("grid gap-5", className)}
      onSubmit={(event) => {
        event.preventDefault();
        if (!busy) onSubmit();
      }}
    >
      {children}
      <p role="status" className="text-muted-foreground leading-snug empty:absolute">
        {busy && progress}
      </p>
    </form>
  );
}
