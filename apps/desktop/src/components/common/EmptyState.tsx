import type { LucideIcon } from "lucide-react";
import type * as React from "react";

/** Says why a pane is empty and what to do about it. */
export function EmptyState({
  icon: Icon,
  title,
  children,
  actions,
}: {
  icon: LucideIcon;
  title: string;
  children?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="m-auto flex max-w-72 flex-col items-center px-6 py-8 text-center">
      <Icon aria-hidden className="mb-4 size-6 text-muted-foreground" strokeWidth={1.5} />
      <p className="font-medium text-balance">{title}</p>
      {children && <div className="mt-1.5 text-pretty text-muted-foreground">{children}</div>}
      {actions && <div className="mt-5 flex flex-wrap justify-center gap-2">{actions}</div>}
    </div>
  );
}
