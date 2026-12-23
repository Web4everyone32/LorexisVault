import type * as React from "react";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

/** An icon-only button whose tooltip shows its accessible name. */
export function IconButton({
  label,
  hint,
  side,
  variant = "ghost",
  size = "icon-sm",
  ...props
}: Omit<React.ComponentProps<typeof Button>, "aria-label"> & {
  label: string;
  /** A keyboard shortcut, shown after the name. */
  hint?: string;
  side?: React.ComponentProps<typeof TooltipContent>["side"];
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button type="button" variant={variant} size={size} aria-label={label} {...props} />
      </TooltipTrigger>
      <TooltipContent side={side} sideOffset={6}>
        {label}
        {hint && <span className="ml-2 opacity-75">{hint}</span>}
      </TooltipContent>
    </Tooltip>
  );
}
