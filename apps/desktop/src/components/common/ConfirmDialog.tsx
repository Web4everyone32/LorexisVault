import type * as React from "react";
import { useReturnFocus } from "@/components/common/return-focus";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";

/** Asks before something that cannot be taken back. Escape and Cancel decline. */
export function ConfirmDialog({
  open,
  title,
  children,
  action,
  cancel = "Cancel",
  destructive = false,
  onAnswer,
}: {
  open: boolean;
  title: string;
  /** The consequence, in plain words. */
  children: React.ReactNode;
  action: string;
  cancel?: string;
  destructive?: boolean;
  onAnswer: (agreed: boolean) => void;
}) {
  const focus = useReturnFocus();
  return (
    <AlertDialog open={open} onOpenChange={(next) => !next && onAnswer(false)}>
      <AlertDialogContent
        className="max-h-[calc(100%-2rem)] overflow-y-auto [scrollbar-color:var(--input)_transparent] [scrollbar-width:thin] bg-popover sm:max-w-md"
        {...focus}
      >
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{children}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{cancel}</AlertDialogCancel>
          <AlertDialogAction
            variant={destructive ? "destructive" : "default"}
            onClick={(event) => {
              // Report one answer: closing would add a second one.
              event.preventDefault();
              onAnswer(true);
            }}
          >
            {action}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
