import { useState } from "react";
import { FormError } from "@/components/form/ErrorMessage";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";

/** The notices of everything built into the application, loaded when asked for. */
export function ThirdPartyLicenses() {
  const [text, setText] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);
  const load = (open: boolean) => {
    if (!open || text !== null) return;
    setFailed(false);
    import("@/generated/third-party-notices.txt?raw").then(
      (notices) => setText(notices.default),
      () => setFailed(true),
    );
  };
  return (
    <Dialog onOpenChange={load}>
      <DialogTrigger asChild>
        <Button type="button" variant="outline" size="sm">
          Third-party licenses
        </Button>
      </DialogTrigger>
      <DialogContent className="flex max-h-[calc(100%-2rem)] flex-col bg-popover sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>Third-party licenses</DialogTitle>
          <DialogDescription>LorexisVault is built with this work by other people.</DialogDescription>
        </DialogHeader>
        <p role="status" className="empty:absolute">
          {text === null && !failed && "Loading"}
        </p>
        <FormError>{failed && "The licenses could not be loaded. Close this and try again."}</FormError>
        {text !== null && (
          // biome-ignore lint/a11y/useSemanticElements: a named, focusable region is how a keyboard scrolls long text.
          <div
            role="region"
            aria-label="License texts"
            // biome-ignore lint/a11y/noNoninteractiveTabindex: see above.
            tabIndex={0}
            className="min-h-0 overflow-y-auto rounded-md border bg-surface p-4 outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <pre className="selectable whitespace-pre-wrap font-mono text-xs leading-relaxed [overflow-wrap:anywhere]">
              {text}
            </pre>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
