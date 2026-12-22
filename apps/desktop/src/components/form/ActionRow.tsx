import { type ReactNode, useEffect, useId, useRef } from "react";
import { BusyButton } from "@/components/form/BusyButton";
import { JobResult } from "@/components/form/JobResult";
import type { JobOutcome } from "@/components/form/vault-job";

interface Props {
  title: string;
  description: ReactNode;
  /** Text of the button that opens the form. */
  action: string;
  open: boolean;
  busy: boolean;
  onOpen: () => void;
  onClose: () => void;
  /** The action is running, perhaps since before this page was opened. */
  running: boolean;
  /** How the last run ended. Announced politely. */
  outcome: JobOutcome | null;
  /** The form. Mounted only while open, so closing it drops what was typed. */
  children: ReactNode;
}

/** A row that explains an action and opens its form in place. */
export function ActionRow({
  title,
  description,
  action,
  open,
  busy,
  onOpen,
  onClose,
  running,
  outcome,
  children,
}: Props) {
  const id = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const form = useRef<HTMLDivElement>(null);
  const wasOpen = useRef(false);
  useEffect(() => {
    // Return focus only if closing the form left it nowhere.
    if (wasOpen.current && !open && document.activeElement === document.body) trigger.current?.focus();
    if (open) form.current?.scrollIntoView({ block: "nearest" });
    wasOpen.current = open;
  }, [open]);

  return (
    <div className="px-5 py-4">
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-3">
        <div className="min-w-56 flex-1">
          <h3 id={`${id}-title`} className="font-medium">
            {title}
          </h3>
          <div className="mt-1 max-w-[62ch] text-muted-foreground leading-relaxed">{description}</div>
        </div>
        {!open && (
          <BusyButton ref={trigger} variant="outline" size="sm" busy={busy} onClick={() => !busy && onOpen()}>
            {action}
          </BusyButton>
        )}
      </div>
      <div role="status">
        {!open && running && (
          <p className="mt-3 text-muted-foreground">Still running. You can leave this page.</p>
        )}
        {!open && !running && outcome && (
          <div className="mt-3">
            <JobResult outcome={outcome} />
          </div>
        )}
      </div>
      {open && (
        // biome-ignore lint/a11y/noStaticElementInteractions: Escape is a shortcut for the Cancel button inside.
        <div
          ref={form}
          className="mt-4 max-w-md scroll-mt-20 scroll-mb-4 border-primary/40 border-l-2 pl-5"
          onKeyDown={(event) => {
            if (event.key === "Escape" && !busy) onClose();
          }}
        >
          {children}
        </div>
      )}
    </div>
  );
}
