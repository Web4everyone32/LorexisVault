import { File } from "lucide-react";
import { type Ref, useId } from "react";
import { BusyButton } from "@/components/form/BusyButton";
import { FieldError } from "@/components/form/ErrorMessage";
import type { VaultRef } from "@/lib/contract";

interface Props {
  label: string;
  /** The button text before and after a file is chosen. */
  choose: string;
  change: string;
  empty: string;
  file: VaultRef | null;
  error?: string;
  busy: boolean;
  onChoose: () => void;
  ref: Ref<HTMLButtonElement>;
}

/** A file picked through a native dialog. Only its display name is known here. */
export function FileChoice({ label, choose, change, empty, file, error, busy, onChoose, ref }: Props) {
  const id = useId();
  return (
    <div className="grid gap-2">
      <p id={`${id}-label`} className="font-medium leading-none">
        {label}
      </p>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-input px-3 py-2.5">
        <File aria-hidden className="size-4 shrink-0 text-muted-foreground" />
        <div id={`${id}-file`} aria-live="polite" className="min-w-32 flex-1 leading-snug">
          {file ? (
            <>
              <p className="selectable font-medium [overflow-wrap:anywhere]">{file.name}</p>
              <p className="selectable text-muted-foreground [overflow-wrap:anywhere]">{file.location}</p>
            </>
          ) : (
            <p className="text-muted-foreground">{empty}</p>
          )}
        </div>
        <BusyButton
          ref={ref}
          variant="secondary"
          size="sm"
          busy={busy}
          aria-describedby={`${id}-label ${id}-file${error ? ` ${id}-error` : ""}`}
          onClick={onChoose}
        >
          {file ? change : choose}
        </BusyButton>
      </div>
      {error && <FieldError id={`${id}-error`}>{error}</FieldError>}
    </div>
  );
}
