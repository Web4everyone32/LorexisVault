import { NotebookTextIcon } from "lucide-react";
import type { EntryKind } from "@/lib/contract";
import { cn } from "@/lib/utils";

/** The first letter of an entry's title. Site icons would need the network. */
export function Monogram({ title, kind, large }: { title: string; kind: EntryKind; large?: boolean }) {
  const letter = /[\p{L}\p{N}]/u.exec(title)?.[0] ?? "•";
  return (
    <span
      aria-hidden
      className={cn(
        "grid shrink-0 place-items-center rounded-md bg-secondary font-semibold text-secondary-foreground",
        large ? "size-12 rounded-lg text-xl" : "size-9 text-[0.9375rem]",
        kind === "note" && "text-muted-foreground",
      )}
    >
      {kind === "note" ? (
        <NotebookTextIcon className={large ? "size-5" : "size-4"} strokeWidth={1.75} />
      ) : (
        letter.toUpperCase()
      )}
    </span>
  );
}
