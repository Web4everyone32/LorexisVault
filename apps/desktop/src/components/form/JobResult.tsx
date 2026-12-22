import { Check, CircleAlert } from "lucide-react";
import type { JobOutcome } from "@/components/form/vault-job";
import { recordCount } from "@/lib/messages";
import { cn } from "@/lib/utils";

/** How a long operation ended, and the file it wrote. */
export function JobResult({ outcome: { ok, text, info } }: { outcome: JobOutcome }) {
  const Icon = ok ? Check : CircleAlert;
  return (
    <div className={cn("flex gap-2.5 leading-snug", ok ? "text-emerald" : "text-destructive")}>
      <Icon aria-hidden className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0 max-w-[62ch]">
        <p>{text}</p>
        {info && (
          <p className="mt-1 text-foreground [overflow-wrap:anywhere]">
            <span className="selectable font-medium">{info.file.name}</span>
            <span className="text-muted-foreground">
              {" "}
              in <span className="selectable">{info.file.location}</span>, {recordCount(info)}
            </span>
          </p>
        )}
      </div>
    </div>
  );
}
