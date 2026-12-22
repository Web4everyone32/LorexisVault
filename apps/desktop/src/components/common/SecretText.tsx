import { cn } from "@/lib/utils";

const runs = /\p{Nd}+|[\p{L}\p{M}]+|[^\p{Nd}\p{L}\p{M}]+/gu;

function tone(run: string) {
  if (/^\p{Nd}/u.test(run)) return "font-semibold text-primary";
  if (/^[\p{L}\p{M}]/u.test(run)) return undefined;
  return "font-semibold text-warning";
}

/** A revealed secret, with digits and symbols set apart by weight and color. */
export function SecretText({ value, className }: { value: string; className?: string }) {
  return (
    <span className={cn("selectable font-mono break-all whitespace-pre-wrap slashed-zero", className)}>
      {[...value.matchAll(runs)].map((run) => (
        <span key={run.index} className={tone(run[0])}>
          {run[0]}
        </span>
      ))}
    </span>
  );
}
