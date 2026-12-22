import { useId } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import type { GeneratorOptions, Settings } from "@/lib/contract";

export const MIN_LENGTH = 8;
export const MAX_LENGTH = 128;

const fallback: GeneratorOptions = {
  length: 24,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
};

export const defaultsFrom = (settings: Settings | null) => settings?.generator ?? fallback;

const sets = [
  ["lowercase", "Lowercase", "a–z"],
  ["uppercase", "Uppercase", "A–Z"],
  ["digits", "Digits", "0–9"],
  ["symbols", "Symbols", "!?#"],
] as const;

export function optionProblem(options: GeneratorOptions): string | null {
  if (!sets.some(([name]) => options[name])) return "Choose at least one kind of character.";
  const { length } = options;
  if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH)
    return `Choose a length from ${MIN_LENGTH} to ${MAX_LENGTH}.`;
  return null;
}

export function GeneratorControls({
  options,
  onChange,
}: {
  options: GeneratorOptions;
  onChange: (options: GeneratorOptions) => void;
}) {
  const id = useId();
  const problem = optionProblem(options);
  const setLength = (text: string) =>
    onChange({ ...options, length: text === "" ? Number.NaN : Number(text) });
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <label htmlFor={`${id}-length`} className="font-medium">
          Length
        </label>
        <input
          type="range"
          aria-label="Length slider"
          min={MIN_LENGTH}
          max={MAX_LENGTH}
          value={Number.isNaN(options.length) ? MIN_LENGTH : options.length}
          onChange={(event) => setLength(event.target.value)}
          className="h-6 min-w-0 flex-1 cursor-pointer rounded-sm accent-primary outline-none focus-visible:ring-2 focus-visible:ring-ring"
        />
        <Input
          id={`${id}-length`}
          type="number"
          inputMode="numeric"
          autoComplete="off"
          min={MIN_LENGTH}
          max={MAX_LENGTH}
          value={Number.isNaN(options.length) ? "" : options.length}
          onChange={(event) => setLength(event.target.value)}
          aria-invalid={problem !== null && sets.some(([name]) => options[name])}
          aria-describedby={`${id}-problem`}
          className="w-20 text-right text-sm tabular-nums"
        />
      </div>
      <fieldset>
        <legend className="mb-2 font-medium">Characters</legend>
        <div className="grid grid-cols-2 gap-x-4 gap-y-1">
          {sets.map(([name, label, sample]) => (
            <div key={name} className="flex items-center gap-2.5">
              <Checkbox
                id={`${id}-${name}`}
                checked={options[name]}
                onCheckedChange={(checked) => onChange({ ...options, [name]: checked === true })}
              />
              <label htmlFor={`${id}-${name}`} className="flex-1 py-1.5">
                {label} <span className="ml-1 font-mono text-muted-foreground text-xs">{sample}</span>
              </label>
            </div>
          ))}
        </div>
      </fieldset>
      <p id={`${id}-problem`} role="status" className="text-destructive empty:hidden">
        {problem}
      </p>
    </div>
  );
}
