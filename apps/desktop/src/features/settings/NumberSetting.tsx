import { Minus, Plus } from "lucide-react";
import { useState } from "react";
import { FieldError } from "@/components/form/ErrorMessage";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

interface Props {
  id: string;
  label: string;
  unit: string;
  value: number;
  min: number;
  max: number;
  /** Size of one press of a button or arrow key. */
  step: number;
  onChange: (value: number) => void;
}

/** A whole number that is saved when finished, not while it is being typed. */
export function NumberSetting({ id, label, unit, value, min, max, step, onChange }: Props) {
  const [draft, setDraft] = useState<string | null>(null);
  const [error, setError] = useState(false);
  const show = (next: number) => {
    setDraft(null);
    setError(false);
    if (next !== value) onChange(next);
  };
  const finish = () => {
    if (draft === null) return;
    const next = /^\d{1,4}$/.test(draft.trim()) ? Number(draft) : Number.NaN;
    if (next >= min && next <= max) show(next);
    else setError(true);
  };
  const move = (by: number) => show(Math.min(max, Math.max(min, value + by)));

  return (
    <div className="grid justify-items-end gap-1.5">
      <div className="flex items-center gap-1.5">
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={`Decrease ${label.toLowerCase()}`}
          disabled={value <= min}
          onClick={() => move(-step)}
        >
          <Minus aria-hidden />
        </Button>
        <div className="relative">
          <Input
            id={id}
            role="spinbutton"
            inputMode="numeric"
            autoComplete="off"
            value={draft ?? String(value)}
            aria-valuenow={value}
            aria-valuemin={min}
            aria-valuemax={max}
            aria-valuetext={`${value} ${unit}`}
            aria-invalid={error || undefined}
            aria-describedby={`${error ? `${id}-error ` : ""}${id}-description`}
            className="h-8 w-28 pr-16 text-right text-sm tabular-nums"
            onChange={(event) => {
              setDraft(event.target.value);
              setError(false);
            }}
            onBlur={finish}
            onKeyDown={(event) => {
              if (event.key === "Enter") finish();
              else if (event.key === "Escape" && draft !== null) {
                event.stopPropagation();
                show(value);
              } else if (event.key === "ArrowUp" || event.key === "ArrowDown") {
                event.preventDefault();
                move(event.key === "ArrowUp" ? step : -step);
              }
            }}
          />
          <span
            aria-hidden
            className="pointer-events-none absolute inset-y-0 left-13 flex items-center text-muted-foreground text-xs"
          >
            {unit}
          </span>
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={`Increase ${label.toLowerCase()}`}
          disabled={value >= max}
          onClick={() => move(step)}
        >
          <Plus aria-hidden />
        </Button>
      </div>
      <div role="alert">
        {error && (
          <FieldError id={`${id}-error`}>
            Enter a whole number from {min} to {max}.
          </FieldError>
        )}
      </div>
    </div>
  );
}
