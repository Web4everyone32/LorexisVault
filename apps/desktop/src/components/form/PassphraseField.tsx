import { Eye, EyeOff } from "lucide-react";
import {
  type KeyboardEvent,
  type ReactNode,
  type Ref,
  useId,
  useImperativeHandle,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { useConceal } from "@/components/common/use-conceal";
import { FieldError } from "@/components/form/ErrorMessage";
import { countCharacters, MIN_CHARACTERS } from "@/components/form/passphrase";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";

export interface PassphraseHandle {
  /** The current text, left in place. For validation only. */
  read: () => string;
  /** The current text, removed from the field and hidden again. */
  take: () => string;
  focus: () => void;
}

interface Props {
  label: string;
  ref: Ref<PassphraseHandle>;
  /** A passphrase being chosen: shows its length and is marked as new. */
  isNew?: boolean;
  hint?: ReactNode;
  error?: string;
  busy?: boolean;
  onEdit?: () => void;
  className?: string;
}

/**
 * The text lives in the input element only, never in React state, so clearing
 * the element drops the last reference the interface holds. It is cleared by
 * `take` and when the field unmounts.
 */
export function PassphraseField({ label, ref, isNew, hint, error, busy, onEdit, className }: Props) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  const [shown, setShown] = useState(false);
  const [length, setLength] = useState(0);
  const [capsLock, setCapsLock] = useState(false);

  useConceal(shown, () => setShown(false));

  useImperativeHandle(ref, () => ({
    read: () => input.current?.value ?? "",
    take: () => {
      const element = input.current;
      if (!element) return "";
      const { value } = element;
      element.value = "";
      setLength(0);
      setShown(false);
      return value;
    },
    focus: () => input.current?.focus(),
  }));

  useLayoutEffect(() => {
    const element = input.current;
    return () => {
      if (element) element.value = "";
    };
  }, []);

  const readCapsLock = (event: KeyboardEvent) => setCapsLock(event.getModifierState("CapsLock"));
  const missing = MIN_CHARACTERS - length;

  return (
    <div className={cn("grid gap-2", className)}>
      <Label htmlFor={id}>{label}</Label>
      <div className="relative">
        <Input
          ref={input}
          id={id}
          type={shown ? "text" : "password"}
          autoComplete={isNew ? "new-password" : "off"}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          readOnly={busy}
          aria-invalid={error ? true : undefined}
          aria-describedby={`${error ? `${id}-error ` : ""}${id}-hint ${id}-caps`}
          className="h-10 pr-11 [&::-ms-clear]:hidden [&::-ms-reveal]:hidden"
          onInput={(event) => {
            if (isNew) setLength(countCharacters(event.currentTarget.value));
            onEdit?.();
          }}
          onKeyDown={readCapsLock}
          onKeyUp={readCapsLock}
          onBlur={() => setCapsLock(false)}
        />
        <button
          type="button"
          aria-label={`Show ${label.toLowerCase()}`}
          aria-pressed={shown}
          onClick={() => setShown(!shown)}
          className="absolute inset-y-1 right-1 grid w-9 place-items-center rounded-[5px] text-muted-foreground outline-none transition-colors hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
        >
          {shown ? <EyeOff aria-hidden className="size-4" /> : <Eye aria-hidden className="size-4" />}
        </button>
      </div>
      {error && <FieldError id={`${id}-error`}>{error}</FieldError>}
      <div id={`${id}-hint`} className="grid gap-1 text-muted-foreground leading-snug empty:hidden">
        {isNew && length > 0 && (
          <p className="tabular-nums">
            {length} {length === 1 ? "character" : "characters"}
            {missing > 0 && `, ${missing} more needed`}
          </p>
        )}
        {hint && <p>{hint}</p>}
      </div>
      <p id={`${id}-caps`} role="status" className="text-warning empty:absolute">
        {capsLock && "Caps Lock is on."}
      </p>
    </div>
  );
}
