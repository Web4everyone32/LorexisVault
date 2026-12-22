import { EyeIcon, EyeOffIcon } from "lucide-react";
import { type RefObject, useLayoutEffect, useRef, useState } from "react";
import { IconButton } from "@/components/common/IconButton";
import { useConceal } from "@/components/common/use-conceal";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { inSentence } from "./hooks";

interface Props {
  id: string;
  value: string;
  onChange: (value: string) => void;
  invalid?: boolean;
  describedBy?: string;
}

/**
 * Set the value as a property only. A controlled React input would also copy
 * it into the `value` attribute, where it stays readable while masked.
 */
function useValueProperty(ref: RefObject<HTMLInputElement | HTMLTextAreaElement | null>, value: string) {
  useLayoutEffect(() => {
    if (ref.current && ref.current.value !== value) ref.current.value = value;
  });
  useLayoutEffect(() => {
    const element = ref.current;
    return () => {
      if (element) element.value = "";
    };
  }, [ref]);
}

/** A masked field. Showing it is a choice that wears off, like any reveal. */
export function SecretInput({
  label,
  shownFor = null,
  invalid,
  describedBy,
  value,
  onChange,
  ...props
}: Props & {
  label: string;
  /** Changes when the value should be shown without a press, as after generating. */
  shownFor?: number | null;
}) {
  const ref = useRef<HTMLInputElement>(null);
  const [shown, setShown] = useState<number | null>(shownFor);
  const [seen, setSeen] = useState(shownFor);
  if (seen !== shownFor) {
    setSeen(shownFor);
    setShown(shownFor);
  }
  useValueProperty(ref, value);
  useConceal(shown, () => setShown(null));
  return (
    <div className="relative">
      <Input
        ref={ref}
        type={shown === null ? "password" : "text"}
        autoComplete="new-password"
        autoCapitalize="off"
        autoCorrect="off"
        spellCheck={false}
        aria-invalid={invalid}
        aria-describedby={describedBy}
        onChange={(event) => onChange(event.target.value)}
        className="pr-10 font-mono text-sm slashed-zero"
        {...props}
      />
      <IconButton
        label={`${shown === null ? "Show" : "Hide"} ${inSentence(label)}`}
        className="absolute top-0.5 right-0.5"
        onClick={() => setShown(shown === null ? Date.now() : null)}
      >
        {shown === null ? <EyeIcon /> : <EyeOffIcon />}
      </IconButton>
    </div>
  );
}

/** Notes stay visible while they are being written; a text area cannot be masked. */
export function SecretTextarea({ invalid, describedBy, value, onChange, ...props }: Props) {
  const ref = useRef<HTMLTextAreaElement>(null);
  useValueProperty(ref, value);
  return (
    <Textarea
      ref={ref}
      autoComplete="off"
      autoCapitalize="off"
      autoCorrect="off"
      spellCheck={false}
      aria-invalid={invalid}
      aria-describedby={describedBy}
      onChange={(event) => onChange(event.target.value)}
      className="max-h-96 min-h-28 text-sm leading-6"
      {...props}
    />
  );
}
