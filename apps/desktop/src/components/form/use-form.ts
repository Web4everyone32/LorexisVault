import { useCallback, useRef, useState } from "react";
import { flushSync } from "react-dom";

/** "dialog" while only a file dialog is open, "work" while a key may be derived. */
export type Busy = "dialog" | "work" | null;

export interface Task {
  busy: Busy;
  /** Run `work` unless something is already running. The second request is dropped. */
  run: (kind: "dialog" | "work", work: () => Promise<void>) => Promise<void>;
}

export function useTask(): Task {
  // State arrives a render later; the ref stops a second submit in between.
  const running = useRef(false);
  const [busy, setBusy] = useState<Busy>(null);
  const run = useCallback<Task["run"]>(async (kind, work) => {
    if (running.current) return;
    running.current = true;
    setBusy(kind);
    try {
      await work();
    } finally {
      running.current = false;
      setBusy(null);
    }
  }, []);
  return { busy, run };
}

/** Error text by field. "form" is for errors that belong to no field. */
export function useErrors<Field extends string>() {
  type Errors = Partial<Record<Field | "form", string>>;
  const [errors, setErrors] = useState<Errors>({});
  /** Show errors, then focus a control, so its description is read with it. */
  const fail = useCallback((next: Errors, focus?: { focus: () => void } | null) => {
    flushSync(() => setErrors(next));
    focus?.focus();
  }, []);
  const clear = useCallback((...fields: (Field | "form")[]) => {
    setErrors((current) => {
      if (!fields.some((field) => current[field])) return current;
      const next = { ...current };
      for (const field of fields) delete next[field];
      return next;
    });
  }, []);
  return { errors, fail, clear };
}
