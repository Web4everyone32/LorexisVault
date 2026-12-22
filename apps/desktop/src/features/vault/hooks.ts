import { type RefObject, useEffect, useRef, useState } from "react";
import { useConceal } from "@/components/common/use-conceal";
import { api, type FieldRef } from "@/lib/contract";
import { errorText } from "./errors";
import { type FocusTarget, useVault, useVaultStore } from "./store";

/** A label inside a sentence. Names the user gave to fields stay as written. */
export const inSentence = (label: string) =>
  /^(Username|Password|Notes?|Previous password \d+)$/.test(label) ? label.toLowerCase() : label;

export const ENTRIES_ID = "entries";

/** At narrow widths the detail or the editor covers the list. */
export function listCovered() {
  const pane = document.getElementById(ENTRIES_ID);
  return pane !== null && getComputedStyle(pane).display === "none";
}

/** Move focus here when the store asks for it. */
export function useFocusTarget(target: FocusTarget, ref: RefObject<HTMLElement | null>) {
  const store = useVaultStore();
  const focus = useVault((state) => state.focus);
  useEffect(() => {
    if (focus?.target !== target || !ref.current) return;
    ref.current.focus();
    // Once is enough: a later remount must not take focus again.
    store.setState({ focus: null });
  }, [store, focus, target, ref]);
}

/**
 * One secret on explicit request. The value lives in the calling component,
 * is hidden again by {@link useConceal}, and an answer that arrives after it
 * was hidden is dropped.
 */
export function useReveal(id: string, field: FieldRef) {
  const store = useVaultStore();
  const request = useRef(0);
  const [value, setValue] = useState<string | null>(null);
  const [wanted, setWanted] = useState<number | null>(null);

  const hide = () => {
    request.current++;
    setWanted(null);
    setValue(null);
  };
  const reveal = async () => {
    const current = ++request.current;
    setWanted(current);
    try {
      const secret = await api.reveal(id, field);
      if (current === request.current) setValue(secret);
    } catch (error) {
      if (current !== request.current) return;
      hide();
      const { fail, notify } = store.getState();
      notify({ text: errorText(fail(error)), tone: "error" });
    }
  };
  useConceal(wanted, hide);
  useEffect(
    () => () => {
      request.current++;
    },
    [],
  );
  return { value, reveal, hide };
}
