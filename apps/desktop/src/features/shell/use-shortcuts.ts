import { useEffect } from "react";
import { modifierHeld } from "@/components/common/platform";
import type { VaultStore } from "@/features/vault/store";
import { useSession } from "@/state/session";

/** The Latin letter of a key, also when another keyboard layout is active. */
function letter(event: KeyboardEvent) {
  return /^[a-z]$/i.test(event.key) ? event.key.toLowerCase() : event.code.replace(/^Key/, "").toLowerCase();
}

const typing = (target: EventTarget | null) =>
  target instanceof HTMLElement &&
  target.matches('input:not([type="checkbox"], [type="range"]), textarea, select');

export function useShortcuts(store: VaultStore, showShortcuts: () => void) {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing) return;
      const state = store.getState();
      const command = modifierHeld(event);
      const key = letter(event);
      if (command && !event.shiftKey && key === "l") {
        // Locking never waits for a question about unsaved changes.
        event.preventDefault();
        void state.lock();
        return;
      }
      // An open dialog or menu has already dealt with its own keys.
      const modal = document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"]') !== null;
      const run = (action: () => void) => {
        event.preventDefault();
        if (!modal) action();
      };
      if (command && !event.shiftKey) {
        if (key === "k" || key === "f") run(() => state.focusOn("search"));
        else if (key === "n") run(() => state.create("login"));
        else if (key === "e") run(() => useSession.getState().page === "vault" && state.edit());
      } else if (command && key === "c") {
        run(() => useSession.getState().page === "vault" && state.copyPassword());
      } else if (event.defaultPrevented || modal) {
        return;
      } else if (event.key === "?" && !typing(event.target)) {
        run(showShortcuts);
      } else if (event.key === "Escape" && useSession.getState().page === "vault") {
        if (state.editor) state.guard(() => state.focusOn(state.selected === null ? "list" : "detail"));
        else if (state.detailOpen) state.back();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [store, showShortcuts]);
}
