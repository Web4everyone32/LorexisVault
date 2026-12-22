import { useRef } from "react";

/**
 * Content props for a dialog that opens from state instead of a trigger:
 * Radix then has no element to give focus back to.
 */
export function useReturnFocus() {
  const opener = useRef<Element | null>(null);
  return {
    onOpenAutoFocus: () => {
      opener.current = document.activeElement;
    },
    onCloseAutoFocus: (event: Event) => {
      event.preventDefault();
      const { activeElement } = document;
      // Leave focus alone if closing already sent it somewhere useful.
      if (activeElement && activeElement !== document.body) return;
      if (opener.current instanceof HTMLElement) opener.current.focus();
    },
  };
}
