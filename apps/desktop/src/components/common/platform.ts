const mac = /Mac|iPhone|iPad/.test(navigator.platform);

/** Whether the platform's main shortcut modifier, and only it, is held. */
export function modifierHeld(event: KeyboardEvent): boolean {
  // AltGr arrives as Ctrl+Alt on Windows, so Alt rules a shortcut out.
  return !event.altKey && (mac ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey);
}

/** Write a shortcut the way the platform does: "Ctrl+Shift+C" or "⇧⌘C". */
export function shortcut(key: string, shift = false): string {
  return mac ? `${shift ? "⇧" : ""}⌘${key}` : `Ctrl+${shift ? "Shift+" : ""}${key}`;
}
