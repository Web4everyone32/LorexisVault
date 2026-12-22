import { flushSync } from "react-dom";

/**
 * Make a change that removes the focused control, and give focus to the one
 * that takes its place. Focus that is outside `within` stays where it is.
 */
export function moveFocus(
  within: HTMLElement | null,
  change: () => void,
  target: () => HTMLElement | null | undefined,
) {
  const { activeElement } = document;
  // Some webviews do not focus a button that is clicked, so the body counts as inside.
  const inside = !activeElement || activeElement === document.body || within?.contains(activeElement);
  flushSync(change);
  if (inside) target()?.focus();
}
