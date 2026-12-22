import { useEffect, useRef } from "react";

export const REVEAL_SECONDS = 20;

/**
 * Hide something shown: after a limit, when the window loses focus, and when
 * the component goes away. `shown` changes for each new thing on screen.
 */
export function useConceal(shown: unknown, hide: () => void) {
  const latest = useRef(hide);
  useEffect(() => {
    latest.current = hide;
  });
  useEffect(() => {
    if (shown === null || shown === false) return;
    const run = () => latest.current();
    const timer = setTimeout(run, REVEAL_SECONDS * 1000);
    window.addEventListener("blur", run);
    document.addEventListener("visibilitychange", run);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("blur", run);
      document.removeEventListener("visibilitychange", run);
    };
  }, [shown]);
}
