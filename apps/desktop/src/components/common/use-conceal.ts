import { useEffect, useRef } from "react";

export const REVEAL_SECONDS = 20;

/**
 * Hide something shown: after a limit, when the window loses focus, and when
 * the component goes away. `shown` changes for each new thing on screen. With
 * `seconds` null there is no time limit.
 */
export function useConceal(shown: unknown, hide: () => void, seconds: number | null = REVEAL_SECONDS) {
  const latest = useRef(hide);
  useEffect(() => {
    latest.current = hide;
  });
  useEffect(() => {
    if (shown === null || shown === false) return;
    const run = () => latest.current();
    const timer = seconds === null ? undefined : window.setTimeout(run, seconds * 1000);
    window.addEventListener("blur", run);
    document.addEventListener("visibilitychange", run);
    return () => {
      clearTimeout(timer);
      window.removeEventListener("blur", run);
      document.removeEventListener("visibilitychange", run);
    };
  }, [shown, seconds]);
}
