import { useEffect } from "react";
import { api } from "@/lib/contract";

const INTERVAL = 5000;

/** Tell the service about real input, at most every five seconds, so that it locks when there is none. */
export function useActivity() {
  useEffect(() => {
    let last = Number.NEGATIVE_INFINITY;
    let position = "";
    const touch = () => {
      const now = performance.now();
      if (now - last < INTERVAL) return;
      last = now;
      api.touch().catch(() => undefined);
    };
    const moved = (event: PointerEvent) => {
      // Browsers also report a move when the page shifts under a still pointer.
      const next = `${event.screenX},${event.screenY}`;
      if (position && position !== next) touch();
      position = next;
    };
    const options = { capture: true, passive: true };
    window.addEventListener("pointerdown", touch, options);
    window.addEventListener("keydown", touch, options);
    window.addEventListener("wheel", touch, options);
    window.addEventListener("pointermove", moved, options);
    return () => {
      window.removeEventListener("pointerdown", touch, options);
      window.removeEventListener("keydown", touch, options);
      window.removeEventListener("wheel", touch, options);
      window.removeEventListener("pointermove", moved, options);
    };
  }, []);
}
