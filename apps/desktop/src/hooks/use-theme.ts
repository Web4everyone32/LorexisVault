import { useLayoutEffect } from "react";
import type { Theme } from "@/lib/contract";

/** Apply the chosen theme, following the system while it is "system". */
export function useTheme(theme: Theme) {
  useLayoutEffect(() => {
    const system = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      document.documentElement.classList.toggle(
        "dark",
        theme === "dark" || (theme === "system" && system.matches),
      );
    };
    apply();
    system.addEventListener("change", apply);
    return () => system.removeEventListener("change", apply);
  }, [theme]);
}
