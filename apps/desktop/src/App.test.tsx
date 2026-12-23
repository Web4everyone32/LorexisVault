import { render, screen } from "@testing-library/react";
import { act } from "react";
import { expect, test, vi } from "vitest";
import { App } from "@/App";
import type { LockReason } from "@/lib/contract";

const bridge = vi.hoisted(() => ({
  lock: undefined as undefined | ((event: { payload: LockReason }) => void),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: async (command: string) => {
    if (command === "app_info") return { version: "9.9.9", experimental: true };
    if (command === "session_get")
      return { phase: "unlocked", vault: { name: "Synthetic", location: "Documents" } };
    if (command === "settings_get") return { theme: "dark" };
    return undefined;
  },
}));
vi.mock("@tauri-apps/api/event", () => ({
  listen: async (name: string, run: (event: { payload: LockReason }) => void) => {
    if (name === "session-locked") bridge.lock = run;
    return () => undefined;
  },
}));

test("a lock from Rust replaces the workspace at once", async () => {
  render(<App />);
  const workspace = await screen.findByLabelText("Workspace");
  expect(document.documentElement).toHaveClass("dark");
  act(() => bridge.lock?.({ payload: "idle" }));
  expect(workspace).not.toBeInTheDocument();
  expect(screen.getByLabelText("Welcome and unlock")).toBeInTheDocument();
});
