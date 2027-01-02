import { render, screen } from "@testing-library/react";
import { act } from "react";
import { expect, test } from "vitest";
import { App } from "@/App";
import { emit, installBridge } from "@/test/fake-bridge";

const answers: Record<string, unknown> = {
  app_info: { version: "9.9.9", experimental: true },
  session_get: { phase: "unlocked", vault: { name: "Synthetic", location: "Documents" } },
  settings_get: { theme: "dark" },
};

test("a lock from the service replaces the workspace at once", async () => {
  installBridge((command) => answers[command]);
  render(<App />);
  const workspace = await screen.findByLabelText("Workspace");
  expect(document.documentElement).toHaveClass("dark");
  act(() => emit("session-locked", "idle"));
  expect(workspace).not.toBeInTheDocument();
  expect(screen.getByLabelText("Welcome and unlock")).toBeInTheDocument();
});
