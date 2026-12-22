import { render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { App } from "@/App";

vi.mock("@tauri-apps/api/core", () => ({ invoke: async () => ({ version: "9.9.9" }) }));

test("shows the version reported by the application", async () => {
  render(<App />);
  expect(await screen.findByText("LorexisVault 9.9.9")).toBeVisible();
});
