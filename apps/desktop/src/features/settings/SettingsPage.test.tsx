import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { changeSettings, useSaveStatus } from "@/features/settings/change-settings";
import { SettingsPage } from "@/features/settings/SettingsPage";
import { api, type Settings } from "@/lib/contract";
import { useSession } from "@/state/session";
import { defaults, deferred, expectAccessible, start, unlocked } from "@/test/gate-support";

vi.mock("@/lib/contract", async (original) =>
  (await import("@/test/gate-support")).mockContract(await original()),
);

const PASSPHRASE = "synthetic words only here";
const NEXT = "other synthetic words";
let nothingStored: () => void;
beforeEach(() => {
  nothingStored = start(api, unlocked);
  useSaveStatus.setState({ state: "idle", text: "" });
  vi.mocked(api.setSettings).mockImplementation(async (settings) => settings);
});
afterEach(async () => {
  // The queue outlives the page, so let it finish before the next test.
  await waitFor(() => expect(useSaveStatus.getState().state).not.toBe("saving"));
  nothingStored();
});

const button = (name: string) => screen.getByRole("button", { name });
const field = (name: string) => screen.getByLabelText<HTMLInputElement>(name);
const settings = () => useSession.getState().settings;
const sent = () => vi.mocked(api.setSettings).mock.calls.map(([value]) => value);

test("settings are labelled, and About states the limits of the build", async () => {
  const { container } = render(<SettingsPage />);
  expect(screen.getByText("LorexisVault 9.9.9")).toBeInTheDocument();
  expect(
    screen.getByText(/no network connections of its own and does not check for updates/),
  ).toBeInTheDocument();
  expect(screen.getByText("Apache-2.0")).toBeInTheDocument();
  expect(screen.getByRole("switch", { name: /screen capture/ })).toHaveAccessibleDescription(
    /Support varies.*Linux has none/,
  );
  await expectAccessible(container);
});

test("a change applies at once, sends the whole object and is announced", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  const saving = deferred<Settings>();
  vi.mocked(api.setSettings).mockReturnValueOnce(saving.promise);
  await user.click(screen.getByRole("radio", { name: "Dark" }));
  expect(settings()?.theme).toBe("dark");
  expect(sent()).toEqual([{ ...defaults, theme: "dark" }]);
  await act(async () => saving.resolve({ ...defaults, theme: "dark" }));
  expect(screen.getByText("Theme saved")).toHaveAttribute("role", "status");
});

test("a refused change is undone and explained", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  vi.mocked(api.setSettings).mockRejectedValueOnce({ code: "io" });
  const toggle = screen.getByRole("switch", { name: "Lock when minimized" });
  await user.click(toggle);
  await waitFor(() => expect(toggle).not.toBeChecked());
  expect(settings()).toEqual(defaults);
  expect(screen.getByText(/Lock when minimized was not saved and has been changed back/)).toBeInTheDocument();
});

test("fast changes are saved one at a time and none is lost", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  const first = deferred<Settings>();
  vi.mocked(api.setSettings).mockReturnValueOnce(first.promise);
  await user.click(screen.getByRole("switch", { name: "Lock when minimized" }));
  await user.click(button("Increase lock when idle"));
  await user.click(button("Increase lock when idle"));
  await user.click(screen.getByRole("checkbox", { name: "Symbols" }));
  expect(sent()).toHaveLength(1);
  // The late first answer must not put the newer values back.
  await act(async () => first.resolve({ ...defaults, lockOnMinimize: true }));
  const all = {
    ...defaults,
    lockOnMinimize: true,
    autoLockMinutes: 7,
    generator: { ...defaults.generator, symbols: false },
  };
  expect(sent().at(-1)).toEqual(all);
  expect(sent()).toHaveLength(2);
  expect(settings()).toEqual(all);
});

test("a refused change does not undo a newer one", async () => {
  const first = deferred<Settings>();
  vi.mocked(api.setSettings).mockReturnValueOnce(first.promise);
  changeSettings("Length", { generator: { length: 30 }, autoLockMinutes: 9 });
  changeSettings("Characters", { generator: { digits: false } });
  changeSettings("Lock when idle", { autoLockMinutes: 11 });
  first.reject({ code: "io" });
  await waitFor(() => expect(sent()).toHaveLength(2));
  const expected = {
    ...defaults,
    autoLockMinutes: 11,
    generator: { ...defaults.generator, digits: false },
  };
  expect(sent().at(-1)).toEqual(expected);
  await waitFor(() => expect(useSaveStatus.getState().state).toBe("failed"));
  expect(useSaveStatus.getState().text).toMatch(/^Length was not saved/);
  expect(settings()).toEqual(expected);
});

test("a refused save names every setting it held, also after leaving the page", async () => {
  const first = deferred<Settings>();
  vi.mocked(api.setSettings).mockReturnValueOnce(first.promise).mockRejectedValueOnce({ code: "io" });
  changeSettings("Theme", { theme: "dark" });
  changeSettings("Length", { generator: { length: 30 } });
  changeSettings("Lock when idle", { autoLockMinutes: 9 });
  first.resolve({ ...defaults, theme: "dark" });
  await waitFor(() => expect(useSaveStatus.getState().state).toBe("failed"));
  expect(settings()).toEqual({ ...defaults, theme: "dark" });
  render(<SettingsPage />);
  expect(
    screen.getByText(/^Length and Lock when idle were not saved and have been changed back/),
  ).toBeVisible();
});

test("a number is saved when finished, and one out of range is refused", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  const minutes = screen.getByRole("spinbutton", { name: "Lock when idle" });
  await user.clear(minutes);
  await user.type(minutes, "15");
  expect(sent()).toHaveLength(0);
  await user.keyboard("{Enter}");
  expect(settings()?.autoLockMinutes).toBe(15);

  await user.clear(minutes);
  await user.type(minutes, "121");
  await user.tab();
  expect(minutes).toBeInvalid();
  expect(minutes).toHaveAccessibleDescription(/from 1 to 120/);
  expect(settings()?.autoLockMinutes).toBe(15);

  await user.type(minutes, "{Escape}");
  expect(minutes).toHaveValue("15");
  await user.type(minutes, "{ArrowUp}{ArrowUp}{ArrowDown}");
  expect(settings()?.autoLockMinutes).toBe(16);
});

test("the last kind of character cannot be turned off", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  for (const name of ["Lowercase a–z", "Uppercase A–Z", "Digits 0–9"]) {
    await user.click(screen.getByRole("checkbox", { name }));
  }
  expect(screen.getByRole("checkbox", { name: "Symbols" })).toBeDisabled();
});

test("changing the passphrase asks for it twice and warns about old copies", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  await user.click(button("Change passphrase"));
  expect(field("Current passphrase")).toHaveFocus();
  await user.type(field("Current passphrase"), PASSPHRASE);
  await user.type(field("New passphrase"), PASSPHRASE);
  await user.type(field("Repeat new passphrase"), `${PASSPHRASE}{Enter}`);
  expect(field("New passphrase")).toHaveAccessibleDescription(/same as the current/);
  await expectAccessible(document.body);

  for (const name of ["New passphrase", "Repeat new passphrase"]) {
    await user.clear(field(name));
    await user.type(field(name), NEXT);
  }
  const changing = deferred<void>();
  vi.mocked(api.changePassphrase).mockReturnValue(changing.promise);
  await user.keyboard("{Enter}");
  for (const name of ["Current passphrase", "New passphrase", "Repeat new passphrase"]) {
    expect(field(name)).toHaveValue("");
  }
  await user.keyboard("{Enter}");
  expect(api.changePassphrase).toHaveBeenCalledExactlyOnceWith(PASSPHRASE, NEXT);
  await act(async () => changing.resolve());
  expect(screen.getByText(/Older copies still open with the old one/)).toBeInTheDocument();
});

test("replacing the key needs the passphrase and a confirmation", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  await user.click(button("Replace key"));
  await user.type(field("Vault passphrase"), `${PASSPHRASE}{Enter}`);
  const confirm = screen.getByRole("checkbox", { name: /Replace the key now/ });
  expect(confirm).toHaveFocus();
  expect(api.rotateKey).not.toHaveBeenCalled();
  await user.click(confirm);
  vi.mocked(api.rotateKey).mockRejectedValueOnce({ code: "wrongPassphrase" });
  await user.click(button("Replace vault key"));
  expect(api.rotateKey).toHaveBeenCalledExactlyOnceWith(PASSPHRASE);
  expect(field("Vault passphrase")).toHaveAccessibleDescription(/not the current passphrase/);

  vi.mocked(api.rotateKey).mockResolvedValueOnce(undefined);
  await user.type(field("Vault passphrase"), `${PASSPHRASE}{Enter}`);
  expect(screen.getByText(/Key replaced/)).toBeInTheDocument();
});

test("the third-party licenses open in a dialog that a keyboard can scroll and close", async () => {
  const user = userEvent.setup();
  render(<SettingsPage />);
  await user.click(button("Third-party licenses"));
  const texts = await screen.findByRole("region", { name: "License texts" });
  expect(texts).not.toBeEmptyDOMElement();
  expect(texts).toHaveAttribute("tabindex", "0");
  await expectAccessible(document.body);
  await user.keyboard("{Escape}");
  expect(texts).not.toBeInTheDocument();
  expect(button("Third-party licenses")).toHaveFocus();
});
