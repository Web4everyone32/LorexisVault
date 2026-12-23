import { act, createEvent, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "@/App";
import { useVaultJob, vaultKey } from "@/components/form/vault-job";
import { api, type ClipboardResult, events, type LockReason, type PackageInfo } from "@/lib/contract";
import { useSession } from "@/state/session";
import { defaults, deferred, expectAccessible, locked, packed, start, unlocked } from "@/test/gate-support";

vi.mock("@/lib/contract", async (original) =>
  (await import("@/test/gate-support")).mockContract(await original()),
);
// The real pages in the smallest workspace that can change between them.
vi.mock("@/features/shell/Workspace", async () => {
  const { SettingsPage } = await import("@/features/settings/SettingsPage");
  const { RecoveryPage } = await import("@/features/recovery/RecoveryPage");
  return {
    Workspace: () => {
      const page = useSession((state) => state.page);
      return (
        <main aria-label="Workspace">
          {page === "settings" ? <SettingsPage /> : page === "recovery" ? <RecoveryPage /> : <h1>Entries</h1>}
        </main>
      );
    },
  };
});

const OLD = "synthetic words only here";
const NEW = "other synthetic words";
let nothingStored: () => void;
let lock: (reason: LockReason) => void;
let clipboard: (result: ClipboardResult) => void;
beforeEach(() => {
  nothingStored = start(api, unlocked);
  vi.mocked(api.appInfo).mockResolvedValue({ version: "9.9.9", experimental: true });
  vi.mocked(api.settings).mockResolvedValue(defaults);
  vi.mocked(api.session).mockResolvedValue(unlocked);
  vi.spyOn(events, "onLocked").mockImplementation(async (run) => {
    lock = (reason) => act(() => run(reason));
    return () => undefined;
  });
});
beforeEach(() => {
  vi.spyOn(events, "onClipboard").mockImplementation(async (run) => {
    clipboard = (result) => act(() => run(result));
    return () => undefined;
  });
});
afterEach(() => nothingStored());

const button = (name: string) => screen.getByRole("button", { name });
const field = (name: string) => screen.getByLabelText<HTMLInputElement>(name);
const go = (page: "vault" | "settings" | "recovery") => act(() => useSession.getState().setPage(page));
const operation = () => screen.getByRole("status", { name: "Vault operation" });
const lockStatus = () => screen.getByRole("status", { name: "Lock status" });

async function open(page: "settings" | "recovery") {
  const user = userEvent.setup();
  render(<App />);
  await waitFor(() => expect(api.settings).toHaveBeenCalled());
  await screen.findByLabelText("Workspace");
  go(page);
  return user;
}

async function startChange() {
  const user = await open("settings");
  const changing = deferred<void>();
  vi.mocked(api.changePassphrase).mockReturnValue(changing.promise);
  await user.click(button("Change passphrase"));
  await user.type(field("Current passphrase"), OLD);
  await user.type(field("New passphrase"), NEW);
  await user.type(field("Repeat new passphrase"), `${NEW}{Enter}`);
  expect(api.changePassphrase).toHaveBeenCalledExactlyOnceWith(OLD, NEW);
  return { user, changing };
}

test("a passphrase change that fails after the user left is reported there and on return", async () => {
  const { user, changing } = await startChange();
  go("vault");
  expect(operation()).toHaveTextContent("Changing the vault passphrase.");
  const focused = document.activeElement;
  await act(async () => changing.reject({ code: "wrongPassphrase" }));
  expect(operation()).toBeEmptyDOMElement();
  const text = /vault passphrase was not changed\. That is not the current passphrase/;
  expect(screen.getByRole("alert")).toHaveTextContent(text);
  expect(document.activeElement).toBe(focused);
  expect(JSON.stringify(useVaultJob.getState())).not.toMatch(/synthetic words/);
  await expectAccessible(document.body);

  go("settings");
  expect(screen.getAllByText(text)).toHaveLength(1);
  // Seen on its own page, so it does not follow the user again.
  go("vault");
  expect(screen.queryByText(text)).not.toBeInTheDocument();
  await user.keyboard("x");
});

test("coming back while it runs shows that, and blocks a second operation", async () => {
  const { user, changing } = await startChange();
  go("vault");
  go("settings");
  expect(screen.getByText(/Still running/)).toBeInTheDocument();
  await user.click(button("Change passphrase"));
  await user.click(button("Replace key"));
  expect(screen.queryByRole("form")).not.toBeInTheDocument();
  await act(async () => changing.resolve());
  expect(screen.getByText(/^Passphrase changed/)).toBeInTheDocument();
});

test("a backup that ends elsewhere names its file, and can be dismissed", async () => {
  const user = await open("recovery");
  const saving = deferred<PackageInfo | null>();
  vi.mocked(api.backUp).mockReturnValue(saving.promise);
  await user.click(button("Back up"));
  await user.type(field("Vault passphrase"), `${OLD}{Enter}`);
  go("settings");
  await act(async () => saving.resolve({ file: packed, records: 12 }));
  expect(operation()).toHaveTextContent(/Backup saved and checked.*Synthetic\.age in Copies, 12 records/);
  await user.click(button("Dismiss"));
  expect(operation()).toBeEmptyDOMElement();
  expect(screen.getByLabelText("Workspace")).toHaveFocus();
});

test.each([
  ["resolves", /Unlock with the new passphrase/],
  ["rejects", /not changed.*Unlock with the old passphrase/],
  ["is unsure", /old passphrase, and if that fails, with the new one/],
])("the unlock screen says which passphrase applies when a change %s after a lock", async (how, text) => {
  const { changing } = await startChange();
  lock("idle");
  await waitFor(() => expect(lockStatus()).toHaveTextContent(/Wait here to see which passphrase applies/));
  await act(async () => {
    if (how === "resolves") changing.resolve();
    else changing.reject({ code: how === "rejects" ? "wrongPassphrase" : "io" });
  });
  expect(lockStatus()).toHaveTextContent(text);
  await expectAccessible(document.body);
});

test("the reason for a lock is added to a live region, also when it arrives late", async () => {
  await open("settings");
  // The workspace found out first, and the event follows.
  act(() => useSession.getState().setSession(locked));
  const status = lockStatus();
  expect(status).toBeEmptyDOMElement();
  lock("changed");
  expect(status).toHaveTextContent(/another program changed/);
  // The other order must not wipe the reason either.
  act(() => useSession.getState().setSession(locked));
  expect(lockStatus()).toHaveTextContent(/another program changed/);
});

test("a lock that dropped a draft says so until the vault is open again", async () => {
  await open("settings");
  act(() => useSession.getState().setUnsaved(true));
  lock("idle");
  // The editor reports that it is gone after the lock. That must not hide the loss.
  act(() => useSession.getState().setUnsaved(false));
  expect(lockStatus()).toHaveTextContent(/were editing an entry/);
  act(() => useSession.getState().setSession(unlocked));
  lock("idle");
  expect(lockStatus()).not.toHaveTextContent(/were editing an entry/);
});

test("reload and print keys do nothing on any screen, and zoom keys still work", async () => {
  await open("settings");
  const blocked = (init: KeyboardEventInit) => {
    const event = createEvent.keyDown(document.body, init);
    fireEvent(document.body, event);
    return event.defaultPrevented;
  };
  const check = () => {
    for (const init of [
      { key: "F5" },
      { key: "F5", ctrlKey: true },
      { key: "r", ctrlKey: true },
      { key: "R", ctrlKey: true, shiftKey: true },
      { key: "p", ctrlKey: true },
      { key: "к", code: "KeyR", ctrlKey: true },
    ]) {
      expect(blocked(init), JSON.stringify(init)).toBe(true);
    }
    for (const init of [
      { key: "+", ctrlKey: true },
      { key: "-", ctrlKey: true },
      { key: "0", ctrlKey: true },
      { key: "r" },
      { key: "p" },
      { key: "c", ctrlKey: true },
    ]) {
      expect(blocked(init), JSON.stringify(init)).toBe(false);
    }
  };
  check();
  lock("user");
  check();
});

test("another program's change leaves no claim about which passphrase applies", async () => {
  await open("settings");
  for (const outcome of [
    { ok: true, text: "Passphrase changed." },
    { ok: false, text: "Not changed. The latest version is loaded." },
    {
      ok: false,
      uncertain: true,
      text: "Unlock with the old passphrase, and if that fails, with the new one.",
    },
  ]) {
    act(() => {
      const vault = vaultKey(useSession.getState().session?.vault);
      useVaultJob.setState({ busy: null, action: "passphrase", vault, outcome });
    });
    lock("changed");
    expect(lockStatus()).toHaveTextContent(/another program changed/);
    expect(lockStatus()).not.toHaveTextContent(/Unlock with the|latest version/);
    if (outcome.uncertain) {
      expect(lockStatus()).toHaveTextContent(/Your own last operation may not have been completed/);
    }
    lock("idle");
    expect(lockStatus()).toHaveTextContent(outcome.ok ? /Unlock with the new/ : /Unlock with the old/);
    act(() => useSession.getState().setSession(unlocked));
  }
});

test("a clipboard that was not cleared is reported on the unlock screen and after it", async () => {
  await open("settings");
  lock("idle");
  clipboard("failed");
  expect(screen.getByText(/copied value may still be there/)).toHaveRole("alert");
  await expectAccessible(document.body);
  // Unlocking keeps it for the notices of the workspace.
  act(() => useSession.getState().setSession(unlocked));
  lock("idle");
  expect(screen.getByText(/copied value may still be there/)).toHaveRole("alert");
  clipboard("removed");
  expect(screen.queryByText(/copied value may still be there/)).not.toBeInTheDocument();
});

test("the browser menu opens only in text fields", async () => {
  await open("settings");
  const blocked = (target: Element) => !fireEvent.contextMenu(target);
  expect(blocked(document.body)).toBe(true);
  lock("user");
  expect(blocked(screen.getByLabelText("Passphrase"))).toBe(false);
});
