import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, test, vi } from "vitest";
import { jobDone, useVaultJob } from "@/components/form/vault-job";
import { useSession } from "@/state/session";
import { stored } from "@/test/fake-vault";
import { deferred, expectAccessible, expectNowhere, openWorkspace } from "@/test/workspace";

vi.setConfig({ testTimeout: 30_000 });
afterEach(() => {
  vi.useRealTimers();
});

const button = (name: string | RegExp) => screen.getByRole("button", { name });
const phase = () => useSession.getState().session?.phase;

describe("lock", () => {
  test("drops revealed, typed and generated secrets with the workspace", async () => {
    const { user, vault } = await openWorkspace();
    await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
    await user.click(await screen.findByRole("button", { name: "Edit" }));
    await user.click(button("Reveal and edit password"));
    const password = await screen.findByLabelText<HTMLInputElement>("Password", { selector: "input" });
    await waitFor(() => expect(password.value).toBe("vR7!q0Lw#92nTzO1-Kd"));
    act(() => vault.emit("session-locked", "idle"));
    expect(screen.queryByLabelText("Workspace")).not.toBeInTheDocument();
    expectNowhere("vR7!q0Lw#92nTzO1-Kd", "Birchwood", "m.okafor");
    // Also nothing left behind in the detached field.
    expect(password.value).toBe("");
  });

  test("works at once from the keyboard, with unsaved changes and an open dialog", async () => {
    const { user, vault } = await openWorkspace();
    await user.keyboard("{Control>}n{/Control}");
    await user.type(await screen.findByLabelText("Title"), "Draft");
    await user.keyboard("{Escape}");
    await screen.findByRole("alertdialog");
    await user.keyboard("{Control>}l{/Control}");
    await waitFor(() => expect(screen.getByLabelText("Welcome and unlock")).toBeInTheDocument());
    expect(vault.called("session_lock")).toHaveLength(1);
    expect(phase()).toBe("locked");
  });

  test("says so when locking fails", async () => {
    const { user, vault } = await openWorkspace();
    vault.overrides.set("session_lock", () => Promise.reject({ code: "internal" }));
    await user.click(button("Lock vault"));
    await waitFor(() =>
      expect(screen.getByRole("status", { name: "Notifications" })).toHaveTextContent(
        "The vault is still unlocked.",
      ),
    );
  });

  test("a conflict finds out that the session has ended", async () => {
    const { user, vault } = await openWorkspace();
    await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
    vault.overrides.set("entry_set_favorite", () => {
      vault.phase = "locked";
      return Promise.reject({ code: "conflict" });
    });
    await user.click(await screen.findByRole("button", { name: "Remove from favorites" }));
    await waitFor(() => expect(screen.getByLabelText("Welcome and unlock")).toBeInTheDocument());
    expectNowhere("Birchwood");
  });

  test("a refused command finds out about a missed lock", async () => {
    const { vault } = await openWorkspace(undefined, (vault) => {
      vault.overrides.set("entry_list", () => {
        vault.phase = "locked";
        return Promise.reject({ code: "locked" });
      });
    });
    await waitFor(() => expect(screen.getByLabelText("Welcome and unlock")).toBeInTheDocument());
    expect(vault.called("session_get").length).toBeGreaterThan(1);
  });
});

describe("shortcuts", () => {
  test("reach search from anywhere and the list from search", async () => {
    const { user } = await openWorkspace();
    await screen.findAllByRole("option");
    await user.keyboard("{Control>}k{/Control}");
    expect(screen.getByRole("searchbox")).toHaveFocus();
    await user.keyboard("{ArrowDown}");
    expect(screen.getByRole("listbox")).toHaveFocus();
    await user.keyboard("{Control>}f{/Control}");
    expect(screen.getByRole("searchbox")).toHaveFocus();
  });

  test("search from another page covers the whole vault", async () => {
    const { user, vault } = await openWorkspace();
    await user.click(button("Generator"));
    await user.click(screen.getByRole("searchbox", { name: "Search all entries" }));
    await user.keyboard("kestrel");
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(2));
    expect(screen.getByRole("searchbox")).toHaveFocus();
    expect(vault.called("entry_list").at(-1)?.query).toMatchObject({ view: "all", text: "kestrel" });
  });

  test("copy the password of the selected entry", async () => {
    const { user, vault } = await openWorkspace();
    await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
    await screen.findByRole("heading", { name: /Birchwood/ });
    await user.keyboard("{Control>}{Shift>}C{/Shift}{/Control}");
    await waitFor(() =>
      expect(vault.called("entry_copy")).toEqual([{ id: "e01", field: { kind: "password" } }]),
    );
  });

  test("show the help with ?, but not while typing, and return focus", async () => {
    const { user } = await openWorkspace();
    await screen.findAllByRole("option");
    await user.keyboard("{Control>}k{/Control}?");
    expect(screen.getByRole("searchbox")).toHaveValue("?");
    await user.clear(screen.getByRole("searchbox"));
    act(() => button("Settings").focus());
    await user.keyboard("?");
    const dialog = await screen.findByRole("dialog", { name: "Keyboard shortcuts" });
    expect(dialog).toHaveTextContent("Ctrl+Shift+C");
    await user.keyboard("{Control>}n{/Control}");
    expect(screen.queryByRole("form")).not.toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(button("Settings")).toHaveFocus());
  });

  test("leave AltGr characters alone", async () => {
    const { vault } = await openWorkspace();
    fireEvent.keyDown(document.body, { key: "l", code: "KeyL", ctrlKey: true, altKey: true });
    expect(vault.called("session_lock")).toEqual([]);
  });
});

test("activity is reported for input, at most every five seconds", async () => {
  const { vault } = await openWorkspace();
  let now = 100_000;
  vi.spyOn(performance, "now").mockImplementation(() => now);
  expect(vault.called("session_touch")).toEqual([]);
  fireEvent.keyDown(document.body, { key: "a" });
  fireEvent.pointerDown(document.body);
  fireEvent.keyDown(document.body, { key: "b" });
  expect(vault.called("session_touch")).toHaveLength(1);
  now += 4_999;
  fireEvent.keyDown(document.body, { key: "c" });
  expect(vault.called("session_touch")).toHaveLength(1);
  now += 1;
  fireEvent.pointerDown(document.body);
  expect(vault.called("session_touch")).toHaveLength(2);
  // A move event without movement is not the user.
  now += 6_000;
  fireEvent(window, new MouseEvent("pointermove", { screenX: 5, screenY: 5 }));
  fireEvent(window, new MouseEvent("pointermove", { screenX: 5, screenY: 5 }));
  expect(vault.called("session_touch")).toHaveLength(2);
  fireEvent(window, new MouseEvent("pointermove", { screenX: 9, screenY: 5 }));
  expect(vault.called("session_touch")).toHaveLength(3);
});

test("the sidebar collapses to named icons", async () => {
  const { user } = await openWorkspace();
  await user.click(button("Collapse sidebar"));
  expect(button("Expand sidebar")).toHaveAttribute("aria-expanded", "false");
  expect(button(/^Secure notes/)).toBeInTheDocument();
  await user.hover(button("Settings"));
  expect(await screen.findByRole("tooltip")).toHaveTextContent("Settings");
});

test("an entry has its new revision after another page changed the vault key", async () => {
  const { user, vault } = await openWorkspace();
  await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
  await screen.findByRole("heading", { name: /Birchwood/ });
  await user.click(button("Settings"));
  for (const entry of vault.entries) entry.revision += 10;
  await user.click(button(/All entries/));
  await user.click(await screen.findByRole("button", { name: "Edit" }));
  await user.type(await screen.findByLabelText("Title"), "!");
  await user.click(button("Save"));
  expect(await screen.findByRole("heading", { name: "Birchwood Bank!" })).toBeInTheDocument();
});

describe("overview", () => {
  test("reports facts and leads to the entry", async () => {
    const { user } = await openWorkspace();
    await user.click(button("Overview"));
    const main = screen.getByRole("main", { name: "Overview" });
    expect(await within(main).findByText("1 password is used more than once")).toBeInTheDocument();
    expect(within(main).getByText("1 login with a short password")).toBeInTheDocument();
    expect(within(main).getByText("1 login without a password")).toBeInTheDocument();
    expect(within(main).getByRole("button", { name: "10 logins" })).toBeInTheDocument();
    await user.click(
      within(within(main).getByRole("list", { name: "Logins with a short password" })).getByRole("button"),
    );
    await waitFor(() => expect(screen.getByRole("heading", { name: "Fern & Fable library" })).toHaveFocus());
  });

  test("says plainly when there is nothing to report", async () => {
    const { user } = await openWorkspace([
      stored("a", { username: "u", password: "long-enough-secret" }),
      stored("b", { username: "u", password: "another-long-secret" }),
    ]);
    await user.click(button("Overview"));
    expect(await screen.findByText(/^Nothing to report\./)).toBeInTheDocument();
  });

  test("makes no claim about passwords in an empty vault or after a failure", async () => {
    const { user, vault } = await openWorkspace([]);
    await user.click(button("Overview"));
    expect(await screen.findByText("This vault has no entries yet.")).toBeInTheDocument();
    vault.overrides.set("vault_overview", () => Promise.reject({ code: "io" }));
    await user.click(button(/All entries/));
    await user.click(button("Overview"));
    expect(screen.queryByText(/Nothing to report/)).not.toBeInTheDocument();
  });
});

describe("generator", () => {
  test("uses the settings, copies through the service and hides on blur", async () => {
    const { user, vault } = await openWorkspace(undefined, (vault) => {
      vault.settings.generator = { ...vault.settings.generator, length: 30, symbols: false };
    });
    await user.click(button("Generator"));
    expect(screen.getByRole("checkbox", { name: /Symbols/ })).not.toBeChecked();
    expect(vault.called("password_generate")).toEqual([]);
    await user.click(button("Generate"));
    expect(await screen.findByText("30 characters")).toBeInTheDocument();
    const value = "Kx7#mQ2v!Rt9_Zp4&Wn6Kx7#mQ2v!R";
    expect(document.body).toHaveTextContent(value);
    await user.click(button("Copy"));
    expect(vault.called("password_copy")).toEqual([{ value }]);
    await waitFor(() =>
      expect(screen.getByRole("status", { name: "Notifications" })).toHaveTextContent(
        "Password copied. Clears in 30 seconds",
      ),
    );
    act(() => void window.dispatchEvent(new Event("blur")));
    expectNowhere(value);
    await user.click(button("Show"));
    expect(document.body).toHaveTextContent(value);
    await user.click(button("Settings"));
    expectNowhere(value);
  });

  test("refuses impossible options", async () => {
    const { user } = await openWorkspace();
    await user.click(button("Generator"));
    for (const name of [/Lowercase/, /Uppercase/, /Digits/, /Symbols/])
      await user.click(screen.getByRole("checkbox", { name }));
    expect(screen.getByText("Choose at least one kind of character.")).toBeInTheDocument();
    expect(button("Generate")).toBeDisabled();
    await user.click(screen.getByRole("checkbox", { name: /Digits/ }));
    fireEvent.change(screen.getByRole("spinbutton", { name: "Length" }), { target: { value: "129" } });
    expect(screen.getByText("Choose a length from 8 to 128.")).toBeInTheDocument();
    expect(button("Generate")).toBeDisabled();
  });
});

test("never touches web storage, cookies, the console or the title", async () => {
  const spies = [
    vi.spyOn(Storage.prototype, "setItem"),
    vi.spyOn(Storage.prototype, "getItem"),
    vi.spyOn(document, "cookie", "set"),
    ...(["log", "info", "warn", "error", "debug"] as const).map((name) => vi.spyOn(console, name)),
  ];
  const indexed = vi.fn();
  vi.stubGlobal("indexedDB", { open: indexed });
  const { user } = await openWorkspace();
  const title = document.title;
  await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
  await user.click(await screen.findByRole("button", { name: "Reveal password" }));
  await user.click(button("Copy password"));
  await user.click(button("Edit"));
  await user.type(await screen.findByLabelText("Title"), "!");
  await user.click(button("Save"));
  await screen.findByRole("heading", { name: "Birchwood Bank!" });
  await user.click(button("Generator"));
  await user.click(button("Generate"));
  await user.click(button("Lock vault"));
  await screen.findByLabelText("Welcome and unlock");
  for (const spy of spies) expect(spy).not.toHaveBeenCalled();
  expect(indexed).not.toHaveBeenCalled();
  expect(document.title).toBe(title);
});

describe.each(["dark", "light"] as const)("accessible in the %s theme:", (theme) => {
  const open = (prepare?: Parameters<typeof openWorkspace>[1]) =>
    openWorkspace(undefined, (vault) => {
      vault.settings.theme = theme;
      prepare?.(vault);
    });

  test("loading and failed", async () => {
    const answer = deferred<unknown>();
    await open((vault) => vault.overrides.set("entry_list", () => answer.promise));
    expect(document.documentElement.classList.contains("dark")).toBe(theme === "dark");
    expect(screen.getByRole("status", { name: "Loading entries" })).toBeInTheDocument();
    await expectAccessible();
    await act(async () => answer.reject({ code: "io" }));
    expect(screen.getByText("The entries could not be loaded")).toBeInTheDocument();
    await expectAccessible();
  });

  test("list, detail and trash", async () => {
    const { user } = await open();
    await screen.findAllByRole("option");
    await expectAccessible();
    await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
    await user.click(await screen.findByRole("button", { name: "Reveal password" }));
    await user.click(button(/Previous passwords/));
    await user.click(button("Copy password"));
    await expectAccessible();
    await user.click(button(/^Trash/));
    await user.click(await screen.findByRole("option", { name: /Closed shop/ }));
    await user.click(await screen.findByRole("button", { name: "Delete permanently" }));
    await screen.findByRole("alertdialog");
    await expectAccessible();
  });

  test("editor, its problems and its question", async () => {
    const { user } = await open();
    await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
    await user.click(await screen.findByRole("button", { name: "Edit" }));
    await expectAccessible();
    await user.click(button("Generate new"));
    await user.click(button("Reveal and edit Telephone PIN"));
    await user.clear(screen.getByLabelText("Title"));
    await user.click(button("Save"));
    await expectAccessible();
    await user.keyboard("{Escape}");
    await screen.findByRole("alertdialog");
    await expectAccessible();
  });

  test("overview, generator and shortcuts", async () => {
    const { user } = await open();
    await user.click(button("Overview"));
    await screen.findByText("Recently changed");
    await expectAccessible();
    await user.click(button("Generator"));
    await user.click(button("Generate"));
    await expectAccessible();
    await user.keyboard("?");
    await screen.findByRole("dialog");
    await expectAccessible();
  });
});

test.each([
  ["Settings", "Settings"],
  ["Backup and recovery", "Backup and recovery"],
])("%s is one accessible page of the workspace", async (link, label) => {
  const { user } = await openWorkspace();
  await user.click(button(link));
  expect(await screen.findByRole("main", { name: label })).toBeInTheDocument();
  expect(screen.getAllByRole("main")).toHaveLength(1);
  expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
  await expectAccessible();
});

describe("unsaved changes and the lock", () => {
  const lost =
    "You were editing an entry when the vault locked. Check it after unlocking, because its last changes may be gone.";
  const lockStatus = () => screen.getByRole("status", { name: "Lock status" });
  async function change() {
    const opened = await openWorkspace();
    await opened.user.click(await screen.findByRole("option", { name: /Birchwood/ }));
    await opened.user.click(await screen.findByRole("button", { name: "Edit" }));
    await opened.user.type(await screen.findByLabelText("Title"), "!");
    return opened;
  }

  test("a changed entry that a lock drops is reported on the unlock screen", async () => {
    const { vault } = await change();
    act(() => vault.emit("session-locked", "idle"));
    await waitFor(() => expect(lockStatus()).toHaveTextContent(lost));
    expectNowhere("Birchwood");
  });

  test("nothing is reported after a save or a discard", async () => {
    const { user, vault } = await change();
    await user.click(button("Save"));
    await screen.findByRole("heading", { name: "Birchwood Bank!" });
    expect(useSession.getState().unsaved).toBe(false);
    await user.click(button("Edit"));
    await user.type(await screen.findByLabelText("Title"), "!");
    expect(useSession.getState().unsaved).toBe(true);
    await user.click(button("Cancel"));
    await user.click(await screen.findByRole("button", { name: "Discard changes" }));
    expect(useSession.getState().unsaved).toBe(false);
    await user.click(button("Edit"));
    await user.type(await screen.findByLabelText("Title"), "!");
    await user.click(button("Generator"));
    await user.click(await screen.findByRole("button", { name: "Discard changes" }));
    await screen.findByRole("heading", { name: "Password generator" });
    expect(useSession.getState().unsaved).toBe(false);
    act(() => vault.emit("session-locked", "idle"));
    await waitFor(() => expect(lockStatus()).not.toBeEmptyDOMElement());
    expect(lockStatus()).not.toHaveTextContent(lost);
  });
});

test("the job strip and the notices keep their own regions and controls", async () => {
  const { user } = await openWorkspace();
  await user.click(await screen.findByRole("option", { name: /Birchwood/ }));
  await user.click(await screen.findByRole("button", { name: "Copy password" }));
  act(() =>
    useVaultJob.setState({ busy: "work", action: "backUp", vault: "Documents/Personal", outcome: null }),
  );
  const job = screen.getByRole("status", { name: "Vault operation" });
  const notices = screen.getByRole("status", { name: "Notifications" });
  expect(job).toHaveTextContent("Saving an encrypted backup.");
  await waitFor(() => expect(notices).toHaveTextContent("Password copied."));
  expect(job.compareDocumentPosition(notices)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
  act(() => {
    jobDone("backUp");
    useVaultJob.setState({ busy: null });
  });
  expect(button("Copy password")).toHaveFocus();
  await expectAccessible();
  await user.click(button("Dismiss notification"));
  expect(notices).toBeEmptyDOMElement();
  expect(job).toHaveTextContent("Backup saved and checked.");
  await user.click(button("Dismiss"));
  expect(job).toBeEmptyDOMElement();
  expect(screen.getByRole("main")).toHaveFocus();
});
