// Defects found by an independent review of the workspace, one test or more for each.
import { act, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { EntryDraft } from "@/lib/contract";
import { stored } from "@/test/fake-vault";
import { deferred, expectAccessible, expectNowhere, openWorkspace } from "@/test/workspace";
import { errorText } from "./errors";

const button = (name: string | RegExp) => screen.getByRole("button", { name });
const field = (name: string) =>
  screen.getByLabelText<HTMLInputElement>(name, { selector: "input, textarea" });
const notifications = () => screen.getByRole("status", { name: "Notifications" });
const blur = () => act(() => void window.dispatchEvent(new Event("blur")));
const pass = (seconds: number) => act(() => vi.advanceTimersByTimeAsync(seconds * 1000));
const NOTE = "Ask for the business desk";

vi.setConfig({ testTimeout: 30_000 });
beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(() => {
  vi.useRealTimers();
});

async function open(name: RegExp, entries?: Parameters<typeof openWorkspace>[0]) {
  const opened = await openWorkspace(entries);
  await opened.user.click(await screen.findByRole("option", { name }));
  await screen.findByRole("button", { name: "Edit" });
  return opened;
}
async function edit(name = /Birchwood Bank/, entries?: Parameters<typeof openWorkspace>[0]) {
  const opened = await open(name, entries);
  await opened.user.click(button("Edit"));
  await screen.findByRole("form");
  await waitFor(() => expect(field("Title")).toHaveFocus());
  return opened;
}

describe("custom field names with outer spaces", () => {
  const pin = (name: string, value: string) => ({ name, hidden: true, value });

  test("removing one of two similar names keeps the other secret", async () => {
    const { vault, user } = await edit(/Twins/, [
      stored("t", {
        title: "Twins",
        username: "u",
        customFields: [pin("PIN", "first"), pin("PIN ", "second")],
      }),
    ]);
    await user.click(screen.getAllByRole("button", { name: /^Remove/ })[0] as HTMLElement);
    await user.click(button("Save"));
    await waitFor(() => expect(vault.called("entry_save")).toHaveLength(1));
    const draft = vault.called("entry_save")[0]?.draft as EntryDraft;
    expect(draft.customFields).toEqual([{ name: "PIN ", hidden: true, value: { action: "keep" } }]);
    expect(vault.get("t").customFields).toEqual([pin("PIN ", "second")]);
  });

  test("an entry with such a name can be saved", async () => {
    const { vault, user } = await edit(/Lone/, [
      stored("t", { title: "Lone", username: "u", customFields: [pin("PIN ", "second")] }),
    ]);
    await user.type(field("Title"), "r");
    await user.click(button("Save"));
    expect(await screen.findByRole("heading", { name: "Loner" })).toBeInTheDocument();
    expect(vault.get("t").customFields).toEqual([pin("PIN ", "second")]);
  });
});

describe("previous passwords", () => {
  test("are deleted after a confirmation that mentions backups", async () => {
    const { vault, user } = await open(/Birchwood Bank/);
    await user.click(button(/Previous passwords/));
    await user.click(button("Delete previous passwords"));
    const dialog = await screen.findByRole("alertdialog", { name: "Delete the previous passwords?" });
    expect(dialog).toHaveTextContent("Backups you made earlier still contain them.");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(vault.called("entry_clear_history")).toEqual([]);
    await waitFor(() => expect(button("Delete previous passwords")).toHaveFocus());
    await user.click(button("Delete previous passwords"));
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", {
        name: "Delete previous passwords",
      }),
    );
    await waitFor(() => expect(notifications()).toHaveTextContent("Previous passwords deleted."));
    expect(vault.called("entry_clear_history")).toEqual([{ id: "e01" }]);
    expect(screen.queryByRole("button", { name: /Previous passwords/ })).not.toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("heading", { name: "Birchwood Bank" })).toHaveFocus());
  });

  test("a save that dropped them says so until it is dismissed", async () => {
    const { vault, user } = await edit();
    vault.overrides.set("entry_save", async () => ({
      ...((await vault.invoke("entry_get", { id: "e01" })) as object),
      history: [],
      historyDropped: true,
    }));
    await user.click(button("Replace password"));
    await user.type(field("Password"), "synthetic-new");
    await user.click(button("Save"));
    await waitFor(() => expect(notifications()).toHaveTextContent(/old password did not fit/));
    await pass(30);
    expect(notifications()).toHaveTextContent("all previous passwords are gone");
  });

  test("are asked for with the revision, and a conflict loads the entry again", async () => {
    const { vault, user } = await open(/Birchwood Bank/);
    await user.click(button(/Previous passwords/));
    const entry = vault.get("e01");
    entry.revision = 2;
    entry.history = [{ password: "synthetic-other", replacedAt: 1 }, ...entry.history];
    await user.click(button("Reveal previous password 1"));
    await waitFor(() =>
      expect(notifications()).toHaveTextContent("This entry changed, so nothing was shown."),
    );
    expectNowhere("synthetic-other", "synthetic-old-one-77");
    await waitFor(() => expect(button(/Previous passwords/)).toHaveTextContent("3"));
    await user.click(button(/Previous passwords/));
    entry.revision = 3;
    await user.click(button("Copy previous password 1"));
    await waitFor(() => expect(notifications()).toHaveTextContent("so nothing was copied."));
    await waitFor(() => expect(button(/Previous passwords/)).toHaveAttribute("aria-expanded", "false"));
    await user.click(button(/Previous passwords/));
    await user.click(button("Reveal previous password 1"));
    expect(await screen.findByText("Hides after 20 seconds")).toBeInTheDocument();
    expect(vault.called("entry_reveal").at(-1)?.field).toEqual({ kind: "history", index: 0, revision: "3" });
  });
});

test("editing waits for a change that is on its way", async () => {
  const { vault, user } = await open(/Birchwood Bank/);
  const answer = deferred<void>();
  vault.overrides.set("entry_set_favorite", async (args) => {
    await answer.promise;
    vault.overrides.delete("entry_set_favorite");
    return vault.invoke("entry_set_favorite", args);
  });
  await user.click(button("Remove from favorites"));
  await user.keyboard("{Control>}e{/Control}");
  await pass(1);
  expect(screen.queryByRole("form")).not.toBeInTheDocument();
  await act(async () => answer.resolve());
  await screen.findByRole("form", { name: "Edit login" });
  await waitFor(() => expect(field("Title")).toHaveFocus());
  await user.type(field("Title"), " mine");
  await user.click(button("Save"));
  expect(await screen.findByRole("heading", { name: "Birchwood Bank mine" })).toBeInTheDocument();
  expect(vault.get("e01").favorite).toBe(false);
});

describe("clipboard", () => {
  async function copied() {
    const opened = await open(/Birchwood Bank/);
    await opened.user.click(button("Copy password"));
    await waitFor(() => expect(notifications()).toHaveTextContent("Password copied."));
    return opened;
  }

  test("waits for the result when the time is up", async () => {
    const { vault } = await copied();
    await pass(32);
    expect(notifications()).toHaveTextContent("Clearing the clipboard…");
    act(() => vault.emit("clipboard-clear", "replaced"));
    expect(notifications()).toHaveTextContent("The copied value was no longer on the clipboard.");
  });

  test("asks when no result arrives", async () => {
    const { vault } = await copied();
    vault.overrides.set("clipboard_clear", () => "nothing");
    await pass(45);
    expect(vault.called("clipboard_clear")).toHaveLength(1);
    expect(notifications()).toHaveTextContent("No copied value was waiting to be cleared.");
  });

  test("shows a failure until it is resolved, whatever else is announced", async () => {
    const { vault, user } = await copied();
    act(() => vault.emit("clipboard-clear", "failed"));
    expect(screen.getByRole("alert")).toHaveTextContent("the copied value may still be there.");
    await expectAccessible();
    await user.click(button("Remove from favorites"));
    await waitFor(() => expect(notifications()).toHaveTextContent("Removed from favorites."));
    await pass(60);
    expect(screen.getByRole("alert")).toBeInTheDocument();
    act(() => vault.emit("clipboard-clear", "removed"));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(notifications()).toHaveTextContent("Clipboard cleared.");
  });

  test("a new copy replaces a value that could not be cleared", async () => {
    const { vault, user } = await copied();
    act(() => vault.emit("clipboard-clear", "failed"));
    await user.click(button("Copy username"));
    await waitFor(() => expect(notifications()).toHaveTextContent("Username copied."));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  test("Clear now reports what happened", async () => {
    const { vault, user } = await copied();
    vault.overrides.set("clipboard_clear", () => Promise.reject({ code: "clipboard" }));
    await user.click(button("Clear now"));
    expect(await screen.findByRole("alert")).toHaveTextContent("could not be cleared");
    expect(notifications()).not.toHaveTextContent("Clipboard cleared.");
    vault.overrides.set("clipboard_clear", () => "replaced");
    await user.click(button("Try now"));
    await waitFor(() =>
      expect(notifications()).toHaveTextContent("The copied value was no longer on the clipboard"),
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  test("a failure answered after a lock is shown on the unlock screen", async () => {
    const { vault, user } = await copied();
    let refuse = (_: unknown) => {};
    vault.overrides.set("clipboard_clear", () => new Promise((_, reject) => (refuse = reject)));
    await user.click(button("Clear now"));
    vault.phase = "locked";
    act(() => vault.emit("session-locked", "idle"));
    await screen.findByLabelText("Welcome and unlock");
    await act(async () => refuse({ code: "clipboard" }));
    expect(screen.getByText(/copied value may still be there/)).toHaveRole("alert");
  });
});

describe("focus in the editor", () => {
  test("follows a stored password and back", async () => {
    const { user } = await edit();
    await user.click(button("Replace password"));
    expect(field("Password")).toHaveFocus();
    await user.click(button("Keep the saved password"));
    expect(button("Reveal and edit password")).toHaveFocus();
    await user.click(button("Reveal and edit password"));
    await waitFor(() => expect(field("Password")).toHaveFocus());
    await user.click(button("Keep the saved password"));
    await user.click(button("Generate new"));
    await waitFor(() => expect(field("Password")).toHaveFocus());
  });

  test("follows notes and a hidden field", async () => {
    const { user } = await edit();
    await user.click(button("Replace notes"));
    expect(field("Notes")).toHaveFocus();
    await user.click(button("Keep the saved notes"));
    expect(button("Reveal and edit notes")).toHaveFocus();
    await user.click(button("Reveal and edit notes"));
    await waitFor(() => expect(field("Notes")).toHaveFocus());
    await user.click(button("Replace Telephone PIN"));
    expect((document.activeElement as HTMLElement).id).toMatch(/-value$/);
  });

  test("goes to a neighbor when a field is removed", async () => {
    const { user } = await edit();
    const removers = () => screen.getAllByRole("button", { name: /^Remove field/ });
    await user.click(removers()[0] as HTMLElement);
    expect(removers()).toHaveLength(1);
    expect(removers()[0]).toHaveFocus();
    await user.click(removers()[0] as HTMLElement);
    expect(button("Add field")).toHaveFocus();
  });

  test("is left alone when the user has moved on", async () => {
    const { vault, user } = await edit();
    const answer = deferred<string>();
    vault.overrides.set("entry_reveal", () => answer.promise);
    await user.click(button("Reveal and edit password"));
    await user.click(field("Title"));
    await act(async () => answer.resolve("synthetic"));
    expect(field("Password").value).toBe("synthetic");
    expect(field("Title")).toHaveFocus();
  });
});

test("revealed notes hide on blur and keep unsaved text", async () => {
  const { vault, user } = await edit();
  await user.click(button("Reveal and edit notes"));
  await waitFor(() => expect(field("Notes").value).toContain(NOTE));
  await user.type(field("Notes"), " Added.");
  blur();
  expectNowhere(NOTE, "Added.");
  expect(button("Show notes")).toHaveFocus();
  await user.click(button("Show notes"));
  expect(field("Notes")).toHaveFocus();
  expect(field("Notes").value).toContain("Added.");
  blur();
  expectNowhere(NOTE);
  await user.click(button("Save"));
  await waitFor(() => expect(vault.get("e01").notes).toMatch(/Added\.$/));
});

describe("an entry that was moved to the trash while it was edited", () => {
  const trash = (vault: { get: (id: string) => { trashedAt: number | null; revision: number } }) => {
    vault.get("e01").trashedAt = 1;
    vault.get("e01").revision++;
  };
  const expectTrash = async () => {
    await waitFor(() => expect(notifications()).toHaveTextContent("This entry is in the trash now."));
    expect(screen.queryByRole("form")).not.toBeInTheDocument();
    expect(button("Restore")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByRole("heading", { name: "Birchwood Bank" })).toHaveFocus());
  };

  test("is named by the conflict and shown there", async () => {
    const { vault, user } = await edit();
    trash(vault);
    await user.type(field("Title"), "!");
    await user.click(button("Save"));
    expect(await screen.findByText(/was moved to the trash after you opened it/)).toBeInTheDocument();
    expect(field("Title").value).toBe("Birchwood Bank!");
    await user.click(button("Show it in the trash"));
    await expectTrash();
  });

  test("is not opened by Load current version", async () => {
    const { vault, user } = await edit();
    vault.get("e01").revision++;
    await user.type(field("Title"), "!");
    await user.click(button("Save"));
    await screen.findByText("This entry changed after you opened it.");
    trash(vault);
    await user.click(button("Load current version"));
    await expectTrash();
  });
});

test("the generator drops its password after the limit", async () => {
  const { user } = await openWorkspace();
  await user.click(button("Generator"));
  await user.click(button("Generate"));
  await user.click(await screen.findByRole("button", { name: "Copy" }));
  await pass(21);
  expectNowhere("Kx7#mQ2v!Rt9_Zp4&Wn6");
  expect(screen.queryByRole("button", { name: "Show" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Copy" })).not.toBeInTheDocument();
  expect(button("Generate again")).toHaveFocus();
});

test("an open file window has its own message", () => {
  expect(errorText({ code: "dialogOpen" })).toMatch(/file window is already open/);
});
