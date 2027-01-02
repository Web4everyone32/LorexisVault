import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { EntryDraft, EntryList } from "@/lib/contract";
import { stored } from "@/test/fake-vault";
import { deferred, expectNowhere, openWorkspace } from "@/test/workspace";

const PASSWORD = "vR7!q0Lw#92nTzO1-Kd";
const PIN = "synthetic-pin-8841";
const OLD = "synthetic-old-one-77";
const NOTE = "Ask for the business desk";

const option = (name: RegExp) => screen.findByRole("option", { name });
const button = (name: string | RegExp) => screen.getByRole("button", { name });
const field = (name: string) =>
  screen.getByLabelText<HTMLInputElement>(name, { selector: "input, textarea" });
const notifications = () => screen.getByRole("status", { name: "Notifications" });

async function openBank() {
  const opened = await openWorkspace();
  await opened.user.click(await option(/Birchwood Bank/));
  await screen.findByRole("heading", { name: "Birchwood Bank" });
  return opened;
}

const lastDraft = (vault: { called: (command: string) => Record<string, unknown>[] }) =>
  vault.called("entry_save").at(-1)?.draft as EntryDraft;

vi.setConfig({ testTimeout: 30_000 });
beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(() => {
  vi.useRealTimers();
});

describe("list", () => {
  test("shows counts and entries from the vault only", async () => {
    await openWorkspace();
    expect(await screen.findAllByRole("option")).toHaveLength(12);
    const sidebar = screen.getByRole("navigation", { name: "Workspace" });
    expect(await within(sidebar).findByRole("button", { name: /All entries\s*12/ })).toHaveAttribute(
      "aria-current",
      "page",
    );
    expect(within(sidebar).getByRole("button", { name: /Trash\s*2/ })).toBeInTheDocument();
    expect(within(sidebar).getByRole("button", { name: /Finance\s*1/ })).toBeInTheDocument();
  });

  test("moves with the keyboard and opens with Enter", async () => {
    const { user } = await openWorkspace();
    await option(/Birchwood Bank/);
    const list = screen.getByRole("listbox", { name: "All entries" });
    act(() => list.focus());
    const selected = () => screen.getByRole("option", { selected: true });
    await user.keyboard("{ArrowDown}");
    expect(selected()).toHaveAccessibleName(/Birchwood Bank/);
    await user.keyboard("{ArrowDown}");
    expect(selected()).toHaveAccessibleName(/Cobalt/);
    expect(list).toHaveAttribute("aria-activedescendant", selected().id);
    await user.keyboard("{End}");
    expect(selected()).toHaveAccessibleName(/Zephyr/);
    await user.keyboard("{Home}{Enter}");
    await waitFor(() => expect(screen.getByRole("heading", { name: "Birchwood Bank" })).toHaveFocus());
    await user.keyboard("{Escape}");
    expect(list).toHaveFocus();
  });

  test("renders only a window of a long list, with positions for screen readers", async () => {
    const many = Array.from({ length: 5000 }, (_, n) =>
      stored(`id${n}`, { title: `Entry ${String(n).padStart(4, "0")}`, username: "u" }),
    );
    const { user } = await openWorkspace(many);
    await option(/Entry 0000/);
    expect(screen.getAllByRole("option").length).toBeLessThan(30);
    act(() => screen.getByRole("listbox").focus());
    await user.keyboard("{End}");
    const last = screen.getByRole("option", { selected: true });
    expect(last).toHaveAccessibleName(/Entry 4999/);
    expect(last).toHaveAttribute("aria-posinset", "5000");
    expect(last).toHaveAttribute("aria-setsize", "5000");
    expect(screen.getAllByRole("option").length).toBeLessThan(30);
  });

  test("ignores the answer to an earlier search", async () => {
    const { vault, user } = await openWorkspace();
    await option(/Birchwood Bank/);
    const answers = new Map<string, ReturnType<typeof deferred<EntryList>>>();
    vault.overrides.set("entry_list", ({ query }) => {
      const answer = deferred<EntryList>();
      answers.set((query as { text: string }).text, answer);
      return answer.promise;
    });
    const reply = (title: string): EntryList => ({
      entries: [
        {
          id: title,
          kind: "login",
          title,
          username: "",
          host: null,
          category: null,
          favorite: false,
          modified: 0,
        },
      ],
      categories: [],
      tags: [],
    });
    const search = screen.getByRole("searchbox");
    await user.type(search, "k");
    await waitFor(() => expect(answers.has("k")).toBe(true));
    await user.type(search, "e");
    await waitFor(() => expect(answers.has("ke")).toBe(true));
    await act(async () => answers.get("ke")?.resolve(reply("Newer answer")));
    await act(async () => answers.get("k")?.resolve(reply("Older answer")));
    expect(await option(/Newer answer/)).toBeInTheDocument();
    expect(screen.queryByText("Older answer")).not.toBeInTheDocument();
  });

  test("waits for a pause in typing before it searches", async () => {
    const { vault, user } = await openWorkspace();
    await option(/Birchwood Bank/);
    const before = vault.called("entry_list").length;
    await user.type(screen.getByRole("searchbox"), "kestrel");
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(2));
    expect(vault.called("entry_list").length - before).toBeLessThan(3);
    expect(vault.called("entry_list").at(-1)?.query).toMatchObject({ text: "kestrel", view: "all" });
  });

  test("combines a category filter with the view and can clear it", async () => {
    const { vault, user } = await openWorkspace();
    await option(/Birchwood Bank/);
    await user.click(button(/Favorites\s*3/));
    await user.click(await screen.findByRole("button", { name: "Filter by category or tag" }));
    await user.click(screen.getByRole("menuitemradio", { name: "Work" }));
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(1));
    expect(vault.called("entry_list").at(-1)?.query).toEqual({
      view: "favorites",
      text: "",
      category: "Work",
      tag: null,
    });
    await user.click(button("Clear category filter: Work"));
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(3));
  });

  test("says what to do when nothing is there", async () => {
    const { user } = await openWorkspace([]);
    expect(await screen.findByText("Your vault is empty")).toBeInTheDocument();
    await user.click(button(/^Trash/));
    expect(await screen.findByText("Trash is empty")).toBeInTheDocument();
    await user.type(screen.getByRole("searchbox", { name: "Search trash" }), "zzz");
    expect(await screen.findByText("No matching entries")).toBeInTheDocument();
    await user.click(button("Clear search and filters"));
    expect(await screen.findByText("Trash is empty")).toBeInTheDocument();
  });

  test("reports a load failure and tries again", async () => {
    const { vault, user } = await openWorkspace(undefined, (vault) =>
      vault.overrides.set("entry_list", () => Promise.reject({ code: "busy" })),
    );
    expect(await screen.findByText(/Another program is using the vault file/)).toBeInTheDocument();
    vault.overrides.clear();
    await user.click(button("Try again"));
    expect(await option(/Birchwood Bank/)).toBeInTheDocument();
  });
});

describe("secrets in the detail", () => {
  test("are not requested or present until revealed", async () => {
    const { vault, user } = await openBank();
    expect(vault.called("entry_reveal")).toEqual([]);
    expectNowhere(PASSWORD, PIN, OLD, NOTE);
    await user.click(button("Reveal password"));
    await screen.findByRole("button", { name: "Hide password" });
    expect(document.body).toHaveTextContent(PASSWORD);
    expect(vault.called("entry_reveal")).toEqual([{ id: "e01", field: { kind: "password" } }]);
    expectNowhere(PIN, OLD, NOTE);
    await user.click(button("Hide password"));
    expectNowhere(PASSWORD);
  });

  test("covers notes, hidden fields and old passwords one at a time", async () => {
    const { vault, user } = await openBank();
    await user.click(button("Reveal Telephone PIN"));
    await screen.findByRole("button", { name: "Hide Telephone PIN" });
    expect(document.body).toHaveTextContent(PIN);
    await user.click(button("Reveal notes"));
    expect(await screen.findByText(new RegExp(NOTE))).toBeInTheDocument();
    await user.click(button(/Previous passwords/));
    expectNowhere(OLD);
    await user.click(button("Reveal previous password 1"));
    await screen.findByRole("button", { name: "Hide previous password 1" });
    expect(document.body).toHaveTextContent(OLD);
    expect(vault.called("entry_reveal").at(-1)?.field).toEqual({ kind: "history", index: 0, revision: "1" });
  });

  test("hide after 20 seconds", async () => {
    const { user } = await openBank();
    await user.click(button("Reveal password"));
    await screen.findByRole("button", { name: "Hide password" });
    act(() => vi.advanceTimersByTime(18_000));
    expect(document.body).toHaveTextContent(PASSWORD);
    act(() => vi.advanceTimersByTime(2_100));
    expectNowhere(PASSWORD);
    expect(button("Reveal password")).toBeInTheDocument();
  });

  test("hide when the window loses focus", async () => {
    const { user } = await openBank();
    await user.click(button("Reveal password"));
    await screen.findByRole("button", { name: "Hide password" });
    act(() => void window.dispatchEvent(new Event("blur")));
    expectNowhere(PASSWORD);
  });

  test("hide when another entry is selected", async () => {
    const { user } = await openBank();
    await user.click(button("Reveal password"));
    await screen.findByRole("button", { name: "Hide password" });
    await user.click(await option(/Cobalt/));
    expectNowhere(PASSWORD);
    await user.click(await option(/Birchwood Bank/));
    await screen.findByRole("heading", { name: "Birchwood Bank" });
    expectNowhere(PASSWORD);
  });

  test("a late answer is dropped after blur, entry change and lock", async () => {
    const { vault, user } = await openBank();
    const reveal = async () => {
      const answer = deferred<string>();
      vault.overrides.set("entry_reveal", () => answer.promise);
      await user.click(button("Reveal password"));
      return answer;
    };
    const blurred = await reveal();
    act(() => void window.dispatchEvent(new Event("blur")));
    await act(async () => blurred.resolve(PASSWORD));
    expectNowhere(PASSWORD);

    const left = await reveal();
    await user.click(await option(/Cobalt/));
    await screen.findByRole("heading", { name: /Cobalt/ });
    await act(async () => left.resolve(PASSWORD));
    expectNowhere(PASSWORD);

    const locked = await reveal();
    act(() => vault.emit("session-locked", "idle"));
    await act(async () => locked.resolve(PASSWORD));
    expectNowhere(PASSWORD);
  });

  test("a late entry does not replace the one selected after it", async () => {
    const { vault, user } = await openWorkspace();
    const slow = deferred<unknown>();
    const real = vault.invoke.bind(vault);
    vault.overrides.set("entry_get", (args) => {
      if (args.id === "e01") return slow.promise;
      vault.overrides.delete("entry_get");
      return real("entry_get", args);
    });
    await user.click(await option(/Birchwood Bank/));
    await user.click(await option(/Cobalt/));
    await screen.findByRole("heading", { name: /Cobalt/ });
    await act(async () => slow.resolve(await real("entry_get", { id: "e01" })));
    expect(screen.queryByRole("heading", { name: "Birchwood Bank" })).not.toBeInTheDocument();
  });
});

describe("copy", () => {
  test("goes through the service and says when the clipboard clears", async () => {
    const { vault, user } = await openBank();
    vault.settings.clipboardSeconds = 45;
    await user.click(button("Copy password"));
    await waitFor(() => expect(notifications()).toHaveTextContent("Password copied. Clears in 45 seconds"));
    expect(vault.called("entry_copy")).toEqual([{ id: "e01", field: { kind: "password" } }]);
    expect(vault.called("entry_reveal")).toEqual([]);
    expectNowhere(PASSWORD);
    act(() => vault.emit("clipboard-clear", "removed"));
    expect(notifications()).toHaveTextContent("Clipboard cleared.");
  });

  test("covers username, URL and custom fields, and can clear at once", async () => {
    const { vault, user } = await openBank();
    for (const name of ["Copy username", "Copy URL", "Copy Customer number", "Copy Telephone PIN"])
      await user.click(button(name));
    expect(vault.called("entry_copy").map(({ field }) => field)).toEqual([
      { kind: "username" },
      { kind: "url" },
      { kind: "custom", name: "Customer number" },
      { kind: "custom", name: "Telephone PIN" },
    ]);
    await user.click(await screen.findByRole("button", { name: "Clear now" }));
    expect(vault.called("clipboard_clear")).toHaveLength(1);
  });

  test("reports a refused clipboard", async () => {
    const { vault, user } = await openBank();
    vault.overrides.set("entry_copy", () => Promise.reject({ code: "clipboard" }));
    await user.click(button("Copy password"));
    await waitFor(() => expect(notifications()).toHaveTextContent("The system clipboard refused the copy."));
  });
});

describe("trash", () => {
  test("moves an entry there and can undo it", async () => {
    const { vault, user } = await openBank();
    await user.click(button("Move to trash"));
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(11));
    expect(vault.get("e01").trashedAt).not.toBeNull();
    expect(screen.getByRole("listbox")).toHaveFocus();
    await user.click(button("Undo"));
    await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(12));
  });

  test("restores, and deletes only after a confirmation that names the consequence", async () => {
    const { vault, user } = await openWorkspace();
    await user.click(await screen.findByRole("button", { name: /Trash\s*2/ }));
    await user.click(await option(/Closed shop/));
    expect(await screen.findByRole("button", { name: "Restore" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Edit" })).not.toBeInTheDocument();
    await user.click(button("Delete permanently"));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog).toHaveTextContent("Closed shop");
    expect(dialog).toHaveTextContent("This cannot be undone.");
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(vault.called("entry_purge")).toEqual([]);
    await waitFor(() => expect(button("Delete permanently")).toHaveFocus());
    await user.click(button("Delete permanently"));
    await user.click(
      within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Delete permanently" }),
    );
    await waitFor(() => expect(vault.called("entry_purge")).toEqual([{ id: "e14" }]));
    await user.click(await option(/Old forum/));
    await user.click(await screen.findByRole("button", { name: "Restore" }));
    expect(await screen.findByText("Trash is empty")).toBeInTheDocument();
    expect(vault.get("e13").trashedAt).toBeNull();
  });

  test("empties after a confirmation with the full count", async () => {
    const { vault, user } = await openWorkspace();
    await user.click(await screen.findByRole("button", { name: /Trash\s*2/ }));
    await user.click(await screen.findByRole("button", { name: "Empty trash" }));
    await user.click(await screen.findByRole("button", { name: "Delete 2 entries" }));
    expect(await screen.findByText("Trash is empty")).toBeInTheDocument();
    expect(vault.entries).toHaveLength(12);
  });
});

describe("editor", () => {
  async function editBank() {
    const opened = await openBank();
    await opened.user.keyboard("{Control>}e{/Control}");
    await screen.findByRole("form", { name: "Edit login" });
    return opened;
  }
  const save = async (user: { keyboard: (text: string) => Promise<void> }) => {
    await user.keyboard("{Control>}s{/Control}");
  };

  test("keeps every secret that was not loaded", async () => {
    const { vault, user } = await editBank();
    expectNowhere(PASSWORD, PIN, NOTE);
    await waitFor(() => expect(field("Title")).toHaveFocus());
    await user.clear(field("Title"));
    await user.type(field("Title"), "Birch bank");
    await save(user);
    expect(await screen.findByRole("heading", { name: "Birch bank" })).toBeInTheDocument();
    expect(lastDraft(vault)).toEqual({
      id: "e01",
      revision: "1",
      kind: "login",
      title: "Birch bank",
      username: "m.okafor",
      url: "https://bank.birchwood.example/signin",
      category: "Finance",
      tags: ["household", "two-person"],
      favorite: true,
      password: { action: "keep" },
      notes: { action: "keep" },
      customFields: [
        { name: "Customer number", hidden: false, value: { action: "keep" } },
        { name: "Telephone PIN", hidden: true, value: { action: "keep" } },
      ],
    });
    expect(vault.called("entry_reveal")).toEqual([]);
    expect(vault.get("e01").password).toBe(PASSWORD);
  });

  test("still keeps a secret that was only looked at, and sets one that changed", async () => {
    const { vault, user } = await editBank();
    await user.click(button("Reveal and edit password"));
    await waitFor(() => expect(field("Password").value).toBe(PASSWORD));
    await user.click(button("Reveal and edit Telephone PIN"));
    await screen.findByRole("button", { name: "Hide Telephone PIN" });
    await user.type(field("Password"), "x");
    await save(user);
    await waitFor(() => expect(vault.called("entry_save")).toHaveLength(1));
    expect(lastDraft(vault).password).toEqual({ action: "set", value: `${PASSWORD}x` });
    expect(lastDraft(vault).customFields[1]?.value).toEqual({ action: "keep" });
    await screen.findByRole("heading", { name: "Birchwood Bank" });
    expectNowhere(PASSWORD, PIN);
  });

  test("masks a shown password on blur and never writes it to the markup", async () => {
    const { user } = await editBank();
    await user.click(button("Reveal and edit password"));
    await waitFor(() => expect(field("Password").value).toBe(PASSWORD));
    expect(field("Password")).toHaveAttribute("type", "text");
    expect(field("Password")).toHaveAttribute("autocomplete", "new-password");
    expect(document.documentElement.outerHTML).not.toContain(PASSWORD);
    act(() => void window.dispatchEvent(new Event("blur")));
    expect(field("Password")).toHaveAttribute("type", "password");
  });

  test("a hidden field can be renamed only with its value loaded, and is then set", async () => {
    const { vault, user } = await editBank();
    const names = () => screen.getAllByLabelText<HTMLInputElement>("Field name");
    expect(names()[1]).toHaveAttribute("readonly");
    expect(screen.getAllByRole("checkbox", { name: "Hidden" })[1]).toBeDisabled();
    await user.click(button("Reveal and edit Telephone PIN"));
    await waitFor(() => expect(names()[1]).not.toHaveAttribute("readonly"));
    await user.clear(names()[1] as HTMLInputElement);
    await user.type(names()[1] as HTMLInputElement, "Phone code");
    await save(user);
    await waitFor(() => expect(vault.called("entry_save")).toHaveLength(1));
    expect(lastDraft(vault).customFields[1]).toEqual({
      name: "Phone code",
      hidden: true,
      value: { action: "set", value: PIN },
    });
  });

  test("replaces a password with a generated one, and can go back to the saved one", async () => {
    const { vault, user } = await editBank();
    await user.click(button("Generate new"));
    await waitFor(() => expect(field("Password").value).toHaveLength(24));
    expect(vault.called("password_generate")).toEqual([{ options: vault.settings.generator }]);
    await user.click(button("Keep the saved password"));
    await user.click(button("Generate new"));
    await waitFor(() => expect(field("Password").value).toHaveLength(24));
    const generated = field("Password").value;
    await user.click(button("Save"));
    await waitFor(() => expect(vault.get("e01").password).toBe(generated));
    expect(vault.get("e01").history[0]?.password).toBe(PASSWORD);
  });

  test("says that saving a replaced password empty removes it", async () => {
    const { user } = await editBank();
    await user.click(button("Replace password"));
    expect(
      screen.getByText(
        "Saving this empty leaves the login without a password. The saved one moves to Previous passwords.",
      ),
    ).toBeInTheDocument();
  });

  test("adds a login and selects it even when the filter would hide it", async () => {
    const { vault, user } = await openWorkspace();
    await user.click(await screen.findByRole("button", { name: /Secure notes\s*2/ }));
    await user.keyboard("{Control>}n{/Control}");
    await waitFor(() => expect(field("Title")).toHaveFocus());
    await user.keyboard("New place");
    await user.type(field("Username"), "someone");
    await user.type(field("Password"), "typed-synthetic-secret");
    await user.type(field("Tags"), "one,two");
    await user.keyboard("{Control>}s{/Control}");
    await waitFor(() => expect(screen.getByRole("heading", { name: "New place" })).toHaveFocus());
    expect(lastDraft(vault)).toMatchObject({ id: null, revision: null, tags: ["one", "two"] });
    expect(await screen.findByRole("option", { selected: true })).toHaveAccessibleName(/New place/);
    expect(button(/All entries\s*13/)).toHaveAttribute("aria-current", "page");
    expectNowhere("typed-synthetic-secret");
  });

  test("adds a secure note with no login fields", async () => {
    const { vault, user } = await openWorkspace();
    await user.click(button("New entry"));
    await user.click(await screen.findByRole("menuitem", { name: "Secure note" }));
    await waitFor(() => expect(field("Title")).toHaveFocus());
    expect(screen.queryByLabelText("Password")).not.toBeInTheDocument();
    await user.type(field("Title"), "Codes");
    await user.type(field("Note"), "synthetic note body");
    await user.click(button("Save"));
    await waitFor(() => expect(vault.called("entry_save")).toHaveLength(1));
    expect(lastDraft(vault)).toMatchObject({
      kind: "note",
      username: "",
      url: "",
      password: { action: "keep" },
      notes: { action: "set", value: "synthetic note body" },
    });
    await screen.findByRole("heading", { name: "Codes" });
    expectNowhere("synthetic note body");
  });

  test("checks fields first and moves to the first problem", async () => {
    const { vault, user } = await openWorkspace();
    await user.keyboard("{Control>}n{/Control}");
    await screen.findByRole("form", { name: "New login" });
    await user.click(button("Save"));
    expect(field("Title")).toHaveFocus();
    expect(field("Title")).toHaveAccessibleDescription("Enter a title.");
    expect(field("Username")).toHaveAccessibleDescription(/Enter a username, a password or a URL/);
    await user.type(field("Title"), "T");
    fireEvent.change(field("Username"), { target: { value: "ü".repeat(513) } });
    await user.click(button("Save"));
    expect(field("Username")).toHaveAccessibleDescription("This username is too long.");
    expect(vault.called("entry_save")).toEqual([]);
  });

  test("places an error from the service next to its field, or above the form", async () => {
    const { vault, user } = await editBank();
    vault.overrides.set("entry_save", () => Promise.reject({ code: "invalidInput", field: "url" }));
    await user.click(button("Save"));
    await waitFor(() => expect(field("URL")).toHaveAccessibleDescription("Check this URL."));
    expect(field("URL")).toHaveFocus();
    vault.overrides.set("entry_save", () => Promise.reject({ code: "invalidInput", field: "entry" }));
    await user.click(button("Save"));
    expect(await screen.findByRole("alert")).toHaveTextContent("did not accept this entry");
    vault.overrides.set("entry_save", () => Promise.reject({ code: "io" }));
    await user.click(button("Save"));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("Your changes are not saved."));
  });

  test("asks before it discards changes, on every way out", async () => {
    const { user } = await editBank();
    await user.type(field("Title"), "!");
    const ways = [
      () => user.keyboard("{Escape}"),
      () => user.click(button("Cancel")),
      () => user.click(button("Overview")),
      () => user.click(screen.getByRole("option", { name: /Cobalt/ })),
      () => user.keyboard("{Control>}n{/Control}"),
    ];
    for (const leave of ways) {
      await leave();
      const dialog = await screen.findByRole("alertdialog", { name: "Discard your changes?" });
      await user.click(within(dialog).getByRole("button", { name: "Keep editing" }));
      expect(field("Title").value).toBe("Birchwood Bank!");
    }
    await user.click(screen.getByRole("option", { name: /Cobalt/ }));
    await user.click(await screen.findByRole("button", { name: "Discard changes" }));
    expect(await screen.findByRole("heading", { name: /Cobalt/ })).toBeInTheDocument();
  });

  test("closes without asking when nothing changed", async () => {
    const { user } = await editBank();
    await user.keyboard("{Escape}");
    expect(await screen.findByRole("heading", { name: "Birchwood Bank" })).toBeInTheDocument();
    expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  });

  test("explains a conflict, keeps the text, and loads the current version on request", async () => {
    const { vault, user } = await editBank();
    vault.get("e01").revision = 7;
    vault.get("e01").title = "Changed elsewhere";
    await user.type(field("Title"), " mine");
    await user.click(button("Save"));
    expect(await screen.findByText("This entry changed after you opened it.")).toBeInTheDocument();
    expect(field("Title").value).toBe("Birchwood Bank mine");
    expect(button("Save")).toBeDisabled();
    expect(vault.get("e01").title).toBe("Changed elsewhere");
    await user.click(button("Load current version"));
    await waitFor(() => expect(field("Title").value).toBe("Changed elsewhere"));
    await user.type(field("Title"), "!");
    await user.click(button("Save"));
    await waitFor(() => expect(vault.get("e01").title).toBe("Changed elsewhere!"));
  });

  test("shows the current entry when a conflict is left without loading it", async () => {
    const { vault, user } = await editBank();
    vault.get("e01").revision = 7;
    vault.get("e01").title = "Changed elsewhere";
    await user.type(field("Title"), " mine");
    await user.click(button("Save"));
    await screen.findByText("This entry changed after you opened it.");
    await user.click(button("Cancel"));
    await user.click(await screen.findByRole("button", { name: "Discard changes" }));
    expect(await screen.findByRole("heading", { name: "Changed elsewhere" })).toBeInTheDocument();
    await user.click(button("Edit"));
    await user.click(await screen.findByRole("button", { name: "Save" }));
    await waitFor(() => expect(lastDraft(vault).revision).toBe("7"));
    expect(await screen.findByRole("heading", { name: "Changed elsewhere" })).toBeInTheDocument();
  });

  test("asks about a tag that was typed but not added", async () => {
    const { user } = await editBank();
    await user.type(field("Tags"), "half");
    await user.keyboard("{Escape}");
    expect(await screen.findByRole("alertdialog", { name: "Discard your changes?" })).toBeInTheDocument();
  });

  test("masks a replacement typed after a reveal was undone", async () => {
    const { user } = await editBank();
    await user.click(button("Reveal and edit password"));
    await waitFor(() => expect(field("Password")).toHaveAttribute("type", "text"));
    await user.click(button("Keep the saved password"));
    await user.click(button("Replace password"));
    expect(field("Password")).toHaveAttribute("type", "password");
    expect(field("Password").value).toBe("");
  });

  test("tells a change to the vault apart from a change to this entry", async () => {
    const { vault, user } = await editBank();
    vault.overrides.set("entry_save", () => Promise.reject({ code: "conflict" }));
    await user.type(field("Title"), " mine");
    await user.click(button("Save"));
    expect(await screen.findByRole("alert")).toHaveTextContent("but not this entry");
    vault.overrides.clear();
    await user.click(button("Save"));
    expect(await screen.findByRole("heading", { name: "Birchwood Bank mine" })).toBeInTheDocument();
  });

  test("says so when the entry was deleted elsewhere", async () => {
    const { vault, user } = await editBank();
    vault.entries = vault.entries.filter(({ id }) => id !== "e01");
    await user.type(field("Title"), " mine");
    await user.click(button("Save"));
    expect(await screen.findByText("This entry is no longer in the vault.")).toBeInTheDocument();
    expect(field("Title").value).toBe("Birchwood Bank mine");
    await user.click(button("Cancel"));
    await user.click(await screen.findByRole("button", { name: "Discard changes" }));
    expect(await screen.findByText("No entry selected")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(/Birchwood/)).not.toBeInTheDocument());
  });
});

test("removing a favorite from the favorites view keeps focus in the list", async () => {
  const { user } = await openWorkspace();
  await user.click(await screen.findByRole("button", { name: /Favorites\s*3/ }));
  await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(3));
  await user.click(await option(/Birchwood/));
  await user.click(await screen.findByRole("button", { name: "Remove from favorites" }));
  await waitFor(() => expect(screen.getAllByRole("option")).toHaveLength(2));
  await waitFor(() => expect(screen.getByRole("listbox")).toHaveFocus());
});

test("favorite toggles through the service and is announced", async () => {
  const { vault, user } = await openBank();
  await user.click(button("Remove from favorites"));
  await waitFor(() => expect(notifications()).toHaveTextContent("Removed from favorites."));
  expect(vault.get("e01").favorite).toBe(false);
  expect(button("Add to favorites")).toHaveFocus();
});

test("rejects two custom fields with one name", async () => {
  const { user } = await openBank();
  await user.click(button("Edit"));
  await user.click(await screen.findByRole("button", { name: "Add field" }));
  const names = screen.getAllByLabelText<HTMLInputElement>("Field name");
  fireEvent.change(names[2] as HTMLInputElement, { target: { value: "Telephone PIN" } });
  await user.click(button("Save"));
  expect(screen.getByText("Another field has this name.")).toBeInTheDocument();
});
