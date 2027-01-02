import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { Gate } from "@/features/gate/Gate";
import { api, type PackageInfo, type SessionView } from "@/lib/contract";
import { useSession } from "@/state/session";
import {
  deferred,
  expectAccessible,
  locked,
  noVault,
  packed,
  start,
  unlocked,
  vault,
} from "@/test/gate-support";

vi.mock("@/lib/contract", async (original) =>
  (await import("@/test/gate-support")).mockContract(await original()),
);

const PASSPHRASE = "synthetic words only here";
let nothingStored: () => void;
beforeEach(() => {
  nothingStored = start(api, noVault);
});
afterEach(() => nothingStored());

const button = (name: string | RegExp) => screen.getByRole("button", { name });
const field = (name: string) => screen.getByLabelText<HTMLInputElement>(name);
const session = () => useSession.getState().session;

async function openCreate(user = userEvent.setup()) {
  render(<Gate />);
  await user.click(button(/Create a vault/));
  return user;
}
async function fillCreate(user: ReturnType<typeof userEvent.setup>) {
  vi.mocked(api.vaultChooseNew).mockResolvedValue(vault);
  await user.click(button("Choose location"));
  await user.type(field("Passphrase"), PASSPHRASE);
  await user.type(field("Repeat passphrase"), PASSPHRASE);
  await user.click(screen.getByRole("checkbox"));
}

test("welcome offers three paths and states that the build is experimental", async () => {
  const { container } = render(<Gate />);
  expect(screen.getAllByRole("listitem")).toHaveLength(3);
  expect(screen.getByText(/Experimental build 9\.9\.9/).closest("footer")).toHaveTextContent(
    /not had an independent security audit.*Keep another copy/,
  );
  await expectAccessible(container);
});

test("opening a file selects it, and cancelling changes nothing", async () => {
  const user = userEvent.setup();
  render(<Gate />);
  vi.mocked(api.vaultOpen).mockResolvedValueOnce(null);
  await user.click(button(/Open a vault or backup/));
  expect(session()).toEqual(noVault);
  expect(screen.getByRole("alert")).toBeEmptyDOMElement();

  vi.mocked(api.vaultOpen).mockResolvedValueOnce(locked);
  await user.click(button(/Open a vault or backup/));
  expect(session()).toEqual(locked);
  expect(screen.getByRole("heading", { name: "Unlock Synthetic.lvault" })).toBeInTheDocument();
});

test("a file that is not a vault is explained", async () => {
  const user = userEvent.setup();
  render(<Gate />);
  vi.mocked(api.vaultOpen).mockRejectedValue({ code: "unsupportedFile" });
  await user.click(button(/Open a vault or backup/));
  expect(screen.getByRole("alert")).toHaveTextContent(/not a vault this version can open/);
  expect(button(/Open a vault or backup/)).toHaveFocus();
});

test("create checks every field, focuses the first problem and calls nothing", async () => {
  const user = await openCreate();
  expect(screen.getByRole("heading", { name: "Create a vault" })).toHaveFocus();
  await user.click(button("Create vault"));
  expect(button("Choose location")).toHaveFocus();
  expect(button("Choose location")).toHaveAccessibleDescription(/Choose where to save the vault/);
  expect(field("Passphrase")).toBeInvalid();
  expect(field("Repeat passphrase")).toBeInvalid();
  expect(screen.getByRole("checkbox")).toBeInvalid();
  await expectAccessible(document.body);

  vi.mocked(api.vaultChooseNew).mockResolvedValue(vault);
  await user.click(button("Choose location"));
  expect(screen.getByText("Synthetic.lvault")).toBeInTheDocument();
  expect(field("Passphrase")).toHaveFocus();
  await user.type(field("Passphrase"), "too short");
  await user.click(button("Create vault"));
  expect(field("Passphrase")).toHaveFocus();
  expect(field("Passphrase")).toHaveAccessibleDescription(/Use at least 12 characters/);

  await user.type(field("Passphrase"), " but now long");
  await user.type(field("Repeat passphrase"), "something else");
  await user.click(button("Create vault"));
  expect(field("Repeat passphrase")).toHaveFocus();
  expect(field("Repeat passphrase")).toHaveAccessibleDescription(/are different/);
  expect(api.vaultCreate).not.toHaveBeenCalled();
});

test("cancelling the location dialog keeps the form as it was", async () => {
  const user = await openCreate();
  vi.mocked(api.vaultChooseNew).mockResolvedValue(null);
  await user.click(button("Choose location"));
  expect(screen.getByText("No location chosen")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toBeEmptyDOMElement();
});

test("create clears both fields at once, reports progress and unlocks", async () => {
  const user = await openCreate();
  await fillCreate(user);
  const creating = deferred<SessionView>();
  vi.mocked(api.vaultCreate).mockReturnValue(creating.promise);
  await user.click(button("Create vault"));
  expect(field("Passphrase")).toHaveValue("");
  expect(field("Repeat passphrase")).toHaveValue("");
  expect(screen.getByText(/Deriving the key/)).toHaveAttribute("role", "status");
  await user.click(button("Creating vault"));
  await user.click(button("Back"));
  expect(api.vaultCreate).toHaveBeenCalledExactlyOnceWith(PASSPHRASE);
  await act(async () => creating.resolve(unlocked));
  expect(session()).toEqual(unlocked);
});

test("Enter while a dialog is open keeps what was typed", async () => {
  const user = await openCreate();
  await fillCreate(user);
  const choosing = deferred<null>();
  vi.mocked(api.vaultChooseNew).mockReturnValue(choosing.promise);
  await user.click(button("Change"));
  await user.type(field("Passphrase"), "{Enter}");
  expect(field("Passphrase")).toHaveValue(PASSPHRASE);
  expect(field("Repeat passphrase")).toHaveValue(PASSPHRASE);
  expect(api.vaultCreate).not.toHaveBeenCalled();
  await act(async () => choosing.resolve(null));
});

test("a name that is taken asks for another location", async () => {
  const user = await openCreate();
  await fillCreate(user);
  vi.mocked(api.vaultCreate).mockRejectedValue({ code: "alreadyExists" });
  await user.click(button("Create vault"));
  expect(button("Choose location")).toHaveFocus();
  expect(button("Choose location")).toHaveAccessibleDescription(/Nothing was replaced/);
});

test("a reserved file name asks for another location", async () => {
  const user = await openCreate();
  await fillCreate(user);
  vi.mocked(api.vaultCreate).mockRejectedValue({ code: "invalidInput", field: "destination" });
  await user.click(button("Create vault"));
  expect(button("Choose location")).toHaveAccessibleDescription(/cannot be saved with that name/);
});

test("back returns focus to the path that was taken", async () => {
  const user = await openCreate();
  await user.click(button("Back"));
  expect(button(/Create a vault/)).toHaveFocus();
});

test("unlock shows the vault, why it locked, and focuses the passphrase", async () => {
  useSession.setState({ session: locked, lockReason: "idle" });
  const { container } = render(<Gate />);
  expect(screen.getByText("Documents")).toBeInTheDocument();
  expect(screen.getByText(/without activity/)).toBeInTheDocument();
  expect(field("Passphrase")).toHaveFocus();
  await expectAccessible(container);
});

test("Enter unlocks once, with the field already empty", async () => {
  const user = userEvent.setup();
  useSession.setState({ session: locked });
  render(<Gate />);
  const unlocking = deferred<SessionView>();
  vi.mocked(api.unlock).mockReturnValue(unlocking.promise);
  await user.type(field("Passphrase"), `${PASSPHRASE}{Enter}`);
  expect(field("Passphrase")).toHaveValue("");
  await user.keyboard("more{Enter}{Enter}");
  expect(field("Passphrase")).toHaveValue("");
  expect(api.unlock).toHaveBeenCalledExactlyOnceWith(PASSPHRASE);
  await user.click(button("Use another vault"));
  expect(api.vaultClose).not.toHaveBeenCalled();
  await act(async () => unlocking.resolve(unlocked));
  expect(session()).toEqual(unlocked);
});

test("a wrong passphrase is explained in the field, which stays empty and focused", async () => {
  const user = userEvent.setup();
  useSession.setState({ session: locked, lockReason: "sleep" });
  render(<Gate />);
  await user.click(button("Unlock"));
  expect(field("Passphrase")).toHaveAccessibleDescription(/Enter your passphrase/);
  expect(api.unlock).not.toHaveBeenCalled();

  vi.mocked(api.unlock).mockRejectedValue({ code: "wrongPassphrase" });
  await user.type(field("Passphrase"), "short{Enter}");
  expect(api.unlock).toHaveBeenCalledExactlyOnceWith("short");
  await waitFor(() => expect(field("Passphrase")).toHaveAccessibleDescription(/wrong.*altered/));
  expect(field("Passphrase")).toHaveValue("");
  expect(field("Passphrase")).toHaveFocus();
  // The reason for the lock is still true.
  expect(screen.getByText(/asleep/)).toBeInTheDocument();
  await expectAccessible(document.body);
});

test("a lock that arrives during an unlock wins over its answer", async () => {
  const user = userEvent.setup();
  useSession.setState({ session: locked });
  render(<Gate />);
  const unlocking = deferred<SessionView>();
  vi.mocked(api.unlock).mockReturnValue(unlocking.promise);
  vi.mocked(api.session).mockResolvedValue(locked);
  await user.type(field("Passphrase"), `${PASSPHRASE}{Enter}`);
  act(() => useSession.getState().locked("sleep"));
  await act(async () => unlocking.resolve(unlocked));
  expect(session()).toEqual(locked);
  expect(useSession.getState().lockReason).toBe("sleep");
  expect(screen.getByRole("alert")).toHaveTextContent(/locked again while it was opening/);
});

test("a lock that arrives while the session is asked for again is not overwritten", async () => {
  const user = userEvent.setup();
  useSession.setState({ session: locked });
  render(<Gate />);
  const unlocking = deferred<SessionView>();
  const asking = deferred<SessionView>();
  vi.mocked(api.unlock).mockReturnValue(unlocking.promise);
  vi.mocked(api.session).mockReturnValueOnce(asking.promise).mockResolvedValueOnce(locked);
  await user.type(field("Passphrase"), `${PASSPHRASE}{Enter}`);
  act(() => useSession.getState().locked("idle"));
  await act(async () => unlocking.resolve(unlocked));
  act(() => useSession.getState().locked("sleep"));
  await act(async () => asking.resolve(unlocked));
  expect(api.session).toHaveBeenCalledTimes(2);
  expect(session()).toEqual(locked);
});

test("a lock during creation ends on the unlock screen of the new vault", async () => {
  const user = await openCreate();
  await fillCreate(user);
  const creating = deferred<SessionView>();
  vi.mocked(api.vaultCreate).mockReturnValue(creating.promise);
  vi.mocked(api.session).mockResolvedValue(locked);
  await user.click(button("Create vault"));
  act(() => useSession.getState().locked("user"));
  // The store knows no vault yet, and the screen must cope.
  expect(screen.getByRole("heading", { name: "Unlock your vault" })).toBeInTheDocument();
  await act(async () => creating.reject({ code: "locked" }));
  expect(screen.getByRole("heading", { name: "Unlock Synthetic.lvault" })).toBeInTheDocument();
});

test("another vault can be chosen, and leaving empties the field", async () => {
  const user = userEvent.setup();
  useSession.setState({ session: locked });
  render(<Gate />);
  const input = field("Passphrase");
  await user.type(input, PASSPHRASE);
  vi.mocked(api.vaultClose).mockResolvedValue(noVault);
  await user.click(button("Use another vault"));
  expect(input).not.toBeInTheDocument();
  expect(input).toHaveValue("");
  expect(screen.getAllByRole("listitem")).toHaveLength(3);
});

async function openRestore() {
  const user = userEvent.setup();
  render(<Gate />);
  await user.click(button(/Restore from a recovery package/));
  vi.mocked(api.recoveryChoose).mockResolvedValue(packed);
  await user.click(button("Choose package"));
  const fill = async () => {
    await user.type(field("Recovery passphrase"), "recovery words");
    await user.type(field("Vault passphrase"), PASSPHRASE);
  };
  return { user, fill };
}

test("restore makes a new vault, explains the next step, then shows it locked", async () => {
  const { user, fill } = await openRestore();
  await expectAccessible(document.body);
  await fill();
  const restoring = deferred<PackageInfo | null>();
  vi.mocked(api.recoveryRestore).mockReturnValue(restoring.promise);
  await user.click(button("Restore to a new vault"));
  expect(field("Recovery passphrase")).toHaveValue("");
  expect(field("Vault passphrase")).toHaveValue("");
  expect(api.recoveryRestore).toHaveBeenCalledExactlyOnceWith("recovery words", PASSPHRASE);
  await act(async () => restoring.resolve({ file: vault, records: 3 }));
  expect(screen.getByRole("heading", { name: "Vault restored" })).toHaveFocus();
  expect(screen.getByText(/3 records checked/)).toBeInTheDocument();
  await expectAccessible(document.body);

  vi.mocked(api.session).mockResolvedValue(locked);
  await user.click(button("Continue to unlock"));
  expect(session()).toEqual(locked);
  expect(field("Passphrase")).toHaveFocus();
});

test("a restored vault that the service did not select is still explained", async () => {
  const { user, fill } = await openRestore();
  await fill();
  vi.mocked(api.recoveryRestore).mockResolvedValue({ file: vault, records: 3 });
  vi.mocked(api.session).mockResolvedValue(noVault);
  await user.click(button("Restore to a new vault"));
  await user.click(button("Continue to unlock"));
  expect(screen.getByText(/saved, but it could not be opened from here/)).toBeInTheDocument();
  await user.click(button("Go to the welcome screen"));
  expect(screen.getAllByRole("listitem")).toHaveLength(3);
});

test("cancelling the save dialog of a restore is not an error", async () => {
  const { user, fill } = await openRestore();
  await fill();
  vi.mocked(api.recoveryRestore).mockResolvedValue(null);
  await user.click(button("Restore to a new vault"));
  expect(screen.getByText("No vault was saved.")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toBeEmptyDOMElement();
  expect(session()).toEqual(noVault);
});

test("a package can be checked without restoring it, and each wrong passphrase is told apart", async () => {
  const { user, fill } = await openRestore();
  vi.mocked(api.recoveryVerify).mockRejectedValueOnce({ code: "wrongRecoveryPassphrase" });
  await fill();
  await user.click(button("Only check it"));
  expect(field("Recovery passphrase")).toHaveFocus();
  expect(field("Recovery passphrase")).toBeInvalid();
  expect(field("Vault passphrase")).toBeValid();

  vi.mocked(api.recoveryVerify).mockRejectedValueOnce({ code: "wrongPassphrase" });
  await fill();
  await user.click(button("Only check it"));
  expect(field("Vault passphrase")).toHaveFocus();
  expect(field("Vault passphrase")).toHaveAccessibleDescription(/when the package was made/);

  vi.mocked(api.recoveryVerify).mockResolvedValueOnce({ file: packed, records: 1 });
  await fill();
  await user.click(button("Only check it"));
  expect(
    screen.getByText(/opens with both passphrases and holds 1 record\. Nothing was restored/),
  ).toBeInTheDocument();
  expect(api.recoveryRestore).not.toHaveBeenCalled();
});
