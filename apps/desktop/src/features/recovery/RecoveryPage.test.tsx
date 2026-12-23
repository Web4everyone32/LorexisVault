import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { RecoveryPage } from "@/features/recovery/RecoveryPage";
import { api, type PackageInfo } from "@/lib/contract";
import { deferred, expectAccessible, packed, start, unlocked } from "@/test/gate-support";

vi.mock("@/lib/contract", async (original) =>
  (await import("@/test/gate-support")).mockContract(await original()),
);

const PASSPHRASE = "synthetic words only here";
const RECOVERY = "other synthetic words";
let nothingStored: () => void;
beforeEach(() => {
  nothingStored = start(api, unlocked);
});
afterEach(() => nothingStored());

const button = (name: string) => screen.getByRole("button", { name });
const field = (name: string) => screen.getByLabelText<HTMLInputElement>(name);

test("the page says when to use which copy and what neither can do", async () => {
  const { container } = render(<RecoveryPage />);
  expect(screen.getByRole("table")).toHaveTextContent(/Encrypted backup.*Recovery package/);
  expect(screen.getByText(/Neither helps if you forget/)).toHaveTextContent(
    /does not change copies made before/,
  );
  await expectAccessible(container);
});

test("a backup is made once, verified, and its result stays on the page", async () => {
  const user = userEvent.setup();
  render(<RecoveryPage />);
  await user.click(button("Back up"));
  expect(field("Vault passphrase")).toHaveFocus();
  await expectAccessible(document.body);
  const saving = deferred<PackageInfo | null>();
  vi.mocked(api.backUp).mockReturnValue(saving.promise);
  await user.type(field("Vault passphrase"), `${PASSPHRASE}{Enter}`);
  expect(field("Vault passphrase")).toHaveValue("");
  await user.keyboard("{Enter}{Escape}");
  expect(api.backUp).toHaveBeenCalledExactlyOnceWith(PASSPHRASE);
  await act(async () => saving.resolve({ file: packed, records: 12 }));
  const result = screen.getByText(/Backup saved and checked/).closest("[role=status]");
  expect(result).toHaveTextContent(/Synthetic\.age in Copies, 12 records/);
  expect(button("Back up")).toHaveFocus();
  await expectAccessible(document.body);
});

test("cancelling the save dialog says only that nothing was saved", async () => {
  const user = userEvent.setup();
  render(<RecoveryPage />);
  await user.click(button("Back up"));
  vi.mocked(api.backUp).mockResolvedValue(null);
  await user.type(field("Vault passphrase"), `${PASSPHRASE}{Enter}`);
  expect(screen.getByText("No file was saved.")).toBeInTheDocument();
  expect(screen.getByRole("alert")).toBeEmptyDOMElement();
});

test("a wrong vault passphrase is reported in its field", async () => {
  const user = userEvent.setup();
  render(<RecoveryPage />);
  await user.click(button("Back up"));
  vi.mocked(api.backUp).mockRejectedValue({ code: "wrongPassphrase" });
  await user.type(field("Vault passphrase"), `${PASSPHRASE}{Enter}`);
  expect(field("Vault passphrase")).toHaveAccessibleDescription(/not the current passphrase/);
  expect(field("Vault passphrase")).toHaveFocus();
  expect(field("Vault passphrase")).toHaveValue("");
});

test("an export refuses the vault passphrase as its recovery passphrase", async () => {
  const user = userEvent.setup();
  render(<RecoveryPage />);
  await user.click(button("Export package"));
  await user.type(field("Vault passphrase"), PASSPHRASE);
  await user.type(field("New recovery passphrase"), PASSPHRASE);
  await user.type(field("Repeat recovery passphrase"), `${PASSPHRASE}{Enter}`);
  expect(field("New recovery passphrase")).toHaveFocus();
  expect(field("New recovery passphrase")).toHaveAccessibleDescription(/differs from the vault passphrase/);
  expect(api.exportRecovery).not.toHaveBeenCalled();
  await expectAccessible(document.body);

  for (const name of ["New recovery passphrase", "Repeat recovery passphrase"]) {
    await user.clear(field(name));
    await user.type(field(name), RECOVERY);
  }
  vi.mocked(api.exportRecovery).mockResolvedValue({ file: packed, records: 2 });
  await user.keyboard("{Enter}");
  expect(api.exportRecovery).toHaveBeenCalledExactlyOnceWith(PASSPHRASE, RECOVERY);
  expect(screen.getByText(/Package saved and checked/)).toBeInTheDocument();
});

test("opening another form drops what was typed in the first", async () => {
  const user = userEvent.setup();
  render(<RecoveryPage />);
  await user.click(button("Back up"));
  const input = field("Vault passphrase");
  await user.type(input, PASSPHRASE);
  await user.click(button("Export package"));
  expect(input).not.toBeInTheDocument();
  expect(input).toHaveValue("");
  await user.keyboard("{Escape}");
  expect(button("Export package")).toHaveFocus();
});

test("a package is checked with both passphrases", async () => {
  const user = userEvent.setup();
  render(<RecoveryPage />);
  await user.click(button("Check package"));
  expect(button("Choose package")).toHaveFocus();
  vi.mocked(api.recoveryChoose).mockResolvedValueOnce(null).mockResolvedValueOnce(packed);
  await user.click(button("Choose package"));
  expect(screen.getByText("No package chosen")).toBeInTheDocument();
  await user.click(button("Choose package"));
  await user.type(field("Recovery passphrase"), RECOVERY);
  await user.type(field("Vault passphrase"), PASSPHRASE);
  vi.mocked(api.recoveryVerify).mockRejectedValueOnce({ code: "io" });
  await user.keyboard("{Enter}");
  expect(screen.getByRole("alert")).toHaveTextContent(/permission to write in the folder/);

  await user.type(field("Recovery passphrase"), RECOVERY);
  await user.type(field("Vault passphrase"), PASSPHRASE);
  vi.mocked(api.recoveryVerify).mockResolvedValueOnce({ file: packed, records: 2 });
  await user.keyboard("{Enter}");
  expect(screen.getByText("The package opens with both passphrases.").parentElement).toHaveTextContent(
    /2 records/,
  );
  expect(screen.queryByRole("button", { name: /Restore/ })).not.toBeInTheDocument();
});

test("a lock during a backup unmounts the page without harm", async () => {
  const user = userEvent.setup();
  const { unmount } = render(<RecoveryPage />);
  await user.click(button("Back up"));
  const saving = deferred<PackageInfo | null>();
  vi.mocked(api.backUp).mockReturnValue(saving.promise);
  await user.type(field("Vault passphrase"), `${PASSPHRASE}{Enter}`);
  const input = field("Vault passphrase");
  unmount();
  expect(input).toHaveValue("");
  await act(async () => saving.reject({ code: "locked" }));
  expect(document.body).toHaveTextContent("");
});
