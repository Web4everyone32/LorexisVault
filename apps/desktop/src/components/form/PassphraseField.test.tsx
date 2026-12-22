import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { act, createRef, StrictMode } from "react";
import { afterEach, expect, test, vi } from "vitest";
import { PassphraseField, type PassphraseHandle } from "@/components/form/PassphraseField";
import { newPassphraseProblem, repeatProblem } from "@/components/form/passphrase";

test("the rules for a new passphrase count characters and bytes", () => {
  expect(newPassphraseProblem("")).toMatch(/Enter/);
  expect(newPassphraseProblem("elevenchars")).toMatch(/12/);
  expect(newPassphraseProblem("twelve chars")).toBeUndefined();
  // Eleven code points, but 22 UTF-16 units.
  expect(newPassphraseProblem("\u{1F511}".repeat(11))).toMatch(/12/);
  expect(newPassphraseProblem("\u{1F511}".repeat(12))).toBeUndefined();
  expect(newPassphraseProblem("a".repeat(1024))).toBeUndefined();
  expect(newPassphraseProblem("é".repeat(513))).toMatch(/1024 bytes/);
  // Spaces count and are never trimmed.
  expect(repeatProblem("twelve chars", "twelve chars ")).toMatch(/different/);
});

test("the field hides its text, and shows it on request until it is taken", async () => {
  const user = userEvent.setup();
  const field = createRef<PassphraseHandle>();
  render(
    <StrictMode>
      <PassphraseField ref={field} label="Passphrase" isNew />
    </StrictMode>,
  );
  const input = screen.getByLabelText("Passphrase");
  expect(input).toHaveAttribute("type", "password");
  expect(input).toHaveAttribute("autocomplete", "new-password");
  expect(input).toHaveAttribute("spellcheck", "false");
  await user.type(input, "ten letter");
  expect(input).toHaveAccessibleDescription(/10 characters, 2 more needed/);

  const toggle = screen.getByRole("button", { name: "Show passphrase" });
  await user.click(toggle);
  expect(input).toHaveAttribute("type", "text");
  expect(toggle).toHaveAttribute("aria-pressed", "true");

  let taken = "";
  act(() => {
    taken = field.current?.take() ?? "";
  });
  expect(taken).toBe("ten letter");
  expect(input).toHaveValue("");
  expect(input).toHaveAttribute("type", "password");
  expect(input).not.toHaveAccessibleDescription(/characters/);
});

test("unmounting empties the element", async () => {
  const { unmount } = render(<PassphraseField ref={createRef()} label="Passphrase" />);
  const input = screen.getByLabelText("Passphrase");
  await userEvent.type(input, "synthetic");
  unmount();
  expect(input).toHaveValue("");
});

test("Caps Lock is reported while the field has focus", async () => {
  const user = userEvent.setup();
  render(<PassphraseField ref={createRef()} label="Passphrase" />);
  await user.click(screen.getByLabelText("Passphrase"));
  await user.keyboard("{CapsLock}a");
  expect(screen.getByRole("status")).toHaveTextContent("Caps Lock is on.");
  await user.tab();
  expect(screen.getByRole("status")).toBeEmptyDOMElement();
});

afterEach(() => {
  vi.useRealTimers();
});

test("a shown passphrase hides again after a while and when the window loses focus", () => {
  vi.useFakeTimers();
  render(<PassphraseField ref={createRef()} label="Passphrase" />);
  const input = screen.getByLabelText("Passphrase");
  const show = () => fireEvent.click(screen.getByRole("button", { name: "Show passphrase" }));
  show();
  expect(input).toHaveAttribute("type", "text");
  act(() => vi.advanceTimersByTime(20_000));
  expect(input).toHaveAttribute("type", "password");
  show();
  fireEvent.blur(window);
  expect(input).toHaveAttribute("type", "password");
});
