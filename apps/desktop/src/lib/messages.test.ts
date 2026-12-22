import { expect, test } from "vitest";
import type { ErrorCode } from "@/lib/contract";
import { errorMessage, lockMessage, recordCount } from "@/lib/messages";

// A Record, so that a new code fails the type check until it is added here.
const codes = Object.keys({
  locked: 0,
  nothingChosen: 0,
  wrongPassphrase: 0,
  wrongRecoveryPassphrase: 0,
  weakPassphrase: 0,
  notFound: 0,
  conflict: 0,
  busy: 0,
  dialogOpen: 0,
  alreadyExists: 0,
  unsupportedFile: 0,
  damaged: 0,
  invalidInput: 0,
  io: 0,
  clipboard: 0,
  internal: 0,
} satisfies Record<ErrorCode, 0>) as ErrorCode[];

test("every error code has its own plain sentence", () => {
  const texts = codes.map((code) => errorMessage({ code }));
  expect(new Set(texts).size).toBe(codes.length);
  for (const [index, text] of texts.entries()) {
    expect(text).toMatch(/^[A-Z].*\.$/);
    // Wording, not the code itself.
    if (/[A-Z]/.test(codes[index] ?? "")) expect(text).not.toContain(codes[index]);
  }
});

test("an unknown code falls back, and a screen can be more specific", () => {
  expect(errorMessage({ code: "somethingNew" as ErrorCode })).toBe(errorMessage({ code: "internal" }));
  expect(errorMessage({ code: "io" }, { io: "Specific." })).toBe("Specific.");
});

test("an invalid field is named where that helps, and any other gets the general text", () => {
  const general = errorMessage({ code: "invalidInput" });
  for (const field of ["destination", "revision", "length", "classes"]) {
    expect(errorMessage({ code: "invalidInput", field })).not.toBe(general);
  }
  expect(errorMessage({ code: "invalidInput", field: "title" })).toBe(general);
});

test("a wrong passphrase never claims to know that the file is intact", () => {
  expect(errorMessage({ code: "wrongPassphrase" })).toMatch(/wrong.*altered/);
});

test("lock reasons and counts read correctly", () => {
  expect(lockMessage("idle", false)).toMatch(/without activity/);
  expect(lockMessage("sleep", false)).toMatch(/asleep/);
  expect(lockMessage("changed", false)).toMatch(/another program/);
  expect(lockMessage("user", false)).toBe("You locked the vault.");
  expect(lockMessage("user", true)).toMatch(/minimized/);
  expect(recordCount({ file: { name: "a", location: "b" }, records: 1 })).toBe("1 record");
  expect(recordCount({ file: { name: "a", location: "b" }, records: 0 })).toBe("0 records");
});
