import { expect, test } from "vitest";
import { invoke, listen } from "@/lib/bridge";
import { emit, installBridge } from "@/test/fake-bridge";

test("answers reach the call they belong to, in any order", async () => {
  const held = new Map<string, (value: unknown) => void>();
  installBridge((command) => new Promise((resolve) => held.set(command, resolve)));
  const first = invoke("first");
  const second = invoke("second");
  await expect.poll(() => held.size).toBe(2);
  held.get("second")?.({ of: "second" });
  await expect(second).resolves.toEqual({ of: "second" });
  held.get("first")?.(null);
  await expect(first).resolves.toBeNull();
});

test("arguments are sent as they are, and a command without any sends an empty object", async () => {
  installBridge((command, args) => ({ command, args }));
  const args = { id: "00", text: 'quo"te \u{1f511} \u2028' };
  await expect(invoke("entry_get", args)).resolves.toEqual({ command: "entry_get", args });
  await expect(invoke("session_get")).resolves.toEqual({ command: "session_get", args: {} });
});

test("a refusal rejects with the error of the service", async () => {
  installBridge(() => {
    throw { code: "invalidInput", field: "title" };
  });
  await expect(invoke("entry_save")).rejects.toEqual({ code: "invalidInput", field: "title" });
});

test("events reach their listeners until they stop listening", async () => {
  installBridge(() => null);
  const heard: unknown[] = [];
  const stop = await listen("session-locked", (value) => heard.push(value));
  await listen("clipboard-clear", (value) => heard.push(value));
  emit("session-locked", "idle");
  emit("unknown", "nobody");
  stop();
  emit("session-locked", "user");
  emit("clipboard-clear", "removed");
  expect(heard).toEqual(["idle", "removed"]);
});
