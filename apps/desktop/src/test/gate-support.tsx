import axe from "axe-core";
import { expect, vi } from "vitest";
import { useVaultJob } from "@/components/form/vault-job";
import type * as Contract from "@/lib/contract";
import type { SessionView, Settings } from "@/lib/contract";
import { useSession } from "@/state/session";

// Typing passphrases key by key in jsdom is slow on a busy machine.
vi.setConfig({ testTimeout: 30_000 });

/** The contract with every command replaced by a mock that fails until a test sets it. */
export function mockContract(actual: typeof Contract): typeof Contract {
  const api = Object.fromEntries(Object.keys(actual.api).map((name) => [name, vi.fn()]));
  return { ...actual, api: api as unknown as typeof Contract.api };
}

export const vault = { name: "Synthetic.lvault", location: "Documents" };
export const packed = { name: "Synthetic.age", location: "Copies" };
export const locked: SessionView = { phase: "locked", vault };
export const unlocked: SessionView = { phase: "unlocked", vault };
export const noVault: SessionView = { phase: "noVault", vault: null };
export const defaults: Settings = {
  theme: "system",
  autoLockMinutes: 5,
  clipboardSeconds: 30,
  lockOnMinimize: false,
  hideFromCapture: true,
  generator: { length: 24, lowercase: true, uppercase: true, digits: true, symbols: true },
};

const storage = ["getItem", "setItem", "removeItem", "clear", "key"] as const;

/** Reset the store and every command, and watch the browser storage and the console. */
export function start(api: typeof Contract.api, session: SessionView) {
  for (const command of Object.values(api)) {
    vi.mocked(command as () => Promise<unknown>)
      .mockReset()
      .mockRejectedValue(new Error("unexpected command"));
  }
  useVaultJob.setState(useVaultJob.getInitialState(), true);
  useSession.setState({
    info: { version: "9.9.9", experimental: true },
    session,
    settings: defaults,
    lockReason: null,
    unsaved: false,
    clipboardFailed: false,
    page: "vault",
  });
  const spies = [
    ...storage.map((name) => vi.spyOn(Storage.prototype, name)),
    vi.spyOn(document, "cookie", "set"),
    ...(["log", "info", "warn", "error", "debug"] as const).map((name) => vi.spyOn(console, name)),
  ];
  const openDatabase = vi.fn();
  vi.stubGlobal("indexedDB", { open: openDatabase });
  return () => {
    for (const spy of [...spies, openDatabase]) expect(spy).not.toHaveBeenCalled();
  };
}

export function deferred<T>() {
  let resolve: (value: T) => void = () => undefined;
  let reject: (reason: unknown) => void = () => undefined;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

/** Colour contrast needs a real browser and is checked there. */
export async function expectAccessible(container: Element) {
  const { violations } = await axe.run(container, {
    rules: { "color-contrast": { enabled: false }, region: { enabled: false } },
  });
  expect(violations.map(({ id, nodes }) => `${id}: ${nodes.map((node) => node.html).join(" ")}`)).toEqual([]);
}
