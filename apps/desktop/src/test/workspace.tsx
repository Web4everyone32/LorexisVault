import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { expect } from "vitest";
import { App } from "@/App";
import { useVaultJob } from "@/components/form/vault-job";
import { useSession } from "@/state/session";
import { FakeVault, type StoredEntry, sampleEntries } from "./fake-vault";

/** Start the whole application, unlocked, on a fake vault. */
export async function openWorkspace(
  entries: StoredEntry[] = sampleEntries(),
  prepare: (vault: FakeVault) => void = () => undefined,
) {
  useSession.setState(useSession.getInitialState(), true);
  useVaultJob.setState(useVaultJob.getInitialState(), true);
  const vault = new FakeVault(entries);
  prepare(vault);
  vault.install();
  const user = userEvent.setup({
    advanceTimers: (ms) => new Promise((done) => setTimeout(done, ms)),
    delay: null,
  });
  const view = render(<App />);
  await screen.findByLabelText("Workspace");
  return { vault, user, ...view };
}

/** A promise settled by hand, to answer a command late. */
export function deferred<T>() {
  let resolve: (value: T) => void = () => undefined;
  let reject: (error: unknown) => void = () => undefined;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

/** Look everywhere a secret could sit in the page: markup, attributes, text and field values. */
export function expectNowhere(...secrets: string[]) {
  const fields = [...document.querySelectorAll<HTMLInputElement>("input, textarea")].map(
    (field) => field.value,
  );
  const page = [
    document.documentElement.outerHTML,
    document.body.textContent,
    document.title,
    ...fields,
  ].join("\n");
  for (const secret of secrets) expect(page.includes(secret), "a secret is in the page").toBe(false);
}

export async function expectAccessible() {
  // jsdom reports the missing canvas on every run; axe works without it.
  HTMLCanvasElement.prototype.getContext = () => null;
  // jsdom has no layout or colors; contrast.test.ts computes contrast.
  const { violations } = await axe.run(document.body, { rules: { "color-contrast": { enabled: false } } });
  expect(violations.map(({ id, nodes }) => `${id}: ${nodes.map((node) => node.html).join(" | ")}`)).toEqual(
    [],
  );
}
