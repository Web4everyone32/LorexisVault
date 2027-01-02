// Stands in for Qt WebChannel, so that tests and previews run the real bridge.
import type { Bridge } from "@/lib/bridge";

type Answer = (command: string, args: Record<string, unknown>) => unknown;

let answer: Answer;
const replied: Parameters<Bridge["replied"]["connect"]>[0][] = [];
const happened: Parameters<Bridge["happened"]["connect"]>[0][] = [];
const json = (value: unknown) => JSON.stringify(value ?? null);

const bridge: Bridge = {
  call(number, command, args) {
    const reply = (succeeded: boolean) => (value: unknown) => {
      for (const run of replied) run(number, succeeded, json(value));
    };
    const run = async () => answer(command, JSON.parse(args));
    void run().then(reply(true), reply(false));
  },
  replied: { connect: (run) => replied.push(run) },
  happened: { connect: (run) => happened.push(run) },
};

/** Answer every later command with `next`. Throw an `AppError` to refuse one. */
export function installBridge(next: Answer) {
  answer = next;
  window.qt = { webChannelTransport: {} };
  window.QWebChannel = class {
    constructor(_: unknown, ready: (channel: { objects: { bridge: Bridge } }) => void) {
      ready({ objects: { bridge } });
    }
  };
}

export function emit(name: string, value: unknown) {
  for (const run of happened) run(name, json(value));
}
