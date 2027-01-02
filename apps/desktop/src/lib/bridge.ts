// Carries the calls of contract.ts to the Python service and its answers and
// events back, over Qt WebChannel. The other side is lorexisvault/desktop/bridge.py.

interface Signal<Values extends unknown[]> {
  connect(run: (...values: Values) => void): void;
}

/** The one object the service shares with this page. All values are JSON text. */
export interface Bridge {
  call(number: number, command: string, args: string): void;
  /** The call's number, whether it succeeded, and its result or error. */
  replied: Signal<[number, boolean, string]>;
  /** The event's name and its value. */
  happened: Signal<[string, string]>;
}

declare global {
  interface Window {
    /** Both are there before any script of the page runs. */
    qt?: { webChannelTransport: unknown };
    QWebChannel?: new (
      transport: unknown,
      ready: (channel: { objects: { bridge: Bridge } }) => void,
    ) => unknown;
  }
}

export type Unlisten = () => void;

const waiting = new Map<number, { resolve(value: unknown): void; reject(error: unknown): void }>();
const listeners = new Map<string, Set<(value: unknown) => void>>();
let bridge: Bridge | undefined;
let connected: Promise<void> | undefined;
let last = 0;

function connect(): Promise<void> {
  connected ??= new Promise((resolve) => {
    const { qt, QWebChannel } = window;
    if (!qt || !QWebChannel) throw new Error("this page runs only in LorexisVault");
    new QWebChannel(qt.webChannelTransport, ({ objects }) => {
      bridge = objects.bridge;
      bridge.replied.connect((number, succeeded, value) => {
        const call = waiting.get(number);
        waiting.delete(number);
        if (succeeded) call?.resolve(JSON.parse(value));
        else call?.reject(JSON.parse(value));
      });
      bridge.happened.connect((name, value) => {
        for (const run of [...(listeners.get(name) ?? [])]) run(JSON.parse(value));
      });
      resolve();
    });
  });
  return connected;
}

/** Run a command. Rejects with an `AppError`. */
export async function invoke<Result>(command: string, args: object = {}): Promise<Result> {
  // Without a wait once connected, so that calls leave in the order they are made.
  if (!bridge) await connect();
  return new Promise<Result>((resolve, reject) => {
    const number = ++last;
    waiting.set(number, { resolve: resolve as (value: unknown) => void, reject });
    bridge?.call(number, command, JSON.stringify(args));
  });
}

/** Hear about an event until the returned function is called. */
export async function listen<Value>(name: string, run: (value: Value) => void): Promise<Unlisten> {
  await connect();
  const heard = (value: unknown) => run(value as Value);
  const all = listeners.get(name) ?? new Set();
  listeners.set(name, all.add(heard));
  return () => all.delete(heard);
}
