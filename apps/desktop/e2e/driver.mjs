// Runs the application and evaluates scripts in its page through the debugging
// port that e2e/app.py opens.
import { spawn, spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const windows = process.platform === "win32";

export async function until(what, check, seconds = 60) {
  const end = Date.now() + seconds * 1000;
  let last;
  for (;;) {
    try {
      const value = await check();
      if (value) return value;
      last = undefined;
    } catch (error) {
      last = error;
    }
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`, { cause: last });
    await sleep(100);
  }
}

/** Close the window as the user would. */
function closeWindow(pid) {
  if (windows) spawnSync("taskkill", ["/PID", String(pid)]);
  else spawnSync("wmctrl", ["-F", "-c", "LorexisVault"]);
}

let port = 9500;

export async function start(binary, env) {
  // A new port each time, because the last one may still be closing.
  port += 2;
  const python = binary.endsWith(".py");
  const [command, args] = python ? [process.env.PYTHON ?? "python", [binary]] : [binary, []];
  const pidFile = join(env.XDG_CACHE_HOME, `${port}.pid`);
  const child = spawn(command, args, {
    env: { ...env, LOREXIS_E2E_PORT: String(port), LOREXIS_E2E_PID: pidFile },
    stdio: ["ignore", "inherit", "inherit"],
  });
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const kill = () => {
    if (child.exitCode !== null) return;
    if (windows) spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"]);
    else child.kill("SIGKILL");
  };
  const target = await until(
    "the debugging port",
    async () => {
      if (child.exitCode !== null) return { ended: child.exitCode };
      const found = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      return found.find((page) => page.type === "page" && page.url.startsWith("lorexisvault://app/"));
    },
    60,
  ).catch((error) => {
    kill();
    throw error;
  });
  if ("ended" in target) throw new Error(`the application ended with ${target.ended}`);
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error("no debugging connection"));
  });
  let sent = 0;
  const waiting = new Map();
  socket.onmessage = ({ data }) => {
    const { id, result, error } = JSON.parse(data);
    const settle = waiting.get(id);
    waiting.delete(id);
    if (error) settle?.reject(new Error(error.message));
    else settle?.resolve(result);
  };
  socket.onclose = () => {
    for (const { reject } of waiting.values()) reject(new Error("the page closed"));
    waiting.clear();
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      waiting.set(++sent, { resolve, reject });
      socket.send(JSON.stringify({ id: sent, method, params }));
    });
  const app = {
    async run(body) {
      const { result, exceptionDetails } = await send("Runtime.evaluate", {
        expression: `(async () => {${body}})()`,
        awaitPromise: true,
        returnByValue: true,
      });
      if (exceptionDetails) {
        throw new Error(exceptionDetails.exception?.description ?? exceptionDetails.text);
      }
      return result.value;
    },
    async screenshot(file) {
      const { data } = await send("Page.captureScreenshot");
      writeFileSync(file, Buffer.from(data, "base64"));
    },
    /** Close the window as the user would, and wait for the process. */
    async close() {
      // Python can run as a child of the process that was started.
      closeWindow(Number(readFileSync(pidFile, "utf8")));
      const code = await Promise.race([exited, sleep(15_000, "still running", { ref: false })]);
      if (code !== 0) throw new Error(`closing the window: ${code}`);
    },
    kill,
  };
  await until("the interface", () => app.run('return !!document.querySelector("main")')).catch((error) => {
    kill();
    throw error;
  });
  return app;
}

/** Give the native file dialog with this title a path. Needs a desktop nobody else is using. */
export function answerDialog(title, path) {
  const [command, args] = windows
    ? [
        "powershell",
        [
          ...["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"],
          fileURLToPath(new URL("answer-dialog.ps1", import.meta.url)),
          ...["-Title", title, "-Path", path],
        ],
      ]
    : [
        "bash",
        [
          "-euc",
          `id=$(timeout 30 xdotool search --sync --onlyvisible --name "^$1$" | head -n 1)
           test -n "$id"
           # The list of matching files can take a key, so try until the dialog is gone.
           for try in 1 2 3 4; do
             xdotool windowactivate --sync "$id"
             sleep 1
             xdotool key ctrl+a
             xdotool type --delay 20 "$2"
             sleep 1
             xdotool key Return
             sleep 1
             xdotool search --onlyvisible --name "^$1$" > /dev/null || exit 0
           done
           exit 4`,
          "dialog",
          title,
          path,
        ],
      ];
  const { status, stdout, stderr } = spawnSync(command, args, { encoding: "utf8", timeout: 60_000 });
  if (process.env.LOREXIS_E2E_VERBOSE) console.log(stdout);
  if (status !== 0) throw new Error(`the dialog "${title}" was not answered: ${status} ${stderr}`);
}

/** The text on the real clipboard, or an empty string. */
export function readClipboard() {
  const { stdout } = windows
    ? spawnSync("powershell", ["-NoProfile", "-Command", "Get-Clipboard -Raw"], { encoding: "utf8" })
    : spawnSync("xclip", ["-o", "-selection", "clipboard"], { encoding: "utf8", timeout: 10_000 });
  return (stdout ?? "").trim();
}
