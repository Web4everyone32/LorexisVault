// Runs the built application and evaluates scripts in its page. Windows uses
// WebView2's debugging port. Linux uses WebKitWebDriver through tauri-driver.
// macOS has no WebDriver for the system webview, so it is not covered.
import { spawn, spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { basename } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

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

// Since version 150, WebView2 ignores its environment variables in an elevated
// process, and every process on a hosted runner is elevated. Only the
// machine's policy is left, which this must never set on anyone's computer.
function allowDebugging(binary, port) {
  if (process.env.GITHUB_ACTIONS !== "true") return;
  const key = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\WebView2\\AdditionalBrowserArguments";
  const value = ["/v", basename(binary), "/t", "REG_SZ", "/d", `--remote-debugging-port=${port}`, "/f"];
  const { status, stderr } = spawnSync("reg", ["add", key, ...value], { encoding: "utf8" });
  if (status !== 0) throw new Error(`the WebView2 policy was not set: ${stderr}`);
}

async function startWindows(binary, env, port) {
  allowDebugging(binary, port);
  const child = spawn(binary, [], {
    env: { ...env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}` },
    stdio: "ignore",
  });
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const kill = () => {
    if (child.exitCode === null) spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"]);
  };
  let found;
  const page = await until(
    "the debugging port",
    async () => {
      found = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      return found.find((page) => page.type === "page" && page.url.startsWith("http://tauri.localhost"));
    },
    120,
  ).catch((error) => {
    console.error("pages:", found, "exit code:", child.exitCode);
    const query = `Get-CimInstance Win32_Process |
      Where-Object { $_.Name -match 'lorexis|msedgewebview2' } |
      ForEach-Object { "$($_.ProcessId) $($_.ParentProcessId) $($_.CommandLine)" }
      Get-NetTCPConnection -State Listen -LocalPort ${port} -ErrorAction SilentlyContinue | Out-String`;
    console.error(spawnSync("powershell", ["-NoProfile", "-Command", query], { encoding: "utf8" }).stdout);
    kill();
    throw error;
  });
  const socket = new WebSocket(page.webSocketDebuggerUrl);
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
  return {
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
      spawnSync("taskkill", ["/PID", String(child.pid)]);
      const code = await Promise.race([exited, sleep(15_000, "still running", { ref: false })]);
      if (code !== 0) throw new Error(`closing the window: ${code}`);
    },
    kill,
  };
}

async function startLinux(binary, env, port) {
  const base = `http://127.0.0.1:${port}`;
  const driver = spawn("tauri-driver", ["--port", String(port), "--native-port", String(port + 1)], {
    env,
    stdio: "inherit",
  });
  const call = async (method, path, body) => {
    const response = await fetch(base + path, {
      method,
      headers: { "content-type": "application/json" },
      body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(90_000),
    }).catch((error) => {
      throw new Error(`WebDriver ${method} ${path}: ${error.message}`);
    });
    const { value } = await response.json();
    if (!response.ok) throw new Error(value?.message ?? `WebDriver ${response.status}`);
    return value;
  };
  await until("tauri-driver", () => call("GET", "/status"), 20);
  const { sessionId } = await call("POST", "/session", {
    capabilities: { alwaysMatch: { "tauri:options": { application: binary } } },
  }).catch((error) => {
    driver.kill();
    throw error;
  });
  const session = `/session/${sessionId}`;
  await call("POST", `${session}/timeouts`, { script: 60_000 });
  return {
    async run(body) {
      const { ok, value } = await call("POST", `${session}/execute/async`, {
        script: `const done = arguments[arguments.length - 1];
          (async () => {${body}})().then(
            (value) => done({ ok: true, value: value ?? null }),
            (error) => done({ ok: false, value: error + "\\n" + (error?.stack ?? "") }));`,
        args: [],
      });
      if (!ok) throw new Error(value);
      return value;
    },
    async screenshot(file) {
      writeFileSync(file, Buffer.from(await call("GET", `${session}/screenshot`), "base64"));
    },
    async close() {
      await call("DELETE", session);
      driver.kill();
      await sleep(1000);
    },
    kill() {
      driver.kill();
    },
  };
}

let port = 9500;

export async function start(binary, env) {
  // A new port each time, because the last one may still be closing.
  port += 2;
  const app = await (windows ? startWindows : startLinux)(binary, env, port);
  await until("the interface", () => app.run('return !!document.querySelector("main")'));
  return app;
}

/** Type a path into the native file dialog with this title. Needs a desktop nobody else is using. */
export function answerDialog(title, path) {
  const [command, args] = windows
    ? [
        "powershell",
        [
          "-NoProfile",
          "-Command",
          `$shell = New-Object -ComObject WScript.Shell
           $end = (Get-Date).AddSeconds(30)
           while (-not $shell.AppActivate('${title}')) {
             if ((Get-Date) -gt $end) { exit 3 }
             Start-Sleep -Milliseconds 200
           }
           # The list of matching files can take a key, so try until the dialog is gone.
           foreach ($try in 1..4) {
             Start-Sleep -Seconds 1
             $shell.SendKeys('^a')
             $shell.SendKeys('${path.replace(/[+^%~(){}[\]]/g, "{$&}")}')
             Start-Sleep -Milliseconds 500
             $shell.SendKeys('{ENTER}')
             Start-Sleep -Seconds 1
             if (-not $shell.AppActivate('${title}')) { exit 0 }
           }
           exit 4`,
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
  const { status, stderr } = spawnSync(command, args, { encoding: "utf8", timeout: 60_000 });
  if (status !== 0) throw new Error(`the dialog "${title}" was not answered: ${status} ${stderr}`);
}

/** The text on the real clipboard, or an empty string. */
export function readClipboard() {
  const { stdout } = windows
    ? spawnSync("powershell", ["-NoProfile", "-Command", "Get-Clipboard -Raw"], { encoding: "utf8" })
    : spawnSync("xclip", ["-o", "-selection", "clipboard"], { encoding: "utf8", timeout: 10_000 });
  return (stdout ?? "").trim();
}
