// End-to-end test of the built application against its real Rust service.
//
//   node e2e/run.mjs <application> [<lvault command line tool>]
//
// In CI it also answers the native file dialogs and uses the real clipboard.
// Elsewhere it leaves both alone, because they would take over the keyboard
// and clipboard of whoever is working there. All secrets here are synthetic.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { answerDialog, readClipboard, start, until } from "./driver.mjs";

const [binary, cli] = process.argv.slice(2).map((path) => resolve(path));
const native = process.env.CI === "true";
const helpers = readFileSync(new URL("page.js", import.meta.url), "utf8");
const axe = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");

const PASSPHRASE = "synthetic vault passphrase one";
const RECOVERY = "synthetic recovery passphrase two";
const PASSWORD = "SYNTHETIC-pw-7731";
const NOTE = "SYNTHETIC-note-4402";
const secrets = [PASSPHRASE, RECOVERY, PASSWORD, NOTE];

// The long form of the path, because Windows may give a short one.
const root = realpathSync.native(mkdtempSync(join(tmpdir(), "lorexis-e2e-")));
const vault = join(root, "main.lvault");
const env = { ...process.env, WEBVIEW2_USER_DATA_FOLDER: join(root, "webview") };
let config = join(env.APPDATA ?? "", "io.github.web4everyone32.lorexisvault");
if (process.platform !== "win32") {
  for (const [name, folder] of [
    ["XDG_CONFIG_HOME", "config"],
    ["XDG_DATA_HOME", "data"],
    ["XDG_CACHE_HOME", "cache"],
  ]) {
    env[name] = join(root, folder);
    mkdirSync(env[name]);
  }
  config = join(env.XDG_CONFIG_HOME, "io.github.web4everyone32.lorexisvault");
}
// Windows gives no way to move this folder, so never touch a real user's.
assert(!existsSync(config), `${config} exists; this test must not change it`);

let app;
const page = (body) => app.run(`${helpers}\n${body}`);
const text = JSON.stringify;
const press = (name) => page(`await press(${text(name)})`);
const fill = (name, value) => page(`await fill(${text(name)}, ${text(value)})`);
const see = (words) => page(`await see(${text(words)})`);
const nowhere = async (...values) => {
  for (const value of values) {
    assert.equal(await page(`return holds(${text(value)})`), false, "a secret is still in the page");
  }
};
const steps = [];
async function step(name, run) {
  const from = Date.now();
  await run();
  steps.push(name);
  console.log(`ok   ${name} (${Date.now() - from} ms)`);
}
const skip = (name) => console.log(`skip ${name}: only in CI`);
/** Press a button that opens a native dialog, and answer it. */
async function choose(button, title, path) {
  await press(button);
  answerDialog(title, path);
}
async function accessible(where) {
  const problems = await app.run(`
    if (!window.axe) { ${axe} }
    await new Promise((next) => setTimeout(next, 400));
    const { violations } = await window.axe.run(document);
    return violations.map(({ id, nodes }) => id + ": " + nodes.map((node) => node.html).join(" | "));`);
  assert.deepEqual(problems, [], where);
}
async function unlock(passphrase = PASSPHRASE) {
  await fill("Passphrase", passphrase);
  await press("Unlock");
}
const unlocked = () =>
  page(`await poll("workspace", () => document.querySelector('[aria-label="Workspace"]'))`);

try {
  if (native) {
    app = await start(binary, env);
    await step("the first start offers to create a vault", async () => {
      await see("Your vault is a file you keep");
      await see("Experimental build");
      await accessible("welcome");
    });
    await step("a vault is created through the native dialog", async () => {
      await press("Create a vault");
      await choose("Choose location", "Create a vault", vault);
      await see(root);
      await fill("Passphrase", "short");
      await fill("Repeat passphrase", "short");
      await press("Create vault");
      await see("at least 12 characters");
      assert(!existsSync(vault));
      await fill("Passphrase", PASSPHRASE);
      await fill("Repeat passphrase", PASSPHRASE);
      await page(`(await control("I understand", "[role=checkbox]")).click()`);
      await accessible("create");
      await press("Create vault");
      await unlocked();
      assert(existsSync(vault));
      await nowhere(PASSPHRASE);
    });
  } else {
    skip("creating a vault through the native dialog");
    const made = spawnSync(cli, ["--vault", vault, "init", "--passphrase-stdin"], {
      input: `${PASSPHRASE}\n${PASSPHRASE}\n`,
      encoding: "utf8",
    });
    assert.equal(made.status, 0, made.stderr);
    mkdirSync(config, { recursive: true });
    writeFileSync(join(config, "last-vault.json"), JSON.stringify({ path: vault }));
    app = await start(binary, env);
    await step("a vault made by the command line tool opens", async () => {
      await see("Unlock main");
      await accessible("unlock");
      await unlock();
      await unlocked();
    });
  }

  await step("a login is added", async () => {
    await openNew("Login");
    await fill("Title", "Example login");
    await fill("Username", "synthetic-user");
    await fill("Password", PASSWORD);
    await press("Save");
    await see("1 entry");
    await see("synthetic-user");
    await nowhere(PASSWORD);
  });
  await step("a secure note is added and found by search", async () => {
    await openNew("Secure note");
    await fill("Title", "Example note");
    await fill("Note", NOTE);
    await press("Save");
    await see("2 entries");
    await nowhere(NOTE);
    await fill("Search all entries", "login");
    await see("1 entry");
    await fill("Search all entries", "");
    await see("2 entries");
  });
  await step("a password shows only on request", async () => {
    await press("Example login");
    await press("Reveal password");
    await see(PASSWORD);
    await press("Hide password");
    await nowhere(PASSWORD);
  });
  await step("an entry becomes a favorite", async () => {
    await press("Add to favorites");
    await control("Remove from favorites");
  });
  await step("a password is generated", async () => {
    await press("Generator");
    await see("Password generator");
    await press("Generate");
    await see("24 characters");
    await press("Hide");
    await press("Generate another");
    await press("Hide");
  });
  await step("the workspace is accessible in both themes", async () => {
    for (const theme of ["Light", "Dark"]) {
      await press("Settings");
      await press(theme);
      await page(`await poll("${theme} theme", () =>
        document.documentElement.classList.contains("dark") === ${theme === "Dark"})`);
      for (const [link, main] of [
        ["Settings", "Settings"],
        ["Overview", "Overview"],
        ["Generator", "Generator"],
        ["Backup and recovery", "Backup and recovery"],
        ["All entries", "Vault"],
      ]) {
        await press(link);
        await page(`await poll("${main}", () => document.querySelector('main[aria-label="${main}"]'))`);
        await accessible(`${main}, ${theme}`);
      }
    }
  });
  await step("locking leaves no vault data in the page", async () => {
    await press("Example login");
    await press("Reveal password");
    await see(PASSWORD);
    await press("Lock vault");
    await see("Unlock main");
    await nowhere(PASSWORD, "Example login", "synthetic-user");
  });
  await step("a wrong passphrase is refused and the right one works", async () => {
    await unlock("synthetic wrong passphrase");
    await see("did not open the vault");
    await unlock();
    await unlocked();
    await see("2 entries");
  });

  if (native) {
    await step("the clipboard is cleared after its limit", async () => {
      await press("Settings");
      await fill("Clear the clipboard", "10");
      await page("document.activeElement.blur()");
      await see("Clear the clipboard saved");
      await press("All entries");
      await press("Example login");
      await press("Copy password");
      await until("the copied password", () => readClipboard() === PASSWORD, 5);
      await sleep(5000);
      assert.equal(readClipboard(), PASSWORD, "cleared too early");
      await until("the clipboard to be cleared", () => readClipboard() === "", 20);
      await see("Clipboard cleared.");
    });
    await step("locking clears the clipboard at once", async () => {
      await press("Copy password");
      await until("the copied password", () => readClipboard() === PASSWORD, 5);
      await press("Lock vault");
      await see("Unlock main");
      await until("the clipboard to be cleared", () => readClipboard() === "", 5);
      await unlock();
      await unlocked();
    });
    await step("a backup and a recovery package are saved", async () => {
      await press("Backup and recovery");
      await press("Back up");
      await fill("Vault passphrase", PASSPHRASE);
      await choose("Choose where to save", "Back up the vault", join(root, "copy.lvault"));
      await see("Backup saved and checked");
      await press("Export package");
      await fill("Vault passphrase", PASSPHRASE);
      await fill("New recovery passphrase", RECOVERY);
      await fill("Repeat recovery passphrase", RECOVERY);
      await choose("Choose where to save", "Export a recovery package", join(root, "copy.lvrecovery"));
      await see("Package saved and checked");
      await nowhere(PASSPHRASE, RECOVERY);
    });
  } else {
    skip("the clipboard");
    skip("backup and recovery through native dialogs");
  }

  await step("an entry goes to the trash and is deleted for good", async () => {
    await press("All entries");
    await press("Example note");
    await press("Move to trash");
    await see("1 entry");
    await press("Trash");
    await press("Example note");
    await press("Delete permanently");
    await page(`(await control("Delete permanently", "[role=alertdialog] button")).click()`);
    await see("Deleted permanently.");
  });
  await step("closing locks, and the next start remembers the vault", async () => {
    await app.close();
    app = await start(binary, env);
    await see("Unlock main");
    await unlock();
    await unlocked();
    await see("1 entry");
  });

  if (native) {
    await step("the backup opens and still has the deleted entry", async () => {
      await press("Lock vault");
      await press("Use another vault");
      await choose("Open a vault or backup", "Open a vault", join(root, "copy.lvault"));
      await see("Unlock copy");
      await unlock();
      await unlocked();
      await see("2 entries");
    });
    await step("the recovery package restores to a new vault", async () => {
      await press("Lock vault");
      await press("Use another vault");
      await press("Restore from a recovery package");
      await choose("Choose package", "Choose a recovery package", join(root, "copy.lvrecovery"));
      await fill("Recovery passphrase", RECOVERY);
      await fill("Vault passphrase", PASSPHRASE);
      await choose("Restore to a new vault", "Restore to a new vault", join(root, "restored.lvault"));
      await see("Vault restored");
      await press("Continue to unlock");
      await see("Unlock restored");
      await unlock();
      await unlocked();
      await see("2 entries");
      await press("Example note");
      await press("Reveal note");
      await see(NOTE);
    });
  }
  await app.close();
  app = undefined;
  if (native)
    await step("closing leaves the clipboard empty", () => assert.notEqual(readClipboard(), PASSWORD));

  if (!cli) console.log("skip the command line tool: not given");
  else
    await step("the command line tool reads the same vault", () => {
      const listed = spawnSync(cli, ["--vault", vault, "list", "--passphrase-stdin"], {
        input: `${PASSPHRASE}\n`,
        encoding: "utf8",
      });
      assert.equal(listed.status, 0, listed.stderr);
      assert.match(listed.stdout, /Example login/);
      assert.doesNotMatch(listed.stdout, /Example note/);
    });
  await step("no file written by the application holds a secret in clear", () => {
    const forms = secrets.flatMap((secret) => [Buffer.from(secret), Buffer.from(secret, "utf16le")]);
    let files = 0;
    for (const folder of [root, config]) {
      for (const item of readdirSync(folder, { recursive: true, withFileTypes: true })) {
        if (!item.isFile()) continue;
        const path = join(item.parentPath, item.name);
        const bytes = readFileSync(path);
        files++;
        for (const form of forms) assert(!bytes.includes(form), path);
      }
    }
    assert(files > 2);
  });
  console.log(`${steps.length} steps passed`);
} catch (error) {
  const shot = join(process.env.RUNNER_TEMP ?? tmpdir(), "lorexis-e2e-failure.png");
  await app?.screenshot(shot).then(
    () => console.error(`screenshot: ${shot}`),
    () => undefined,
  );
  console.error(error);
  process.exitCode = 1;
} finally {
  app?.kill();
  await sleep(1000);
  // Both were created by this run.
  for (const folder of [config, root]) {
    try {
      rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch (error) {
      console.error(`left behind: ${error.message}`);
    }
  }
}

async function openNew(kind) {
  await page(`await openMenu("New entry")`);
  await page(`(await control(${text(kind)}, "[role=menuitem]")).click()`);
}
async function control(name) {
  await page(`await control(${text(name)})`);
}
