// Run with: node --test .github/scripts/labels.test.mjs
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { ApiError, createApi, run } from "./labels.mjs";
import {
  BOT,
  classifyIssue,
  classifyPull,
  COMPONENTS,
  MANAGED,
  planChanges,
  planSync,
  readLabels,
  sizeLabel,
} from "./rules.mjs";

const defined = readLabels(readFileSync(new URL("../labels.yml", import.meta.url), "utf8"));
const names = defined.map((label) => label.name);
const issue = (title, body = "") => [...classifyIssue({ title, body })].sort();
const file = (filename, lines = 1, more = {}) => ({ filename, additions: lines, deletions: 0, ...more });
const person = { login: "someone", type: "User" };
const pull = (files, author = person) => [...classifyPull({ files, author })].sort();
const event = (id, name, label, login) => ({ id, event: name, label: { name: label }, actor: { login } });

test("titles are classified", () => {
  for (const [title, ...labels] of [
    ["Application crashes on Windows", "platform: windows", "type: bug"],
    ["Password generator improvement", "area: password-generator", "type: enhancement"],
    ["Unable to install on Ubuntu", "area: installer", "platform: linux", "platform: ubuntu", "type: bug"],
    ["Incorrect installation instructions", "area: documentation", "type: documentation"],
    ["Keyboard navigation issue", "area: accessibility", "type: usability"],
    ["RPM fails on Fedora 44", "area: installer", "platform: fedora", "platform: linux", "type: bug"],
    ["Clipboard is not cleared on Windows and Linux", "area: clipboard", "platform: cross-platform", "platform: linux", "platform: windows"],
    ["How do I open a backup?", "area: backup-recovery", "type: question"],
    ["Hello"],
    ["Two windows overlap"],
    ["Why does it crash?"],
    ["Cannot open Personal.lvault", "type: bug"],
    ["constructor __proto__ toString"],
    ["$(touch x) `id` ::set-output:: <script> \u202e 🔒 crash", "type: bug"],
  ]) assert.deepEqual(issue(title), labels.sort(), title);
});

test("empty and missing text is accepted", () => {
  assert.deepEqual([...classifyIssue({ title: "", body: null })], []);
  assert.deepEqual([...classifyIssue({})], []);
});

test("a description is used only for one clear system", () => {
  assert.deepEqual(issue("It crashes", "I use Fedora."), ["platform: fedora", "platform: linux", "type: bug"]);
  assert.deepEqual(issue("It crashes", "Works on Linux, not on Windows."), ["type: bug"]);
});

test("form answers win over the title", () => {
  const body = "### Operating system\n\nUbuntu\n\n### Affected part\n\nClipboard, Settings\n\n### What happened?\n\nWindows\n\n### Operating system\n\nWindows 11";
  assert.deepEqual(issue("Search is broken on Windows", body), [
    "area: clipboard", "area: settings", "platform: linux", "platform: ubuntu", "type: bug",
  ]);
  assert.deepEqual(issue("Crash", "### Operating system\n\n_No response_\n\n### Affected part\n\nNot sure"), ["type: bug"]);
});

test("pull requests are classified by path", () => {
  assert.deepEqual(pull([file("README.md"), file("docs/DEVELOPMENT.md")]), [
    "area: documentation", "documentation-only", "size: XS", "type: documentation",
  ]);
  assert.deepEqual(pull([file("lorexisvault/storage/temporaries.py", 30)]), [
    "area: python-core", "area: storage", "security: review-required", "size: S",
  ]);
  assert.deepEqual(pull([file("apps/desktop/src/features/shell/TopBar.tsx", 60)]), ["area: desktop", "area: frontend", "size: M"]);
  assert.deepEqual(pull([file("lorexisvault/cli/text.py"), file("lorexisvault/crypto/__init__.py", 300), file("README.md")]), [
    "area: cli", "area: documentation", "area: encryption", "area: python-core", "security: review-required", "size: L",
  ]);
  assert.deepEqual(pull([file("lorexisvault/crypto/old.py", 0)]).includes("area: encryption"), true);
  assert.ok(pull([file("docs/x.md", 0, { previous_filename: "lorexisvault/cli/x.py" })]).includes("area: cli"));
  assert.ok(!pull([file("docs/x.md", 0, { previous_filename: "lorexisvault/cli/x.py" })]).includes("documentation-only"));
  assert.deepEqual(pull([]), ["size: XS"]);
});

test("dependency updates and bots are recognized", () => {
  const files = [file("requirements/app.txt", 900), file("pyproject.toml", 2)];
  assert.deepEqual(pull(files), ["area: dependencies", "dependencies", "size: XS"]);
  assert.ok(pull(files, { login: "dependabot[bot]", type: "Bot" }).includes("automated"));
  assert.ok(!pull(files, { login: "dependabot-fan", type: "User" }).includes("automated"));
});

test("sizes have exact limits and ignore generated files", () => {
  for (const [lines, size] of [[0, "XS"], [1, "XS"], [10, "XS"], [11, "S"], [50, "S"], [51, "M"], [200, "M"], [201, "L"], [500, "L"], [501, "XL"]]) {
    assert.equal(sizeLabel([file("a.py", lines)]), `size: ${size}`);
  }
  assert.equal(sizeLabel([file("apps/desktop/package-lock.json", 9999), file("requirements/dev.txt", 9999), file("apps/desktop/src/generated/x.txt", 9999)]), "size: XS");
});

test("only labels set by the automation are removed", () => {
  const events = [event(1, "labeled", "platform: windows", BOT), event(2, "labeled", "area: search", "maintainer")];
  const current = ["platform: windows", "area: search", "priority: high"];
  assert.deepEqual(planChanges({ kind: "issue", wanted: new Set(["platform: linux"]), current, events }), {
    add: ["platform: linux"], remove: ["platform: windows"],
  });
  // Without a history nothing is known to be ours.
  assert.deepEqual(planChanges({ kind: "issue", wanted: new Set(), current, events: [] }), { add: [], remove: [] });
});

test("labels removed by a person do not come back", () => {
  const events = [event(5, "unlabeled", "type: bug", "maintainer"), event(4, "labeled", "type: bug", BOT)];
  assert.deepEqual(planChanges({ kind: "issue", wanted: new Set(["type: bug"]), current: [], events }).add, []);
  const triage = [event(1, "unlabeled", "status: triage", "maintainer")];
  assert.deepEqual(planChanges({ kind: "issue", wanted: new Set(), current: [], events: triage, opened: true }).add, []);
});

test("a type or size chosen by a person is the only one", () => {
  const events = [event(1, "labeled", "size: S", BOT), event(2, "labeled", "size: XL", "maintainer")];
  assert.deepEqual(planChanges({ kind: "pull", wanted: new Set(["size: M"]), current: ["size: S", "size: XL"], events }), {
    add: [], remove: ["size: S"],
  });
  assert.deepEqual(
    planChanges({ kind: "issue", wanted: new Set(["type: bug"]), current: ["type: feature"], events: [] }).add, [],
  );
});

test("a new size replaces the old one", () => {
  const events = [event(1, "labeled", "size: S", BOT)];
  assert.deepEqual(planChanges({ kind: "pull", wanted: new Set(["size: L"]), current: ["size: S"], events }), {
    add: ["size: L"], remove: ["size: S"],
  });
});

test("triage is added once, for new issues", () => {
  const plan = (current, opened) => planChanges({ kind: "issue", wanted: new Set(), current, events: [], opened }).add;
  assert.deepEqual(plan([], true), ["status: triage"]);
  assert.deepEqual(plan(["status: confirmed"], true), []);
  assert.deepEqual(plan([], false), []);
});

test("decisions of maintainers are never automated", () => {
  const all = [...MANAGED.issue, ...MANAGED.pull];
  for (const label of ["good first issue", "wontfix", "duplicate", "invalid", "breaking-change", "security", "status: confirmed"]) {
    assert.ok(!all.includes(label), label);
  }
  assert.ok(!all.some((label) => label.startsWith("priority: ")));
  assert.deepEqual(all.filter((label) => label.startsWith("security")), ["security: review-required"]);
  const wanted = new Set(["priority: critical", "invalid"]);
  assert.deepEqual(planChanges({ kind: "pull", wanted, current: [], events: [] }).add, []);
});

test("labels.yml is valid and has every label in use", () => {
  assert.equal(new Set(names.map((name) => name.toLowerCase())).size, names.length);
  for (const { color, description } of defined) {
    assert.match(color, /^[0-9a-f]{6}$/);
    assert.ok(description && description.length <= 100);
  }
  for (const label of [...MANAGED.issue, ...MANAGED.pull, "status: triage"]) assert.ok(names.includes(label), label);
});

test("issue forms use known labels and components", () => {
  const folder = new URL("../ISSUE_TEMPLATE/", import.meta.url);
  const forms = readdirSync(folder).filter((name) => name.endsWith(".yml") && name !== "config.yml");
  assert.equal(forms.length, 6);
  for (const name of forms) {
    const text = readFileSync(new URL(name, folder), "utf8");
    for (const label of JSON.parse(/^labels: (\[.*\])$/m.exec(text)[1])) assert.ok(names.includes(label), `${name}: ${label}`);
    const part = /label: Affected part\n[\s\S]*?options:\n((?: {8}- .+\n)+)/.exec(text);
    if (!part) continue;
    const options = part[1].trim().split("\n").map((line) => line.trim().slice(2));
    assert.deepEqual(options, [...Object.keys(COMPONENTS), "Not sure"], name);
  }
});

test("the paths in the rules exist", () => {
  for (const path of [
    "lorexisvault/crypto", "lorexisvault/vault_format/schema", "lorexisvault/core", "lorexisvault/entries",
    "lorexisvault/generator", "lorexisvault/recovery", "lorexisvault/storage", "lorexisvault/authorization",
    "lorexisvault/application", "lorexisvault/cli", "lorexisvault/desktop/clipboard.py",
    "lorexisvault/desktop/system_clipboard.py", "lorexisvault/desktop/bridge.py", "lorexisvault/desktop/commands.py",
    "lorexisvault/desktop/window.py", "apps/desktop/src/features/gate", "apps/desktop/src/features/generator",
    "apps/desktop/src/features/recovery", "apps/desktop/src/features/settings", "apps/desktop/src/generated",
    "packaging/windows", "packaging/linux", "packaging/licenses", "scripts/desktop-verify-linux.sh", "scripts/package.py",
    "scripts/notices.py", "scripts/qt_notices.py", "scripts/sbom.py", "scripts/version.py", "requirements/app.txt",
    "requirements/uv.in", "pyproject.toml",
  ]) assert.ok(existsSync(new URL(`../../${path}`, import.meta.url)), path);
});

test("sync creates and corrects, and never deletes", () => {
  const existing = [...defined.slice(1), { name: "javascript", color: "168700", description: "x" }];
  assert.deepEqual(planSync(defined, existing), { create: [defined[0]], update: [] });
  assert.deepEqual(planSync(defined, defined), { create: [], update: [] });
  const changed = defined.map((label, index) => (index ? label : { ...label, description: null }));
  assert.deepEqual(planSync(defined, changed).update, [defined[0]]);
});

// A small stand-in for the GitHub API.
function github(state) {
  const calls = [];
  const fetch = async (url, { method, body }) => {
    const { pathname, searchParams } = new URL(url);
    const path = pathname.replace("/repos/o/r", "");
    calls.push(`${method} ${path}`);
    if (state.failures?.length) {
      const [status, headers] = state.failures.shift();
      return new Response("{}", { status, headers });
    }
    const page = Number(searchParams.get("page") ?? 1);
    const json = (value) => Response.json(Array.isArray(value) ? value.slice((page - 1) * 100, page * 100) : value);
    if (method === "GET") {
      if (path === "/issues/1") return json(state.issue);
      if (path === "/pulls") return json(state.open.map((number) => ({ number })));
      if (/^\/pulls\/\d+$/.test(path)) return json({ changed_files: state.count ?? state.files.length, user: state.author ?? person });
      if (path.endsWith("/files")) return json(state.files);
      if (path.endsWith("/events")) return json(state.events);
      return json(state.labels.map((name) => ({ name })));
    }
    if (method === "POST") {
      for (const name of JSON.parse(body).labels) {
        state.labels.push(name);
        state.events.push(event(state.events.length + 1, "labeled", name, BOT));
      }
    } else {
      const name = decodeURIComponent(path.split("/").pop());
      state.labels = state.labels.filter((label) => label !== name);
      state.events.push(event(state.events.length + 1, "unlabeled", name, BOT));
    }
    return json([]);
  };
  const slept = [];
  return { api: createApi({ token: "t", repository: "o/r", fetch, sleep: async (s) => slept.push(s) }), calls, slept, state };
}
const writes = (calls) => calls.filter((call) => !call.startsWith("GET"));

test("an edited issue is classified again, and a second run changes nothing", async () => {
  const { api, calls, state } = github({ issue: { title: "Crash on Windows", body: null }, labels: [], events: [] });
  await run(api, ["issue", "1", "--opened"]);
  assert.deepEqual(state.labels.sort(), ["platform: windows", "status: triage", "type: bug"]);
  state.issue.title = "Crash on Fedora";
  state.labels.push("priority: high");
  await run(api, ["issue", "1"]);
  assert.deepEqual(state.labels.sort(), ["platform: fedora", "platform: linux", "priority: high", "status: triage", "type: bug"]);
  const before = writes(calls).length;
  await run(api, ["issue", "1"]);
  assert.equal(writes(calls).length, before);
});

test("an updated pull request with several pages of files gets a new size", async () => {
  const { api, state, calls } = github({ files: [file("lorexisvault/cli/main.py", 5)], labels: [], events: [] });
  await run(api, ["pull", "1"]);
  assert.ok(state.labels.includes("size: XS"));
  state.files = Array.from({ length: 250 }, (_, index) => file(`lorexisvault/core/${index}.py`, 3));
  await run(api, ["pull", "1"]);
  assert.deepEqual(state.labels.filter((label) => label.startsWith("size: ")), ["size: XL"]);
  assert.ok(!state.labels.includes("area: cli"));
  assert.equal(calls.filter((call) => call.endsWith("/files")).length, 1 + 3);
});

test("every open pull request is labelled, and a second run changes nothing", async () => {
  const { api, calls } = github({ open: [7, 9], files: [file("README.md", 2)], labels: [], events: [] });
  await run(api, ["pulls", "--dry-run"]);
  assert.deepEqual(writes(calls), []);
  assert.ok(calls.includes("GET /pulls/7/files") && calls.includes("GET /pulls/9/files"));
  await run(api, ["pulls"]);
  const before = writes(calls);
  assert.ok(before.includes("POST /issues/7/labels"));
  await run(api, ["pulls"]);
  assert.deepEqual(writes(calls), before);
});

test("an incomplete file list and a dry run change nothing", async () => {
  const short = github({ files: [file("README.md")], count: 5000, labels: ["size: S"], events: [] });
  await run(short.api, ["pull", "1"]);
  assert.deepEqual(writes(short.calls), []);
  const dry = github({ files: [file("README.md")], labels: [], events: [] });
  await run(dry.api, ["pull", "1", "--dry-run"]);
  assert.deepEqual(writes(dry.calls), []);
});

test("limits are waited for, and a missing permission is reported", async () => {
  const limited = github({ issue: { title: "x" }, labels: [], events: [], failures: [[429, { "retry-after": "7" }], [502, {}]] });
  await run(limited.api, ["issue", "1"]);
  assert.deepEqual(limited.slept, [7, 4]);
  const denied = github({ issue: { title: "x" }, labels: [], events: [], failures: [[403, {}]] });
  await assert.rejects(run(denied.api, ["issue", "1"]), (error) => error instanceof ApiError && error.status === 403);
  assert.deepEqual(denied.slept, []);
  await assert.rejects(run(denied.api, ["issue", "1; id"]), /usage/);
});
