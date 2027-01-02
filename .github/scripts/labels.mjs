// Applies the rules in rules.mjs through the GitHub API.
//
//   node labels.mjs issue <number> [--opened] [--dry-run]
//   node labels.mjs pull <number> [--dry-run]
//   node labels.mjs pulls [--dry-run]    every open pull request
//   node labels.mjs sync [--dry-run]
//
// Needs GITHUB_TOKEN and GITHUB_REPOSITORY. It prints label names and counts, and never
// text written by users, because the log of a workflow interprets some lines as commands.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { classifyIssue, classifyPull, planChanges, planSync, readLabels } from "./rules.mjs";

export class ApiError extends Error {
  constructor(status, method) {
    super(`GitHub answered ${status} to a ${method} request`);
    this.status = status;
  }
}

const wait = (seconds) => new Promise((resolve) => setTimeout(resolve, seconds * 1000));

export function createApi({ token, repository, fetch = globalThis.fetch, sleep = wait }) {
  if (!/^[\w.-]+\/[\w.-]+$/.test(repository ?? "")) throw new Error("GITHUB_REPOSITORY is not set");
  const root = `https://api.github.com/repos/${repository}`;

  async function request(method, path, body) {
    for (let attempt = 1; ; attempt++) {
      const response = await fetch(root + path, {
        method,
        headers: {
          accept: "application/vnd.github+json",
          "content-type": "application/json",
          "x-github-api-version": "2022-11-28",
          ...(token ? { authorization: `Bearer ${token}` } : {}),
        },
        body: body && JSON.stringify(body),
      });
      if (response.ok) return response.status === 204 ? null : response.json();
      const limited =
        response.status === 429 ||
        (response.status === 403 &&
          (response.headers.get("retry-after") || response.headers.get("x-ratelimit-remaining") === "0"));
      if ((limited || response.status >= 500) && attempt < 4) {
        const asked = Number(response.headers.get("retry-after"));
        const reset = Number(response.headers.get("x-ratelimit-reset")) - Date.now() / 1000;
        const seconds = asked || (limited && reset > 0 ? reset : 2 ** attempt);
        // A limit that ends later than this is left to the next run.
        if (seconds <= 120) {
          await sleep(seconds);
          continue;
        }
      }
      throw new ApiError(response.status, method);
    }
  }

  async function list(path) {
    const items = [];
    for (let page = 1; ; page++) {
      const batch = await request("GET", `${path}${path.includes("?") ? "&" : "?"}per_page=100&page=${page}`);
      items.push(...batch);
      if (batch.length < 100) return items;
    }
  }
  return { request, list };
}

async function apply(api, number, { add, remove }, dryRun) {
  console.log(`#${number} add: ${add.join(", ") || "nothing"}; remove: ${remove.join(", ") || "nothing"}`);
  if (dryRun) return;
  for (const label of remove) {
    try {
      await api.request("DELETE", `/issues/${number}/labels/${encodeURIComponent(label)}`);
    } catch (error) {
      // Someone removed it in the meantime.
      if (error.status !== 404) throw error;
    }
  }
  if (add.length) await api.request("POST", `/issues/${number}/labels`, { labels: add });
}

export async function run(api, [command, ...rest]) {
  const dryRun = rest.includes("--dry-run");
  if (command === "sync") {
    const defined = readLabels(readFileSync(new URL("../labels.yml", import.meta.url), "utf8"));
    const { create, update } = planSync(defined, await api.list("/labels"));
    console.log(`create: ${create.length}, update: ${update.length}, unchanged: ${defined.length - create.length - update.length}`);
    if (dryRun) return;
    for (const label of create) await api.request("POST", "/labels", label);
    for (const { name, color, description } of update) {
      await api.request("PATCH", `/labels/${encodeURIComponent(name)}`, { color, description });
    }
    return;
  }

  if (command === "pulls") {
    for (const { number } of await api.list("/pulls?state=open")) {
      await run(api, ["pull", String(number), ...rest]);
    }
    return;
  }

  const number = Number(rest[0]);
  if (!["issue", "pull"].includes(command) || !Number.isSafeInteger(number) || number < 1) {
    throw new Error("usage: labels.mjs issue|pull <number>, or labels.mjs pulls|sync");
  }
  let wanted;
  if (command === "issue") {
    const issue = await api.request("GET", `/issues/${number}`);
    if (issue.pull_request) return;
    wanted = classifyIssue(issue);
  } else {
    const pull = await api.request("GET", `/pulls/${number}`);
    const files = await api.list(`/pulls/${number}/files`);
    if (files.length !== pull.changed_files) {
      // GitHub lists at most 3,000 files, and a push may arrive between the two requests.
      console.log("::warning::The list of changed files is incomplete, so the labels stay as they are.");
      return;
    }
    wanted = classifyPull({ files, author: pull.user });
  }
  const current = (await api.list(`/issues/${number}/labels`)).map((label) => label.name);
  const events = await api.list(`/issues/${number}/events`);
  await apply(api, number, planChanges({ kind: command, wanted, current, events, opened: rest.includes("--opened") }), dryRun);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await run(createApi({ token: process.env.GITHUB_TOKEN, repository: process.env.GITHUB_REPOSITORY }), process.argv.slice(2));
  } catch (error) {
    if (!(error instanceof ApiError) || ![403, 429].includes(error.status)) throw error;
    console.log("::warning::No permission, or the GitHub API limit is reached. The remaining labels were not changed.");
  }
}
