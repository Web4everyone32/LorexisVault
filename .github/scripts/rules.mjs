// Decides which labels an issue or a pull request should have. Everything here is a
// pure function of its input, which comes from the public and is only ever matched
// against patterns.

// Issue forms: the answers of a "component" question and the label of each.
export const COMPONENTS = {
  "Vault and entries": "area: vault",
  "Unlocking and passphrases": "area: authentication",
  "Password generator": "area: password-generator",
  "Password history": "area: password-history",
  "Secure notes": "area: secure-notes",
  "Search and filters": "area: search",
  "Backup and recovery": "area: backup-recovery",
  Clipboard: "area: clipboard",
  Settings: "area: settings",
  "Appearance and layout": "area: user-interface",
  "Keyboard or screen reader": "area: accessibility",
  "Installing or updating": "area: installer",
  "lvault command line tool": "area: cli",
};

const TYPES = {
  "type: documentation": /\b(docs?|documentation|readme|instructions|typos?|user guide|install guide)\b/i,
  "type: usability":
    /\b(usability|accessib\w*|a11y|screen readers?|keyboard navigation|confusing|hard to (use|read|find|see))\b/i,
  "type: performance": /\b(slow(ly|er)?|performance|lag(s|gy)?|high (cpu|memory)|memory usage|takes too long)\b/i,
  "type: regression": /\b(regression|used to work|stopped working|no longer works?)\b/i,
  "type: enhancement": /\b(improve(s|d|ments?)?|enhance(s|d|ments?)?)\b/i,
  "type: feature": /^(add|feat|feature|allow|support)\b|\b(feature request|please add|add support)\b/i,
  "type: bug":
    /\b(bugs?|crash(es|ed|ing)?|errors?|fail(s|ed|ure|ures)?|broken|freez(e|es|ing)|hangs?|unable to|cannot|can['’]t|won['’]t|(does|do)(n['’]t| not) (work|open|start|launch|save|install))\b/i,
  "type: question": /^(how|why|what|where|when|is|are|can|does|do)\b.*\?\s*$/i,
};
// These describe the subject of a title, so they win over the general types after them.
const SPECIFIC_TYPES = ["type: documentation", "type: usability", "type: performance", "type: regression"];

const AREAS = {
  "area: password-generator": /\bpassword generator\b|\bgenerat(e|es|ed|ing) (a )?passwords?\b/i,
  "area: password-history": /\bpassword history\b|\bprevious passwords?\b/i,
  "area: secure-notes": /\bsecure notes?\b/i,
  "area: backup-recovery": /\bback-?ups?\b|\brecovery\b|\brestor(e|es|ed|ing)\b/i,
  "area: clipboard": /\bclipboard\b/i,
  "area: settings": /\bsettings\b/i,
  "area: accessibility": /\baccessib\w*|\ba11y\b|\bscreen readers?\b|\bkeyboard navigation\b/i,
  "area: installer": /\b(un)?install(s|ed|er|ing|ation)?\b|\b(msi|deb|rpm)\b/i,
  "area: search": /\bsearch(es|ing)?\b/i,
  "area: cli": /(?<![.\w])lvault\b|\bcommand[- ]line\b|\bcli\b/i,
  "area: encryption": /\b(en|de)crypt\w*/i,
  "area: authentication": /\bpassphrases?\b|\bunlock\w*|\bauto(matic)?[- ]?lock\w*/i,
  "area: user-interface": /\b(ui|user interface|layout|(dark|light) (theme|mode))\b/i,
};

// "windows" alone may mean the windows of a program, so lower case needs a hint.
const WINDOWS = /\bWindows\b/;
const WINDOWS_HINT = /\b(on|in|for|under) windows\b|\bwin(dows)? ?1[01]\b|\bwindows server\b/i;
const LINUX = /\b(linux|ubuntu|debian|fedora|wayland)\b/i;

const matches = (rules, text) => Object.keys(rules).filter((label) => rules[label].test(text));

function platforms(text) {
  const labels = [];
  const windows = WINDOWS.test(text) || WINDOWS_HINT.test(text);
  const linux = LINUX.test(text);
  if (windows) labels.push("platform: windows");
  if (linux) labels.push("platform: linux");
  if (/\bubuntu\b/i.test(text)) labels.push("platform: ubuntu");
  if (/\bfedora\b/i.test(text)) labels.push("platform: fedora");
  if (windows && linux) labels.push("platform: cross-platform");
  return labels;
}

// GitHub writes the answers of an issue form as "### Question" followed by the answer.
export function formAnswers(body) {
  const answers = new Map();
  let question = null;
  for (const line of String(body ?? "").split(/\r?\n/)) {
    const heading = /^### (.+?)\s*$/.exec(line);
    if (heading) {
      question = heading[1];
      // The first one counts, so text pasted into a later answer cannot replace it.
      if (answers.has(question)) question = null;
      else answers.set(question, "");
    } else if (question) answers.set(question, `${answers.get(question)}\n${line}`.trim());
  }
  return answers;
}

export function classifyIssue({ title, body }) {
  const text = String(title ?? "");
  const labels = new Set();
  const answers = formAnswers(body);
  const system = answers.get("Operating system");
  const component = answers.get("Affected part");

  const types = matches(TYPES, text);
  const type = SPECIFIC_TYPES.find((label) => types.includes(label)) ?? (types.length === 1 ? types[0] : null);
  if (type) labels.add(type);

  const chosen = (component ?? "").split(",").map((name) => COMPONENTS[name.trim()]);
  if (chosen.some(Boolean)) for (const label of chosen) label && labels.add(label);
  else if (type === "type: documentation") labels.add("area: documentation");
  else {
    const areas = matches(AREAS, text);
    // A title that names many parts does not say which one is affected.
    if (areas.length <= 2) for (const label of areas) labels.add(label);
  }

  // The answer in a form, else the title, else a description that names one system.
  let found = platforms(system ?? text);
  if (!found.length && system === undefined && answers.size === 0) {
    found = platforms(String(body ?? "").slice(0, 20_000));
    if (found.includes("platform: cross-platform")) found = [];
  }
  for (const label of found) labels.add(label);
  return labels;
}

const isDocument = (path) => /\.md$/i.test(path) || path.startsWith("docs/") || path === "LICENSE";
const isTest = (path) => /(^|\/)(tests?|e2e)\/|\.test\.[a-z]+$/.test(path);
const isManifest = (path) =>
  /(^|\/)package(-lock)?\.json$/.test(path) || path === "pyproject.toml" || /^requirements\/.+\.(txt|in)$/.test(path);
const isGenerated = (path) =>
  /(^|\/)package-lock\.json$/.test(path) ||
  /^requirements\/.+\.txt$/.test(path) ||
  path.startsWith("packaging/licenses/") ||
  path.startsWith("apps/desktop/src/generated/");

const FEATURES = "^apps/desktop/src/features";
const PATHS = {
  "area: documentation": isDocument,
  "area: python-core": /^lorexisvault\/(?!cli\/)/,
  "area: desktop": /^(apps|lorexisvault)\/desktop\//,
  "area: frontend": (path) => /^apps\/desktop\/(src\/|index\.html$)/.test(path) && !isGenerated(path),
  "area: cli": /^lorexisvault\/cli\//,
  "area: testing": isTest,
  "area: dependencies": isManifest,
  "area: ci-cd": /^\.github\/(workflows\/|scripts\/|dependabot\.yml$)/,
  "area: installer": /^packaging\/(windows|linux)\/|^scripts\/desktop-verify-/,
  "area: packaging": /^packaging\/|^scripts\/(desktop-|(package|notices|qt_notices|sbom|version)\.py$)/,
  "area: release": /^docs\/releases\/|^\.github\/workflows\/desktop-release\.yml$/,
  "area: encryption": /^lorexisvault\/(crypto|vault_format)\//,
  "area: vault": /^lorexisvault\/(core|entries|application)\//,
  "area: storage": /^lorexisvault\/storage\//,
  "area: database": /\.sql$/,
  "area: backup-recovery": new RegExp(`^lorexisvault/recovery/|${FEATURES}/recovery/`),
  "area: authentication": new RegExp(`${FEATURES}/gate/`),
  "area: password-generator": new RegExp(`${FEATURES}/generator/|^lorexisvault/generator/`),
  "area: settings": new RegExp(`${FEATURES}/settings/`),
  "area: clipboard": /^lorexisvault\/desktop\/(system_)?clipboard\.py$/,
  "security: review-required":
    /^lorexisvault\/(crypto|vault_format|core|entries|generator|recovery|storage|authorization)\/|^lorexisvault\/desktop\/(bridge|commands|window)\.py$/,
};
const touches = (rule, path) => (typeof rule === "function" ? rule(path) : rule.test(path));

export function sizeLabel(files) {
  const lines = files
    .filter((file) => !isGenerated(file.filename))
    .reduce((sum, file) => sum + file.additions + file.deletions, 0);
  // Binary files have no lines, so a change of only binary files counts as XS.
  if (lines <= 10) return "size: XS";
  if (lines <= 50) return "size: S";
  if (lines <= 200) return "size: M";
  return lines <= 500 ? "size: L" : "size: XL";
}

export function classifyPull({ files, author }) {
  const labels = new Set([sizeLabel(files)]);
  // A renamed file belongs to the place it left as well.
  const paths = files.flatMap((file) => [file.filename, file.previous_filename].filter(Boolean));
  for (const [label, rule] of Object.entries(PATHS)) {
    if (paths.some((path) => touches(rule, path))) labels.add(label);
  }
  if (paths.length && paths.every(isDocument)) {
    labels.add("type: documentation");
    labels.add("documentation-only");
  }
  const bot = author?.type === "Bot";
  if (bot) labels.add("automated");
  if (paths.some(isManifest) || (bot && author.login === "dependabot[bot]")) {
    labels.add("dependencies");
    labels.add("area: dependencies");
  }
  return labels;
}

// Every label that the automation may add or remove. Anything else belongs to people.
export const MANAGED = {
  issue: new Set([
    ...Object.keys(TYPES),
    ...Object.keys(AREAS),
    ...Object.values(COMPONENTS),
    "area: documentation",
    "platform: windows",
    "platform: linux",
    "platform: ubuntu",
    "platform: fedora",
    "platform: cross-platform",
  ]),
  pull: new Set([
    ...Object.keys(PATHS),
    ...["XS", "S", "M", "L", "XL"].map((size) => `size: ${size}`),
    "type: documentation",
    "documentation-only",
    "dependencies",
    "automated",
  ]),
};

export const BOT = "github-actions[bot]";
const EXCLUSIVE = ["type: ", "size: "];

// Compares the wanted labels with the current ones. Labels that people set stay, and
// labels that people removed do not come back.
export function planChanges({ kind, wanted, current, events, opened = false }) {
  const last = new Map();
  for (const event of [...events].sort((a, b) => a.id - b.id)) {
    if (event.label && (event.event === "labeled" || event.event === "unlabeled")) last.set(event.label.name, event);
  }
  const byBot = (label) => last.get(label)?.event === "labeled" && last.get(label).actor?.login === BOT;
  const removedByPerson = (label) => last.get(label)?.event === "unlabeled" && last.get(label).actor?.login !== BOT;

  const target = new Set([...wanted].filter((label) => MANAGED[kind].has(label)));
  for (const prefix of EXCLUSIVE) {
    if (current.some((label) => label.startsWith(prefix) && !byBot(label))) {
      for (const label of target) if (label.startsWith(prefix)) target.delete(label);
    }
  }
  const add = [...target].filter((label) => !current.includes(label) && !removedByPerson(label));
  const remove = current.filter((label) => MANAGED[kind].has(label) && byBot(label) && !target.has(label));
  const triage = "status: triage";
  if (kind === "issue" && opened && !removedByPerson(triage) && !current.some((label) => label.startsWith("status: "))) {
    add.push(triage);
  }
  return { add, remove };
}

// labels.yml holds one JSON object on each "- " line.
export function readLabels(text) {
  return text
    .split(/\r?\n/)
    .filter((line) => line.trim() && !line.startsWith("#"))
    .map((line) => {
      if (!line.startsWith("- ")) throw new Error("labels.yml: every entry must be one line that starts with '- '");
      return JSON.parse(line.slice(2));
    });
}

export function planSync(defined, existing) {
  const known = new Map(existing.map((label) => [label.name.toLowerCase(), label]));
  const create = [];
  const update = [];
  for (const label of defined) {
    const found = known.get(label.name.toLowerCase());
    if (!found) create.push(label);
    else if (found.color.toLowerCase() !== label.color || (found.description ?? "") !== label.description) {
      update.push({ ...label, name: found.name });
    }
  }
  return { create, update };
}
