#!/usr/bin/env node
// Writes the license notices of the third-party code inside the desktop application.
//
//   node scripts/desktop-notices.mjs            write the file
//   node scripts/desktop-notices.mjs --check    fail if the committed file is stale
//
// The texts come from the packages themselves: the Cargo registry copy that the
// lockfile pins, and apps/desktop/node_modules. Run `cargo fetch --locked` and
// `npm ci` first; this script uses no network. A package without a license text is
// an error unless scripts/desktop-notices.json gives the text and the reason for
// that exact version. The output is the same on every machine.
import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const desktop = join(root, "apps/desktop");
const output = join(desktop, "src/generated/third-party-notices.txt");
const manifest = join(desktop, "src-tauri/Cargo.toml");
const TARGETS = [
  "x86_64-pc-windows-msvc",
  "x86_64-unknown-linux-gnu",
  "aarch64-apple-darwin",
  "x86_64-apple-darwin",
];
const REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";
// Development packages whose own code or CSS is copied into the bundle.
const BUNDLED_TOOLS = ["tailwindcss", "vite", "rolldown"];
// Files that apply only to an alternative that is not used.
const UNUSED = { self_cell: ["LICENSE-GPLv2"] };

const args = process.argv.slice(2);
const check = args.length === 1 && args[0] === "--check";
if (args.length > 0 && !check) {
  console.error("usage: desktop-notices.mjs [--check]");
  process.exit(1);
}

const problems = [];
const extra = JSON.parse(readFileSync(join(root, "scripts/desktop-notices.json"), "utf8"));
const listed = new Map(extra.missingFromPackage.flatMap((entry) => entry.packages.map((key) => [key, entry])));
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

const cargo = (command, ...rest) =>
  execFileSync("cargo", [command, "--locked", "--offline", `--manifest-path=${manifest}`, "--features=custom-protocol", ...rest], {
    encoding: "utf8",
    maxBuffer: 1 << 28,
    stdio: ["ignore", "pipe", "inherit"],
  });

// Texts, stored once. Two texts are the same if only white space differs.
const texts = new Map();
function addText(raw, owner) {
  const text = raw
    .replace(/^\uFEFF/, "")
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.trimEnd())
    .join("\n")
    .replace(/^\n+|\n+$/g, "");
  if (text === "") problems.push(`${owner} has an empty license file`);
  const key = text.replace(/\s+/g, " ");
  if (!texts.has(key)) texts.set(key, text);
  return key;
}

function licenseFiles(folder) {
  const found = [];
  const walk = (current) => {
    for (const item of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, item.name);
      if (item.isDirectory()) {
        if (!/^(node_modules|tests?|benches|examples?|assets|docs?|fuzz|target)$/i.test(item.name)) walk(path);
      } else if (
        /^(licen[cs]es?|copying|copyright|notice|unlicense|authors|third-party-licenses?|ofl)([-_. ]|$)/i.test(item.name) &&
        !/\.(rs|spdx|toml|js|mjs|cjs|ts|json)$/i.test(item.name)
      ) {
        found.push(relative(folder, path).replaceAll("\\", "/"));
      }
    }
  };
  walk(folder);
  return found.sort(compare);
}

const used = new Set();
function describe(name, version, license, source, folder) {
  const key = `${name}@${version}`;
  const files = licenseFiles(folder).filter((file) => !UNUSED[name]?.includes(file));
  const own = files.filter((file) => !/^authors|^copyright/i.test(file) || files.length === 1);
  let keys;
  let note;
  if (own.length > 0) {
    if (listed.has(key)) problems.push(`${key} has a license file; remove it from desktop-notices.json`);
    keys = files.map((file) => {
      let text = readFileSync(join(folder, file), "utf8");
      // Vite appends the notices of code that runs only in the build tool.
      if (name === "vite") text = text.split(/^# Licenses of bundled dependencies$/m)[0];
      return addText(text, key);
    });
  } else {
    const entry = listed.get(key);
    if (!entry) {
      problems.push(`${key} (${license}) has no license file; add its text and the reason to desktop-notices.json`);
      return { name, version, license, source, keys: [] };
    }
    used.add(key);
    keys = [addText(entry.text, key)];
    note = `${entry.reason} Source: ${entry.source}`;
  }
  if (!license) problems.push(`${key} names no license`);
  return { name, version, license, source, note, keys: [...new Set(keys)] };
}

// Crates compiled into the application on any desktop system. Macros and build
// scripts run only on the build machine.
const linked = new Set();
for (const target of TARGETS) {
  const lines = cargo("tree", `--target=${target}`, "--edges=normal,no-proc-macro", "--prefix=none").split(/\r?\n/);
  for (const line of lines.filter((item) => item !== "")) {
    const match = /^(\S+) v(\S+)/.exec(line);
    if (!match) throw new Error(`unexpected cargo tree line: ${line}`);
    linked.add(`${match[1]}@${match[2]}`);
  }
}
const packages = JSON.parse(cargo("metadata", "--format-version=1")).packages.filter((pkg) => {
  if (pkg.source !== null && pkg.source !== REGISTRY) throw new Error(`${pkg.name} comes from ${pkg.source}`);
  return pkg.source !== null;
});
const byVersion = (a, b) => compare(a.name, b.name) || compare(a.version, b.version);
packages.sort(byVersion);
const isLinked = (pkg) => linked.has(`${pkg.name}@${pkg.version}`);
const crates = packages
  .filter(isLinked)
  .map((pkg) =>
    describe(
      pkg.name,
      pkg.version,
      pkg.license?.replace(/\s*\/\s*/g, " OR "),
      `https://crates.io/crates/${pkg.name}/${pkg.version}`,
      dirname(pkg.manifest_path),
    ),
  );

const lock = JSON.parse(readFileSync(join(desktop, "package-lock.json"), "utf8")).packages;
const npm = [];
for (const [path, entry] of Object.entries(lock)) {
  if (path === "") continue;
  const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
  const tool = BUNDLED_TOOLS.includes(name) && path === `node_modules/${name}`;
  if ((entry.dev || entry.devOptional) && !tool) continue;
  // Type declarations produce no code.
  if (name.startsWith("@types/")) continue;
  const folder = join(desktop, path);
  let installed;
  try {
    installed = JSON.parse(readFileSync(join(folder, "package.json"), "utf8"));
  } catch {
    problems.push(`${path} is not installed; run npm ci in apps/desktop`);
    continue;
  }
  if (installed.version !== entry.version) problems.push(`${path} is not the locked version; run npm ci`);
  npm.push(describe(name, entry.version, entry.license, `https://www.npmjs.com/package/${name}/v/${entry.version}`, folder));
}
for (const name of BUNDLED_TOOLS) if (!npm.some((pkg) => pkg.name === name)) problems.push(`${name} is not in the lockfile`);
npm.sort(byVersion);

const others = extra.notPackages.map((entry) => ({
  name: entry.name,
  license: entry.license,
  source: entry.source,
  note: entry.about,
  keys: [addText(entry.text, entry.name)],
}));
const sqlite = packages.find((pkg) => pkg.name === "libsqlite3-sys" && isLinked(pkg));
if (sqlite) {
  const header = readFileSync(join(dirname(sqlite.manifest_path), "sqlite3/sqlite3.h"), "utf8");
  const version = /#define SQLITE_VERSION\s+"([^"]+)"/.exec(header)?.[1];
  const blessing = /The author disclaims copyright[\s\S]*?never taking more than you give\./.exec(header)?.[0];
  if (!version || !blessing) throw new Error("could not read the SQLite notice");
  others.push({
    name: `SQLite ${version}`,
    license: "Public domain",
    source: "https://www.sqlite.org/copyright.html",
    note: "Compiled into the application from the source in libsqlite3-sys.",
    keys: [addText(blessing.replace(/^\*\* ?/gm, ""), "SQLite")],
  });
}
others.sort((a, b) => compare(a.name, b.name));
for (const key of listed.keys()) if (!used.has(key)) problems.push(`desktop-notices.json lists ${key}, which is not used`);

if (problems.length > 0) {
  for (const problem of problems) console.error(`error: ${problem}`);
  process.exit(1);
}

const own = addText(readFileSync(join(root, "LICENSE"), "utf8"), "LorexisVault");
const order = [...new Set([own, ...[...others, ...npm, ...crates].flatMap((item) => item.keys)])];
const number = new Map(order.map((key, index) => [key, index + 1]));
const list = (items) =>
  items
    .map((item) =>
      [
        `${item.name}${item.version ? ` ${item.version}` : ""}`,
        `  License: ${item.license}`,
        `  Text: ${item.keys.map((key) => `[${number.get(key)}]`).join(" ")}`,
        `  ${item.source}`,
        ...(item.note ? [`  ${item.note}`] : []),
      ].join("\n"),
    )
    .join("\n\n");

const checksums = new Map();
for (const block of readFileSync(join(root, "Cargo.lock"), "utf8").split(/\r?\n\[\[package\]\]\r?\n/).slice(1)) {
  const field = (name) => new RegExp(`^${name} = "(.+)"`, "m").exec(block)?.[1];
  checksums.set(`${field("name")}@${field("version")}`, field("checksum"));
}
const mpl = packages.filter((pkg) => /MPL-2\.0/.test(pkg.license ?? ""));
const mplList = (items) =>
  items
    .map(
      (pkg) =>
        `${pkg.name} ${pkg.version}\n  https://static.crates.io/crates/${pkg.name}/${pkg.name}-${pkg.version}.crate\n` +
        `  SHA-256: ${checksums.get(`${pkg.name}@${pkg.version}`)}`,
    )
    .join("\n\n") || "None.";

const rule = "=".repeat(78);
const heading = (title) => `${rule}\n${title}\n${rule}`;
const document = `${[
  `LorexisVault: license and third-party notices

LorexisVault is licensed under the Apache License, Version 2.0, text [1].
Copyright LorexisVault contributors.

It contains the third-party software listed below. The numbers point to the
full texts at the end. Where a package offers a choice of licenses, all texts
it ships are included, except those of a choice that LorexisVault does not use.

The lists cover every supported system. Some packages are used on one only.

This file does not cover:
- Programs that only build the application.
- System libraries inside the AppImage, which is built for testing and not released,
  such as GTK and WebKitGTK. They come from Ubuntu 22.04. The build tool copies the notices it finds for them into
  usr/share/doc of the AppImage, and some are missing. The license texts they
  refer to are in usr/share/common-licenses. Run the AppImage with
  --appimage-extract to read them.
- The AppImage runtime, the parts of NSIS and WiX in the Windows installers,
  the Microsoft C runtime, and the Microsoft Edge WebView2 Runtime installer.`,
  heading("Other components"),
  list(others),
  heading("Interface packages (npm)"),
  list(npm),
  heading("Rust crates"),
  list(crates),
  heading("Source code under the Mozilla Public License 2.0"),
  `LorexisVault uses these crates unchanged. Each address holds the exact source.

In the application:

${mplList(mpl.filter(isLinked))}

Used only while building, or by the test and command line tools:

${mplList(mpl.filter((pkg) => !isLinked(pkg)))}`,
  heading("Texts"),
  ...order.map((key) => `${"-".repeat(78)}\n[${number.get(key)}]\n\n${texts.get(key)}`),
].join("\n\n")}\n`;

const summary = `${crates.length} crates, ${npm.length} npm packages, ${others.length} other components, ${order.length} texts`;
if (check) {
  let current = "";
  try {
    current = readFileSync(output, "utf8").replace(/\r\n/g, "\n");
  } catch {
    // Reported below.
  }
  if (current !== document) {
    console.error("error: third-party-notices.txt is stale; run node scripts/desktop-notices.mjs and commit it");
    process.exit(1);
  }
  console.log(`The third-party notices are current: ${summary}`);
} else {
  mkdirSync(dirname(output), { recursive: true });
  writeFileSync(output, document);
  console.log(`Wrote ${relative(root, output)}: ${summary}`);
}
