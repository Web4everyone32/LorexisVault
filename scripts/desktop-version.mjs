#!/usr/bin/env node
// Checks that every version in the repository agrees with the Cargo workspace
// version, which is the only one edited by hand.
//
//   node scripts/desktop-version.mjs                 check all files
//   node scripts/desktop-version.mjs --tag <tag>     also check a release tag
//   node scripts/desktop-version.mjs --write         copy the Cargo version into the other files
//
// Prints the version on standard output. Needs Node.js and Cargo only.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const files = {
  lock: join(root, "Cargo.lock"),
  npm: join(root, "apps/desktop/package.json"),
  npmLock: join(root, "apps/desktop/package-lock.json"),
  tauri: join(root, "apps/desktop/src-tauri/tauri.conf.json"),
};

function fail(message) {
  console.error(`error: ${message}`);
  process.exit(1);
}

// Windows Installer versions are four numbers and have no prerelease part.
// Ranks keep them in release order: alpha.N, then beta.N, then rc.N, then final.
const RANK = { alpha: 0, beta: 10000, rc: 20000 };
const FINAL = 30000;

export function msiVersion(version) {
  const match =
    /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(alpha|beta|rc)\.([1-9]\d{0,3}))?$/.exec(version);
  if (!match) return null;
  const [, major, minor, patch, stage, number] = match;
  if (Number(major) > 255 || Number(minor) > 255 || Number(patch) > 65535) return null;
  const build = stage ? RANK[stage] + Number(number) : FINAL;
  return `${major}.${minor}.${patch}.${build}`;
}

function cargoMetadata(extra) {
  const output = execFileSync(
    "cargo",
    ["metadata", "--format-version", "1", "--manifest-path", join(root, "Cargo.toml"), ...extra],
    { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "inherit"] },
  );
  return JSON.parse(output);
}

const args = process.argv.slice(2);
let tag;
let write = false;
while (args.length > 0) {
  const arg = args.shift();
  if (arg === "--write") write = true;
  else if (arg === "--tag" && args.length > 0) tag = args.shift();
  else fail(`unknown or incomplete argument '${arg}'`);
}

const members = cargoMetadata(["--no-deps"]).packages;
const versions = new Set(members.map((member) => member.version));
if (versions.size !== 1) {
  fail(`workspace packages have different versions: ${[...versions].join(", ")}`);
}
const version = members[0].version;
const msi = msiVersion(version);
if (!msi) {
  fail(`version '${version}' is not X.Y.Z or X.Y.Z-(alpha|beta|rc).N with values every package format accepts`);
}

if (write) {
  const replaceVersion = (path, pattern, value) => {
    const before = readFileSync(path, "utf8");
    if (!pattern.test(before)) fail(`no version to replace in ${path}`);
    writeFileSync(path, before.replace(pattern, `$1${value}$2`));
  };
  replaceVersion(files.npm, /("version": ")[^"]*(")/, version);
  // The first two versions in the lockfile belong to this package.
  replaceVersion(files.npmLock, /^([\s\S]*?"version": ")[^"]*(")/, version);
  replaceVersion(files.npmLock, /("packages": \{\s*"": \{[\s\S]*?"version": ")[^"]*(")/, version);
  replaceVersion(files.tauri, /("wix": \{\s*"version": ")[^"]*(")/, msi);
  cargoMetadata([]); // refreshes the workspace versions in Cargo.lock
}

const problems = [];
const expect = (label, actual, wanted) => {
  if (actual !== wanted) problems.push(`${label} is '${actual}', expected '${wanted}'`);
};

const locked = new Map();
for (const block of readFileSync(files.lock, "utf8").split(/\r?\n\[\[package\]\]\r?\n/).slice(1)) {
  if (/^source = /m.test(block)) continue;
  locked.set(/^name = "(.+)"/m.exec(block)[1], /^version = "(.+)"/m.exec(block)[1]);
}
for (const member of members) expect(`Cargo.lock ${member.name}`, locked.get(member.name), version);

expect("package.json version", JSON.parse(readFileSync(files.npm, "utf8")).version, version);
const npmLock = JSON.parse(readFileSync(files.npmLock, "utf8"));
expect("package-lock.json version", npmLock.version, version);
expect("package-lock.json root package version", npmLock.packages[""].version, version);

const tauri = JSON.parse(readFileSync(files.tauri, "utf8"));
if (tauri.version !== undefined) {
  problems.push("tauri.conf.json sets 'version'; remove it so that Tauri reads the Cargo version");
}
expect("tauri.conf.json bundle.windows.wix.version", tauri.bundle?.windows?.wix?.version, msi);

if (tag !== undefined && tag !== `v${version}` && tag !== `desktop-v${version}`) {
  problems.push(`tag '${tag}' is neither 'v${version}' nor 'desktop-v${version}'`);
}

if (problems.length > 0) {
  for (const problem of problems) console.error(`error: ${problem}`);
  process.exit(1);
}
console.error(
  `All versions match the Cargo workspace version ${version} (Windows Installer ${msi})` +
    (tag === undefined ? "" : `; tag ${tag} matches`),
);
console.log(version);
