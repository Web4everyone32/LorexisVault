#!/usr/bin/env node
// Writes one CycloneDX 1.5 document for the desktop application: the Rust crates
// and npm packages it is built from, and the third-party binaries that no lockfile
// lists. It adds no dependency: the data comes from `cargo metadata`, Cargo.lock
// and `npm sbom`.
//
//   node scripts/desktop-sbom.mjs --out <file> [--commit <sha>] [--webview2 <json>]
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const APP = "lorexis-desktop";
const TARGETS = [
  "x86_64-pc-windows-msvc",
  "x86_64-unknown-linux-gnu",
  "aarch64-apple-darwin",
  "x86_64-apple-darwin",
];
const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";

const options = {};
const args = process.argv.slice(2);
while (args.length > 0) {
  const name = args.shift();
  if (!["--out", "--commit", "--webview2"].includes(name) || args.length === 0) {
    console.error(`error: unknown or incomplete argument '${name}'`);
    process.exit(1);
  }
  options[name.slice(2)] = args.shift();
}
if (!options.out) {
  console.error("error: --out is required");
  process.exit(1);
}

const run = (command, commandArgs, extra = {}) =>
  JSON.parse(
    execFileSync(command, commandArgs, {
      encoding: "utf8",
      maxBuffer: 1 << 28,
      stdio: ["ignore", "pipe", "inherit"],
      ...extra,
    }),
  );

const checksums = new Map();
for (const block of readFileSync(join(root, "Cargo.lock"), "utf8").split(/\r?\n\[\[package\]\]\r?\n/).slice(1)) {
  const field = (name) => new RegExp(`^${name} = "(.+)"`, "m").exec(block)?.[1];
  if (field("checksum")) checksums.set(`${field("name")}@${field("version")}`, field("checksum"));
}

// Build scripts and macros are compiled for the machine that builds.
const host = /^host: (\S+)$/m.exec(execFileSync("rustc", ["-vV"], { encoding: "utf8" }))[1];
const manifest = join(root, "apps/desktop/src-tauri/Cargo.toml");
const features = "--features=custom-protocol";

// `cargo metadata` merges the features of the whole workspace and of build tools, so
// it lists crates that are never compiled into the application. `cargo tree` resolves
// features as the build does and decides which crates belong here.
function treeCrates(target, edges) {
  const output = execFileSync(
    "cargo",
    ["tree", "--locked", `--manifest-path=${manifest}`, features, `--target=${target}`, `--edges=${edges}`, "--prefix=none"],
    { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "inherit"] },
  );
  return new Set(
    output
      .split(/\r?\n/)
      .filter((line) => line !== "")
      .map((line) => {
        const match = /^(\S+) v(\S+)/.exec(line);
        if (!match) throw new Error(`unexpected cargo tree line: ${line}`);
        return `${match[1]}@${match[2]}`;
      }),
  );
}

const crates = new Map(); // package id -> { pkg, runtime, targets, dependsOn }
for (const target of TARGETS) {
  const metadata = run("cargo", [
    "metadata",
    "--locked",
    "--format-version=1",
    ...[...new Set([target, host])].map((platform) => `--filter-platform=${platform}`),
    `--manifest-path=${manifest}`,
    features,
  ]);
  const runtime = treeCrates(target, "normal,no-proc-macro");
  const all = treeCrates(target, "normal,build");
  const ids = new Map();
  for (const pkg of metadata.packages) {
    const key = `${pkg.name}@${pkg.version}`;
    if (!all.has(key)) continue;
    ids.set(pkg.id, key);
    const entry = crates.get(pkg.id) ?? { pkg, runtime: false, targets: new Set(), dependsOn: new Set() };
    entry.runtime ||= runtime.has(key);
    entry.targets.add(target);
    crates.set(pkg.id, entry);
  }
  if (ids.size !== all.size) throw new Error(`cargo tree and cargo metadata disagree for ${target}`);
  for (const node of metadata.resolve.nodes) {
    if (!ids.has(node.id)) continue;
    for (const dep of node.deps) {
      const built = dep.dep_kinds.some((kind) => kind.kind === null || kind.kind === "build");
      if (built && ids.has(dep.pkg)) crates.get(node.id).dependsOn.add(dep.pkg);
    }
  }
}

const reference = (pkg) =>
  pkg.source === CRATES_IO
    ? `pkg:cargo/${pkg.name}@${pkg.version}`
    : `lorexisvault:crate/${pkg.name}@${pkg.version}`;

const property = (name, value) => ({ name: `lorexisvault:${name}`, value });

function crateComponent({ pkg, runtime, targets }) {
  const component = {
    type: "library",
    "bom-ref": reference(pkg),
    name: pkg.name,
    version: pkg.version,
    scope: runtime ? "required" : "excluded",
  };
  const checksum = checksums.get(`${pkg.name}@${pkg.version}`);
  if (pkg.source === CRATES_IO) {
    if (!checksum) throw new Error(`no checksum in Cargo.lock for ${pkg.name} ${pkg.version}`);
    component.hashes = [{ alg: "SHA-256", content: checksum }];
    component.purl = reference(pkg);
  } else if (pkg.source !== null) {
    throw new Error(`${pkg.name} comes from an unexpected source: ${pkg.source}`);
  }
  // Old manifests separate alternatives with a slash.
  if (pkg.license) component.licenses = [{ expression: pkg.license.replace(/\s*\/\s*/g, " OR ") }];
  if (pkg.repository) component.externalReferences = [{ type: "vcs", url: pkg.repository }];
  component.properties = [
    property("ecosystem", "cargo"),
    ...(targets.size === TARGETS.length ? [] : [property("targets", [...targets].join(" "))]),
  ];
  return component;
}

const app = [...crates.values()].find((entry) => entry.pkg.name === APP);
const appRef = `lorexisvault:application@${app.pkg.version}`;
const byName = (a, b) => (a["bom-ref"] < b["bom-ref"] ? -1 : 1);
const cargoEntries = [...crates.values()].filter((entry) => entry !== app);

const npmSbom = (...extraArgs) =>
  run("npm", ["sbom", "--sbom-format=cyclonedx", "--package-lock-only", ...extraArgs], {
    cwd: join(root, "apps/desktop"),
    shell: process.platform === "win32", // npm is a .cmd file there; the arguments are constant
  });
const npm = npmSbom("--omit=dev");
const npmRoot = npm.metadata.component["bom-ref"];
const npmComponents = npm.components.map((component) => ({
  ...component,
  properties: [...(component.properties ?? []), property("ecosystem", "npm")],
}));

// Tailwind is a development package, but its base CSS is part of the interface.
const tailwind = npmSbom().components.find((component) => component.name === "tailwindcss");
if (!tailwind) throw new Error("tailwindcss is not in the npm lockfile");
if (npmComponents.some((component) => component["bom-ref"] === tailwind["bom-ref"])) {
  throw new Error("tailwindcss is now a runtime package; remove the special case");
}
npmComponents.push({
  ...tailwind,
  scope: "required",
  properties: [
    property("ecosystem", "npm"),
    property("use", "Its base CSS and the styles it generates are part of the interface."),
  ],
});

const extra = [];
const extraDependencies = [];
const sqlite = cargoEntries.find((entry) => entry.pkg.name === "libsqlite3-sys");
if (sqlite?.runtime) {
  const header = join(dirname(sqlite.pkg.manifest_path), "sqlite3/sqlite3.h");
  const version = existsSync(header) && /#define SQLITE_VERSION\s+"([^"]+)"/.exec(readFileSync(header, "utf8"))?.[1];
  if (!version) throw new Error("could not read the bundled SQLite version");
  extra.push({
    type: "library",
    "bom-ref": `pkg:generic/sqlite@${version}`,
    name: "sqlite",
    version,
    description: "C source bundled in the libsqlite3-sys crate and compiled into the application",
    licenses: [{ license: { name: "Public Domain" } }],
    purl: `pkg:generic/sqlite@${version}`,
  });
  extraDependencies.push([reference(sqlite.pkg), `pkg:generic/sqlite@${version}`]);
}
if (options.webview2) {
  const webview = JSON.parse(readFileSync(options.webview2, "utf8"));
  if (!/^[0-9a-f]{64}$/.test(webview.sha256) || !/^[\d.]+$/.test(webview.version)) {
    throw new Error("the WebView2 record is malformed");
  }
  extra.push({
    type: "application",
    "bom-ref": `pkg:generic/microsoft-edge-webview2-runtime-installer@${webview.version}`,
    supplier: { name: "Microsoft Corporation" },
    name: webview.name,
    version: webview.version,
    description: "Offline WebView2 runtime installer embedded in the Windows EXE and MSI only. The version is the installer's, not the runtime's.",
    hashes: [{ alg: "SHA-256", content: webview.sha256 }],
    licenses: [{ license: { name: "Microsoft Edge WebView2 Runtime license terms" } }],
    purl: `pkg:generic/microsoft-edge-webview2-runtime-installer@${webview.version}`,
  });
}

const dependencies = cargoEntries.map((entry) => ({
  ref: reference(entry.pkg),
  dependsOn: [...entry.dependsOn].map((id) => reference(crates.get(id).pkg)).sort(),
}));
for (const [from, to] of extraDependencies) {
  dependencies.find((dependency) => dependency.ref === from).dependsOn.push(to);
}
const npmTop = [
  ...(npm.dependencies.find((dependency) => dependency.ref === npmRoot)?.dependsOn ?? []),
  tailwind["bom-ref"],
];
dependencies.push({ ref: tailwind["bom-ref"], dependsOn: [] });
dependencies.push(...npm.dependencies.filter((dependency) => dependency.ref !== npmRoot));
dependencies.push(
  ...extra.filter((c) => !extraDependencies.some(([, to]) => to === c["bom-ref"])).map((c) => ({ ref: c["bom-ref"], dependsOn: [] })),
  ...extraDependencies.map(([, ref]) => ({ ref, dependsOn: [] })),
);
dependencies.sort((a, b) => (a.ref < b.ref ? -1 : 1));
dependencies.unshift({
  ref: appRef,
  dependsOn: [
    ...[...app.dependsOn].map((id) => reference(crates.get(id).pkg)),
    ...npmTop,
    ...extra.filter((c) => !extraDependencies.some(([, to]) => to === c["bom-ref"])).map((c) => c["bom-ref"]),
  ].sort(),
});

const components = [...cargoEntries.map(crateComponent), ...npmComponents, ...extra].sort(byName);
const references = new Set([appRef, ...components.map((component) => component["bom-ref"])]);
if (references.size !== components.length + 1) throw new Error("duplicate component reference");
for (const { ref, dependsOn } of dependencies) {
  for (const id of [ref, ...dependsOn]) {
    if (!references.has(id)) throw new Error(`dependency graph names an unknown component: ${id}`);
  }
}

const document = {
  $schema: "http://cyclonedx.org/schema/bom-1.5.schema.json",
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  serialNumber: `urn:uuid:${randomUUID()}`,
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: { components: [{ type: "application", name: "scripts/desktop-sbom.mjs", version: app.pkg.version }] },
    component: {
      type: "application",
      "bom-ref": appRef,
      name: "LorexisVault",
      version: app.pkg.version,
      licenses: [{ expression: app.pkg.license }],
      externalReferences: [{ type: "vcs", url: app.pkg.repository }],
    },
    properties: [
      ...(options.commit ? [property("commit", options.commit)] : []),
      property("targets", TARGETS.join(" ")),
      property(
        "scope",
        "Components with scope 'excluded' run only while building. npm development packages are not listed, except Tailwind CSS.",
      ),
      property(
        "gap",
        "The AppImage, which is not part of the release, also carries GTK, WebKitGTK and other system libraries copied from the Ubuntu 22.04 build machine. They are not listed.",
      ),
      property(
        "gap",
        "The runtime at the start of the AppImage, and the NSIS stub and plugins and the WiX custom actions in the Windows installers, are not listed. The Tauri CLI downloads them.",
      ),
      property("gap", "The Rust standard library and the Microsoft C runtime linked into the application are not listed."),
    ],
  },
  components,
  dependencies,
};
writeFileSync(options.out, `${JSON.stringify(document, null, 2)}\n`);
const runtime = cargoEntries.filter((entry) => entry.runtime).length;
console.log(
  `Wrote ${options.out}: ${runtime} runtime and ${cargoEntries.length - runtime} build crates, ` +
    `${npmComponents.length} npm packages, ${extra.length} other components`,
);
