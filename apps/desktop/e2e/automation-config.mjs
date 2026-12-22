// Prints the configuration change for the Linux test build:
//   npm run tauri -- build --no-bundle --config "$(node e2e/automation-config.mjs)"
// WebKitGTK gives an incognito page its own context, which never allows
// automation. The packaged application therefore cannot be driven, and must
// stay that way, so only this separate build turns incognito off.
import { readFileSync } from "node:fs";

const file = new URL("../src-tauri/tauri.conf.json", import.meta.url);
const { app } = JSON.parse(readFileSync(file, "utf8"));
const windows = app.windows.map((window) => ({ ...window, incognito: false }));
console.log(JSON.stringify({ app: { windows } }));
