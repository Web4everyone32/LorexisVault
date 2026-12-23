#!/usr/bin/env node
// Fails if a PNG of the application window in its dark theme is blank or lacks the
// colors of the interface. For systems whose webview has no test driver.
//
//   node scripts/desktop-check-image.mjs <file.png>
import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";

const bytes = readFileSync(process.argv[2]);
if (bytes.toString("latin1", 1, 4) !== "PNG") throw new Error("not a PNG");
let header;
const data = [];
for (let at = 8; at < bytes.length; ) {
  const length = bytes.readUInt32BE(at);
  const type = bytes.toString("latin1", at + 4, at + 8);
  const body = bytes.subarray(at + 8, at + 8 + length);
  if (type === "IHDR") {
    header = { width: body.readUInt32BE(0), height: body.readUInt32BE(4), depth: body[8], color: body[9], interlace: body[12] };
  } else if (type === "IDAT") data.push(body);
  at += length + 12;
}
const { width, height, depth, color, interlace } = header;
if (![8, 16].includes(depth) || ![2, 6].includes(color) || interlace !== 0) throw new Error("unsupported PNG layout");

const sample = depth / 8;
const step = (color === 6 ? 4 : 3) * sample;
const stride = width * step;
const raw = inflateSync(Buffer.concat(data));
// The application's dark colors, from src/app.css.
const palette = {
  ground: [[0x0c, 0x0f, 0x14], [0x0e, 0x13, 0x1c], [0x11, 0x1a, 0x2b], [0x17, 0x23, 0x3a]],
  teal: [[0x2d, 0xd4, 0xbf]],
  text: [[0xe7, 0xee, 0xf5]],
  // The text of the light theme, which nobody can read here.
  unreadable: [[0x10, 0x20, 0x2e]],
};
const counts = { ground: 0, teal: 0, text: 0, unreadable: 0 };
const near = (row, at, wanted, reach) =>
  wanted.every((value, channel) => Math.abs(row[at + channel * sample] - value) <= reach);
let previous = Buffer.alloc(stride);
for (let y = 0; y < height; y++) {
  const filter = raw[y * (stride + 1)];
  const row = Buffer.from(raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1)));
  for (let x = 0; x < stride; x++) {
    const left = x >= step ? row[x - step] : 0;
    const up = previous[x];
    const corner = x >= step ? previous[x - step] : 0;
    let add = 0;
    if (filter === 1) add = left;
    else if (filter === 2) add = up;
    else if (filter === 3) add = (left + up) >> 1;
    else if (filter === 4) {
      const guess = left + up - corner;
      const [a, b, c] = [Math.abs(guess - left), Math.abs(guess - up), Math.abs(guess - corner)];
      add = a <= b && a <= c ? left : b <= c ? up : corner;
    }
    row[x] = (row[x] + add) & 255;
  }
  for (let at = 0; at < stride; at += step) {
    for (const [name, colors] of Object.entries(palette)) {
      // Its color is close to the ground, so only an exact match counts.
      const reach = name === "unreadable" ? 2 : 14;
      if (colors.some((wanted) => near(row, at, wanted, reach))) counts[name]++;
    }
  }
  previous = row;
}

// The empty window has the ground color alone, so text and teal carry the check.
const minimum = { ground: 0.3, teal: 0.0005, text: 0.0005 };
const share = (name) => counts[name] / (width * height);
const report = Object.keys(counts).map((name) => `${name} ${(share(name) * 100).toFixed(3)}%`).join(", ");
const missing = Object.keys(minimum).filter((name) => share(name) < minimum[name]);
if (missing.length > 0) {
  console.error(`error: the ${width}x${height} image does not show the interface: ${report}; too little ${missing.join(" and ")}`);
  process.exit(1);
}
if (share("unreadable") > 0.0003) {
  console.error(`error: the ${width}x${height} image has text of the light theme on the dark one: ${report}`);
  process.exit(1);
}
console.log(`The ${width}x${height} image shows the interface: ${report}`);
