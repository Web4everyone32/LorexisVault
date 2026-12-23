import { describe, expect, test } from "vitest";

// jsdom computes no colors, so this checks the token pairs the workspace uses.
// The project has no Node types, and Vitest replaces imported style sheets with nothing.
const { readFileSync } = await import("node:fs" as string);
const css: string = readFileSync("src/app.css", "utf8");

function tokens(selector: string) {
  const start = css.indexOf(`\n${selector} {`);
  const block = css.slice(start, css.indexOf("\n}", start));
  return new Map([...block.matchAll(/--([\w-]+): (#[0-9a-f]{6});/g)].map(([, name, value]) => [name, value]));
}

function luminance(hex: string) {
  const [r = 0, g = 0, b = 0] = [1, 3, 5]
    .map((at) => Number.parseInt(hex.slice(at, at + 2), 16) / 255)
    .map((value) => (value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string) {
  const [dark = 0, light = 0] = [luminance(a), luminance(b)].sort((x, y) => x - y);
  return (light + 0.05) / (dark + 0.05);
}

const text: [string, string[]][] = [
  ["foreground", ["background", "surface", "sidebar", "muted", "popover"]],
  ["muted-foreground", ["background", "surface", "sidebar", "muted", "popover"]],
  ["accent-foreground", ["accent"]],
  ["secondary-foreground", ["secondary"]],
  ["primary-foreground", ["primary"]],
  ["primary", ["surface", "popover"]],
  ["warning", ["surface"]],
  ["destructive", ["surface", "background", "muted"]],
];
// Icons and control outlines need 3:1.
const marks: [string, string[]][] = [
  ["emerald", ["surface", "background", "accent", "popover"]],
  ["warning", ["popover", "muted"]],
  // Every field sits on or is filled with the surface color.
  ["input", ["surface"]],
  ["ring", ["surface", "background", "sidebar"]],
  ["primary", ["sidebar"]],
];

describe.each([
  ["light", ":root"],
  ["dark", ".dark"],
])("%s theme", (_, selector) => {
  const colors = tokens(selector);
  const color = (name: string) => colors.get(name) ?? expect.fail(`no token ${name}`);
  const pairs = (list: [string, string[]][]) =>
    list.flatMap(([front, backs]) => backs.map((back) => [front, back]));
  test.each(pairs(text))("%s text on %s reaches 4.5:1", (front = "", back = "") => {
    expect(contrast(color(front), color(back))).toBeGreaterThanOrEqual(4.5);
  });
  test.each(pairs(marks))("%s mark on %s reaches 3:1", (front = "", back = "") => {
    expect(contrast(color(front), color(back))).toBeGreaterThanOrEqual(3);
  });
});
