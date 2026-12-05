import { expect, test } from "@playwright/test";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// The engagement stylesheet styles only what the screens draw. This reads the source, so it needs no browser page.

const SRC = fileURLToPath(new URL("../src/", import.meta.url));
const STYLESHEET = join(SRC, "audit-engagements", "audit-engagements.css");

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /\.tsx?$/.test(path) ? [path] : [];
  });
}

test("every class the engagement stylesheet styles is drawn by a screen", () => {
  const classes = new Set([...readFileSync(STYLESHEET, "utf8").matchAll(/\.(engagements-[a-z0-9-]+)/g)].map((match) => match[1]!));
  const code = sources(SRC).map((file) => readFileSync(file, "utf8")).join("\n");
  const unused = [...classes].filter((name) => !new RegExp(`(?<![\\w-])${name}(?![\\w-])`).test(code));
  expect(unused).toEqual([]);
});
