// No link is underlined, at rest or on hover (DESIGN.md 4.10). ESLint covers `hasUnderline` and style objects; this
// check covers stylesheets: a `text-decoration` or `text-decoration-line` that sets `underline` fails, unless it sits
// in an `@media (forced-colors: active)` block, where the weight and the hover fill that mark a link are lost.
// CSS written in a template string inside a .ts or .tsx file (the policy editor's) is checked line by line.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../src/", import.meta.url));
const property = /text-decoration(?:-line)?\s*:\s*[^;{}]*\bunderline\b/g;
const failures = [];

function walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) walk(path);
    else if (entry.name.endsWith(".css")) checkStylesheet(path);
    else if (/\.(ts|tsx)$/.test(entry.name) && !/\.test\.|\.spec\./.test(entry.name)) checkScript(path);
  }
}

function lineOf(text, index) {
  return text.slice(0, index).split("\n").length;
}

function checkStylesheet(path) {
  // Blank out comments (keeping offsets), then track the preludes of the blocks around each match.
  const text = readFileSync(path, "utf8").replace(/\/\*[\s\S]*?\*\//g, (comment) => comment.replace(/[^\n]/g, " "));
  const stack = [];
  let preludeStart = 0;
  const forcedAt = new Map();
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (char === "{") {
      stack.push(text.slice(preludeStart, i));
      preludeStart = i + 1;
    } else if (char === "}") {
      stack.pop();
      preludeStart = i + 1;
    } else if (char === ";") {
      preludeStart = i + 1;
    }
    forcedAt.set(i, stack.some((prelude) => /forced-colors\s*:\s*active/.test(prelude)));
  }
  for (const match of text.matchAll(property)) {
    if (!forcedAt.get(match.index)) failures.push(`${relative(process.cwd(), path)}:${lineOf(text, match.index)}: ${match[0].trim()}`);
  }
}

function checkScript(path) {
  const text = readFileSync(path, "utf8");
  for (const match of text.matchAll(property)) {
    const line = text.split("\n")[lineOf(text, match.index) - 1];
    if (!/forced-colors/.test(line)) failures.push(`${relative(process.cwd(), path)}:${lineOf(text, match.index)}: ${match[0].trim()}`);
  }
}

walk(root);
if (failures.length > 0) {
  console.error("No link is underlined, at rest or on hover (DESIGN.md 4.10). Give the link the hover fill instead:");
  for (const failure of failures) console.error(`  ${failure}`);
  process.exit(1);
}
