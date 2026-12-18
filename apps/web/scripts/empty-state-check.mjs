// An empty place says so through the one `EmptyState` (DESIGN.md 4.5, product owner 18 Dec 2026): a dashed frame on
// the page, a quiet line only inside a card or a floating panel. A bare "No ... yet" line in a `Text` drifts from
// that, so this check fails when an English interface string that announces an empty place ("No controls yet",
// "No reports recorded yet.") is used anywhere but inside an `<EmptyState>` or a prop that hands it to one.
// A string that is a value rather than a place (a fact that reads "No owner") does not match the pattern.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";

const src = new URL("../src/", import.meta.url).pathname;
const announcesEmpty = /^No\s[^.]{1,80}?\s(yet|recorded yet|have been recorded|has run yet)\b/;
// Props whose value a shared component draws through `EmptyState` (or that never show on their own).
const emptyProps = /\b(emptyState|emptyLabel|emptyText|emptyMessage|emptyTitle|emptyHint|empty|emptyDescription|noResults|hint)\s*=\s*\{?$/;

const keys = new Set();
function collect(value, path) {
  if (typeof value === "string") { if (announcesEmpty.test(value.trim())) keys.add(path.join(".")); return; }
  if (value && typeof value === "object") for (const [k, v] of Object.entries(value)) collect(v, [...path, k]);
}
collect(JSON.parse(readFileSync(join(src, "i18n/en.json"), "utf8")), []);
for (const file of readdirSync(join(src, "i18n/en"))) {
  if (file.endsWith(".json")) collect(JSON.parse(readFileSync(join(src, "i18n/en", file), "utf8")), []);
}

// Lines that predate this check (mostly the bespoke connector pages, which move to the shared connector screen).
// The list may only shrink: a fixed line must be removed from it, and nothing may be added.
const baselinePath = new URL("./empty-state-baseline.json", import.meta.url).pathname;
const baseline = new Map(Object.entries(JSON.parse(readFileSync(baselinePath, "utf8"))));
const found = new Map();
const failures = [];
function check(path) {
  const text = readFileSync(path, "utf8");
  const call = /\b[\w.]*\(\s*["'`]([\w.]+)["'`]/g;
  for (const match of text.matchAll(call)) {
    if (!keys.has(match[1])) continue;
    const before = text.slice(0, match.index);
    const open = Math.max(before.lastIndexOf("<EmptyState"), before.lastIndexOf("<OcEmptyState"));
    const close = Math.max(before.lastIndexOf("</EmptyState>"), before.lastIndexOf("</OcEmptyState>"), selfClosedSince(before, open));
    if (open > close) continue;
    if (emptyProps.test(before.slice(-80).trimEnd().replace(/\s+/g, " "))) continue;
    const file = relative(src, path);
    const entry = `${file} ${match[1]}`;
    found.set(entry, (found.get(entry) ?? 0) + 1);
    if (found.get(entry) > (baseline.get(entry) ?? 0)) {
      failures.push(`src/${file}:${before.split("\n").length}: "${match[1]}" announces an empty place outside EmptyState`);
    }
  }
}
// `<EmptyState ... />` closed before the match: the first "/>" after the opening tag that ends the element.
function selfClosedSince(before, open) {
  if (open < 0) return -1;
  let depth = 0;
  for (let i = open + 1; i < before.length; i += 1) {
    const ch = before[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") depth -= 1;
    else if (depth === 0 && ch === ">") return before[i - 1] === "/" ? i : -1;
  }
  return -1;
}
function walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) { if (entry.name !== "gallery") walk(path); }
    else if (entry.name.endsWith(".tsx") && !/\.(test|spec)\./.test(entry.name)) check(path);
  }
}
walk(src);
if (process.argv.includes("--write-baseline")) {
  writeFileSync(baselinePath, `${JSON.stringify(Object.fromEntries([...found].sort()), null, 2)}\n`);
  process.exit(0);
}
for (const [entry, count] of baseline) {
  if ((found.get(entry) ?? 0) < count) failures.push(`${entry}: fixed, so lower or remove its count in scripts/empty-state-baseline.json`);
}
if (failures.length) {
  console.error(`${failures.length} empty-place line(s) outside EmptyState (DESIGN.md 4.5):\n${failures.join("\n")}`);
  process.exit(1);
}
