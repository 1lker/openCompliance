// An empty place says so through the one `EmptyState` (DESIGN.md 4.5, product owner 18 Dec 2026): a dashed frame on
// the page, a quiet line only inside a card or a floating panel. A bare "No ... yet" line in a `Text` drifts from
// that, so this check fails when an English interface string that announces an empty place ("No controls yet",
// "No reports recorded yet.") is used anywhere but inside an `<EmptyState>` or a prop that hands it to one.
// A string that is a value rather than a place (a fact that reads "No owner") does not match the pattern.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const src = fileURLToPath(new URL("../src/", import.meta.url));
const announcesEmpty = /^No\s[^.]{1,80}?\s(yet|recorded yet|have been recorded|has run yet)\b/;
// Props whose value a shared component draws through `EmptyState` (or that never show on their own).
const emptyProps = /\b(emptyState|emptyLabel|emptyText|emptyMessage|emptyTitle|emptyHint|empty|emptyDescription|noResults|hint)\s*=\s*\{?$/;

// Every message key whose English text announces an empty place, by namespace ("" for the root catalogue).
// Plural forms ("_one", "_other") count as their base key.
const keys = new Map();
function collect(value, path, namespace) {
  if (typeof value === "string") {
    if (!announcesEmpty.test(value.trim())) return;
    const key = path.join(".").replace(/_(zero|one|two|few|many|other)$/, "");
    if (!keys.has(key)) keys.set(key, new Set());
    keys.get(key).add(namespace);
    return;
  }
  if (value && typeof value === "object") for (const [k, v] of Object.entries(value)) collect(v, [...path, k], namespace);
}
collect(JSON.parse(readFileSync(join(src, "i18n/en.json"), "utf8")), [], "");
for (const file of readdirSync(join(src, "i18n/en"))) {
  if (file.endsWith(".json")) collect(JSON.parse(readFileSync(join(src, "i18n/en", file), "utf8")), [], file.slice(0, -".json".length));
}

// Lines that predate this check (mostly the bespoke connector pages, which move to the shared connector screen).
// The list may only shrink: a fixed line must be removed from it, and nothing may be added.
const baselinePath = fileURLToPath(new URL("./empty-state-baseline.json", import.meta.url));
const baseline = new Map(Object.entries(JSON.parse(readFileSync(baselinePath, "utf8"))));
const found = new Map();
const failures = [];
function check(path) {
  const text = readFileSync(path, "utf8");
  // The namespaces this file reads from; a file that names none may read any.
  const namespaces = new Set([...text.matchAll(/useTranslation\(\s*\[?([^)\]]*)/g)]
    .flatMap((m) => [...m[1].matchAll(/["'`]([\w-]+)["'`]/g)].map((n) => n[1])));
  // EmptyState under any name this file imports it as (`EmptyState as OcEmptyState`, `EmptyState as EmptyLine`).
  const hosts = ["EmptyState", ...[...text.matchAll(/\bEmptyState\s+as\s+(\w+)/g)].map((m) => m[1])];
  // Any quoted key in a call (`t()`, either side of a ternary inside it) or an `i18nKey="..."`.
  const literal = /["'`](?:([\w-]+):)?([\w.]+)["'`]/g;
  for (const match of text.matchAll(literal)) {
    const owners = keys.get(match[2]);
    if (!owners) continue;
    const namespace = match[1];
    if (namespace !== undefined ? !owners.has(namespace)
      : !owners.has("") && namespaces.size > 0 && ![...namespaces].some((n) => owners.has(n))) continue;
    const before = text.slice(0, match.index);
    if (!/i18nKey=\s*\{?$/.test(before.trimEnd()) && !insideTranslateCall(before)) continue;
    const open = Math.max(...hosts.map((name) => lastTag(before, new RegExp(`<${name}(?=[\\s/>])`, "g"))));
    const close = Math.max(...hosts.map((name) => before.lastIndexOf(`</${name}>`)), selfClosedSince(before, open));
    if (open > close) continue;
    if (insideEmptyProp(before)) continue;
    const file = relative(src, path).split(sep).join("/");
    const key = namespace === undefined ? match[2] : `${namespace}:${match[2]}`;
    const entry = `${file} ${key}`;
    found.set(entry, (found.get(entry) ?? 0) + 1);
    if (found.get(entry) > (baseline.get(entry) ?? 0)) {
      failures.push(`src/${file}:${before.split("\n").length}: "${key}" announces an empty place outside EmptyState`);
    }
  }
}
function lastTag(text, pattern) {
  let last = -1;
  for (const match of text.matchAll(pattern)) last = match.index;
  return last;
}
// The literal is an argument of a call (`t(...)`, `auditT(...)`, `connectorText(...)`), maybe one side of a ternary.
function insideTranslateCall(before) {
  let depth = 0;
  for (let i = before.length - 1; i >= 0 && i > before.length - 300; i -= 1) {
    const ch = before[i];
    if (ch === ")") depth += 1;
    else if (ch === "(") {
      if (depth === 0) {
        const callee = /([\w$.]+)\s*$/.exec(before.slice(Math.max(0, i - 40), i))?.[1];
        return callee !== undefined && !/^(if|for|while|switch|catch|function|return)$/.test(callee);
      }
      depth -= 1;
    }
  }
  return false;
}
// The literal sits in the value of a prop that hands it to EmptyState: walk back to the `{` that opens the current
// expression and read the prop name in front of it (`hint={cond ? t("a") : t("b")}`).
function insideEmptyProp(before) {
  let depth = 0;
  for (let i = before.length - 1; i >= 0 && i > before.length - 600; i -= 1) {
    const ch = before[i];
    if (ch === "}") depth += 1;
    else if (ch === "{") {
      if (depth === 0) return emptyProps.test(before.slice(Math.max(0, i - 40), i + 1).replace(/\s+/g, " "));
      depth -= 1;
    }
  }
  return false;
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
