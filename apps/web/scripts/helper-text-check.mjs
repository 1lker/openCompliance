// A helper sentence has at most 12 words (DESIGN.md "Words on a screen", product owner 25 Dec 2026). This check reads
// the English text behind the props that hold one (`description`, `labelTooltip`, `hint`, `subtitle`) and fails when a
// new one is longer, or an old one grows. It leaves out what the rule leaves out: notices, failures and confirmations.
// It cannot tell whether a short sentence is needed; a reviewer does. It does not see a text passed through a constant or
// a key put together at run time.
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const MAX_WORDS = 12;
const helperProps = new Set(["description", "labelTooltip", "hint", "subtitle"]);
// These say what failed, what was refused or what an act will do.
const exemptElements = /(Banner|Notice|Failure|Refusal|Error|ConfirmDialog)/;

const src = fileURLToPath(new URL("../src/", import.meta.url));
const baselinePath = fileURLToPath(new URL("./helper-text-baseline.json", import.meta.url));

// The longest English text of every message key, by namespace ("" for the root catalogue). Plural forms count as their base key.
const catalogues = new Map();
function collect(value, path, into) {
  if (typeof value === "string") {
    const words = value.replace(/\{\{[^}]*\}\}/g, "x").replace(/<[^>]*>/g, "").split(/\s+/).filter((word) => /[\p{L}\p{N}]/u.test(word)).length;
    const key = path.join(".").replace(/_(zero|one|two|few|many|other)$/, "");
    into.set(key, Math.max(into.get(key) ?? 0, words));
  } else if (value && typeof value === "object") {
    for (const [name, child] of Object.entries(value)) collect(child, [...path, name], into);
  }
}
function read(namespace, path) {
  const into = new Map();
  collect(JSON.parse(readFileSync(path, "utf8")), [], into);
  catalogues.set(namespace, into);
}
read("", join(src, "i18n/en.json"));
for (const file of readdirSync(join(src, "i18n/en"))) {
  if (file.endsWith(".json")) read(file.slice(0, -".json".length), join(src, "i18n/en", file));
}

// The namespace each `i18n/<file>.ts` reads: `i18n/securityOperations` holds the text of `security-operations`.
const moduleNamespaces = new Map(readdirSync(join(src, "i18n")).filter((file) => /\.tsx?$/.test(file)).flatMap((file) => {
  const namespace = /getFixedT\(null, "([\w-]+)"\)/.exec(readFileSync(join(src, "i18n", file), "utf8"))?.[1];
  return namespace ? [[file.replace(/\.tsx?$/, ""), namespace]] : [];
}));

const found = new Map();
const places = new Map();
function check(path) {
  const text = readFileSync(path, "utf8");
  // The namespaces this file reads from: `useTranslation("people")`, or a `translate` imported from `i18n/people`.
  const namespaces = [
    ...[...text.matchAll(/useTranslation\(\s*\[?([^)\]]*)/g)].flatMap((match) => [...match[1].matchAll(/["'`]([\w-]+)["'`]/g)].map((name) => name[1])),
    ...[...text.matchAll(/from\s+["'][./]*\/i18n\/([\w-]+)["']/g)].flatMap((match) => moduleNamespaces.get(match[1]) ?? []),
    "",
  ];
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const record = (literal) => {
    const [, prefix, key] = /^(?:([\w-]+):)?([\w.]+)$/.exec(literal.text) ?? [];
    if (!key) return;
    const namespace = prefix ?? namespaces.find((name) => catalogues.get(name)?.has(key));
    const words = namespace === undefined ? undefined : catalogues.get(namespace)?.get(key);
    if (words === undefined || words <= MAX_WORDS) return;
    const entry = namespace ? `${namespace}:${key}` : key;
    found.set(entry, words);
    if (!places.has(entry)) places.set(entry, `src/${relative(src, path).split(sep).join("/")}:${source.getLineAndCharacterOfPosition(literal.getStart()).line + 1}`);
  };
  const keysIn = (node) => {
    // An element inside the prop has its own props, which are read on their own.
    if (ts.isJsxAttribute(node)) return;
    if (ts.isCallExpression(node) && node.arguments[0]) keysOf(node.arguments[0]);
    ts.forEachChild(node, keysIn);
  };
  const keysOf = (argument) => {
    if (ts.isStringLiteralLike(argument)) record(argument);
    else if (ts.isConditionalExpression(argument)) { keysOf(argument.whenTrue); keysOf(argument.whenFalse); }
  };
  // `<SettingRow status="error" description={...}>`: the text says what went wrong.
  const saysFailure = (element) => exemptElements.test(element.tagName.getText())
    || element.attributes.properties.some((attribute) => /^(status="(error|warning)"|variant="no-permission")$/.test(attribute.getText()));
  const visit = (node) => {
    if (ts.isJsxAttribute(node) && node.initializer && helperProps.has(node.name.getText()) && !saysFailure(node.parent.parent)) {
      keysIn(node.initializer);
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
}
function walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) { if (entry.name !== "gallery") walk(path); }
    else if (entry.name.endsWith(".tsx")) check(path);
  }
}
walk(src);

if (process.argv.includes("--write-baseline")) {
  writeFileSync(baselinePath, `${JSON.stringify(Object.fromEntries([...found].sort()), null, 2)}\n`);
  process.exit(0);
}
// The words of each longer sentence that predates this check. A sentence that got shorter may stay listed, so pull
// requests that cut texts side by side do not conflict here; nothing may be added and no number may rise.
const baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
const failures = [...found].filter(([entry, words]) => words > (baseline[entry] ?? 0))
  .map(([entry, words]) => `${places.get(entry)}: "${entry}" has ${words} words`);
if (failures.length) {
  console.error(`${failures.length} helper sentence(s) over ${MAX_WORDS} words (DESIGN.md "Words on a screen"). Say it in the name, as a fact, or shorter. A text that says what failed belongs in PageFailure or a Banner, which this check leaves out:\n${failures.join("\n")}`);
  process.exit(1);
}
