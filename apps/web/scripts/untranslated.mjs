import { existsSync, readFileSync, readdirSync } from "node:fs";
import ts from "typescript";

function catalogue(locale) {
  const directory = `src/i18n/${locale}`;
  const read = (path) => JSON.parse(readFileSync(path, "utf8"));
  const entries = messages(read(`${directory}.json`));
  if (existsSync(directory)) {
    for (const file of readdirSync(directory).sort()) {
      if (!file.endsWith(".json")) continue;
      const namespace = file.slice(0, -".json".length);
      entries.push(...messages(read(`${directory}/${file}`), `${namespace}:`));
    }
  }
  return new Map(entries);
}

function messages(tree, prefix = "") {
  const entries = [];
  for (const [key, value] of Object.entries(tree)) {
    const path = prefix + key;
    if (value && typeof value === "object") entries.push(...messages(value, path + "."));
    else entries.push([path, value]);
  }
  return entries;
}

const en = catalogue("en");
const tr = catalogue("tr");
for (const path of new Set([...en.keys(), ...tr.keys()])) {
  for (const [locale, value] of [["en", en.get(path)], ["tr", tr.get(path)]]) {
    if (typeof value !== "string" || !value.trim()) {
      console.error(`Missing ${locale}: ${path}`);
      process.exitCode = 1;
    }
  }
}

// Fail CI only in areas whose JSX migration is complete.
const checking = process.argv.includes("--check");
const translatedAreas = ["controls/", "framework-packs/", "control-reviews/", "starter-controls/"];

// A review list, since names and product terms can intentionally stay in English.
const attributes = new Set(["label", "title", "placeholder", "description", "aria-label", "alt", "emptyText"]);
for (const file of readdirSync("src", { recursive: true }).sort()) {
  if (!file.endsWith(".tsx") || file.startsWith("ui/gallery/")) continue;
  if (checking && !translatedAreas.some((prefix) => file.startsWith(prefix))) continue;
  const source = ts.createSourceFile(file, readFileSync("src/" + file, "utf8"), ts.ScriptTarget.Latest);
  function visit(node) {
    const literal = ts.isJsxText(node) ? node
      : ts.isJsxAttribute(node) && attributes.has(node.name.getText(source)) ? node.initializer
      : ts.isJsxExpression(node) ? node.expression : undefined;
    if (literal && (ts.isJsxText(literal) || ts.isStringLiteralLike(literal)) && /[a-z]{2}/i.test(literal.text)) {
      if (checking) process.exitCode = 1;
      const { line } = source.getLineAndCharacterOfPosition(literal.getStart(source));
      console.log(`src/${file}:${line + 1}  ${literal.text.trim().replace(/\s+/g, " ")}`);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}
