import { readFileSync, readdirSync } from "node:fs";
import ts from "typescript";

function catalogue(locale) {
  return JSON.parse(readFileSync(`src/i18n/${locale}.json`, "utf8"));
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

const en = new Map(messages(catalogue("en")));
const tr = new Map(messages(catalogue("tr")));
for (const path of new Set([...en.keys(), ...tr.keys()])) {
  for (const [locale, value] of [["en", en.get(path)], ["tr", tr.get(path)]]) {
    if (typeof value !== "string" || !value.trim()) {
      console.error(`Missing ${locale}: ${path}`);
      process.exitCode = 1;
    }
  }
}

// CI checks catalogue parity. Hard-coded text in untranslated screens is still expected.
if (process.argv.includes("--check")) process.exit(process.exitCode ?? 0);

// A review list, since names and product terms can intentionally stay in English.
const attributes = new Set(["label", "title", "placeholder", "description", "aria-label", "alt", "emptyText"]);
for (const file of readdirSync("src", { recursive: true }).sort()) {
  if (!file.endsWith(".tsx") || file.startsWith("ui/gallery/")) continue;
  const source = ts.createSourceFile(file, readFileSync("src/" + file, "utf8"), ts.ScriptTarget.Latest);
  function visit(node) {
    const literal = ts.isJsxText(node) ? node
      : ts.isJsxAttribute(node) && attributes.has(node.name.getText(source)) ? node.initializer
      : ts.isJsxExpression(node) ? node.expression : undefined;
    if (literal && (ts.isJsxText(literal) || ts.isStringLiteralLike(literal)) && /[a-z]{2}/i.test(literal.text)) {
      const { line } = source.getLineAndCharacterOfPosition(literal.getStart(source));
      console.log(`src/${file}:${line + 1}  ${literal.text.trim().replace(/\s+/g, " ")}`);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}
