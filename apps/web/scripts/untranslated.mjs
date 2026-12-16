import { readFileSync, readdirSync } from "node:fs";
import ts from "typescript";

function catalogue(locale) {
  return JSON.parse(readFileSync(`src/i18n/${locale}.json`, "utf8"));
}

function missing(en, tr, prefix = "") {
  for (const [key, value] of Object.entries(en)) {
    const path = prefix + key;
    if (typeof value === "object") missing(value, tr?.[key], path + ".");
    else if (!tr?.[key]?.trim()) console.log(`Missing tr: ${path} — ${value}`);
  }
}

missing(catalogue("en"), catalogue("tr"));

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
