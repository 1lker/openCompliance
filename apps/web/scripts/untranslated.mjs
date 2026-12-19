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

function hasMessage(value) {
  return typeof value === "string" && value.trim().length > 0;
}

const en = catalogue("en");
const tr = catalogue("tr");
for (const path of new Set([...en.keys(), ...tr.keys()])) {
  for (const [locale, value] of [["en", en.get(path)], ["tr", tr.get(path)]]) {
    if (!hasMessage(value)) {
      console.error(`Missing ${locale}: ${path}`);
      process.exitCode = 1;
    }
  }
}

// Other shipped languages can rely on English while their translations catch up.
for (const file of readdirSync("src/i18n").sort()) {
  if (!file.endsWith(".json") || file === "en.json" || file === "tr.json") continue;
  const locale = file.slice(0, -".json".length);
  const translations = catalogue(locale);
  const missing = [...en.keys()].filter((path) => !hasMessage(translations.get(path)));
  console.log(`Coverage ${locale}: ${en.size - missing.length}/${en.size} keys (${missing.length} missing)`);
  for (const path of missing) console.log(`Missing ${locale}: ${path}`);
}

// Every screen fails CI on interface text written into the code instead of the catalogues. Names that stay the
// same in every language (the product's own name) are the only exception.
const check = process.argv.includes("--check");
const sameInEveryLanguage = new Set(["Open Compliance"]);
const attributes = new Set([
  "label", "title", "placeholder", "description", "aria-label", "alt", "emptyText", "emptyLabel", "hint", "tooltip",
  "labelTooltip", "subtitle", "heading", "announce", "message", "confirmLabel", "submitLabel", "cancelLabel", "backLabel",
  "fullLabel", "resizeLabel", "moreLabel", "detailLabel",
]);
// In the shared components a default or a state's label is written as a property or a helper's argument.
const sharedProperties = new Set(["label", "title", "description", "message", "hint", "placeholder", "tooltip"]);
const stateHelpers = new Set(["on", "plain", "done", "progress", "attention", "failure"]);

function texts(node) {
  if (!node) return [];
  if (ts.isStringLiteralLike(node)) return [node];
  if (ts.isTemplateExpression(node)) return [node];
  if (ts.isParenthesizedExpression(node) || ts.isJsxExpression(node)) return texts(node.expression);
  if (ts.isConditionalExpression(node)) return [...texts(node.whenTrue), ...texts(node.whenFalse)];
  if (ts.isBinaryExpression(node) && [ts.SyntaxKind.BarBarToken, ts.SyntaxKind.QuestionQuestionToken].includes(node.operatorToken.kind)) {
    return [...texts(node.left), ...texts(node.right)];
  }
  return [];
}

function wording(node) {
  const text = ts.isTemplateExpression(node)
    ? node.head.text + node.templateSpans.map((span) => " " + span.literal.text).join("")
    : node.text;
  return text.trim().replace(/\s+/g, " ");
}

for (const file of readdirSync("src", { recursive: true }).sort()) {
  const shared = file.startsWith("ui/") && !file.startsWith("ui/gallery/") && !file.startsWith("ui/marks/");
  if (!(file.endsWith(".tsx") || (shared && file.endsWith(".ts"))) || file.startsWith("ui/gallery/")) continue;
  const source = ts.createSourceFile(file, readFileSync("src/" + file, "utf8"), ts.ScriptTarget.Latest, true,
    file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const report = (node) => {
    const text = wording(node);
    // A catalogue key or an identifier (`shell.keyboardShortcuts`, `dueOn`) is not interface text.
    if (!/[a-z]{2}/i.test(text) || /^[a-z][\w.:-]*$/.test(text) || sameInEveryLanguage.has(text)) return;
    if (check) process.exitCode = 1;
    const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
    console.log(`src/${file}:${line + 1}  ${text}`);
  };
  function visit(node) {
    if (ts.isJsxElement(node) && node.openingElement.tagName.getText(source) === "style") return;
    if (ts.isJsxText(node)) report(node);
    else if (ts.isJsxAttribute(node) && attributes.has(node.name.getText(source))) texts(node.initializer).forEach(report);
    else if (ts.isJsxExpression(node) && !ts.isJsxAttribute(node.parent)) texts(node.expression).forEach(report);
    else if (shared && ts.isPropertyAssignment(node) && sharedProperties.has(node.name.getText(source))) texts(node.initializer).forEach(report);
    else if (shared && ts.isVariableDeclaration(node) && /_(LABEL|TEXT|HEADING)$/.test(node.name.getText(source))) texts(node.initializer).forEach(report);
    else if (shared && ts.isBindingElement(node) && node.initializer && /(^title$|Label$|^label$)/.test(node.name.getText(source))) texts(node.initializer).forEach(report);
    else if (shared && ts.isCallExpression(node) && stateHelpers.has(node.expression.getText(source))) texts(node.arguments[0]).forEach(report);
    ts.forEachChild(node, visit);
  }
  visit(source);
}
