import { existsSync, readFileSync, readdirSync } from "node:fs";
import { sep } from "node:path";
import ts from "typescript";

function catalogue(locale) {
  const directory = `src/i18n/${locale}`;
  const read = (path) => JSON.parse(readFileSync(path, "utf8"));
  const entries = existsSync(`${directory}.json`) ? messages(read(`${directory}.json`)) : [];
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

// Every interface language ships complete: a key that English has and another app language lacks fails, so no
// screen falls back to English. The docs namespace names the documentation site's pages, which only English and
// Turkish publish (website/lib/docs-i18n.mjs).
const appLanguages = Object.keys(JSON.parse(readFileSync("src/languages.json", "utf8")));
const siteLanguages = new Set(["en", "tr"]);
// The server sends these messages in the workspace language, including for
// people who have no account. Require every language and every substitution.
const policyMail = JSON.parse(readFileSync("../api/crates/views/src/notifications/policy-link.json", "utf8"));
for (const locale of appLanguages) {
  for (const [part, keys] of Object.entries({
    subject: ["due", "policy", "workspace"],
    body: ["days", "due", "policy", "revision", "workspace"],
    subjectMany: ["count", "due", "workspace"],
    bodyMany: ["count", "days", "workspace"],
    itemMany: ["due", "policy", "revision"],
  })) {
    const message = policyMail[locale]?.[part];
    const placeholders = typeof message === "string"
      ? [...message.matchAll(/{{(\w+)}}/g)].map((match) => match[1]).sort()
      : [];
    if (placeholders.join() !== keys.join() || /[{}]/.test(message.replace(/{{\w+}}/g, ""))) {
      console.error(`Missing or invalid ${locale}: policy-link.json ${part}`);
      process.exitCode = 1;
    }
  }
}

const en = catalogue("en");
for (const path of en.keys()) {
  if (!hasMessage(en.get(path))) {
    console.error(`Missing en: ${path}`);
    process.exitCode = 1;
  }
}
// A questionnaire file is read by its column headers in every language the app or the public Trust
// Center is shown in, so a new language needs its header words too.
const headerWords = JSON.parse(
  readFileSync("../api/crates/controls/src/security_questionnaires/header-words.json", "utf8"),
);
const shownLanguages = [...appLanguages, ...Object.keys(JSON.parse(readFileSync("src/visitor-languages.json", "utf8")))];
for (const column of ["question", "section", "answer", "comment", "other", "theirs", "ours", "lower", "closed", "prompts"]) {
  for (const locale of shownLanguages) {
    const words = headerWords[column]?.[locale];
    if (!Array.isArray(words) || !words.some(hasMessage)) {
      console.error(`Missing ${locale}: questionnaire ${column} header words in header-words.json`);
      process.exitCode = 1;
    }
  }
}
// Questions are matched by topic in the same languages, and the reader sees the name of each shared topic.
const { topics, asks } = JSON.parse(
  readFileSync("../api/crates/controls/src/security_questionnaires/topics.json", "utf8"),
);
for (const [topic, { terms }] of Object.entries(topics)) {
  for (const locale of shownLanguages) {
    if (!Array.isArray(terms[locale]) || !terms[locale].some(hasMessage)) {
      console.error(`Missing ${locale}: words for the questionnaire topic ${topic} in topics.json`);
      process.exitCode = 1;
    }
  }
  if (![...en.keys()].some((path) => path.endsWith(`questionnaires.topic.${topic}`))) {
    console.error(`Missing en: questionnaires.topic.${topic}, the name of a topic in topics.json`);
    process.exitCode = 1;
  }
}

for (const [ask, { question }] of Object.entries(asks)) {
  for (const locale of shownLanguages) {
    if (!Array.isArray(question[locale]) || !question[locale].some(hasMessage)) {
      console.error(`Missing ${locale}: words that ask for ${ask} in topics.json`);
      process.exitCode = 1;
    }
  }
}

for (const locale of appLanguages.filter((code) => code !== "en")) {
  const translations = catalogue(locale);
  const required = [...en.keys()].filter((path) => siteLanguages.has(locale) || !path.startsWith("docs:"));
  const missing = required.filter((path) => !hasMessage(translations.get(path)));
  const extra = [...translations.keys()].filter((path) => !en.has(path) && !/_(zero|two|few|many)$/.test(path));
  console.log(`Coverage ${locale}: ${required.length - missing.length}/${required.length} keys`);
  for (const path of missing) console.error(`Missing ${locale}: ${path}`);
  for (const path of extra) console.error(`Not in en, remove from ${locale}: ${path}`);
  if (missing.length || extra.length) process.exitCode = 1;
}

// A language still being translated has namespace files but no line in languages.json yet (visitor-only Trust
// Center languages are among them). Its coverage is reported and never fails; `--missing <code>` lists its gaps.
const listFor = process.argv[process.argv.indexOf("--missing") + 1];
const inProgress = readdirSync("src/i18n", { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && !appLanguages.includes(entry.name))
  .map((entry) => entry.name)
  .sort();
for (const locale of inProgress) {
  const translations = catalogue(locale);
  const required = [...en.keys()].filter((path) => !path.startsWith("docs:"));
  const missing = required.filter((path) => !hasMessage(translations.get(path)));
  console.log(`Coverage ${locale} (not an interface language): ${required.length - missing.length}/${required.length} keys`);
  if (locale === listFor) for (const path of missing) console.log(`Missing ${locale}: ${path}`);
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

for (const file of readdirSync("src", { recursive: true }).map((path) => path.split(sep).join("/")).sort()) {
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
