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

// Only migrated screens fail CI. Control-owned components belong to the Controls translation pass.
const check = process.argv.includes("--check");
const evidenceConnectors = new Set([
  "EvidenceAccess.tsx", "GitHubConnection.tsx", "GitHubSchedule.tsx", "GitHubWindow.tsx",
  "routes/screens/EvidenceScreen.tsx", "routes/screens/ConnectorsScreen.tsx",
  "routes/screens/ConnectorCoverageScreen.tsx", "ui/status/EvidenceRequestStateText.tsx",
  "collection-coverage/CollectionCoverageText.tsx",
]);
const directories = new Set([
  "evidence", "evidence-documents", "evidence-forms", "evidence-register", "evidence-items",
  "connectors", "connector-coverage", "connector-remediation", "connector-return",
  "github-schedule", "google-cloud", "google-workspace", "email-domains",
]);
function migrated(file) {
  if (["evidence/CheckSourceFacts.tsx", "evidence-items/ControlEvidenceItems.tsx",
    "connector-coverage/RequirementConnectors.tsx"].includes(file)) return false;
  const [area] = file.split("/");
  if (translatedAreas.some((prefix) => file.startsWith(prefix))) return true;
  return evidenceConnectors.has(file) || directories.has(area) || area.endsWith("-connection");
}
const translatedAreas = ["controls/", "framework-packs/", "control-reviews/", "starter-controls/"];

// A review list, since names and product terms can intentionally stay in English.
const attributes = new Set(["label", "title", "placeholder", "description", "aria-label", "alt", "emptyText"]);
for (const file of readdirSync("src", { recursive: true }).sort()) {
  if (!file.endsWith(".tsx") || file.startsWith("ui/gallery/")) continue;
  if (check && !migrated(file)) continue;
  const source = ts.createSourceFile(file, readFileSync("src/" + file, "utf8"), ts.ScriptTarget.Latest);
  function visit(node) {
    const literal = ts.isJsxText(node) ? node
      : ts.isJsxAttribute(node) && attributes.has(node.name.getText(source)) ? node.initializer
      : ts.isJsxExpression(node) ? node.expression : undefined;
    if (literal && (ts.isJsxText(literal) || ts.isStringLiteralLike(literal)) && /[a-z]{2}/i.test(literal.text)) {
      if (check) process.exitCode = 1;
      const { line } = source.getLineAndCharacterOfPosition(literal.getStart(source));
      console.log(`src/${file}:${line + 1}  ${literal.text.trim().replace(/\s+/g, " ")}`);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
}
