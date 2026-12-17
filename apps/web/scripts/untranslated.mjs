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
const registerScreens = new Set([
  "activity/ActivityExportDialog.tsx", "activity/ActivityRecordFilter.tsx", "activity/WorkspaceActivity.tsx",
  "applicability-statements/StatementExportAction.tsx", "handoff-package/HandoffExportPanel.tsx",
  "external-findings/FindingDetailSheet.tsx", "external-findings/FindingPeek.tsx",
  "external-findings/FindingsFeedback.tsx", "external-findings/RecordReportDrawer.tsx",
  "internal-audits/NonconformitiesSection.tsx", "internal-audits/NonconformityDrawers.tsx",
  "internal-audits/NonconformityRecord.tsx",
]);
const directories = new Set([
  "people-register", "hr-roster", "people-joins", "program-profile", "comments",
  "my-work", "settings", "members", "responsibilities", "program-scope", "evidence-retention",
  "recovery", "migrations", "ai-assistants", "first-setup", "unsubscribe", "connector-screen",
  "vendors",
  "policies", "policy-acknowledgements", "risk-register", "starter-risks",
  "check-exceptions", "custom-rules", "check-drafts",
  "assets", "incidents", "iso27001-isms",
  "evidence", "evidence-documents", "evidence-forms", "evidence-register", "evidence-items",
  "connectors", "connector-coverage", "connector-remediation", "connector-return",
  "github-schedule", "google-cloud", "google-workspace", "email-domains",
  "vulnerabilities", "prowler-scans", "change-records", "test-catalog", "remediation",
  "scoped-control-evidence", "setup-check",
]);
const shellHome = new Set([
  "App.tsx", "WorkspaceFeedback.tsx", "WorkspaceOverview.tsx", "WorkspaceShell.tsx", "WorkspaceNotFound.tsx",
  "example-roles/ExampleRoleNotice.tsx", "example-roles/ExampleWorkspaceTag.tsx", "program-profile/ProfilePromptRow.tsx",
  "routes/GuardedReloadButton.tsx", "routes/ViewUnavailable.tsx", "routes/WorkspaceRouteOutlet.tsx",
  "server-setup/ServerCapabilityNotSetUp.tsx", "ui/AccountMenu.tsx", "ui/CommandMenu.tsx", "ui/DateText.tsx",
  "ui/NotSetUp.tsx", "ui/layout/AppSidebar.tsx", "ui/layout/ArrivalBackLink.tsx", "ui/layout/HomeCards.tsx",
  "ui/layout/Page.tsx", "ui/layout/WayfindingBreadcrumbs.tsx", "ui/layout/WorkspaceShellFrame.tsx",
  "ui/status/SetupStageText.tsx",
]);
function migrated(file) {
  if (["evidence/CheckSourceFacts.tsx", "evidence-items/ControlEvidenceItems.tsx",
    "connector-coverage/RequirementConnectors.tsx"].includes(file)) return false;
  const [area] = file.split("/");
  if (translatedAreas.some((prefix) => file.startsWith(prefix))) return true;
  return shellHome.has(file) || evidenceConnectors.has(file) || registerScreens.has(file) || directories.has(area) || area.endsWith("-connection");
}
const translatedAreas = [
  "activity/", "api-tokens/", "routes/screens/ActivityScreen.tsx", "routes/screens/ApiTokensScreen.tsx",
  "access-reviews/", "routes/screens/AccessReviewsScreen.tsx",
  "trust-center/", "routes/screens/TrustCenterScreen.tsx", "routes/screens/PublicTrustCenter",
  "auditor-review/", "AuditorReview.tsx", "internal-audits/", "external-findings/", "ExternalFindings.tsx",
  "handoff-package/", "applicability-statements/", "routes/screens/InternalAuditsScreen.tsx",
  "routes/screens/FindingsScreen.tsx", "routes/screens/ApplicabilityStatementsScreen.tsx",
  "audit-engagements/", "audits/", "AuditEngagements.tsx", "routes/screens/EngagementsScreen.tsx", "routes/screens/AuditsIndexScreen.tsx",
  "controls/", "framework-packs/", "control-reviews/", "starter-controls/",
  "ui/MyWorkLayout.tsx",
  "home/", "inbox/", "notifications/", "about/", "ui/states/",
  "processing-activities/", "data-subject-requests/", "gdpr/", "privacy/", "hipaa-risk-assessment/",
  "cookie-banner/", "routes/screens/CookieBannerScreen.tsx", "security-questionnaires/",
];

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
