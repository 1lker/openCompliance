import { expect, test, type Page } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { mockReadiness } from "./support/readiness";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const srcRoot = join(webRoot, "src");

const VALID_SPACING_TOKENS = new Set([
  "0",
  "0-5",
  "1",
  "1-5",
  "2",
  "3",
  "4",
  "5",
  "6",
  "7",
  "8",
  "9",
  "10",
  "11",
  "12",
]);

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};
const priya = person("priya-shah", "Priya Shah");

const sampleControl: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Every production deployment receives independent peer approval.",
  scope: "Production repositories",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  reviewDueOn: "2027-02-01",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const samplePolicy: components["schemas"]["PolicySummary"] = {
  id: "49",
  title: "Deployment access policy",
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z",
  createdAt: "2026-11-02T08:31:12Z",
  createdByMemberId: priya.id,
  createdBy: priya,
  ownerMemberId: priya.id,
  owner: priya,
  reviewIntervalMonths: 12,
  inForceRevision: 1,
  effectiveFrom: "2026-11-02",
  nextReviewOn: "2027-11-02",
  reviewDue: false,
  retiredAt: null,
};

const samplePack: components["schemas"]["PackSummary"] = {
  origin: "shipped",
  framework: "iso-iec-27001",
  edition: "2022",
  name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.",
  licenceNote: "Titles are paraphrased.",
  requirementCount: 10,
  mappedRequirementCount: 0,
  active: false,
  activation: null,
  recorded: null,
};

const sampleTestEntry: components["schemas"]["TestCatalogEntry"] = {
  ruleId: "github.change-approval",
  title: "Change approval",
  provider: "github",
  version: "github.change-approval@1",
  permissions: ["pull_requests:read", "metadata:read"],
  resourceScope: "Merged pull requests in the repository the GitHub connection is set up for.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [],
  howToFix: "Require an approving review from someone other than the author before merging.",
  versions: [
    {
      version: "github.change-approval@1",
      checks: "Every merged pull request was approved by someone other than its author.",
      passesWhen: "An independent reviewer approved the final head.",
      failsWhen: "The pull request was merged without independent approval.",
      insufficientWhen: "Reviews could not be read in full.",
    },
  ],
  connectorHealth: "configured",
  state: "run",
  scopes: [],
};

function collectFiles(dir: string, pattern: RegExp, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const rel = relative(srcRoot, full).replaceAll("\\", "/");
    if (entry.isDirectory()) {
      if (rel === "generated" || rel.startsWith("generated/")) continue;
      collectFiles(full, pattern, out);
    } else if (entry.isFile() && pattern.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function unwrapExpr(node: ts.Expression): ts.Expression {
  let current = node;
  while (
    ts.isParenthesizedExpression(current)
    || ts.isAsExpression(current)
    || ts.isTypeAssertionExpression(current)
    || ts.isSatisfiesExpression(current)
    || ts.isNonNullExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

function mayOmitDescription(expr: ts.Expression): boolean {
  const inner = unwrapExpr(expr);
  if (inner.kind === ts.SyntaxKind.NullKeyword || inner.kind === ts.SyntaxKind.FalseKeyword) {
    return true;
  }
  if (ts.isIdentifier(inner) && inner.text === "undefined") return true;
  if (ts.isStringLiteralLike(inner)) return inner.text.trim().length === 0;
  if (ts.isConditionalExpression(inner)) {
    return mayOmitDescription(inner.whenTrue) || mayOmitDescription(inner.whenFalse);
  }
  if (ts.isBinaryExpression(inner)) {
    const operator = inner.operatorToken.kind;
    if (operator === ts.SyntaxKind.AmpersandAmpersandToken) return true;
    if (operator === ts.SyntaxKind.BarBarToken || operator === ts.SyntaxKind.QuestionQuestionToken) {
      return mayOmitDescription(inner.right);
    }
  }
  if (ts.isTemplateExpression(inner)) {
    return inner.head.text === "" && inner.templateSpans.every((span) => span.literal.text === "");
  }
  return false;
}

/** The names a file gives Astryx's `EmptyState`: its own name and any `import { EmptyState as … }` alias. */
function emptyStateNames(ast: ts.SourceFile): Set<string> {
  const names = new Set(["EmptyState"]);
  walk(ast, (node) => {
    if (ts.isImportSpecifier(node) && (node.propertyName ?? node.name).text === "EmptyState") names.add(node.name.text);
  });
  return names;
}

function emptyStateViolations(rel: string, text: string): { count: number; violations: string[] } {
  const ast = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const names = emptyStateNames(ast);
  const violations: string[] = [];
  let count = 0;
  walk(ast, (node) => {
    if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return;
    if (!ts.isIdentifier(node.tagName) || !names.has(node.tagName.text)) return;
    count += 1;
    const line = ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1;
    const attr = node.attributes.properties.find(
      (prop): prop is ts.JsxAttribute =>
        ts.isJsxAttribute(prop) && ts.isIdentifier(prop.name) && prop.name.text === "description",
    );
    if (!attr || !attr.initializer) {
      violations.push(`${rel}:${line}: EmptyState omits description`);
      return;
    }
    if (ts.isStringLiteral(attr.initializer)) {
      if (attr.initializer.text.trim().length === 0) {
        violations.push(`${rel}:${line}: EmptyState has empty description`);
      }
      return;
    }
    if (ts.isJsxExpression(attr.initializer)) {
      if (!attr.initializer.expression || mayOmitDescription(attr.initializer.expression)) {
        violations.push(`${rel}:${line}: EmptyState description may evaluate to empty or undefined`);
      }
    }
  });
  return { count, violations };
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

const ALLOWED_ACTION_SPINNERS: ReadonlySet<string> = new Set([
  // Busy-action click indicator inside ListItem endContent (DESIGN.md §4.5), not a page/region load spinner.
  "src/example-roles/ExampleRoleChooser.tsx",
]);

const LOAD_FAILURE_COPY_RE = /could not (?:be )?(?:load(?:ed)?|refresh(?:ed)?|listed)|failed to load|load failed/i;
const NON_LOAD_COPY_RE = /export failed|could not (?:export|download|generate|run)/i;

// Strictly bounded to files owned by concurrent open PRs / sibling Wave 2 jobs (IAN-611).
// Every entry must still match so the list shrinks automatically as upstream PRs land; never add free files here.
const BUSY_BANNER_ALLOWLIST: ReadonlySet<string> = new Set([
  "src/App.tsx",
  "src/GitHubConnection.tsx",
  "src/applicability-statements/ApplicabilityStatements.tsx",
  "src/applicability-statements/StatementDetail.tsx",
  "src/applicability-statements/StatementPeek.tsx",
  "src/audit-engagements/EngagementDetailSheet.tsx",
  "src/controls/ControlPeek.tsx",
  "src/framework-packs/FrameworkPacks.tsx",
  "src/iso27001-isms/Iso27001IsmsWorkspace.tsx",
  "src/my-work/MyWork.tsx",
  "src/remediation/RemediationTaskDrawer.tsx",
  "src/risk-register/RiskRecordPage.tsx",
  "src/routes/WorkspaceRouteOutlet.tsx",
  "src/controls/ControlEvidencePeriods.tsx",
  "src/vendors/VendorHistory.tsx",
  "src/audit-engagements/EngagementPeek.tsx",
  "src/entra-connection/EntraConnection.tsx",
  "src/entra-connection/EntraNotice.tsx",
  "src/okta-connection/OktaConnection.tsx",
  "src/routes/router.tsx",
  "src/github-connection/SettingsTests.tsx",
  "src/jira-connection/JiraConnection.tsx",
  "src/jira-connection/JiraNotice.tsx",
  "src/linear-connection/LinearConnection.tsx",
  "src/linear-connection/LinearNotice.tsx",
  "src/test-catalog/TestPeek.tsx",
  "src/test-catalog/TestRecord.tsx",
  "src/starter-controls/StarterControlsDrawer.tsx",
  "src/custom-rules/CustomRuleRecord.tsx",
  "src/custom-rules/CustomRules.tsx",
  "src/test-catalog/TestCatalog.tsx",
]);

// Verified non-load action-Retry / focus-receipt Banners whose dynamic title or heading ref cannot match the static regex.
const NON_LOAD_RETRY_BANNER_EXCEPTIONS: Readonly<Record<string, number>> = {
  "src/applicability-statements/StatementExportAction.tsx": 1,
  "src/check-drafts/FollowUpDraft.tsx": 1,
  "src/risk-register/RiskRegister.tsx": 1,
};

function staticStringValue(expr: ts.Expression): string | null {
  const inner = unwrapExpr(expr);
  if (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) return inner.text;
  return null;
}

function importedCoreComponent(
  ast: ts.SourceFile,
  exportedName: string,
  subpath: string,
): { names: Set<string>; namespaces: Set<string> } {
  const names = new Set<string>([exportedName]);
  const namespaces = new Set<string>();
  walk(ast, (node) => {
    if (!ts.isImportDeclaration(node) || !ts.isStringLiteral(node.moduleSpecifier)) return;
    const source = node.moduleSpecifier.text;
    if (source !== "@astryxdesign/core" && source !== subpath) return;
    const clause = node.importClause;
    if (!clause) return;
    if (clause.name && source === subpath) names.add(clause.name.text);
    const bindings = clause.namedBindings;
    if (!bindings) return;
    if (ts.isNamespaceImport(bindings)) {
      namespaces.add(bindings.name.text);
    } else if (ts.isNamedImports(bindings)) {
      for (const spec of bindings.elements) {
        const imported = spec.propertyName
          ? (ts.isIdentifier(spec.propertyName) || ts.isStringLiteral(spec.propertyName) ? spec.propertyName.text : "")
          : spec.name.text;
        if (imported === exportedName) names.add(spec.name.text);
      }
    }
  });
  return { names, namespaces };
}

function matchesComponentTag(
  tagName: ts.JsxTagNameExpression,
  exportedName: string,
  refs: { names: Set<string>; namespaces: Set<string> },
): boolean {
  if (ts.isIdentifier(tagName)) return refs.names.has(tagName.text);
  if (ts.isPropertyAccessExpression(tagName) && ts.isIdentifier(tagName.expression)) {
    return refs.namespaces.has(tagName.expression.text) && tagName.name.text === exportedName;
  }
  return false;
}

function findJsxAttribute(
  node: ts.JsxOpeningElement | ts.JsxSelfClosingElement,
  attrName: string,
): ts.JsxAttribute | undefined {
  return node.attributes.properties.find(
    (prop): prop is ts.JsxAttribute =>
      ts.isJsxAttribute(prop) && ts.isIdentifier(prop.name) && prop.name.text === attrName,
  );
}

function hasStaticRetryLabel(node: ts.JsxOpeningElement | ts.JsxSelfClosingElement): boolean {
  const labelAttr = findJsxAttribute(node, "label");
  if (!labelAttr?.initializer) return false;
  if (ts.isStringLiteral(labelAttr.initializer)) return labelAttr.initializer.text === "Retry";
  if (ts.isJsxExpression(labelAttr.initializer) && labelAttr.initializer.expression) {
    return staticStringValue(labelAttr.initializer.expression) === "Retry";
  }
  return false;
}

function endContentHasRetryButton(
  attr: ts.JsxAttribute | undefined,
  buttonRefs: { names: Set<string>; namespaces: Set<string> },
): boolean {
  if (!attr?.initializer) return false;
  let found = false;
  walk(attr.initializer, (child) => {
    if (found) return;
    if (!ts.isJsxOpeningElement(child) && !ts.isJsxSelfClosingElement(child)) return;
    if (matchesComponentTag(child.tagName, "Button", buttonRefs) && hasStaticRetryLabel(child)) {
      found = true;
    }
  });
  return found;
}

function spinnerViolations(rel: string, text: string): string[] {
  const ast = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const spinnerRefs = importedCoreComponent(ast, "Spinner", "@astryxdesign/core/Spinner");
  const violations: string[] = [];
  walk(ast, (node) => {
    if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return;
    if (!matchesComponentTag(node.tagName, "Spinner", spinnerRefs)) return;
    const line = ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1;
    violations.push(`${rel}:${line}: Spinner should use RegionSkeleton, PeekSkeleton, or PageSkeleton`);
  });
  return violations;
}

function loadFailureBannerViolations(rel: string, text: string): string[] {
  const ast = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const bannerRefs = importedCoreComponent(ast, "Banner", "@astryxdesign/core/Banner");
  const buttonRefs = importedCoreComponent(ast, "Button", "@astryxdesign/core/Button");
  const violations: string[] = [];
  walk(ast, (node) => {
    if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return;
    if (!matchesComponentTag(node.tagName, "Banner", bannerRefs)) return;
    const titleAttr = findJsxAttribute(node, "title");
    const descriptionAttr = findJsxAttribute(node, "description");
    const combinedCopy = `${titleAttr?.getText(ast) ?? ""} ${descriptionAttr?.getText(ast) ?? ""}`;
    const hasRetry = endContentHasRetryButton(findJsxAttribute(node, "endContent"), buttonRefs);
    if (!NON_LOAD_COPY_RE.test(combinedCopy) && (LOAD_FAILURE_COPY_RE.test(combinedCopy) || hasRetry)) {
      const line = ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1;
      violations.push(`${rel}:${line}: load-failure Banner should use PageFailure`);
    }
  });
  return violations;
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

test("every EmptyState in src provides a non-empty description", () => {
  const files = collectFiles(srcRoot, /\.tsx$/).sort();
  expect(files.length).toBeGreaterThan(20);

  const violations: string[] = [];
  let emptyStateCount = 0;

  for (const file of files) {
    const rel = `src/${relative(srcRoot, file).replaceAll("\\", "/")}`;
    const found = emptyStateViolations(rel, readFileSync(file, "utf8"));
    emptyStateCount += found.count;
    violations.push(...found.violations);
  }

  expect(emptyStateCount).toBeGreaterThan(100);
  expect(violations).toEqual([]);
});

test("the EmptyState guard flags an aliased tag and a description that can resolve to nothing", () => {
  const sample = [
    'import { EmptyState as Empty } from "@astryxdesign/core/EmptyState";',
    'export const aliased = <Empty title="A" />;',
    'export const undefinedFallback = <EmptyState title="B" description={text ?? undefined} />;',
    'export const emptyFallback = <EmptyState title="C" description={text || ""} />;',
    "export const bareTemplate = <EmptyState title=\"D\" description={`${text}`} />;",
    'export const namedFallback = <EmptyState title="E" description={text || "Clear the search."} />;',
  ].join("\n");
  const { count, violations } = emptyStateViolations("src/sample.tsx", sample);
  expect(count).toBe(5);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([2, 3, 4, 5]);
});

test("no screen file outside src/ui renders a loading Spinner", () => {
  const files = collectFiles(srcRoot, /\.tsx$/).sort();
  const violations: string[] = [];
  const matchedAllowed = new Set<string>();

  for (const file of files) {
    const rel = `src/${relative(srcRoot, file).replaceAll("\\", "/")}`;
    if (rel.startsWith("src/ui/")) continue;
    const found = spinnerViolations(rel, readFileSync(file, "utf8"));
    if (ALLOWED_ACTION_SPINNERS.has(rel)) {
      if (found.length > 0) matchedAllowed.add(rel);
      continue;
    }
    violations.push(...found);
  }

  expect([...matchedAllowed].sort()).toEqual([...ALLOWED_ACTION_SPINNERS].sort());
  expect(violations).toEqual([]);
});

test("the Spinner guard flags direct, aliased, and namespace Spinner elements", () => {
  const sample = [
    'import { Spinner as BusySpinner } from "@astryxdesign/core/Spinner";',
    'import * as Core from "@astryxdesign/core";',
    'export const direct = <Spinner label="Loading controls" />;',
    'export const aliased = <BusySpinner label="Loading controls" />;',
    'export const namespaced = <Core.Spinner label="Loading controls" />;',
    'export const skeleton = <RegionSkeleton label="Loading controls" rows={2} />;',
  ].join("\n");
  const violations = spinnerViolations("src/sample.tsx", sample);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([3, 4, 5]);
});

test("no non-busy screen file outside src/ui renders a load-failure Banner", () => {
  const files = collectFiles(srcRoot, /\.tsx$/).sort();
  const violations: string[] = [];
  const staleBusyAllowlist: string[] = [];
  const exceptionMismatches: string[] = [];
  const seenFiles = new Set<string>();

  for (const file of files) {
    const rel = `src/${relative(srcRoot, file).replaceAll("\\", "/")}`;
    if (rel.startsWith("src/ui/")) continue;
    seenFiles.add(rel);
    const found = loadFailureBannerViolations(rel, readFileSync(file, "utf8"));

    if (Object.hasOwn(NON_LOAD_RETRY_BANNER_EXCEPTIONS, rel)) {
      const expectedCount = NON_LOAD_RETRY_BANNER_EXCEPTIONS[rel]!;
      if (found.length !== expectedCount) {
        exceptionMismatches.push(`${rel}: expected ${expectedCount}, found ${found.length}`);
      }
      continue;
    }

    if (BUSY_BANNER_ALLOWLIST.has(rel)) {
      if (found.length === 0) staleBusyAllowlist.push(rel);
      continue;
    }

    violations.push(...found);
  }

  for (const rel of BUSY_BANNER_ALLOWLIST) {
    if (!seenFiles.has(rel)) staleBusyAllowlist.push(`${rel} (file missing)`);
  }
  for (const rel of Object.keys(NON_LOAD_RETRY_BANNER_EXCEPTIONS)) {
    if (!seenFiles.has(rel)) exceptionMismatches.push(`${rel} (file missing)`);
  }

  expect(exceptionMismatches).toEqual([]);
  expect(staleBusyAllowlist).toEqual([]);
  expect(violations).toEqual([]);
});

test("the load-failure Banner guard flags direct and aliased load-failure Banners while permitting non-load banners", () => {
  const sample = [
    'import { Banner as B } from "@astryxdesign/core/Banner";',
    'import { Button as Btn } from "@astryxdesign/core/Button";',
    'export const directLoad = <Banner status="error" title="Could not load controls" endContent={<Button label="Retry" onClick={retry} />} />;',
    'export const aliasedRetry = <B status="error" title={error} endContent={<Btn label={"Retry"} onClick={retry} />} />;',
    'export const loadNoRetry = <Banner status="error" title="Earlier revisions could not be loaded." />;',
    'export const exportRetry = <Banner status="error" title="Could not export the migration report." description="Some remaining pages could not be loaded." endContent={<Button label="Retry" onClick={retry} />} />;',
    'export const revisionBanner = <Banner status="warning" title="The risk revision changed." description={error || "Reload the current risk revision."} endContent={<Button label="Reload risk revision" onClick={() => setError("Could not load the current risk revision.")} />} />;',
    'export const formError = <Banner status="error" title="Changes could not be saved." description="Enter a valid name." />;',
    'export const infoBanner = <Banner status="info" title="Revision 2 was saved." />;',
  ].join("\n");
  const violations = loadFailureBannerViolations("src/sample.tsx", sample);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([3, 4, 5]);
});

test("every spacing token in src and PageSkeleton Bar height uses the Astryx scale", () => {
  const files = collectFiles(srcRoot, /\.(ts|tsx|css)$/).sort();
  const invalidTokens: string[] = [];

  for (const file of files) {
    const rel = `src/${relative(srcRoot, file).replaceAll("\\", "/")}`;
    const lines = readFileSync(file, "utf8").split("\n");
    lines.forEach((lineText, index) => {
      for (const match of lineText.matchAll(/--spacing-([a-zA-Z0-9_-]+)/g)) {
        const step = match[1]!;
        if (!VALID_SPACING_TOKENS.has(step)) {
          invalidTokens.push(`${rel}:${index + 1}: --spacing-${step}`);
        }
      }
    });
  }

  const skeletonPath = join(srcRoot, "ui/states/PageSkeleton.tsx");
  const skeletonSource = readFileSync(skeletonPath, "utf8");
  const skeletonAst = ts.createSourceFile("src/ui/states/PageSkeleton.tsx", skeletonSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  walk(skeletonAst, (node) => {
    if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return;
    if (!ts.isIdentifier(node.tagName) || node.tagName.text !== "Bar") return;
    const heightAttr = node.attributes.properties.find(
      (prop): prop is ts.JsxAttribute =>
        ts.isJsxAttribute(prop) && ts.isIdentifier(prop.name) && prop.name.text === "height",
    );
    if (!heightAttr?.initializer || !ts.isJsxExpression(heightAttr.initializer) || !heightAttr.initializer.expression) {
      return;
    }
    const expr = unwrapExpr(heightAttr.initializer.expression);
    if (ts.isNumericLiteral(expr) && !VALID_SPACING_TOKENS.has(expr.text)) {
      const line = skeletonAst.getLineAndCharacterOfPosition(node.getStart(skeletonAst)).line + 1;
      invalidTokens.push(`src/ui/states/PageSkeleton.tsx:${line}: Bar height={${expr.text}}`);
    }
  });

  expect(invalidTokens).toEqual([]);
});

test(
  "Controls loads with a filter-row placeholder and table rows, and keeps the table while filtering",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockSession(page);
    const firstRequested = deferred();
    const firstRelease = deferred();
    const filteredRequested = deferred();
    const filteredRelease = deferred();
    let requestCount = 0;

    await page.route(/\/api\/controls(?:\?|$)/, async (route) => {
      if (route.request().method() !== "GET") return route.fallback();
      requestCount += 1;
      const q = new URL(route.request().url()).searchParams.get("q");
      if (requestCount === 1) {
        firstRequested.resolve();
        await firstRelease.promise;
        return route.fulfill({
          json: {
            access: operator,
            controls: [sampleControl],
            nextBefore: null,
            hasMore: false,
            owners: [priya],
          },
        });
      }
      if (q) {
        filteredRequested.resolve();
        await filteredRelease.promise;
      }
      return route.fulfill({
        json: {
          access: operator,
          controls: [sampleControl],
          nextBefore: null,
          hasMore: false,
          owners: [priya],
        },
      });
    });

    await page.goto("/controls");
    await firstRequested.promise;

    const main = page.getByRole("main");
    await expect(main.getByRole("heading", { name: "Controls", level: 1 })).toBeVisible();
    await expect(main.getByRole("status", { name: "Loading controls" })).toBeAttached();
    await expect(main.getByRole("progressbar")).toHaveCount(0);

    // Filter-row placeholder sits in the header outside the busy rows region, followed by visible skeleton rows.
    const filterPlaceholder = main.locator(
      'xpath=.//div[@aria-hidden="true" and not(ancestor-or-self::*[@aria-busy="true"])]',
    );
    await expect(filterPlaceholder.first()).toBeVisible();
    const busyRegion = main.locator('[aria-busy="true"]').first();
    await expect(busyRegion).toBeVisible();

    const placeholderPrecedesRows = await main.evaluate((root) => {
      const rows = root.querySelector('[aria-busy="true"]');
      if (!rows) return false;
      const filter = Array.from(root.querySelectorAll('div[aria-hidden="true"]'))
        .find((el) => !el.closest('[aria-busy="true"]'));
      return Boolean(filter && (filter.compareDocumentPosition(rows) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0);
    });
    expect(placeholderPrecedesRows).toBe(true);

    firstRelease.resolve();

    const table = main.getByRole("table", { name: "Control definitions" });
    await expect(table).toBeVisible();
    await expect(table.getByRole("link", { name: sampleControl.title })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);

    // Changing a filter keeps the table visible with aria-busy and zero spinner.
    await main.getByRole("searchbox", { name: "Search controls" }).fill("Approve");
    await filteredRequested.promise;
    await expect(table).toBeVisible();
    await expect(table).toHaveAttribute("aria-busy", "true");
    await expect(main.getByRole("progressbar")).toHaveCount(0);

    filteredRelease.resolve();
    await expect(table).not.toHaveAttribute("aria-busy", "true");
  },
);

test(
  "Policies and Frameworks load without a filter-row placeholder in the header, as they settle without one",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockSession(page);
    await mockReadiness(page, operator);
    const policiesRequested = deferred();
    const policiesRelease = deferred();
    const packsRequested = deferred();
    const packsRelease = deferred();
    await page.route(/\/api\/program\/policies(?:\?|$)/, async (route) => {
      policiesRequested.resolve();
      await policiesRelease.promise;
      return route.fulfill({ json: { access: operator, policies: [samplePolicy], nextBefore: null } });
    });
    await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, required: [], nextAfter: null } }));
    await page.route(/\/api\/framework-packs(?:\?|$)/, async (route) => {
      packsRequested.resolve();
      await packsRelease.promise;
      return route.fulfill({ json: { access: operator, packs: [samplePack], nextBefore: null } });
    });

    const main = page.getByRole("main");
    const headerPlaceholder = main.locator(
      'xpath=.//div[@aria-hidden="true" and not(ancestor-or-self::*[@aria-busy="true"])]',
    );

    await page.goto("/policies");
    await policiesRequested.promise;
    await expect(main.getByRole("status", { name: "Loading policies" })).toBeAttached();
    await expect(main.locator('[aria-busy="true"]').first()).toBeVisible();
    await expect(headerPlaceholder).toHaveCount(0);
    policiesRelease.resolve();
    await expect(main.getByRole("table", { name: "Policies" })).toBeVisible();

    await page.goto("/frameworks");
    await packsRequested.promise;
    await expect(main.getByRole("status", { name: "Loading frameworks" })).toBeAttached();
    await expect(main.locator('[aria-busy="true"]').first()).toBeVisible();
    await expect(headerPlaceholder).toHaveCount(0);
    packsRelease.resolve();
    await expect(page.getByText(samplePack.name)).toBeVisible();
  },
);

test("Policies loading blocks render visibly before settling", async ({ page }) => {
  await mockSession(page);
  const policiesRequested = deferred();
  const policiesRelease = deferred();
  const requiredRequested = deferred();
  const requiredRelease = deferred();

  await page.route(/\/api\/program\/policies(?:\?|$)/, async (route) => {
    policiesRequested.resolve();
    await policiesRelease.promise;
    return route.fulfill({ json: { access: operator, policies: [samplePolicy], nextBefore: null } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, async (route) => {
    requiredRequested.resolve();
    await requiredRelease.promise;
    return route.fulfill({ json: { access: operator, required: [], nextAfter: null } });
  });

  await page.goto("/policies");
  await policiesRequested.promise;
  await expect(page.getByRole("status", { name: "Loading policies" })).toBeAttached();
  const listBusy = page.locator('[aria-busy="true"]').first();
  await expect(listBusy).toBeVisible();
  const listRows = listBusy.locator(".oc-skeleton-row");
  expect(await listRows.count()).toBeGreaterThanOrEqual(5);
  await expect(listRows.first()).toBeVisible();

  policiesRelease.resolve();
  await requiredRequested.promise;
  await expect(page.getByRole("status", { name: "Loading required policies" })).toBeAttached();
  const requiredBusy = page.locator('[aria-busy="true"][aria-label="Loading required policies"]');
  await expect(requiredBusy).toBeVisible();
  const requiredBars = requiredBusy.locator(':scope > :not([role="status"])');
  expect(await requiredBars.count()).toBeGreaterThanOrEqual(2);
  for (let index = 0; index < await requiredBars.count(); index += 1) {
    await expect(requiredBars.nth(index)).toBeVisible();
  }

  requiredRelease.resolve();
  await expect(page.getByRole("table", { name: "Policies" })).toBeVisible();
});

test("filtered empty states on Frameworks and Tests describe the next step and recover", async ({ page }) => {
  await mockSession(page);
  await mockReadiness(page, operator);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [samplePack], nextBefore: null } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [sampleTestEntry], unknown: [] } }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, rules: [], nextAfter: null, total: 0 } }));

  await page.goto("/frameworks");
  await expect(page.getByText(samplePack.name)).toBeVisible();
  await page.getByLabel("Search frameworks").fill("no-matching-framework");
  const frameworksEmptyHeading = page.getByRole("heading", { name: "No frameworks match" });
  await expect(frameworksEmptyHeading).toBeVisible();
  const frameworksEmptyContainer = frameworksEmptyHeading.locator(
    "xpath=ancestor::*[.//button[normalize-space()='Clear filters']][1]",
  );
  const frameworksDescription = (await frameworksEmptyContainer.innerText())
    .replace("No frameworks match", "")
    .replace("Clear filters", "")
    .trim();
  expect(frameworksDescription.length).toBeGreaterThan(10);
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByText(samplePack.name)).toBeVisible();

  await page.goto("/tests");
  await expect(page.getByRole("link", { name: sampleTestEntry.title })).toBeVisible();
  await page.getByLabel("Search tests").fill("no-matching-test");
  const testsEmptyHeading = page.getByRole("heading", { name: "No tests match" });
  await expect(testsEmptyHeading).toBeVisible();
  const testsEmptyContainer = testsEmptyHeading.locator(
    "xpath=ancestor::*[.//button[normalize-space()='Clear filters']][1]",
  );
  const testsDescription = (await testsEmptyContainer.innerText())
    .replace("No tests match", "")
    .replace("Clear filters", "")
    .trim();
  expect(testsDescription.length).toBeGreaterThan(10);
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByRole("link", { name: sampleTestEntry.title })).toBeVisible();

  await page.goto("/tests?page=9");
  const pageEmptyHeading = page.getByRole("heading", { name: "No tests on this page" });
  await expect(pageEmptyHeading).toBeVisible();
  const pageEmptyContainer = pageEmptyHeading.locator(
    "xpath=ancestor::*[.//a[normalize-space()='Go to the first page']][1]",
  );
  const pageDescription = (await pageEmptyContainer.innerText())
    .replace("No tests on this page", "")
    .replace("Go to the first page", "")
    .trim();
  expect(pageDescription.length).toBeGreaterThan(10);
  await page.getByRole("link", { name: "Go to the first page" }).click();
  await expect(page.getByRole("link", { name: sampleTestEntry.title })).toBeVisible();
});
