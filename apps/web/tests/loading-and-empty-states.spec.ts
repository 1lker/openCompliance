import { expect, test, type Page } from "@playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { askedDescription } from "../src/my-work/askedDescription";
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

function typeMayOmitDescription(type: ts.Type, checker: ts.TypeChecker, seen = new Set<ts.Type>()): boolean {
  if (seen.has(type)) return false;
  seen.add(type);
  if (type.isUnion()) {
    return type.types.some((member) => typeMayOmitDescription(member, checker, seen));
  }
  const flags = type.getFlags();
  if (
    (flags & (
      ts.TypeFlags.Undefined
      | ts.TypeFlags.Null
      | ts.TypeFlags.Void
      | ts.TypeFlags.Boolean
      | ts.TypeFlags.Any
      | ts.TypeFlags.Unknown
    )) !== 0
  ) {
    return true;
  }
  if ((flags & ts.TypeFlags.BooleanLiteral) !== 0 && checker.typeToString(type) === "false") {
    return true;
  }
  if (type.isStringLiteral() && type.value.trim().length === 0) {
    return true;
  }
  if ((flags & (ts.TypeFlags.TypeParameter | ts.TypeFlags.IndexedAccess | ts.TypeFlags.Conditional)) !== 0) {
    const constraint = checker.getBaseConstraintOfType(type);
    return constraint ? typeMayOmitDescription(constraint, checker, seen) : true;
  }
  return false;
}

/**
 * Whether a description can be null, undefined, false or an empty literal. It reads types, not
 * run-time text, so it lets through a `string` that happens to be empty, also on the left of `??`
 * (`maybeImported() ?? "Fallback."`), where only `||` would show the fallback.
 */
function mayOmitDescription(expr: ts.Expression, checker?: ts.TypeChecker): boolean {
  const inner = unwrapExpr(expr);
  if (inner.kind === ts.SyntaxKind.NullKeyword || inner.kind === ts.SyntaxKind.FalseKeyword) {
    return true;
  }
  if (ts.isIdentifier(inner) && inner.text === "undefined") return true;
  if (ts.isStringLiteralLike(inner)) return inner.text.trim().length === 0;
  if (ts.isConditionalExpression(inner)) {
    return mayOmitDescription(inner.whenTrue, checker) || mayOmitDescription(inner.whenFalse, checker);
  }
  if (ts.isBinaryExpression(inner)) {
    const operator = inner.operatorToken.kind;
    if (operator === ts.SyntaxKind.AmpersandAmpersandToken) return true;
    if (operator === ts.SyntaxKind.BarBarToken || operator === ts.SyntaxKind.QuestionQuestionToken) {
      const left = unwrapExpr(inner.left);
      if (operator === ts.SyntaxKind.QuestionQuestionToken && ts.isStringLiteralLike(left) && left.text.trim().length === 0) return true;
      if (mayOmitDescription(inner.right, checker)) return true;
    }
  }
  if (ts.isTemplateExpression(inner)) {
    return inner.head.text === "" && inner.templateSpans.every((span) => span.literal.text === "");
  }
  if (checker) {
    return typeMayOmitDescription(checker.getTypeAtLocation(expr), checker);
  }
  return false;
}

function createSrcProgram(rootDir: string): ts.Program {
  const configPath = ts.findConfigFile(rootDir, ts.sys.fileExists, "tsconfig.json");
  if (!configPath) {
    throw new Error(`Could not find tsconfig.json in ${rootDir}`);
  }
  const configFile = ts.readConfigFile(configPath, ts.sys.readFile);
  if (configFile.error) {
    throw new Error(ts.formatDiagnostic(configFile.error, {
      getCanonicalFileName: (fileName) => fileName,
      getCurrentDirectory: () => rootDir,
      getNewLine: () => "\n",
    }));
  }
  const parsed = ts.parseJsonConfigFileContent(
    configFile.config,
    ts.sys,
    rootDir,
    { noEmit: true },
    configPath,
  );
  return ts.createProgram({
    rootNames: parsed.fileNames.filter((fileName) => {
      const rel = relative(rootDir, fileName).replaceAll("\\", "/");
      return rel.startsWith("src/");
    }),
    options: parsed.options,
  });
}

function createVirtualProgram(files: Record<string, string>): { program: ts.Program; pathFor: (rel: string) => string } {
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    jsx: ts.JsxEmit.ReactJSX,
    strict: true,
    noUncheckedIndexedAccess: true,
    noEmit: true,
    skipLibCheck: true,
    types: [],
  };
  const virtualRoot = join(webRoot, "__virtual__");
  const norm = (filePath: string) => filePath.replaceAll("\\", "/").replace(/\/+$/, "");
  const pathFor = (rel: string) => norm(join(virtualRoot, rel));
  const byPath = new Map<string, string>();
  const virtualDirs = new Set<string>([norm(virtualRoot)]);
  for (const [rel, text] of Object.entries(files)) {
    const full = pathFor(rel);
    byPath.set(full, text);
    let dir = norm(dirname(full));
    while (dir.length >= norm(virtualRoot).length && !virtualDirs.has(dir)) {
      virtualDirs.add(dir);
      const parent = norm(dirname(dir));
      if (parent === dir) break;
      dir = parent;
    }
  }
  const baseHost = ts.createCompilerHost(options);
  const host: ts.CompilerHost = {
    ...baseHost,
    getCurrentDirectory: () => virtualRoot,
    fileExists: (fileName) => byPath.has(norm(fileName)) || baseHost.fileExists(fileName),
    readFile: (fileName) => byPath.get(norm(fileName)) ?? baseHost.readFile(fileName),
    directoryExists: (dirName) => virtualDirs.has(norm(dirName)) || (baseHost.directoryExists?.(dirName) ?? false),
    realpath: (filePath) => (byPath.has(norm(filePath)) || virtualDirs.has(norm(filePath))
      ? filePath
      : (baseHost.realpath?.(filePath) ?? filePath)),
    getDirectories: (dirName) => (virtualDirs.has(norm(dirName))
      ? []
      : (baseHost.getDirectories?.(dirName) ?? [])),
    getSourceFile: (fileName, languageVersion, onError, shouldCreateNewSourceFile) => {
      const content = byPath.get(norm(fileName));
      if (content !== undefined) {
        return ts.createSourceFile(
          fileName,
          content,
          languageVersion,
          true,
          fileName.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
        );
      }
      return baseHost.getSourceFile(fileName, languageVersion, onError, shouldCreateNewSourceFile);
    },
  };
  return {
    program: ts.createProgram({ rootNames: [...byPath.keys()], options, host }),
    pathFor,
  };
}

function emptyStateViolationsInSourceFile(
  rel: string,
  ast: ts.SourceFile,
  checker?: ts.TypeChecker,
): { count: number; violations: string[] } {
  const refs = importedCoreComponent(ast, "EmptyState", "@astryxdesign/core/EmptyState");
  // The shared EmptyState in src/ui/states takes its line as children, not a description.
  for (const local of sharedEmptyStateNames(ast)) refs.names.delete(local);
  const violations: string[] = [];
  let count = 0;
  walk(ast, (node) => {
    if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return;
    if (!matchesComponentTag(node.tagName, "EmptyState", refs)) return;
    count += 1;
    const line = ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1;
    const attr = findJsxAttribute(node, "description");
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
      if (!attr.initializer.expression || mayOmitDescription(attr.initializer.expression, checker)) {
        violations.push(`${rel}:${line}: EmptyState description may evaluate to empty or undefined`);
      }
    }
  });
  return { count, violations };
}

function sharedEmptyStateNames(ast: ts.SourceFile): string[] {
  const names: string[] = [];
  for (const statement of ast.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
    if (!statement.moduleSpecifier.text.startsWith(".")) continue;
    const bindings = statement.importClause?.namedBindings;
    if (!bindings || !ts.isNamedImports(bindings)) continue;
    for (const spec of bindings.elements) {
      if ((spec.propertyName ?? spec.name).text === "EmptyState") names.push(spec.name.text);
    }
  }
  return names;
}

function emptyStateViolations(
  files: Record<string, string>,
  entryRel: string,
): { count: number; violations: string[] } {
  const { program, pathFor } = createVirtualProgram(files);
  const ast = program.getSourceFile(pathFor(entryRel));
  if (!ast) throw new Error(`Virtual source file not found: ${entryRel}`);
  return emptyStateViolationsInSourceFile(entryRel, ast, program.getTypeChecker());
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  ts.forEachChild(node, (child) => walk(child, visit));
}

type GuardException = {
  count: number;
  reason: string;
};

type ComponentRefs = {
  names: Set<string>;
  namespaces: Set<string>;
};

const ALLOWED_ACTION_SPINNERS: Readonly<Record<string, GuardException>> = {
  "src/example-roles/ExampleRoleChooser.tsx": {
    count: 1,
    reason: "Busy-action click indicator inside ListItem endContent (DESIGN.md §4.5), not a page or region load.",
  },
};

// Remaining screen files not yet migrated to PageFailure (tracked under IAN-611).
// All 14 files deferred for #416 have been migrated to PageFailure.
const BUSY_BANNER_ALLOWLIST: Readonly<Record<string, number>> = {};

// Verified non-load error/warning Banners outside src/ui: every file outside PageFailure and BUSY_BANNER_ALLOWLIST
// must be pinned here by exact count with a one-line reason.
const NON_LOAD_BANNER_EXCEPTIONS: Readonly<Record<string, GuardException>> = {
  "src/App.tsx": { count: 1, reason: "Sign-out action failure notice." },
  "src/EvidenceAccess.tsx": { count: 1, reason: "Sign-in form submission error and rate-limit throttle notice." },
  "src/GitHubConnection.tsx": { count: 1, reason: "Single pull request capture action error." },
  "src/GitHubSchedule.tsx": { count: 2, reason: "Connector setup prerequisite and changed-installation warnings." },
  "src/GitHubWindow.tsx": { count: 1, reason: "Manual window collection action error." },
  "src/WorkspaceSignIn.tsx": { count: 1, reason: "Session-ended sign-in notice." },
  "src/access-ended/AccessEndedBanner.tsx": { count: 2, reason: "Audit engagement access-ended notices." },
  "src/activity/ActivityExportDialog.tsx": { count: 1, reason: "Activity export action failure with export retry." },
  "src/api-tokens/ApiTokenValueDialog.tsx": { count: 1, reason: "One-time API token display warning (DESIGN.md pattern 12)." },
  "src/applicability-statements/StatementExportAction.tsx": { count: 1, reason: "Statement export action failure with export retry." },
  "src/audit-engagements/AddEvidenceDrawer.tsx": { count: 1, reason: "Bulk evidence selection refusal summary warning." },
  "src/audit-engagements/CreateEngagementForm.tsx": { count: 1, reason: "Engagement creation evidence refusal summary warning." },
  "src/audit-engagements/CreateEngagementWindow.tsx": { count: 2, reason: "Pinned window date-range and sample validation warnings." },
  "src/audit-engagements/EngagementDetailSheet.tsx": { count: 3, reason: "Engagement revoke and lifecycle command action errors and revoked-status warning." },
  "src/audit-engagements/EngagementEvidencePicker.tsx": { count: 1, reason: "Manual evidence selection validation error." },
  "src/audit-engagements/EngagementGitHubWindow.tsx": { count: 2, reason: "Optimistic-concurrency conflict warning and attach action error." },
  "src/audit-engagements/FollowUpThreadPanel.tsx": { count: 2, reason: "Follow-up reply and resolve mutation errors." },
  "src/audit-engagements/GitHubWindowPicker.tsx": { count: 2, reason: "Window date-range warning and sample validation error." },
  "src/audit-engagements/PinnedEvidencePanel.tsx": { count: 1, reason: "Redacted derivative requirement warning." },
  "src/audit-engagements/PolicyRosterInspectDrawer.tsx": { count: 1, reason: "Policy roster export action error." },
  "src/auditor-review/AuditorReview.tsx": { count: 2, reason: "Review optimistic-concurrency conflict warning and save error." },
  "src/auditor-review/DispositionSection.tsx": { count: 1, reason: "Evidence revision changed since prior disposition warning." },
  "src/aws-connection/AwsConnection.tsx": { count: 4, reason: "Connector disconnected, verify/run failure, missing permission, and unread-region notices." },
  "src/azure-connection/AzureConnection.tsx": { count: 2, reason: "Connector verify failure and disconnected notices." },
  "src/azure-devops-connection/AzureDevOpsSections.tsx": { count: 3, reason: "Connector disconnected, run failure, and undecided-repository notices." },
  "src/bamboohr-connection/BambooHRNotice.tsx": { count: 11, reason: "Date-range validation error and connector health, scope, credential, and roster notices." },
  "src/bitbucket-connection/BitbucketConnection.tsx": { count: 4, reason: "Connector disconnected, run failure, undecided-repository, and public-demo notices." },
  "src/change-records/ChangeApprovalDialogs.tsx": { count: 3, reason: "Change submit action error and self-approval / post-hoc approval policy warnings." },
  "src/change-records/ChangeCsvImportDrawer.tsx": { count: 2, reason: "CSV import row-validation and all-duplicate preview warnings." },
  "src/change-records/ChangeImplementationDrawer.tsx": { count: 1, reason: "Implementing-before-approval workflow warning." },
  "src/check-drafts/FollowUpDraft.tsx": { count: 1, reason: "Draft generation action failure with regenerate retry." },
  "src/check-exceptions/ExceptionGovernance.tsx": { count: 1, reason: "Evidence/proposal optimistic-concurrency conflict warning." },
  "src/cloudflare-connection/CloudflareConnection.tsx": { count: 3, reason: "Connector disconnected, run failure, and missing-permission notices." },
  "src/connector-return/ConnectorRefusedBanner.tsx": { count: 1, reason: "Connector OAuth return role-refusal notice." },
  "src/connectors/CollectionNotice.tsx": { count: 2, reason: "Connector disconnected and unselected-repository collection warnings." },
  "src/connectors/ConnectorInventory.tsx": { count: 1, reason: "Inventory selection save action error." },
  "src/controls/ControlDefinitionForm.tsx": { count: 1, reason: "Control optimistic-concurrency conflict error." },
  "src/controls/ControlEvidence.tsx": { count: 2, reason: "Check-changed and control-revision conflict warnings." },
  "src/controls/ControlEvidenceRequests.tsx": { count: 1, reason: "Control revision conflict warning." },
  "src/controls/ControlEvidenceSubmission.tsx": { count: 1, reason: "Existing-evidence submission validation error." },
  "src/controls/ControlFrameworkReferences.tsx": { count: 1, reason: "Control revision conflict warning." },
  "src/controls/ControlManualEvidence.tsx": { count: 1, reason: "Control revision conflict warning." },
  "src/controls/ControlProwlerEvidence.tsx": { count: 1, reason: "Control revision conflict warning." },
  "src/controls/EvidenceRequestForm.tsx": { count: 1, reason: "Control revision conflict error with reload control." },
  "src/controls/FocusedControl.tsx": { count: 1, reason: "Control revision changed informational warning." },
  "src/controls/RequestSubmissionDrawer.tsx": { count: 1, reason: "Request no longer waiting for submission warning." },
  "src/crowdstrike-falcon-connection/CrowdStrikeFalconNotice.tsx": { count: 11, reason: "Connector disconnected, run failure, scope, credential, roster, and parameter notices." },
  "src/data-subject-requests/DsrActionDialogs.tsx": { count: 2, reason: "Paused clock and open remediation tasks workflow warnings." },
  "src/data-subject-requests/DsrDetailRetentionSection.tsx": { count: 1, reason: "Legal-hold retention basis warning." },
  "src/data-subject-requests/DsrExportDialog.tsx": { count: 1, reason: "DSR export action failure with export retry." },
  "src/datadog-connection/DatadogNotice.tsx": { count: 10, reason: "Connector disconnected, run failure, permission, credential, plan, and parameter notices." },
  "src/deel-connection/DeelNotice.tsx": { count: 11, reason: "Date-range validation error and connector health, scope, credential, and roster notices." },
  "src/digitalocean-connection/DigitalOceanConnection.tsx": { count: 5, reason: "Connector disconnected, account mismatch, verify/run failure, and missing-scope notices." },
  "src/email-domains/EmailDomains.tsx": { count: 1, reason: "Run action error." },
  "src/entra-connection/EntraNotice.tsx": { count: 4, reason: "Connector disconnected, run/scope diagnostics, and admin-roster difference notices." },
  "src/evidence-register/EvidenceRegister.tsx": { count: 1, reason: "Bulk action skipped-items summary warning." },
  "src/example-roles/ExampleRoleNotice.tsx": { count: 1, reason: "Example role switch action error." },
  "src/external-findings/FindingRemediationSection.tsx": { count: 1, reason: "Remediation action mutation error." },
  "src/framework-packs/ImportPackDrawer.tsx": { count: 1, reason: "Framework pack import validation problems error." },
  "src/github-connection/ConnectionVerification.tsx": { count: 1, reason: "Live GitHub connection verify action warning." },
  "src/github-connection/CreateGitHubApp.tsx": { count: 2, reason: "One-time private key warning and GitHub App return action error." },
  "src/github-connection/RecordedGitHubCoverage.tsx": { count: 1, reason: "Home section scope-withdrawal unavailable notice." },
  "src/github-connection/SettingsTests.tsx": { count: 1, reason: "Missing GitHub App permissions notice." },
  "src/gitlab-connection/GitLabConnection.tsx": { count: 6, reason: "Connector disconnected, run failure, token expiry/revocation, undecided projects, and unset labels notices." },
  "src/google-cloud/GoogleCloudConnection.tsx": { count: 3, reason: "Connector credential, missing-permission, and partial-run notices." },
  "src/google-workspace/GoogleDirectoryRunSection.tsx": { count: 1, reason: "Directory run export action error." },
  "src/google-workspace/GoogleWorkspaceConnector.tsx": { count: 2, reason: "Connector revoked access and missing-scope notices." },
  "src/handoff-package/HandoffExportPanel.tsx": { count: 3, reason: "Handoff export action error, maximum export size refusal, and blocking-export redaction warning." },
  "src/heroku-connection/HerokuConnection.tsx": { count: 4, reason: "Connector disconnected, verify/run failure, and partial-read notices." },
  "src/incidents/forms/BreachAssessmentDrawer.tsx": { count: 1, reason: "GDPR 72-hour breach notification deadline warning." },
  "src/incidents/forms/CloseIncidentDrawer.tsx": { count: 1, reason: "Missing breach assessment closure prerequisite warning." },
  "src/incidents/forms/LinkedRecordsField.tsx": { count: 1, reason: "Form field validation error." },
  "src/internal-audits/InternalAuditDrawers.tsx": { count: 1, reason: "Auditor independence conflict acknowledgement warning." },
  "src/internal-audits/InternalAuditRecord.tsx": { count: 1, reason: "Acknowledged auditor independence warning." },
  "src/internal-audits/InternalAuditsSection.tsx": { count: 1, reason: "Acknowledged auditor independence warning in peek." },
  "src/internal-audits/ManagementReviewDrawers.tsx": { count: 2, reason: "Attendee and decision selection limit validation errors." },
  "src/internal-audits/ManagementReviewRecord.tsx": { count: 1, reason: "Mark-complete action validation/mutation error." },
  "src/internal-audits/NonconformityDrawers.tsx": { count: 1, reason: "Independent effectiveness reviewer policy warning." },
  "src/intune-connection/IntuneNotice.tsx": { count: 6, reason: "Connector disconnected, run failure, permission, parameter, policy, and partial-run notices." },
  "src/iso27001-isms/ObjectiveDrawer.tsx": { count: 1, reason: "Objective optimistic-concurrency conflict error." },
  "src/iso27001-isms/RiskMethodDrawer.tsx": { count: 1, reason: "Risk method optimistic-concurrency conflict error." },
  "src/iso27001-isms/RiskSnapshotDrawer.tsx": { count: 1, reason: "Missing snapshot 404 closeable error notice." },
  "src/iso27001-isms/SoaApproveDialog.tsx": { count: 2, reason: "Draft conflict error and missing exclusion justification warning." },
  "src/iso27001-isms/SoaEntryDrawer.tsx": { count: 2, reason: "Draft conflict error and suggested-exclusion confirmation warning." },
  "src/jamf-pro-connection/JamfProNotice.tsx": { count: 5, reason: "Connector disconnected, run failure, privilege, credential, and parameter notices." },
  "src/jira-connection/JiraNotice.tsx": { count: 15, reason: "Connector disconnected, run failure, scope, credential, plan, and test-settings notices." },
  "src/jumpcloud-connection/JumpcloudConnection.tsx": { count: 9, reason: "Connector disconnected, run failure, API key, scope, plan, and parameter notices." },
  "src/kandji-connection/KandjiNotice.tsx": { count: 5, reason: "Connector disconnected, run failure, permission, credential, and parameter notices." },
  "src/knowbe4-connection/KnowBe4Notice.tsx": { count: 15, reason: "Connector disconnected, run failure, scope, credential, plan, roster, and parameter notices." },
  "src/linear-connection/LinearNotice.tsx": { count: 15, reason: "Connector disconnected, run failure, scope, credential, team-access, and workflow-state notices." },
  "src/members/OneTimeCodeDialog.tsx": { count: 1, reason: "One-time sign-in code display warning (DESIGN.md pattern 12)." },
  "src/microsoft-defender-endpoint-connection/MicrosoftDefenderEndpointNotice.tsx": { count: 16, reason: "Connector disconnected, run failure, token, throttling, roster, companion-check, and parameter notices." },
  "src/migrations/MigrationReportView.tsx": { count: 1, reason: "Migration report export action failure with export retry." },
  "src/mongodb-atlas-connection/MongoDbAtlasConnection.tsx": { count: 4, reason: "Connector disconnected, verify/run failure, and partial-scope notices." },
  "src/my-work/MyWork.tsx": { count: 1, reason: "Bulk action skipped-items summary warning." },
  "src/netlify-connection/NetlifyConnection.tsx": { count: 4, reason: "Connector disconnected, run failure, permission, and non-read-only token notices." },
  "src/notifications/NotificationsView.tsx": { count: 1, reason: "Send test notification action failure with send retry." },
  "src/okta-connection/OktaConnection.tsx": { count: 4, reason: "Connector disconnected, run failure, missing-scope, and admin-roster difference notices." },
  "src/onepassword-connection/OnePasswordNotice.tsx": { count: 13, reason: "Connector disconnected, run failure, credential, SCIM, scope, roster, and parameter notices." },
  "src/overdue-evidence/OverdueEvidenceRequests.tsx": { count: 1, reason: "Home section scope-withdrawal unavailable notice." },
  "src/pagerduty-connection/PagerDutyNotice.tsx": { count: 9, reason: "Connector disconnected, run failure, credential, scope, throttling, pagination, and plan notices." },
  "src/policies/PlaceholderRefusal.tsx": { count: 1, reason: "Unfilled policy draft placeholders submission refusal." },
  "src/policies/PolicyControls.tsx": { count: 1, reason: "Policy-control link mutation action error." },
  "src/policies/PolicyRecord.tsx": { count: 1, reason: "Policy action mutation error." },
  "src/policies/PolicyRecordPage.tsx": { count: 1, reason: "Policy revision optimistic-concurrency conflict warning." },
  "src/policies/PolicyHistory.tsx": { count: 1, reason: "History date-range filter validation warning." },
  "src/policy-acknowledgements/AssignedPolicies.tsx": { count: 1, reason: "Policy acknowledgement submit action error." },
  "src/policy-acknowledgements/AudienceDirectoryDrawer.tsx": { count: 1, reason: "Skipped multi-HR sync conflicts summary warning." },
  "src/policy-acknowledgements/PolicyAcknowledgements.tsx": { count: 1, reason: "Periodic acknowledgement renewal-due notice." },
  "src/processing-activities/DpiaRecordDrawer.tsx": { count: 1, reason: "Independent DPIA approver requirement warning." },
  "src/processing-activities/DpiaScreeningDrawer.tsx": { count: 1, reason: "Independent DPIA screening approver warning." },
  "src/processing-activities/ProcessingActivityRecordPage.tsx": { count: 1, reason: "DPIA screening re-evaluation needed warning." },
  "src/program-scope/ControlScopeAssignments.tsx": { count: 1, reason: "Control revision conflict warning." },
  "src/prowler-scans/ProwlerImportDrawer.tsx": { count: 1, reason: "Expected AWS account setting prerequisite warning." },
  "src/prowler-scans/ProwlerSourceRegion.tsx": { count: 1, reason: "Original report download action failure with download retry." },
  "src/recovery/InstallationIdentityNotice.tsx": {
    count: 2,
    reason: "Restored-install collection pause warning banners (unconfirmed confirmation actions and permanent drill notice).",
  },
  "src/remediation/EvidenceRemediationWorkflow.tsx": { count: 2, reason: "Older remediation pages and older scheduled runs scan-incomplete notices." },
  "src/remediation/OverviewAssignPanel.tsx": { count: 1, reason: "Older scheduled runs scan-incomplete notice." },
  "src/remediation/RemediationOwnerPanel.tsx": { count: 1, reason: "Owner assignment dialog mutation error." },
  "src/remediation/RemediationProofPanel.tsx": { count: 1, reason: "Older scheduled runs scan-incomplete notice." },
  "src/render-connection/RenderConnection.tsx": { count: 5, reason: "Connector disconnected, verify/run failure, missing-scope, and key-file notices." },
  "src/rippling-connection/RipplingConnection.tsx": { count: 5, reason: "Connector disconnected, run failure, missing-scope, parameter, and partial-roster notices." },
  "src/risk-register/AcceptanceDecisionForm.tsx": { count: 1, reason: "Risk optimistic-concurrency conflict warning." },
  "src/risk-register/AcceptanceProposalForm.tsx": { count: 1, reason: "Risk optimistic-concurrency conflict warning." },
  "src/risk-register/RiskForm.tsx": { count: 1, reason: "Risk revision optimistic-concurrency conflict warning." },
  "src/risk-register/RiskRegister.tsx": { count: 1, reason: "Saved-revision focus-target receipt banner with heading ref." },
  "src/risk-register/TreatmentControls.tsx": { count: 1, reason: "Risk revision optimistic-concurrency conflict warning." },
  "src/risk-register/TreatmentItemsSection.tsx": { count: 1, reason: "Treatment item optimistic-concurrency conflict warning." },
  "src/scoped-control-evidence/ScopedControlEvidence.tsx": { count: 2, reason: "Home section scope-withdrawal unavailable notices." },
  "src/slack-connection/SlackConnection.tsx": { count: 2, reason: "Enterprise reconnect and missing-scope connector notices." },
  "src/snyk-connection/SnykNotice.tsx": { count: 9, reason: "Connector disconnected, run failure, credential, permission, throttling, pagination, degraded-health, and parameter notices." },
  "src/starter-controls/ControlListImport.tsx": { count: 1, reason: "Starter control list import validation problems error." },
  "src/supabase-connection/SupabaseConnection.tsx": { count: 3, reason: "Connector disconnected, run failure, and missing-permission notices." },
  "src/vercel-connection/VercelConnection.tsx": { count: 4, reason: "Connector disconnected, run failure, revoked token, and missing-permission notices." },
  "src/vulnerabilities/VulnerabilityClosureDrawers.tsx": { count: 3, reason: "Late-closure and dual-control approval policy warnings." },
  "src/vulnerabilities/VulnerabilityImportDrawer.tsx": { count: 1, reason: "Complete-scan auto-closure preview warning." },
  "src/vulnerabilities/VulnerabilityPeek.tsx": { count: 1, reason: "Expired risk acceptance warning." },
  "src/vulnerabilities/VulnerabilityRecordPage.tsx": { count: 1, reason: "Expired risk acceptance warning." },
};

function collectLocalBindings(ast: ts.SourceFile): Map<string, ts.Node[]> {
  const bindings = new Map<string, ts.Node[]>();
  const add = (name: string, target: ts.Node) => {
    const existing = bindings.get(name);
    if (existing) existing.push(target);
    else bindings.set(name, [target]);
  };
  walk(ast, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      add(node.name.text, node.initializer);
    } else if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      add(node.name.text, node.body);
    }
  });
  return bindings;
}

function resolveStaticString(
  expr: ts.Expression,
  bindings: Map<string, ts.Node[]>,
  visited = new Set<string>(),
): string | null {
  const inner = unwrapExpr(expr);
  if (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) return inner.text;
  if (ts.isIdentifier(inner) && !visited.has(inner.text)) {
    const targets = bindings.get(inner.text);
    if (targets && targets.length === 1 && ts.isExpression(targets[0]!)) {
      const nextVisited = new Set(visited);
      nextVisited.add(inner.text);
      return resolveStaticString(targets[0]!, bindings, nextVisited);
    }
  }
  return null;
}

function importedCoreComponent(
  ast: ts.SourceFile,
  exportedName: string,
  subpath: string,
): ComponentRefs {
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
  refs: ComponentRefs,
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

function isStaticInfoBanner(
  node: ts.JsxOpeningElement | ts.JsxSelfClosingElement,
  bindings: Map<string, ts.Node[]>,
): boolean {
  let statusValue: string | null = null;
  for (const prop of node.attributes.properties) {
    if (ts.isJsxSpreadAttribute(prop)) {
      statusValue = null;
      continue;
    }
    if (!ts.isIdentifier(prop.name) || prop.name.text !== "status") continue;
    if (!prop.initializer) {
      statusValue = null;
    } else if (ts.isStringLiteral(prop.initializer)) {
      statusValue = prop.initializer.text;
    } else if (ts.isJsxExpression(prop.initializer) && prop.initializer.expression) {
      statusValue = resolveStaticString(prop.initializer.expression, bindings);
    } else {
      statusValue = null;
    }
  }
  return statusValue === "info";
}

function hasStaticRetryLabel(
  node: ts.JsxOpeningElement | ts.JsxSelfClosingElement,
  bindings: Map<string, ts.Node[]>,
): boolean {
  const labelAttr = findJsxAttribute(node, "label");
  if (labelAttr?.initializer) {
    if (ts.isStringLiteral(labelAttr.initializer)) return /^retry$/i.test(labelAttr.initializer.text.trim());
    if (ts.isJsxExpression(labelAttr.initializer) && labelAttr.initializer.expression) {
      const resolved = resolveStaticString(labelAttr.initializer.expression, bindings);
      if (resolved !== null && /^retry$/i.test(resolved.trim())) return true;
    }
  }
  if (ts.isJsxOpeningElement(node) && ts.isJsxElement(node.parent)) {
    for (const child of node.parent.children) {
      if (ts.isJsxText(child) && /^retry$/i.test(child.text.trim())) return true;
      if (ts.isJsxExpression(child) && child.expression) {
        const resolved = resolveStaticString(child.expression, bindings);
        if (resolved !== null && /^retry$/i.test(resolved.trim())) return true;
      }
    }
  }
  return false;
}

function analyzeEndContent(
  attr: ts.JsxAttribute | undefined,
  bindings: Map<string, ts.Node[]>,
  buttonRefs: ComponentRefs,
): { hasRetry: boolean; hasUnresolvedDynamic: boolean } {
  if (!attr?.initializer) return { hasRetry: false, hasUnresolvedDynamic: false };
  let hasRetry = false;
  let hasUnresolvedDynamic = false;

  const inspectJsxChild = (child: ts.JsxChild, visited: Set<string>): void => {
    if (ts.isJsxElement(child) || ts.isJsxSelfClosingElement(child) || ts.isJsxFragment(child)) {
      inspectExpr(child, visited);
    } else if (ts.isJsxExpression(child) && child.expression) {
      inspectExpr(child.expression, visited);
    }
  };

  const inspectBlock = (body: ts.Block, visited: Set<string>): void => {
    walk(body, (inner) => {
      if (ts.isReturnStatement(inner) && inner.expression) {
        inspectExpr(inner.expression, visited);
      }
    });
  };

  const inspectExpr = (expr: ts.Expression, visited: Set<string>): void => {
    const inner = unwrapExpr(expr);
    if (
      inner.kind === ts.SyntaxKind.NullKeyword
      || inner.kind === ts.SyntaxKind.FalseKeyword
      || inner.kind === ts.SyntaxKind.TrueKeyword
      || ts.isStringLiteralLike(inner)
      || ts.isNumericLiteral(inner)
    ) {
      return;
    }
    if (ts.isJsxSelfClosingElement(inner)) {
      if (matchesComponentTag(inner.tagName, "Button", buttonRefs) && hasStaticRetryLabel(inner, bindings)) {
        hasRetry = true;
      }
      return;
    }
    if (ts.isJsxElement(inner)) {
      if (
        matchesComponentTag(inner.openingElement.tagName, "Button", buttonRefs)
        && hasStaticRetryLabel(inner.openingElement, bindings)
      ) {
        hasRetry = true;
      }
      for (const child of inner.children) inspectJsxChild(child, visited);
      return;
    }
    if (ts.isJsxFragment(inner)) {
      for (const child of inner.children) inspectJsxChild(child, visited);
      return;
    }
    if (ts.isConditionalExpression(inner)) {
      inspectExpr(inner.whenTrue, visited);
      inspectExpr(inner.whenFalse, visited);
      return;
    }
    if (ts.isBinaryExpression(inner)) {
      const op = inner.operatorToken.kind;
      if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
        inspectExpr(inner.right, visited);
        return;
      }
      if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) {
        inspectExpr(inner.left, visited);
        inspectExpr(inner.right, visited);
        return;
      }
    }
    if (ts.isArrayLiteralExpression(inner)) {
      for (const elem of inner.elements) {
        if (ts.isSpreadElement(elem)) inspectExpr(elem.expression, visited);
        else inspectExpr(elem, visited);
      }
      return;
    }
    if (ts.isIdentifier(inner)) {
      if (inner.text === "undefined") return;
      if (visited.has(inner.text)) return;
      const targets = bindings.get(inner.text);
      if (!targets || targets.length === 0) {
        hasUnresolvedDynamic = true;
        return;
      }
      const nextVisited = new Set(visited);
      nextVisited.add(inner.text);
      for (const target of targets) {
        if (ts.isExpression(target)) inspectExpr(target, nextVisited);
        else if (ts.isBlock(target)) inspectBlock(target, nextVisited);
      }
      return;
    }
    if (ts.isCallExpression(inner) && ts.isIdentifier(inner.expression) && !visited.has(inner.expression.text)) {
      const targets = bindings.get(inner.expression.text);
      if (targets && targets.length > 0) {
        const nextVisited = new Set(visited);
        nextVisited.add(inner.expression.text);
        for (const target of targets) {
          if (ts.isBlock(target)) {
            inspectBlock(target, nextVisited);
          } else if (ts.isArrowFunction(target) || ts.isFunctionExpression(target)) {
            if (ts.isBlock(target.body)) inspectBlock(target.body, nextVisited);
            else inspectExpr(target.body, nextVisited);
          } else {
            hasUnresolvedDynamic = true;
          }
        }
        return;
      }
    }
    hasUnresolvedDynamic = true;
  };

  if (ts.isJsxExpression(attr.initializer) && attr.initializer.expression) {
    inspectExpr(attr.initializer.expression, new Set());
  }
  return { hasRetry, hasUnresolvedDynamic };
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
  const bindings = collectLocalBindings(ast);
  const violations: string[] = [];
  walk(ast, (node) => {
    if (!ts.isJsxOpeningElement(node) && !ts.isJsxSelfClosingElement(node)) return;
    if (!matchesComponentTag(node.tagName, "Banner", bannerRefs)) return;
    const line = ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1;
    const staticInfo = isStaticInfoBanner(node, bindings);
    const endContent = analyzeEndContent(findJsxAttribute(node, "endContent"), bindings, buttonRefs);
    if (endContent.hasRetry) {
      violations.push(`${rel}:${line}: Banner with Retry in endContent should use PageFailure`);
      return;
    }
    if (staticInfo && endContent.hasUnresolvedDynamic) {
      violations.push(`${rel}:${line}: info Banner passes an unresolved endContent expression that could hide Retry`);
      return;
    }
    if (!staticInfo) {
      violations.push(`${rel}:${line}: non-info Banner outside src/ui must use PageFailure or be listed in NON_LOAD_BANNER_EXCEPTIONS`);
    }
  });
  return violations;
}

function auditSpinnerFiles(
  entries: ReadonlyArray<{ rel: string; text: string }>,
  allowlist: Readonly<Record<string, GuardException>>,
): { violations: string[]; mismatches: string[] } {
  const violations: string[] = [];
  const mismatches: string[] = [];
  const seenFiles = new Set<string>();
  for (const { rel, text } of entries) {
    if (rel.startsWith("src/ui/")) continue;
    seenFiles.add(rel);
    const found = spinnerViolations(rel, text);
    if (Object.hasOwn(allowlist, rel)) {
      const expected = allowlist[rel]!.count;
      if (found.length !== expected) {
        mismatches.push(`${rel}: expected ${expected} allowed Spinner(s), found ${found.length}`);
      }
      continue;
    }
    violations.push(...found);
  }
  for (const rel of Object.keys(allowlist)) {
    if (!seenFiles.has(rel)) mismatches.push(`${rel} (file missing)`);
  }
  return { violations, mismatches };
}

function auditBannerFiles(
  entries: ReadonlyArray<{ rel: string; text: string }>,
  busyAllowlist: Readonly<Record<string, number>>,
  exceptions: Readonly<Record<string, GuardException>>,
): { violations: string[]; busyMismatches: string[]; exceptionMismatches: string[]; overlap: string[] } {
  const violations: string[] = [];
  const busyMismatches: string[] = [];
  const exceptionMismatches: string[] = [];
  const overlap = Object.keys(busyAllowlist).filter((rel) => Object.hasOwn(exceptions, rel));
  const seenFiles = new Set<string>();

  for (const { rel, text } of entries) {
    if (rel.startsWith("src/ui/")) continue;
    seenFiles.add(rel);
    const found = loadFailureBannerViolations(rel, text);

    if (Object.hasOwn(exceptions, rel)) {
      const entry = exceptions[rel]!;
      if (!entry.reason.trim()) {
        exceptionMismatches.push(`${rel}: exception entry is missing a reason`);
      }
      if (found.length !== entry.count) {
        exceptionMismatches.push(`${rel}: expected ${entry.count}, found ${found.length}`);
      }
      continue;
    }

    if (Object.hasOwn(busyAllowlist, rel)) {
      const maxAllowed = busyAllowlist[rel]!;
      if (found.length > maxAllowed) {
        busyMismatches.push(`${rel}: expected at most ${maxAllowed}, found ${found.length}`);
      }
      continue;
    }

    violations.push(...found);
  }

  for (const rel of Object.keys(busyAllowlist)) {
    if (!seenFiles.has(rel)) busyMismatches.push(`${rel} (file missing)`);
  }
  for (const rel of Object.keys(exceptions)) {
    if (!seenFiles.has(rel)) exceptionMismatches.push(`${rel} (file missing)`);
  }
  return { violations, busyMismatches, exceptionMismatches, overlap };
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

  const program = createSrcProgram(webRoot);
  const checker = program.getTypeChecker();
  const violations: string[] = [];
  let emptyStateCount = 0;

  for (const file of files) {
    const rel = `src/${relative(srcRoot, file).replaceAll("\\", "/")}`;
    const ast = program.getSourceFile(file);
    expect(ast, `TypeScript program should include ${rel}`).toBeDefined();
    const found = emptyStateViolationsInSourceFile(rel, ast!, checker);
    emptyStateCount += found.count;
    violations.push(...found.violations);
  }

  expect(emptyStateCount).toBeGreaterThan(100);
  expect(violations).toEqual([]);
});

test("the EmptyState guard flags an aliased tag and a description that can resolve to nothing", () => {
  const helper = [
    'export function maybeImported(): string | undefined { return undefined; }',
    'export function alwaysImported(): string { return "Imported description."; }',
  ].join("\n");
  const sample = [
    'import { EmptyState as Empty } from "@astryxdesign/core/EmptyState";',
    'import * as Core from "@astryxdesign/core";',
    'import { alwaysImported, maybeImported } from "./helper";',
    'declare const text: string;',
    'declare const maybeText: string | undefined;',
    'declare function maybeLocal(): string | undefined;',
    'const EMPTY = "";',
    'export const aliased = <Empty title="A" />;',
    'export const namespaced = <Core.EmptyState title="B" description={maybeLocal()} />;',
    'export const undefinedFallback = <EmptyState title="C" description={text ?? undefined} />;',
    'export const emptyFallback = <EmptyState title="D" description={text || ""} />;',
    "export const bareTemplate = <EmptyState title=\"E\" description={`${text}`} />;",
    'export const nullableVar = <EmptyState title="F" description={maybeText} />;',
    'export const nullableImportedCall = <EmptyState title="G" description={maybeImported()} />;',
    'export const nullableCoalesce = <EmptyState title="H" description={maybeText ?? maybeLocal()} />;',
    'export const emptyConstFallback = <EmptyState title="I" description={maybeText ?? EMPTY} />;',
    'export const namedFallback = <EmptyState title="J" description={maybeText || "Clear the search."} />;',
    'export const coalescedFallback = <EmptyState title="K" description={maybeImported() ?? "Fallback."} />;',
    'export const strictImportedCall = <EmptyState title="L" description={alwaysImported()} />;',
    'export const emptyLeft = <EmptyState title="M" description={EMPTY ?? "Fallback."} />;',
    'export const blankLeft = <EmptyState title="N" description={"   " || "Fallback."} />;',
    'export const falseLeft = <EmptyState title="O" description={maybeFalse ?? "Fallback."} />;',
    'declare const maybeFalse: false | undefined;',
  ].join("\n");
  const { count, violations } = emptyStateViolations(
    { "src/helper.ts": helper, "src/sample.tsx": sample },
    "src/sample.tsx",
  );
  expect(count).toBe(15);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 21, 22]);
});

test("the EmptyState guard leaves the shared EmptyState alone and still checks the Astryx one", () => {
  const sample = [
    'import { EmptyState } from "../states/EmptyState";',
    'import { EmptyState as CoreEmpty } from "@astryxdesign/core/EmptyState";',
    'export const shared = <EmptyState variant="no-results" />;',
    'export const core = <CoreEmpty title="A" />;',
  ].join("\n");
  const { count, violations } = emptyStateViolations({ "src/sample.tsx": sample }, "src/sample.tsx");
  expect(count).toBe(1);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([4]);
});

test("askedDescription falls back to a non-empty description when no work kinds apply", () => {
  const roles: ReadonlyArray<WorkspaceAccess["role"]> = ["operator", "reviewer", "tester", "participant"];
  for (const role of roles) {
    const fallback = askedDescription([], role);
    expect(typeof fallback).toBe("string");
    expect(fallback.trim().length).toBeGreaterThan(0);
  }
  const fallback = askedDescription([], "operator");
  const specific = askedDescription(["control_review"], "operator");
  expect(specific).not.toBe(fallback);
  expect(specific.trim().length).toBeGreaterThan(0);
});

test("no screen file outside src/ui renders a loading Spinner", () => {
  const entries = collectFiles(srcRoot, /\.tsx$/)
    .sort()
    .map((file) => ({
      rel: `src/${relative(srcRoot, file).replaceAll("\\", "/")}`,
      text: readFileSync(file, "utf8"),
    }));
  const { violations, mismatches } = auditSpinnerFiles(entries, ALLOWED_ACTION_SPINNERS);
  expect(mismatches).toEqual([]);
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

test("every non-info Banner outside src/ui uses PageFailure or is explicitly pinned with a reason", () => {
  const entries = collectFiles(srcRoot, /\.tsx$/)
    .sort()
    .map((file) => ({
      rel: `src/${relative(srcRoot, file).replaceAll("\\", "/")}`,
      text: readFileSync(file, "utf8"),
    }));
  const { violations, busyMismatches, exceptionMismatches, overlap } = auditBannerFiles(
    entries,
    BUSY_BANNER_ALLOWLIST,
    NON_LOAD_BANNER_EXCEPTIONS,
  );
  expect(overlap).toEqual([]);
  expect(exceptionMismatches).toEqual([]);
  expect(busyMismatches).toEqual([]);
  expect(violations).toEqual([]);
});

test("the Banner guard flags local JSX variables and opaque expressions passed to endContent", () => {
  const sample = [
    'import { Banner as B } from "@astryxdesign/core/Banner";',
    'import { Button as Btn } from "@astryxdesign/core/Button";',
    'const retry = <Btn label="Retry" onClick={reload} />;',
    'const conditionalRetry = failed ? retry : undefined;',
    'export const varOnError = <Banner status="error" title={error} endContent={retry} />;',
    'export const varOnInfo = <B status="info" title="Saved" endContent={conditionalRetry} />;',
    'export const opaqueOnInfo = <Banner status="info" title="Saved" endContent={unknownProp} />;',
    'export const safeInfo = <Banner status="info" title="Saved" endContent={<Button label="Cancel upload" onClick={cancel} />} />;',
  ].join("\n");
  const violations = loadFailureBannerViolations("src/sample.tsx", sample);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([5, 6, 7]);
});

test("the Banner guard flags read, refresh, timeout, scope-denied, and dynamic-title error/warning Banners", () => {
  const sample = [
    'export const cannotBeRead = <Banner status="warning" role="status" title="The vendors cannot be read." description="Reload the page." />;',
    'export const couldNotBeRead = <Banner status="error" title="Settings could not be read." />;',
    'export const notRefreshed = <Banner status="warning" title="Scheduled run list not refreshed" />;',
    'export const timedOut = <Banner status="error" title="Lookup timed out" />;',
    'export const notAvailable = <Banner status="warning" role="alert" title="Internal audits are not available in this workspace" />;',
    'export const deniedRecheck = <Banner status="warning" role="alert" title="Activity unavailable" endContent={<Button label="Recheck access" onClick={recheck} />} />;',
    'export const dynamicTitle = <Banner status="error" role="alert" title={policiesError} />;',
    'export const infoOnly = <Banner status="info" title="Revision 2 was saved." />;',
  ].join("\n");
  const violations = loadFailureBannerViolations("src/sample.tsx", sample);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([1, 2, 3, 4, 5, 6, 7]);
});

test("the Banner guard does not let non-load copy in description suppress a load-failure Banner", () => {
  const sample = [
    'export const runDesc = <Banner status="error" title="Could not load controls" description="The check could not run before loading." endContent={<Button label="Retry" onClick={retry} />} />;',
    'export const exportDesc = <Banner status="error" title="Could not load report" description="Could not export or download remaining pages." endContent={<Button label="Retry" onClick={retry} />} />;',
    'export const generateDesc = <Banner status="error" title="Could not load draft" description="Could not generate preview." />;',
  ].join("\n");
  const violations = loadFailureBannerViolations("src/sample.tsx", sample);
  expect(violations.map((violation) => Number(violation.split(":")[1]))).toEqual([1, 2, 3]);
});

test("the Spinner and Banner guards pin exact exception counts and enforce BUSY_BANNER_ALLOWLIST as an upper bound", () => {
  const spinnerAudit = auditSpinnerFiles(
    [
      {
        rel: "src/example-roles/ExampleRoleChooser.tsx",
        text: [
          'export const a = <Spinner label="Switching" />;',
          'export const b = <Spinner label="Loading roles" />;',
        ].join("\n"),
      },
    ],
    { "src/example-roles/ExampleRoleChooser.tsx": { count: 1, reason: "Busy click indicator." } },
  );
  expect(spinnerAudit.mismatches).toHaveLength(1);
  expect(spinnerAudit.mismatches[0]).toContain("expected 1");
  expect(spinnerAudit.mismatches[0]).toContain("found 2");

  const bannerAudit = auditBannerFiles(
    [
      {
        rel: "src/controls/ControlPeek.tsx",
        text: [
          'export const a = <Banner status="error" title="Could not load" />;',
          'export const b = <Banner status="warning" title="Unavailable" />;',
          'export const c = <Banner status="error" title="Added regression" />;',
        ].join("\n"),
      },
      {
        rel: "src/my-work/MyWork.tsx",
        text: 'export const a = <Banner status="error" title="Could not load" />;',
      },
      {
        rel: "src/remediation/OverviewAssignPanel.tsx",
        text: [
          'export const a = <Banner status="warning" title="Scan incomplete" />;',
          'export const b = <Banner status="warning" title="Not refreshed" />;',
        ].join("\n"),
      },
      {
        rel: "src/stale/ExceptionDropped.tsx",
        text: 'export const ok = <PageFailure kind="load" title="Could not load" onRetry={retry} />;',
      },
      {
        rel: "src/stale/MigratedFile.tsx",
        text: 'export const ok = <PageFailure kind="load" title="Could not load" onRetry={retry} />;',
      },
    ],
    {
      "src/controls/ControlPeek.tsx": 2,
      "src/my-work/MyWork.tsx": 2,
      "src/stale/MigratedFile.tsx": 1,
      "src/missing/RemovedFile.tsx": 1,
    },
    {
      "src/remediation/OverviewAssignPanel.tsx": { count: 1, reason: "Scan incomplete." },
      "src/stale/ExceptionDropped.tsx": { count: 1, reason: "Removed non-load notice." },
    },
  );
  expect(bannerAudit.busyMismatches).toEqual([
    "src/controls/ControlPeek.tsx: expected at most 2, found 3",
    "src/missing/RemovedFile.tsx (file missing)",
  ]);
  expect(bannerAudit.exceptionMismatches).toEqual([
    "src/remediation/OverviewAssignPanel.tsx: expected 1, found 2",
    "src/stale/ExceptionDropped.tsx: expected 1, found 0",
  ]);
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
    await expect(page.getByRole("link", { name: samplePack.name, exact: true })).toBeVisible();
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
  await expect(page.getByRole("link", { name: samplePack.name, exact: true })).toBeVisible();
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
  await expect(page.getByRole("link", { name: samplePack.name, exact: true })).toBeVisible();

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

test(
  "Evidence loads as its list beside its reading pane from 1024 px and stacked below it",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockSession(page);
    const release = deferred();
    await page.route("**/api/**", async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/api/session" || path === "/api/authentication") return route.fallback();
      await release.promise;
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });
    await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

    await page.goto("/evidence");
    const main = page.getByRole("main");
    await expect(main.getByRole("status", { name: "Loading evidence" })).toBeAttached();
    const list = main.locator('[aria-busy="true"]').first();
    const pane = main.getByRole("complementary", { name: "Loading evidence" });
    await expect(list).toBeVisible();
    await expect(pane).toBeVisible();
    const listBox = (await list.boundingBox())!;
    const paneBox = (await pane.boundingBox())!;
    if (page.viewportSize()!.width >= 1024) {
      // Side by side, as the loaded split is: the pane starts after the list and both start on the same line.
      expect(paneBox.x).toBeGreaterThanOrEqual(listBox.x + listBox.width - 1);
      expect(Math.abs(paneBox.y - listBox.y)).toBeLessThan(listBox.height);
    } else {
      expect(paneBox.y).toBeGreaterThanOrEqual(listBox.y + listBox.height - 1);
    }
    release.resolve();
  },
);
