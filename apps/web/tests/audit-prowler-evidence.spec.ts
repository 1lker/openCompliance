import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { mockPeriodPreview } from "./periodPreviewMock";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { chooseAuditType } from "./support/engagementAssurance";
import { truncateMiddle } from "../src/ui/truncate";
import { chooseEvidenceSource, showTrayItems, trayCount } from "./support/engagementPicker";

type AuditEngagement = components["schemas"]["AuditEngagement"];
type CreateAuditEngagement = components["schemas"]["CreateAuditEngagement"];
type ProwlerEvidence = components["schemas"]["ProwlerEvidence"];
type ProwlerFindingView = components["schemas"]["ProwlerFindingView"];
type ProwlerScanImportSummary = components["schemas"]["ProwlerScanImportSummary"];
type FindingVerificationReceipt = components["schemas"]["FindingVerificationReceipt"];

const prowlerCheckId1 = `prowler-${"1".repeat(64)}`;
const prowlerCheckId2 = `prowler-${"2".repeat(64)}`;
const prowlerCheckIdOutOfPeriod = `prowler-${"3".repeat(64)}`;
const scanSourceDigest71 = `sha256:${"7".repeat(64)}`;
const scanSourceDigest72 = `sha256:${"8".repeat(64)}`;

const fullScanSummary71: ProwlerScanImportSummary = {
  id: "71",
  sourceDigest: scanSourceDigest71,
  sourceSizeBytes: 12288,
  fileName: "prowler-q1-us.ocsf.json",
  scannerVersion: "5.53.0",
  ocsfSchemaVersion: "1.5.0",
  accountId: "111122223333",
  accountSource: "aws_connector",
  observedFrom: "2026-01-14T08:00:00Z",
  observedAt: "2026-01-14T08:15:00Z",
  findingCount: 2,
  passedCount: 1,
  failedCount: 1,
  mutedCount: 1,
  insufficientEvidenceCount: 0,
  expectedChecks: ["s3_account_level_public_access_blocks"],
  expectedRegions: ["us-east-1"],
  expectedServices: ["s3"],
  importedByMemberId: "operator",
  importedAt: "2026-01-14T09:00:00Z",
  isLatestByObservationTime: true,
  supersededByScanId: null,
};

const fullScanSummary72: ProwlerScanImportSummary = {
  ...fullScanSummary71,
  id: "72",
  sourceDigest: scanSourceDigest72,
  fileName: "prowler-q1-iam.ocsf.json",
  observedFrom: "2026-01-20T08:00:00Z",
  observedAt: "2026-01-20T08:15:00Z",
  findingCount: 1,
};

const fullScanFindingOutOfPeriod: ProwlerFindingView = {
  id: "901",
  scanId: "71",
  findingIndex: 0,
  findingUid: "prowler-uid-901",
  prowlerCheckId: "s3_account_level_public_access_blocks",
  catalogRuleId: "prowler.aws.s3_account_level_public_access_blocks",
  catalogRuleVersion: "1",
  region: "us-east-1",
  service: "s3",
  resourceId: "arn:aws:s3:us-east-1:111122223333:account",
  resourceType: "AwsS3AccountPublicAccessBlock",
  checkTitle: "S3 account-level public access block (after period)",
  observedAt: "2026-02-01T00:00:00Z",
  rawStatusCode: "PASS",
  scannerSuppressed: false,
  suppressionNote: null,
  reportedVerdict: "pass",
  exceptionActive: false,
  effectiveVerdict: "passed",
  countsAsFailure: false,
  superseded: false,
  supersededByScanId: null,
  checkId: prowlerCheckIdOutOfPeriod,
};

const fullScanFinding902: ProwlerFindingView = {
  ...fullScanFindingOutOfPeriod,
  id: "902",
  findingIndex: 1,
  findingUid: "prowler-uid-902",
  region: "us-west-2",
  resourceId: "arn:aws:s3:us-west-2:111122223333:bucket/prod-logs",
  checkTitle: "S3 bucket public read blocked",
  observedAt: "2026-01-14T08:15:00Z",
  rawStatusCode: "FAIL",
  scannerSuppressed: true,
  suppressionNote: "Muted in Prowler allowlist; still counts as a failure in openCompliance.",
  reportedVerdict: "fail",
  effectiveVerdict: "failed",
  countsAsFailure: true,
  checkId: prowlerCheckId1,
};

const fullScanFinding910: ProwlerFindingView = {
  ...fullScanFindingOutOfPeriod,
  id: "910",
  scanId: "72",
  findingIndex: 0,
  findingUid: "prowler-uid-910",
  prowlerCheckId: "iam_root_hardware_mfa_enabled",
  catalogRuleId: "prowler.aws.iam_root_hardware_mfa_enabled",
  region: "us-east-1",
  service: "iam",
  resourceId: "arn:aws:iam::111122223333:root",
  resourceType: "AwsIamRoot",
  checkTitle: "IAM root hardware MFA enabled",
  observedAt: "2026-01-20T08:15:00Z",
  rawStatusCode: "PASS",
  reportedVerdict: "pass",
  effectiveVerdict: "passed",
  countsAsFailure: false,
  checkId: prowlerCheckId2,
};

const pinnedProwlerCheck902: Check = {
  id: prowlerCheckId1,
  title: "Prowler: S3 bucket public read blocked",
  description: "Imported Prowler AWS finding.",
  repository: "111122223333 · us-west-2 · s3 · arn:aws:s3:us-west-2:111122223333:bucket/prod-logs",
  checkedAt: "2026-01-14T08:15:00Z",
  status: "failed",
  rule: "prowler.aws.s3_account_level_public_access_blocks",
  bundleAvailable: null,
  observations: [
    {
      id: "obs-prowler-902",
      label: "Prowler finding",
      detail:
        "Finding #1 (prowler-uid-902): check s3_account_level_public_access_blocks on arn:aws:s3:us-west-2:111122223333:bucket/prod-logs (us-west-2, s3) reported FAIL",
      recordedAt: "2026-01-14T08:15:00Z",
      source: `Prowler 5.53.0 JSON-OCSF (${scanSourceDigest71})`,
    },
    {
      id: "obs-prowler-902-muted",
      label: "Scanner suppression (muted)",
      detail: "Muted in Prowler allowlist; still counts as a failure in openCompliance.",
      recordedAt: "2026-01-14T08:15:00Z",
      source: "Prowler 5.53.0",
    },
  ],
};

const pinnedProwlerCheck910: Check = {
  id: prowlerCheckId2,
  title: "Prowler: IAM root hardware MFA enabled",
  description: "Imported Prowler AWS finding.",
  repository: "111122223333 · us-east-1 · iam · arn:aws:iam::111122223333:root",
  checkedAt: "2026-01-20T08:15:00Z",
  status: "passed",
  rule: "prowler.aws.iam_root_hardware_mfa_enabled",
  bundleAvailable: null,
  observations: [
    {
      id: "obs-prowler-910",
      label: "Prowler finding",
      detail:
        "Finding #0 (prowler-uid-910): check iam_root_hardware_mfa_enabled on arn:aws:iam::111122223333:root (us-east-1, iam) reported PASS",
      recordedAt: "2026-01-20T08:15:00Z",
      source: `Prowler 5.53.0 JSON-OCSF (${scanSourceDigest72})`,
    },
  ],
};

function receiptForFinding(finding: ProwlerFindingView, sourceDigest: string): FindingVerificationReceipt {
  return {
    format: "open-compliance.prowler-finding.v1",
    finding: {
      sourceDigest,
      findingIndex: finding.findingIndex,
      findingUid: finding.findingUid,
      scannerVersion: "5.53.0",
      ocsfSchemaVersion: "1.5.0",
      accountId: "111122223333",
      prowlerCheckId: finding.prowlerCheckId,
      region: finding.region,
      service: finding.service,
      resourceId: finding.resourceId,
      observedAt: finding.observedAt,
      rawStatusCode: finding.rawStatusCode,
      scannerSuppressed: finding.scannerSuppressed,
      reportedVerdict: finding.reportedVerdict,
      checkId: finding.checkId,
    },
  };
}

function emptyControlProwlerFindings(access: WorkspaceAccess, controlId: string) {
  return {
    access,
    controlId,
    catalogRuleIds: [],
    summary: {
      passingCount: 0,
      failingCount: 0,
      exceptedCount: 0,
      insufficientEvidenceCount: 0,
      notAssessedCount: 0,
      hasPassingEvidence: false,
    },
    scopeAssessments: [],
    findings: [],
    nextAfter: null,
  };
}

const operator: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "operator",
  role: "operator",
};
const reviewer: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "auditor",
  role: "reviewer",
};
const tester: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "tester",
  role: "tester",
};
const demoOperator: WorkspaceAccess = {
  workspaceId: "demo",
  memberId: "operator",
  role: "operator",
};

const engagement: AuditEngagement = {
  id: "audit-prowler-1",
  workspaceId: "alpha",
  title: "Q1 AWS S3 Scanner Review",
  ...releasedTeam,
  createdByMemberId: "operator",
  createdBy: person("operator", "Priya Shah"),
  periodFrom: "2026-01-01",
  periodUntil: "2026-02-01",
  periodState: "ended",
  createdAt: "2026-02-02T09:30:00Z",
};

const control12: Control = {
  id: "12",
  title: "S3 Public Access Block",
  objective: "Prevent unintended public S3 exposure at the account level.",
  scope: "Production AWS Account 111122223333",
  ownerMemberId: "operator",
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-01-01",
  createdByMemberId: "operator",
  createdAt: "2025-12-01T10:00:00Z",
  revision: 2,
  revisedByMemberId: "operator",
  revisedAt: "2026-01-20T10:00:00Z",
};

const control13: Control = {
  ...control12,
  id: "13",
  title: "Backup Bucket Access Block",
  revision: 1,
};

const digestA = `sha256:${"a".repeat(64)}`;
const digestB = `sha256:${"b".repeat(64)}`;
const digestC = `sha256:${"c".repeat(64)}`;
const digestD = `sha256:${"d".repeat(64)}`;
const digestE = `sha256:${"e".repeat(64)}`;

const prowlerInPeriodCurrentRev: ProwlerEvidence = {
  id: "401",
  controlRevision: 2,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:us-east-1:111122223333:account",
  observedAt: "2026-01-25T14:00:00Z",
  sourceDigest: digestA,
  reportedVerdict: "pass",
  reportedCoverage: "partial",
  freshnessAtImport: "recent",
  submittedByMemberId: "operator",
  submittedBy: person("operator", "Priya Shah"),
  recordedAt: "2026-01-25T15:00:00Z",
};

const prowlerInclusiveStartOldRev: ProwlerEvidence = {
  id: "400",
  controlRevision: 1,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:us-west-2:111122223333:account",
  observedAt: "2026-01-01T00:00:00Z",
  sourceDigest: digestB,
  reportedVerdict: "fail",
  reportedCoverage: "complete",
  freshnessAtImport: "stale",
  submittedByMemberId: "prior-operator",
  recordedAt: "2026-01-03T11:30:00Z",
};

const prowlerExclusiveEndBoundary: ProwlerEvidence = {
  id: "402",
  controlRevision: 2,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:eu-west-1:111122223333:account",
  observedAt: "2026-02-01T00:00:00Z",
  sourceDigest: digestC,
  reportedVerdict: "pass",
  reportedCoverage: "unknown",
  freshnessAtImport: "recent",
  submittedByMemberId: "operator",
  recordedAt: "2026-02-01T00:10:00Z",
};

// Local date is 2026-01-31, but UTC date is 2026-02-01 (exclusive end -> outside period).
const prowlerOffsetCrossesEndBoundary: ProwlerEvidence = {
  id: "403",
  controlRevision: 2,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:eu-central-1:111122223333:account",
  observedAt: "2026-01-31T22:30:00-03:00",
  sourceDigest: digestD,
  reportedVerdict: "pass",
  reportedCoverage: "complete",
  freshnessAtImport: "recent",
  submittedByMemberId: "operator",
  recordedAt: "2026-02-01T02:00:00Z",
};

const prowlerControl13Record: ProwlerEvidence = {
  id: "501",
  controlRevision: 1,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:ap-southeast-1:111122223333:account",
  observedAt: "2026-01-18T12:00:00Z",
  sourceDigest: digestE,
  reportedVerdict: "pass",
  reportedCoverage: "complete",
  freshnessAtImport: "recent",
  submittedByMemberId: "operator",
  recordedAt: "2026-01-18T12:30:00Z",
};

const legacyCheck: Check = {
  id: "check-legacy-1",
  title: "Production change approval",
  description: "Verify independent approval before merge.",
  repository: "alpha/service",
  checkedAt: "2026-01-12T10:15:30Z",
  status: "passed",
  rule: "Every production merge requires independent approval.",
  bundleAvailable: true,
  observations: [
    {
      id: "obs-1",
      label: "Independent review",
      detail: "Approved before merge.",
      recordedAt: "2026-01-12T10:10:00Z",
      source: "GitHub review #101",
    },
  ],
};

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

async function expectNoHorizontalOverflow(page: Page) {
  const layout = await page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    scrollWidth: document.documentElement.scrollWidth,
  }));
  expect(layout.scrollWidth).toBeLessThanOrEqual(layout.clientWidth);
}

// The server's governing date for each retained result: its observation date in UTC.
const observedOn = {
  [prowlerInPeriodCurrentRev.id]: { date: "2026-01-25", kind: "observed" },
  [prowlerInclusiveStartOldRev.id]: { date: "2026-01-01", kind: "observed" },
  [prowlerExclusiveEndBoundary.id]: { date: "2026-02-01", kind: "observed" },
  [prowlerOffsetCrossesEndBoundary.id]: { date: "2026-02-01", kind: "observed" },
  [prowlerControl13Record.id]: { date: "2026-01-18", kind: "observed" },
  [prowlerCheckId1]: { date: "2026-01-14", kind: "observed" },
  [prowlerCheckId2]: { date: "2026-01-20", kind: "observed" },
  [prowlerCheckIdOutOfPeriod]: { date: "2026-02-01", kind: "observed" },
};

async function mockBaseWorkspace(
  page: Page,
  access: WorkspaceAccess,
  checks: Check[] = [],
  periodRequests: Array<Record<string, unknown>> = [],
) {
  await mockPeriodPreview(page, observedOn, periodRequests);
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks } }));
  await page.route("**/api/external-findings", (route) =>
    route.fulfill({ json: { findings: [], nextAfter: null } }),
  );
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: { access, memberIds: [reviewer.memberId], nextAfter: null } }),
  );
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const match = /\/api\/controls\/(\d+)\/prowler-findings/.exec(route.request().url());
    return route.fulfill({ json: emptyControlProwlerFindings(access, match?.[1] ?? "12") });
  });
}

async function openFilledCreateForm(page: Page): Promise<Locator> {
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await form.getByLabel("Engagement title").fill(engagement.title);
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill(engagement.periodUntil);
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  return form;
}

test("operator selects retained Prowler evidence by exact control revision, enforces UTC period boundaries, preserves stable requestId across retries and unrelated toggles, and passes WCAG 2.2 AA", { tag: "@narrow" }, async ({ page }) => {
  const periodRequests: Array<Record<string, unknown>> = [];
  await mockBaseWorkspace(page, operator, [], periodRequests);
  let controlsReads = 0;
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    controlsReads += 1;
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({
      json: before === "13"
        ? { access: operator, controls: [control12], nextBefore: null }
        : { access: operator, controls: [control13], nextBefore: "13" },
    });
  });
  await page.route(/\/api\/controls\/12\/prowler-evidence(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({
      json: before === "402"
        ? {
            access: operator,
            configuredAccountId: "111122223333",
            evidence: [prowlerInPeriodCurrentRev, prowlerInclusiveStartOldRev],
            nextBefore: null,
          }
        : {
            access: operator,
            configuredAccountId: "111122223333",
            evidence: [prowlerOffsetCrossesEndBoundary, prowlerExclusiveEndBoundary],
            nextBefore: "402",
          },
    });
  });
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [], nextBefore: null } }),
  );

  const writes: CreateAuditEngagement[] = [];
  const refusedWrites: CreateAuditEngagement[] = [];
  let created = false;
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, engagements: created ? [engagement] : [], nextAfter: null },
      });
    }
    const body = route.request().postDataJSON() as CreateAuditEngagement;
    if (body.periodFrom !== engagement.periodFrom) {
      refusedWrites.push(body);
      return route.fulfill({
        status: 409,
        json: {
          error: "selection_unavailable",
          refused: [{
            record: { kind: "prowler", controlId: "12", controlRevision: 1, prowlerEvidenceId: prowlerInclusiveStartOldRev.id },
            status: "outside_period",
            governingDate: "2026-01-01",
            governingDateKind: "observed",
          }],
        },
      });
    }
    writes.push(body);
    if (writes.length === 1) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    created = true;
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement,
        selections: [],
        prowlerEvidence: [
          { controlId: "12", evidence: prowlerInclusiveStartOldRev },
          { controlId: "12", evidence: prowlerInPeriodCurrentRev },
        ],
      },
    }),
  );

  const form = await openFilledCreateForm(page);
  expect(controlsReads).toBe(0);

  await form.getByRole("button", { name: "Choose Prowler results", exact: true }).click();
  const choices = form.getByRole("region", { name: "Prowler scanner results choices", exact: true });
  await expect(choices.getByText(control13.title, { exact: true })).toBeVisible();
  await choices.getByRole("button", { name: "Load older controls", exact: true }).click();
  await choices.getByRole("button", { name: `Browse Prowler results for ${control12.title}` }).click();

  // First page contains only out-of-period boundary records (exclusive end + UTC offset crossing end).
  // The server is asked about each result by exact control revision and answers with its UTC date.
  await expect(choices.getByText("None of the loaded Prowler results for this control fall within the selected UTC period.")).toBeVisible();
  await expect(choices.getByText("Observed 1 Feb 2026 · outside period", { exact: true })).toHaveCount(2);
  await expect(choices.getByRole("button", { name: "Review Prowler result 402" })).toBeDisabled();
  await expect(choices.getByRole("button", { name: "Review Prowler result 403" })).toBeDisabled();
  expect(periodRequests.flatMap((request) => request.records as unknown[])).toEqual(expect.arrayContaining([
    { kind: "prowler", controlId: "12", controlRevision: 2, prowlerEvidenceId: prowlerOffsetCrossesEndBoundary.id },
    { kind: "prowler", controlId: "12", controlRevision: 2, prowlerEvidenceId: prowlerExclusiveEndBoundary.id },
  ]));

  await choices.getByRole("button", { name: "Load older Prowler results", exact: true }).click();
  // Pin rev 2 first, then rev 1 to verify canonical sorting in payload.
  await choices.getByRole("button", { name: "Review Prowler result 401" }).click();
  const confirm = choices.getByRole("region", { name: "Confirm Prowler scanner result", exact: true });
  await expect(confirm.getByRole("heading", { name: "Confirm Prowler scanner result" })).toBeFocused();
  await expect(confirm.getByText(truncateMiddle(digestA), { exact: true })).toBeVisible();
  await expect(confirm.getByText("Scanner reported: Pass", { exact: true })).toBeVisible();
  await expect(confirm.getByText("Coverage: Partial", { exact: true })).toBeVisible();
  await expect(confirm.getByText("Freshness at import: Recent", { exact: true })).toBeVisible();
  await expect(confirm.getByRole("link")).toHaveCount(0);

  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

  // Moving period start past observedAt while confirmation is open immediately blocks pinning.
  await form.getByLabel("Audit period start").fill("2026-01-26");
  await expect(confirm.getByRole("button", { name: "Pin Prowler result", exact: true })).toBeDisabled();
  await expect(confirm.getByText("This Prowler result is outside the selected UTC period and cannot be pinned.")).toBeVisible();
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await expect(confirm.getByRole("button", { name: "Pin Prowler result", exact: true })).toBeEnabled();

  await confirm.getByRole("button", { name: "Pin Prowler result", exact: true }).click();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");

  await choices.getByRole("button", { name: "Review Prowler result 400" }).click();
  await expect(confirm.getByText("Scanner reported: Fail", { exact: true })).toBeVisible();
  await expect(confirm.getByText("Coverage: Complete", { exact: true })).toBeVisible();
  await expect(confirm.getByText("Freshness at import: Stale", { exact: true })).toBeVisible();
  await confirm.getByRole("button", { name: "Pin Prowler result", exact: true }).click();
  await expect(trayCount(form)).toHaveText("2 of 50 selected");
  await expect(form.getByRole("heading", { name: "Prowler scanner results (2 selected)" })).toBeVisible();

  // Changing the UTC period so result 400 (observed 2026-01-01) falls outside marks that selected row
  // with the server's answer before submitting; submitting names it as refused and keeps the input.
  const submit = form.getByRole("button", { name: "Create engagement", exact: true });
  const selectedItems = form.locator('[aria-label="Selected items"]');
  await form.getByLabel("Audit period start").fill("2026-01-02");
  await showTrayItems(form);
  await expect(selectedItems.getByText("Observed 1 Jan 2026 · outside period", { exact: true })).toBeVisible();
  // The tray warns only about a record that needs attention; one inside the period carries no line.
  await expect(selectedItems.getByText("Observed 25 Jan 2026 · in period", { exact: true })).toHaveCount(0);
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "1 selected record cannot be included." })).toBeVisible();
  const refusedRow = form.locator("[data-refused-row]");
  await expect(refusedRow).toHaveCount(1);
  await expect(refusedRow.getByRole("button", { name: `Remove Prowler result ${prowlerInclusiveStartOldRev.id}`, exact: true })).toBeVisible();
  await expect(refusedRow.getByText("Refused on submit", { exact: true })).toBeVisible();
  await form.getByRole("button", { name: "Go to first refused row", exact: true }).click();
  await expect(refusedRow).toBeFocused();
  expect(refusedWrites).toHaveLength(1);
  expect(refusedWrites[0]?.prowlerEvidenceSelections).toHaveLength(2);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await expect(selectedItems.getByText("Observed 1 Jan 2026 · outside period", { exact: true })).toHaveCount(0);
  await expect(refusedRow).toHaveCount(0);
  await expect(submit).toBeEnabled();

  // First attempt fails transiently; unrelated panel/source toggles preserve selections & requestId.
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not create the audit engagement" })).toBeVisible();

  await chooseEvidenceSource(page, "External reports", form);
  await chooseEvidenceSource(page, "Checks", form);
  await form.getByRole("button", { name: "Hide Prowler results", exact: true }).click();
  await form.getByRole("button", { name: "Choose statement", exact: true }).click();
  await form.getByRole("button", { name: "Hide saved statements", exact: true }).click();
  await expect(trayCount(form)).toHaveText("2 of 50 selected");

  // With the Prowler picker hidden, Selected items still distinguishes verdict, coverage, and freshness.
  await showTrayItems(form);
  await expect(selectedItems.getByText("Scanner reported: Pass", { exact: true })).toBeVisible();
  await expect(selectedItems.getByText("Coverage: Partial", { exact: true })).toBeVisible();
  await expect(selectedItems.getByText("Freshness at import: Recent", { exact: true })).toBeVisible();
  await expect(selectedItems.getByText("Scanner reported: Fail", { exact: true })).toBeVisible();
  await expect(selectedItems.getByText("Coverage: Complete", { exact: true })).toBeVisible();
  await expect(selectedItems.getByText("Freshness at import: Stale", { exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);

  await submit.click();
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Selected evidence (2)" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Pinned Prowler scanner results (2)" })).toBeVisible();

  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[1]).toEqual({
    assuranceType: "soc2_type2",
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^eng-/),
    title: engagement.title,
    accessStartsOn: "2026-12-01", accessEndsOn: "2027-12-31",
    periodFrom: engagement.periodFrom,
    periodUntil: engagement.periodUntil,
    selections: [],
    prowlerEvidenceSelections: [
      { controlId: "12", controlRevision: 1, prowlerEvidenceId: "400" },
      { controlId: "12", controlRevision: 2, prowlerEvidenceId: "401" },
    ],
  });
});

test("enforces the shared 50-item limit across checks, statement, Prowler results, and GitHub window", async ({ page }) => {
  const checks: Check[] = Array.from({ length: 48 }, (_, index) => ({
    ...legacyCheck,
    id: `check-${index + 1}`,
    title: `Check ${index + 1}`,
  }));
  await mockBaseWorkspace(page, operator, checks);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }),
  );
  await page.route(/\/api\/checks\/check-\d+\/review$/, (route) => {
    const id = new URL(route.request().url()).pathname.split("/")[3];
    return route.fulfill({
      json: {
        ...operator,
        checkId: id,
        evidenceRevisionDigest: digestA,
        evidence: checks[0],
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
      },
    });
  });
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        statements: [
          {
            id: "16",
            title: "Q1 Statement",
            createdAt: "2026-01-05T10:00:00Z",
            createdByMemberId: operator.memberId,
            entryCount: 1,
          },
        ],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control12], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/12\/prowler-evidence(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        configuredAccountId: "111122223333",
        evidence: [prowlerInPeriodCurrentRev, prowlerInclusiveStartOldRev],
        nextBefore: null,
      },
    }),
  );

  const form = await openFilledCreateForm(page);
  // Pin 48 checks
  for (let i = 1; i <= 48; i += 1) {
    const check = form.getByRole("checkbox", { name: `Check ${i}`, exact: true });
    if (!(await check.isVisible())) await form.getByRole("button", { name: "Load more checks" }).click();
    await check.check();
  }
  await expect(trayCount(form)).toHaveText("48 of 50 selected");

  // Pin 1 applicability statement -> 49 / 50
  const statementRegion = form.getByRole("region", { name: "Applicability statement", exact: true });
  await statementRegion.getByRole("button", { name: "Choose statement" }).click();
  await statementRegion.getByRole("button", { name: "Review Q1 Statement (statement 16)" }).click();
  await statementRegion.getByRole("button", { name: "Pin statement" }).click();
  await expect(trayCount(form)).toHaveText("49 of 50 selected");

  // Pin 1 Prowler result -> 50 / 50 (shared limit reached)
  await form.getByRole("button", { name: "Choose Prowler results", exact: true }).click();
  const choices = form.getByRole("region", { name: "Prowler scanner results choices", exact: true });
  await choices.getByRole("button", { name: `Browse Prowler results for ${control12.title}` }).click();
  await choices.getByRole("button", { name: "Review Prowler result 401" }).click();
  await choices.getByRole("button", { name: "Pin Prowler result", exact: true }).click();

  await expect(trayCount(form)).toHaveText("50 of 50 selected");
  await expect(choices.getByText("Selection limit reached (50 / 50).")).toBeVisible();
  await expect(choices.getByRole("button", { name: "Review Prowler result 400" })).toBeDisabled();
  await expect(form.getByRole("button", { name: "Choose collection window", exact: true })).toBeDisabled();

  // Removing the pinned Prowler result drops count to 49 / 50 and re-enables selection
  await choices.getByRole("button", { name: "Unpin Prowler result 401", exact: true }).click();
  await expect(trayCount(form)).toHaveText("49 of 50 selected");
  await expect(choices.getByRole("button", { name: "Review Prowler result 400" })).toBeEnabled();
  await expect(form.getByRole("button", { name: "Choose collection window", exact: true })).toBeEnabled();
});

test("handles source changes, aborted race responses, candidate removals, and backend submit conflicts cleanly", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  let controlsVersion = 1;
  let includeRecord501 = true;
  let releaseSlowControl12!: () => void;
  const slowControl12Ready = new Promise<void>((resolve) => {
    releaseSlowControl12 = resolve;
  });
  let markSlowControl12Started!: () => void;
  const slowControl12Started = new Promise<void>((resolve) => {
    markSlowControl12Started = resolve;
  });
  let markSlowControl12Settled!: () => void;
  const slowControl12Settled = new Promise<void>((resolve) => {
    markSlowControl12Settled = resolve;
  });

  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        controls: [
          { ...control12, revision: controlsVersion === 1 ? 2 : 3 },
          control13,
        ],
        nextBefore: null,
      },
    }),
  );
  await page.route(/\/api\/controls\/12\/prowler-evidence(?:\?|$)/, async (route) => {
    markSlowControl12Started();
    await slowControl12Ready;
    try {
      await route.fulfill({
        json: {
          access: operator,
          configuredAccountId: "111122223333",
          evidence: [prowlerInPeriodCurrentRev],
          nextBefore: null,
        },
      }).catch(() => undefined);
    } finally {
      markSlowControl12Settled();
    }
  });
  await page.route(/\/api\/controls\/13\/prowler-evidence(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        configuredAccountId: "111122223333",
        evidence: includeRecord501 ? [prowlerControl13Record] : [],
        nextBefore: null,
      },
    }),
  );

  const requestIds: string[] = [];
  let submitCount = 0;
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } });
    }
    const body = route.request().postDataJSON() as CreateAuditEngagement;
    requestIds.push(body.requestId);
    submitCount += 1;
    if (submitCount === 1) {
      return route.fulfill({
        status: 409,
        json: {
          error: "selection_unavailable",
          refused: [{
            record: { kind: "prowler", controlId: "12", controlRevision: 2, prowlerEvidenceId: prowlerInPeriodCurrentRev.id },
            status: "unavailable",
          }],
        },
      });
    }
    if (submitCount === 2) {
      return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  const form = await openFilledCreateForm(page);
  await form.getByRole("button", { name: "Choose Prowler results", exact: true }).click();
  const choices = form.getByRole("region", { name: "Prowler scanner results choices", exact: true });

  // Start loading Control 12 (slow), wait for its request to be held, switch to Control 13 (fast), then release Control 12.
  try {
    await choices.getByRole("button", { name: `Browse Prowler results for ${control12.title}` }).click();
    await slowControl12Started;
    await choices.getByRole("button", { name: `Browse Prowler results for ${control13.title}` }).click();
    await expect(choices.getByRole("button", { name: "Review Prowler result 501" })).toBeVisible();
    releaseSlowControl12();
    await slowControl12Settled;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  } finally {
    releaseSlowControl12();
  }
  await expect(choices.getByRole("heading", { name: `Retained Prowler results for ${control13.title}` })).toBeVisible();
  await expect(choices.getByRole("button", { name: "Review Prowler result 401" })).toHaveCount(0);

  // Open confirmation for 501, then reload while 501 is STILL present -> clears confirmation without reopening/focus-hijacking.
  await choices.getByRole("button", { name: "Review Prowler result 501" }).click();
  await expect(choices.getByRole("region", { name: "Confirm Prowler scanner result" })).toBeVisible();
  await choices.getByRole("button", { name: "Reload Prowler results", exact: true }).click();
  await expect(choices.getByRole("button", { name: "Review Prowler result 501" })).toBeVisible();
  await expect(choices.getByRole("region", { name: "Confirm Prowler scanner result" })).toHaveCount(0);

  // Open confirmation again, then reload when 501 is removed from source -> clears confirmation and stays closed even if 501 later reappears.
  await choices.getByRole("button", { name: "Review Prowler result 501" }).click();
  await expect(choices.getByRole("region", { name: "Confirm Prowler scanner result" })).toBeVisible();
  includeRecord501 = false;
  await choices.getByRole("button", { name: "Reload Prowler results", exact: true }).click();
  await expect(choices.getByRole("region", { name: "Confirm Prowler scanner result" })).toHaveCount(0);
  await expect(choices.getByText("No Prowler scanner results have been attached to this control.")).toBeVisible();
  includeRecord501 = true;
  await choices.getByRole("button", { name: "Reload Prowler results", exact: true }).click();
  await expect(choices.getByRole("button", { name: "Review Prowler result 501" })).toBeVisible();
  await expect(choices.getByRole("region", { name: "Confirm Prowler scanner result" })).toHaveCount(0);

  // Reload controls after Control 12 advances to revision 3, then pin rev 2 result and test submit conflicts.
  controlsVersion = 2;
  await choices.getByRole("button", { name: "Reload controls", exact: true }).click();
  await expect(choices.getByText("Current revision 3", { exact: true })).toBeVisible();
  await choices.getByRole("button", { name: `Browse Prowler results for ${control12.title}` }).click();
  await expect(choices.getByText("Revision 2 (earlier revision)")).toBeVisible();
  await choices.getByRole("button", { name: "Review Prowler result 401" }).click();
  await choices.getByRole("button", { name: "Pin Prowler result", exact: true }).click();

  const submit = form.getByRole("button", { name: "Create engagement", exact: true });
  // 409 selection_unavailable
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "1 selected record cannot be included." })).toBeVisible();
  await expect(form.locator("[data-refused-row]").getByText("Not available", { exact: true })).toBeVisible();
  // 409 request_id_reused rotates requestId on retry
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "request ID was already used" })).toBeVisible();
  // 404 not_found uses newly rotated requestId
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "a selected record is unavailable" })).toBeVisible();

  expect(requestIds).toHaveLength(3);
  expect(requestIds[1]).toBe(requestIds[0]);
  expect(requestIds[2]).not.toBe(requestIds[1]);
});

test("assigned reviewer inspects frozen Prowler projections with zero operator catalog calls, strips untrusted fields, and passes WCAG 2.2 AA", { tag: "@narrow" }, async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));

  let operatorCatalogCalls = 0;
  const forbiddenCatalog = (route: Parameters<Parameters<Page["route"]>[1]>[0]) => {
    operatorCatalogCalls += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  };
  await page.route(/\/api\/controls(?:\/|\?|$)/, forbiddenCatalog);
  await page.route(/\/api\/checks(?:\/|\?|$)/, forbiddenCatalog);
  await page.route(/\/api\/external-findings(?:\/|\?|$)/, forbiddenCatalog);
  await page.route(/\/api\/workspace\/members(?:\/|\?|$)/, forbiddenCatalog);

  let feedbackCalls = 0;
  await page.route("**/api/audit-engagements/audit-prowler-1/feedback*", (route) => {
    feedbackCalls += 1;
    return route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } });
  });

  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        engagement,
        selections: [],
        prowlerEvidence: [
          {
            controlId: "12",
            evidence: {
              ...prowlerInPeriodCurrentRev,
              report: "SYNTHETIC-RAW-REPORT-MUST-NOT-RENDER",
              requestId: "secret-req-id-must-not-render",
              ready: true,
              readiness: "compliant-must-not-render",
            },
          },
          {
            controlId: "12",
            evidence: prowlerInclusiveStartOldRev,
          },
        ],
      },
    }),
  );

  await page.goto("/?view=engagements&engagement=audit-prowler-1");
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Selected evidence (2)", exact: true })).toBeVisible();

  const pinned = page.getByRole("region", { name: "Pinned Prowler scanner results (2)", exact: true });
  await expect(pinned).toBeVisible();
  await expect(pinned.getByText("Scanner reported: Pass", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Coverage: Partial", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Freshness at import: Recent", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Scanner reported: Fail", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Coverage: Complete", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Freshness at import: Stale", { exact: true })).toBeVisible();
  await expect(pinned.getByText(truncateMiddle(digestA), { exact: true })).toBeVisible();
  await expect(pinned.getByText(truncateMiddle(digestB), { exact: true })).toBeVisible();
  await expect(pinned.getByText(prowlerInPeriodCurrentRev.resourceId, { exact: true })).toBeVisible();
  await expect(pinned.getByText(prowlerInclusiveStartOldRev.resourceId, { exact: true })).toBeVisible();
  await expect(pinned.getByText(/separate from control readiness and reviewer disposition/i)).toBeVisible();
  // Who submitted a result reads as a name; a member the response sent no person for is "Unknown member", never the ID.
  await expect(pinned.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Unknown member", { exact: true })).toHaveCount(1);
  await expect(pinned.getByText("operator", { exact: true })).toHaveCount(0);
  await expect(pinned).not.toContainText(prowlerInclusiveStartOldRev.submittedByMemberId);

  // Never render untrusted raw report/secrets or readiness conflation or links or operator actions.
  await expect(page.getByText("SYNTHETIC-RAW-REPORT-MUST-NOT-RENDER")).toHaveCount(0);
  await expect(page.getByText("secret-req-id-must-not-render")).toHaveCount(0);
  await expect(page.getByText("compliant-must-not-render")).toHaveCount(0);
  await expect(pinned.getByRole("link")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New engagement", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record disposition" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Open follow-up" })).toHaveCount(0);
  await expect(page.getByText("Select a pinned check revision or external report above to inspect it.")).toHaveCount(0);

  expect(operatorCatalogCalls).toBe(0);
  expect(feedbackCalls).toBe(0);

  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);
});

test("preserves older pre-PR-112 engagements without Prowler items cleanly and blocks non-operator tester access", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        engagement,
        selections: [{ kind: "check", checkId: legacyCheck.id, evidenceRevisionDigest: digestA, title: legacyCheck.title }],
      },
    }),
  );
  await page.route(`**/api/audit-engagements/audit-prowler-1/checks/${legacyCheck.id}/revisions/*`, (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        evidenceRevisionDigest: digestA,
        captureDigest: null,
        evidence: legacyCheck,
        exception: null,
        coveredBy: null,
      },
    }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1/feedback*", (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }),
  );

  await page.goto("/?view=engagements&engagement=audit-prowler-1");
  await expect(page.getByRole("heading", { name: "Selected evidence (1)", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: legacyCheck.title, exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Pinned Prowler scanner results/ })).toHaveCount(0);

  // Tester role cannot access engagements or browse operator catalogs
  let catalogCalls = 0;
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) => route.fulfill({ json: tester }));
  await page.route(/\/api\/controls(?:\/|\?|$)/, (route) => {
    catalogCalls += 1;
    return route.fulfill({ status: 404 });
  });
  await page.goto("/?view=engagements");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(catalogCalls).toBe(0);
});

test("rejects duplicate Prowler projections in detail payload", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        engagement,
        selections: [],
        prowlerEvidence: [
          { controlId: "12", evidence: prowlerInPeriodCurrentRev },
          { controlId: "12", evidence: prowlerInPeriodCurrentRev },
        ],
      },
    }),
  );

  await page.goto("/?view=engagements&engagement=audit-prowler-1");
  await expect(page.getByRole("heading", { name: /Pinned Prowler scanner results/ })).toHaveCount(0);
  await expect(page.getByText(digestA)).toHaveCount(0);
});

test("handles catalog errors, per-control failures, paging retries, empty states, demo workspace, and keyboard focus restoration", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }),
  );

  let failControls = true;
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    if (failControls) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: { access: operator, controls: [control12, control13], nextBefore: null },
    });
  });

  let failControl12 = true;
  let failControl12Page2 = true;
  await page.route(/\/api\/controls\/12\/prowler-evidence(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (!before) {
      if (failControl12) {
        return route.fulfill({ status: 500, json: { error: "unavailable" } });
      }
      return route.fulfill({
        json: {
          access: operator,
          configuredAccountId: "111122223333",
          evidence: [prowlerInPeriodCurrentRev],
          nextBefore: "401",
        },
      });
    }
    if (failControl12Page2) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        configuredAccountId: "111122223333",
        evidence: [prowlerInclusiveStartOldRev],
        nextBefore: null,
      },
    });
  });

  await page.route(/\/api\/controls\/13\/prowler-evidence(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.route(/\/api\/controls\/13\/prowler-findings(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  const form = await openFilledCreateForm(page);
  const toggle = form.getByRole("button", { name: "Choose Prowler results", exact: true });
  await toggle.focus();
  await page.keyboard.press("Enter");

  const choices = form.getByRole("region", { name: "Prowler scanner results choices", exact: true });
  // Catalog 500 -> Retry succeeds
  await expect(choices.getByRole("alert").filter({ hasText: "Could not load controls." })).toBeVisible();
  failControls = false;
  await choices.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(choices.getByText(control12.title, { exact: true })).toBeVisible();

  // Per-control 404 does not drop controls list
  await choices.getByRole("button", { name: `Browse Prowler results for ${control13.title}` }).click();
  await expect(
    choices.getByRole("alert").filter({ hasText: "Prowler scanner results for this control are unavailable" }),
  ).toBeVisible();
  await expect(choices.getByText(control12.title, { exact: true })).toBeVisible();

  // Per-control 500 -> Retry -> paging 500 -> Retry older results succeeds
  await choices.getByRole("button", { name: `Browse Prowler results for ${control12.title}` }).click();
  await expect(choices.getByRole("alert").filter({ hasText: "Could not load Prowler scanner results." })).toBeVisible();
  failControl12 = false;
  await choices.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(choices.getByRole("button", { name: "Review Prowler result 401" })).toBeVisible();

  await choices.getByRole("button", { name: "Load older Prowler results", exact: true }).click();
  await expect(
    choices.getByRole("alert").filter({ hasText: "Could not load older Prowler scanner results." }),
  ).toBeVisible();
  failControl12Page2 = false;
  await choices.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(choices.getByRole("button", { name: "Review Prowler result 400" })).toBeVisible();

  // Keyboard review + cancel restores focus to results heading
  const reviewBtn = choices.getByRole("button", { name: "Review Prowler result 401" });
  await reviewBtn.focus();
  await page.keyboard.press("Enter");
  await expect(choices.getByRole("heading", { name: "Confirm Prowler scanner result" })).toBeFocused();
  await choices.getByRole("button", { name: "Cancel review", exact: true }).click();
  await expect(choices.getByRole("heading", { name: `Retained Prowler results for ${control12.title}` })).toBeFocused();
});

test("blocks Prowler catalog requests in the demo workspace and shows clean unavailable state", async ({ page }) => {
  await mockBaseWorkspace(page, demoOperator);
  let demoControlsCalls = 0;
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    demoControlsCalls += 1;
    return route.fulfill({ status: 404 });
  });
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: demoOperator, engagements: [], nextAfter: null } }),
  );

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const demoForm = page.getByRole("dialog", { name: "Create audit engagement" });
  await demoForm.getByRole("button", { name: "Choose Prowler results", exact: true }).click();
  await expect(
    demoForm.getByText("Prowler scanner results are unavailable in the demo workspace."),
  ).toBeVisible();
  expect(demoControlsCalls).toBe(0);
});

test("operator browses and pins full-scan Prowler findings by control and by imported scan, sends pinned check selections, inspects operator scan links, and passes WCAG 2.2 AA", { tag: "@narrow" }, async ({ page }) => {
  const periodRequests: Array<Record<string, unknown>> = [];
  const requestedPaths: string[] = [];
  await mockBaseWorkspace(page, operator, [], periodRequests);

  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control12], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/12\/prowler-evidence(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/12\/prowler-findings(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    requestedPaths.push(`${url.pathname}${url.search}`);
    const after = url.searchParams.get("after");
    return route.fulfill({
      json: after === "901"
        ? {
            access: operator,
            controlId: "12",
            catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
            summary: {
              passingCount: 1,
              failingCount: 1,
              exceptedCount: 0,
              insufficientEvidenceCount: 0,
              notAssessedCount: 0,
              hasPassingEvidence: true,
            },
            scopeAssessments: [],
            findings: [fullScanFinding902],
            nextAfter: null,
          }
        : {
            access: operator,
            controlId: "12",
            catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
            summary: {
              passingCount: 1,
              failingCount: 1,
              exceptedCount: 0,
              insufficientEvidenceCount: 0,
              notAssessedCount: 0,
              hasPassingEvidence: true,
            },
            scopeAssessments: [],
            findings: [fullScanFindingOutOfPeriod],
            nextAfter: "901",
          },
    });
  });

  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    requestedPaths.push(`${url.pathname}${url.search}`);
    const after = url.searchParams.get("after");
    return route.fulfill({
      json: after === "71"
        ? { access: operator, imports: [fullScanSummary72], nextAfter: null }
        : { access: operator, imports: [fullScanSummary71], nextAfter: "71" },
    });
  });
  await page.route(/\/api\/prowler-imports\/72\/findings(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    requestedPaths.push(`${url.pathname}${url.search}`);
    return route.fulfill({
      json: { access: operator, findings: [fullScanFinding910], nextAfter: null },
    });
  });
  await page.route("**/api/prowler-imports/71/findings/902/verification", (route) => {
    requestedPaths.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: receiptForFinding(fullScanFinding902, scanSourceDigest71) });
  });
  await page.route("**/api/prowler-imports/72/findings/910/verification", (route) => {
    requestedPaths.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: receiptForFinding(fullScanFinding910, scanSourceDigest72) });
  });
  await page.route(`**/api/checks/${prowlerCheckId1}/review`, (route) =>
    route.fulfill({
      json: {
        ...operator,
        checkId: prowlerCheckId1,
        evidenceRevisionDigest: digestA,
        evidence: pinnedProwlerCheck902,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
      },
    }),
  );
  await page.route(`**/api/checks/${prowlerCheckId2}/review`, (route) =>
    route.fulfill({
      json: {
        ...operator,
        checkId: prowlerCheckId2,
        evidenceRevisionDigest: digestB,
        evidence: pinnedProwlerCheck910,
        disposition: "pending_review",
        currentDisposition: null,
        dispositionHistory: [],
        followUps: [],
      },
    }),
  );

  const writes: CreateAuditEngagement[] = [];
  let created = false;
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({
        json: { access: operator, engagements: created ? [engagement] : [], nextAfter: null },
      });
    }
    const body = route.request().postDataJSON() as CreateAuditEngagement;
    writes.push(body);
    created = true;
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement,
        selections: [
          { kind: "check", checkId: prowlerCheckId1, evidenceRevisionDigest: digestA, title: pinnedProwlerCheck902.title },
          { kind: "check", checkId: prowlerCheckId2, evidenceRevisionDigest: digestB, title: pinnedProwlerCheck910.title },
        ],
      },
    }),
  );
  await page.route(`**/api/audit-engagements/audit-prowler-1/checks/${prowlerCheckId1}/revisions/${encodeURIComponent(digestA)}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        evidenceRevisionDigest: digestA,
        captureDigest: null,
        evidence: pinnedProwlerCheck902,
        exception: null,
        coveredBy: null,
      },
    }),
  );
  await page.route(`**/api/audit-engagements/audit-prowler-1/checks/${prowlerCheckId2}/revisions/${encodeURIComponent(digestB)}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        evidenceRevisionDigest: digestB,
        captureDigest: null,
        evidence: pinnedProwlerCheck910,
        exception: null,
        coveredBy: null,
      },
    }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }),
  );

  const form = await openFilledCreateForm(page);
  await form.getByRole("button", { name: "Choose Prowler results", exact: true }).click();
  const choices = form.getByRole("region", { name: "Prowler scanner results choices", exact: true });

  // 1. Browse by control: out-of-period finding is blocked, load more fetches page 2, pin finding 902
  await choices.getByRole("button", { name: `Browse Prowler results for ${control12.title}` }).click();
  expect(requestedPaths).toContain("/api/controls/12/prowler-findings");
  await expect(choices.getByRole("button", { name: "Review Prowler finding 901" })).toBeDisabled();
  expect(periodRequests.flatMap((request) => request.records as unknown[])).toEqual(
    expect.arrayContaining([{ kind: "check", checkId: prowlerCheckIdOutOfPeriod }]),
  );

  await choices.getByRole("button", { name: "Load more Prowler findings", exact: true }).click();
  expect(requestedPaths).toContain("/api/controls/12/prowler-findings?after=901");
  await choices.getByRole("button", { name: "Review Prowler finding 902" }).click();
  const confirm = choices.getByRole("region", { name: "Confirm Prowler scan finding", exact: true });
  await expect(confirm.getByRole("heading", { name: "Confirm Prowler scan finding" })).toBeFocused();
  await expect(confirm.getByText(truncateMiddle(scanSourceDigest71), { exact: true })).toBeVisible();
  await expect(confirm.getByRole("link")).toHaveCount(0);
  expect(requestedPaths).toContain("/api/prowler-imports/71/findings/902/verification");

  await confirm.getByRole("button", { name: "Pin Prowler finding", exact: true }).click();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");

  // 2. Switch to "By imported scan", page scans, browse scan 72, pin finding 910
  await choices.getByRole("combobox", { name: "Browse Prowler results by" }).click();
  await page.getByRole("option", { name: "By imported scan", exact: true }).click();
  expect(requestedPaths).toContain("/api/prowler-imports");
  await choices.getByRole("button", { name: "Load more scans", exact: true }).click();
  expect(requestedPaths).toContain("/api/prowler-imports?after=71");
  await choices.getByRole("button", { name: "Browse findings in scan 72" }).click();
  expect(requestedPaths).toContain("/api/prowler-imports/72/findings");

  await choices.getByRole("button", { name: "Review Prowler finding 910" }).click();
  await expect(confirm.getByText(truncateMiddle(scanSourceDigest72), { exact: true })).toBeVisible();
  await expect(confirm.getByRole("link")).toHaveCount(0);
  await confirm.getByRole("button", { name: "Pin Prowler finding", exact: true }).click();
  await expect(trayCount(form)).toHaveText("2 of 50 selected");
  await expect(form.getByRole("heading", { name: "Prowler scanner results (2 selected)" })).toBeVisible();

  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

  // 3. Submit and verify payload + operator detail page with scan links
  await form.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();

  expect(writes).toHaveLength(1);
  expect(writes[0]?.selections).toEqual([
    { kind: "check", checkId: prowlerCheckId1, evidenceRevisionDigest: digestA },
    { kind: "check", checkId: prowlerCheckId2, evidenceRevisionDigest: digestB },
  ]);

  const pinned = page.getByRole("region", { name: "Pinned Prowler scanner results (2)", exact: true });
  await expect(pinned).toBeVisible();
  await expect(pinned.getByText(pinnedProwlerCheck902.title, { exact: true })).toBeVisible();
  await expect(pinned.getByText("arn:aws:s3:us-west-2:111122223333:bucket/prod-logs")).toBeVisible();
  await expect(pinned.locator('a[href="/prowler-scans/71"]')).toBeVisible();
  // Full-scan list rows keep identifiers out of list rows and surface them in the Inspect panel
  await expect(pinned.getByText(truncateMiddle(scanSourceDigest71), { exact: true })).toHaveCount(0);
  await pinned.getByRole("button", { name: "Inspect", exact: true }).first().click();
  const inspectPanel = page.getByRole("region", { name: pinnedProwlerCheck902.title, exact: true });
  await expect(inspectPanel).toBeVisible();
  await expect(inspectPanel.getByText(truncateMiddle(digestA), { exact: true })).toBeVisible();
  await expect(inspectPanel.getByText(truncateMiddle(scanSourceDigest71), { exact: true })).toBeVisible();
  await expect(inspectPanel.getByText(truncateMiddle(prowlerCheckId1), { exact: true })).toBeVisible();
  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);
});

test("assigned reviewer reads pinned full-scan Prowler checks and legacy projections with zero operator catalog or prowler-imports calls", { tag: "@narrow" }, async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));

  let forbiddenCalls = 0;
  const trap = (route: Parameters<Parameters<Page["route"]>[1]>[0]) => {
    forbiddenCalls += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  };
  await page.route(/\/api\/controls(?:\/|\?|$)/, trap);
  await page.route(/\/api\/prowler-imports(?:\/|\?|$)/, trap);
  await page.route(/\/api\/checks(?:\/|\?|$)/, trap);
  await page.route(/\/api\/external-findings(?:\/|\?|$)/, trap);
  await page.route(/\/api\/workspace\/members(?:\/|\?|$)/, trap);

  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        engagement,
        selections: [
          { kind: "check", checkId: prowlerCheckId1, evidenceRevisionDigest: digestA, title: pinnedProwlerCheck902.title },
        ],
        prowlerEvidence: [{ controlId: "12", evidence: prowlerInPeriodCurrentRev }],
      },
    }),
  );
  await page.route(`**/api/audit-engagements/audit-prowler-1/checks/${prowlerCheckId1}/revisions/${encodeURIComponent(digestA)}`, (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        evidenceRevisionDigest: digestA,
        captureDigest: null,
        evidence: pinnedProwlerCheck902,
        exception: null,
        coveredBy: null,
      },
    }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1/feedback*", (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }),
  );

  await page.goto("/?view=engagements&engagement=audit-prowler-1");
  const pinned = page.getByRole("region", { name: "Pinned Prowler scanner results (2)", exact: true });
  await expect(pinned).toBeVisible();
  await expect(pinned.getByText(pinnedProwlerCheck902.title, { exact: true })).toBeVisible();
  await expect(pinned.getByText("Muted in Prowler allowlist; still counts as a failure in openCompliance.")).toBeVisible();
  // Full-scan list row omits inline Identifier chips; legacy row without Inspect preserves its source fingerprint
  await expect(pinned.getByText(truncateMiddle(scanSourceDigest71), { exact: true })).toHaveCount(0);
  await expect(pinned.getByText(truncateMiddle(digestA), { exact: true })).toHaveCount(1);
  await expect(pinned.getByText("Scanner reported: Pass", { exact: true })).toBeVisible();
  // Clicking Inspect surfaces Evidence revision, Source fingerprint, and Check identifiers in PinnedEvidencePanel
  await pinned.getByRole("button", { name: "Inspect", exact: true }).click();
  const inspectPanel = page.getByRole("region", { name: pinnedProwlerCheck902.title, exact: true });
  await expect(inspectPanel).toBeVisible();
  await expect(inspectPanel.getByText(truncateMiddle(digestA), { exact: true })).toBeVisible();
  await expect(inspectPanel.getByText(truncateMiddle(scanSourceDigest71), { exact: true })).toBeVisible();
  await expect(inspectPanel.getByText(truncateMiddle(prowlerCheckId1), { exact: true })).toBeVisible();
  // Reviewer never gets outbound operator links and never calls operator catalogs or /api/prowler-imports
  await expect(pinned.getByRole("link")).toHaveCount(0);
  expect(forbiddenCalls).toBe(0);

  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);
});

test("handles 401, 403, 404, and 409 errors and role gating on full-scan engagement picker and pinned revisions", async ({ page }) => {
  let findingsStatus = 409;
  let reviewStatus = 404;
  let scansStatus = 401;
  let sessionStatus = 200;
  let pinnedStatus = 409;
  let currentAccess: WorkspaceAccess = operator;

  await mockBaseWorkspace(page, operator);
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) =>
    sessionStatus === 200
      ? route.fulfill({ json: currentAccess })
      : route.fulfill({ status: sessionStatus, json: { error: "unauthorized" } }),
  );
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: currentAccess, engagements: [engagement], nextAfter: null } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: currentAccess, controls: [control12], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/12\/prowler-evidence(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: currentAccess, configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/12\/prowler-findings(?:\?|$)/, (route) => {
    if (findingsStatus !== 200) {
      return route.fulfill({ status: findingsStatus, json: { error: "error" } });
    }
    return route.fulfill({
      json: {
        access: currentAccess,
        controlId: "12",
        catalogRuleIds: ["prowler.aws.s3_account_level_public_access_blocks"],
        summary: {
          passingCount: 0,
          failingCount: 1,
          exceptedCount: 0,
          insufficientEvidenceCount: 0,
          notAssessedCount: 0,
          hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [fullScanFinding902],
        nextAfter: null,
      },
    });
  });
  await page.route("**/api/prowler-imports/71/findings/902/verification", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.route(`**/api/checks/${prowlerCheckId1}/review`, (route) =>
    route.fulfill({ status: reviewStatus, json: { error: "error" } }),
  );
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ status: scansStatus, json: { error: "error" } }),
  );

  // 1. 409 on control prowler-findings -> Retry recovers; 404 and 409 on check review surface inline errors
  const form = await openFilledCreateForm(page);
  await form.getByRole("button", { name: "Choose Prowler results", exact: true }).click();
  const choices = form.getByRole("region", { name: "Prowler scanner results choices", exact: true });
  await choices.getByRole("button", { name: `Browse Prowler results for ${control12.title}` }).click();
  await expect(choices.getByRole("alert")).toBeVisible();

  findingsStatus = 200;
  await choices.getByRole("button", { name: "Retry", exact: true }).click();
  await choices.getByRole("button", { name: "Review Prowler finding 902" }).click();
  const confirm = choices.getByRole("region", { name: "Confirm Prowler scan finding", exact: true });
  await confirm.getByRole("button", { name: "Pin Prowler finding", exact: true }).click();
  await expect(confirm.getByRole("alert")).toBeVisible();

  reviewStatus = 409;
  await confirm.getByRole("button", { name: "Pin Prowler finding", exact: true }).click();
  await expect(confirm.getByRole("alert")).toBeVisible();

  // 2. 401 when switching to imported scans triggers session revalidation
  sessionStatus = 401;
  await choices.getByRole("combobox", { name: "Browse Prowler results by" }).click();
  await page.getByRole("option", { name: "By imported scan", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // 3. Engagement detail handles 409 & 404 on pinned Prowler check revision read and recovers on Retry
  sessionStatus = 200;
  scansStatus = 200;
  await page.unroute(/\/api\/prowler-imports(?:\?|$)/);
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: currentAccess, imports: [fullScanSummary71], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: currentAccess,
        engagement,
        selections: [
          { kind: "check", checkId: prowlerCheckId1, evidenceRevisionDigest: digestA, title: pinnedProwlerCheck902.title },
        ],
      },
    }),
  );
  await page.route(`**/api/audit-engagements/audit-prowler-1/checks/${prowlerCheckId1}/revisions/${encodeURIComponent(digestA)}`, (route) => {
    if (pinnedStatus !== 200) {
      return route.fulfill({ status: pinnedStatus, json: { error: "error" } });
    }
    return route.fulfill({
      json: {
        access: currentAccess,
        evidenceRevisionDigest: digestA,
        captureDigest: null,
        evidence: pinnedProwlerCheck902,
        exception: null,
        coveredBy: null,
      },
    });
  });
  await page.route("**/api/audit-engagements/audit-prowler-1/feedback*", (route) =>
    route.fulfill({ json: { access: currentAccess, entries: [], nextBefore: null } }),
  );

  await page.goto("/?view=engagements&engagement=audit-prowler-1");
  const pinned = page.getByRole("region", { name: "Pinned Prowler scanner results (1)", exact: true });
  await expect(pinned.getByRole("alert")).toBeVisible();
  pinnedStatus = 404;
  await pinned.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(pinned.getByRole("alert")).toBeVisible();
  pinnedStatus = 200;
  await pinned.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(pinned.getByText("arn:aws:s3:us-west-2:111122223333:bucket/prod-logs")).toBeVisible();

  // 4. Operator without engagement/prowler capabilities is blocked cleanly with zero /api/prowler-imports calls,
  //    and 403 on optional operator scan-link lookup does not break pinned Prowler check rendering
  let scanReads = 0;
  await page.unroute(/\/api\/prowler-imports(?:\?|$)/);
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    scanReads += 1;
    return route.fulfill({ status: 403, json: { error: "forbidden" } });
  });
  currentAccess = {
    ...operator,
    capabilities: [{ capability: "approval", reach: "workspace" }],
  };
  await page.goto("/?view=engagements&engagement=audit-prowler-1");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(scanReads).toBe(0);

  currentAccess = operator;
  await page.goto("/?view=engagements&engagement=audit-prowler-1");
  const pinnedAfter403 = page.getByRole("region", { name: "Pinned Prowler scanner results (1)", exact: true });
  await expect(pinnedAfter403.getByText("arn:aws:s3:us-west-2:111122223333:bucket/prod-logs")).toBeVisible();
  await expect(pinnedAfter403.getByRole("link")).toHaveCount(0);
});
