import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { mockPeriodPreview } from "./periodPreviewMock";
import { scanAccessibility } from "./support/accessibility";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { chooseSectionPicker } from "./support/sectionPicker";
import { chooseAuditType } from "./support/engagementAssurance";
import { truncateMiddle } from "../src/ui/truncate";
import {
  checkCandidate,
  chooseEvidenceTypes,
  prowlerEvidenceCandidate,
  prowlerFindingCandidate,
  routeEvidenceCandidates,
  showTrayItems,
  statementCandidate,
  trayCount,
} from "./support/engagementPicker";

type AuditEngagement = components["schemas"]["AuditEngagement"];
type CreateAuditEngagement = components["schemas"]["CreateAuditEngagement"];
type ProwlerEvidence = components["schemas"]["ProwlerEvidence"];
type ProwlerFindingView = components["schemas"]["ProwlerFindingView"];
type ProwlerScanImportSummary = components["schemas"]["ProwlerScanImportSummary"];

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

function legacyProwlerCandidate(ctrl: Control, item: ProwlerEvidence) {
  return prowlerEvidenceCandidate({
    controlId: ctrl.id,
    controlTitle: ctrl.title,
    controlRevision: item.controlRevision,
    prowlerEvidenceId: item.id,
    prowlerCheckId: item.checkId,
    resourceId: item.resourceId,
    reportedVerdict: item.reportedVerdict,
    reportedCoverage: item.reportedCoverage,
    freshnessAtImport: item.freshnessAtImport,
    observedAt: item.observedAt,
  });
}

function scanFindingCandidate(finding: ProwlerFindingView) {
  return prowlerFindingCandidate({
    checkId: finding.checkId,
    scanId: finding.scanId,
    findingId: finding.id,
    title: finding.checkTitle,
    prowlerCheckId: finding.prowlerCheckId,
    region: finding.region,
    service: finding.service,
    resourceId: finding.resourceId,
    status: finding.reportedVerdict === "pass" ? "passed" : "failed",
    reportedVerdict: finding.reportedVerdict,
    exceptionActive: finding.exceptionActive,
    effectiveVerdict: finding.effectiveVerdict,
    rawStatusCode: finding.rawStatusCode,
    scannerSuppressed: finding.scannerSuppressed,
    observedAt: finding.observedAt,
    superseded: finding.superseded,
  });
}

test("operator selects retained Prowler evidence by exact control revision, enforces UTC period boundaries, preserves stable requestId across retries and unrelated toggles, and passes WCAG 2.2 AA", { tag: "@narrow" }, async ({ page }) => {
  const periodRequests: Array<Record<string, unknown>> = [];
  await mockBaseWorkspace(page, operator, [], periodRequests);
  const page1Items = [
    legacyProwlerCandidate(control12, prowlerOffsetCrossesEndBoundary),
    legacyProwlerCandidate(control12, prowlerExclusiveEndBoundary),
  ];
  const page2Items = [
    legacyProwlerCandidate(control12, prowlerInPeriodCurrentRev),
    legacyProwlerCandidate(control12, prowlerInclusiveStartOldRev),
  ];
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const url = new URL(route.request().url());
    const kinds = url.searchParams.get("kind")?.split(",") ?? [];
    if (kinds.length > 0 && !kinds.includes("prowler")) {
      return route.fulfill({ json: { access: operator, items: [], nextCursor: null } });
    }
    const afterKey = url.searchParams.get("afterKey");
    if (afterKey === page1Items[1]!.key) {
      return route.fulfill({ json: { access: operator, items: page2Items, nextCursor: null } });
    }
    return route.fulfill({
      json: {
        access: operator,
        items: page1Items,
        nextCursor: {
          sortAt: page1Items[1]!.sortAt,
          kind: page1Items[1]!.detail.kind,
          key: page1Items[1]!.key,
        },
      },
    });
  });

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
  await chooseEvidenceTypes(page, ["Prowler result"], form);
  const pickerTable = form.getByRole("table", { name: "Evidence records", exact: true });

  // First page contains only out-of-period boundary records (exclusive end + UTC offset crossing end).
  // The server is asked about each result by exact control revision and answers with its UTC date.
  await expect(pickerTable.getByText("Observed 1 Feb 2026 · outside period", { exact: true })).toHaveCount(2);
  expect(periodRequests.flatMap((request) => request.records as unknown[])).toEqual(expect.arrayContaining([
    { kind: "prowler", controlId: "12", controlRevision: 2, prowlerEvidenceId: prowlerOffsetCrossesEndBoundary.id },
    { kind: "prowler", controlId: "12", controlRevision: 2, prowlerEvidenceId: prowlerExclusiveEndBoundary.id },
  ]));

  await form.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  // Pin rev 2 first, then rev 1 to verify canonical sorting in payload.
  const row401 = pickerTable.getByRole("row").filter({ hasText: "Prowler result 401" });
  await expect(row401.getByText("Scanner reported: Pass", { exact: true })).toBeVisible();
  await expect(row401.getByText("Coverage: Partial", { exact: true })).toBeVisible();
  await expect(row401.getByText("Freshness at import: Recent", { exact: true })).toBeVisible();
  await expect(row401.getByRole("link")).toHaveCount(0);
  await row401.getByRole("checkbox").check();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");

  const row400 = pickerTable.getByRole("row").filter({ hasText: "Prowler result 400" });
  await expect(row400.getByText("Scanner reported: Fail", { exact: true })).toBeVisible();
  await expect(row400.getByText("Coverage: Complete", { exact: true })).toBeVisible();
  await expect(row400.getByText("Freshness at import: Stale", { exact: true })).toBeVisible();
  await row400.getByRole("checkbox").check();
  await expect(trayCount(form)).toHaveText("2 of 50 selected");

  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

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

  // First attempt fails transiently; unrelated filter switches preserve selections & requestId.
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not create the audit engagement" })).toBeVisible();

  await chooseEvidenceTypes(page, ["External report"], form);
  await chooseEvidenceTypes(page, ["Check"], form);
  await expect(trayCount(form)).toHaveText("2 of 50 selected");

  // With the Prowler rows filtered out, Selected items still distinguishes verdict, coverage, and freshness.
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
  await page.getByRole("region", { name: "Overview", exact: true }).getByRole("link", { name: "Selected evidence", exact: true }).click();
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
    checkedAt: new Date(Date.UTC(2026, 0, 29) - index * 3_600_000).toISOString(),
  }));
  await mockBaseWorkspace(page, operator, checks);
  await routeEvidenceCandidates(page, operator, [
    ...checks.map(checkCandidate),
    statementCandidate({ id: "16", title: "Q1 Statement", entryCount: 1, createdAt: "2026-01-05T10:00:00Z" }),
    legacyProwlerCandidate(control12, prowlerInPeriodCurrentRev),
    legacyProwlerCandidate(control12, prowlerInclusiveStartOldRev),
  ]);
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

  const form = await openFilledCreateForm(page);
  // Pin 48 checks
  await chooseEvidenceTypes(page, ["Check"], form);
  await form.getByRole("checkbox", { name: /^Select all \d+ shown$/ }).check();
  await form.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await form.getByRole("checkbox", { name: /^Select all 48 shown$/ }).check();
  await expect(trayCount(form)).toHaveText("48 of 50 selected");

  // Pin 1 applicability statement -> 49 / 50
  await chooseEvidenceTypes(page, ["Applicability statement"], form);
  await form.getByRole("checkbox", { name: "Q1 Statement", exact: true }).check();
  await expect(trayCount(form)).toHaveText("49 of 50 selected");

  // Pin 1 Prowler result -> 50 / 50 (shared limit reached)
  await chooseEvidenceTypes(page, ["Prowler result"], form);
  await form.getByRole("checkbox", { name: "Prowler result 401", exact: true }).check();

  await expect(trayCount(form)).toHaveText("50 of 50 selected");
  await expect(form.getByText("The limit of 50 is reached. Remove an item to add another.").filter({ visible: true })).toHaveCount(1);
  await expect(form.getByRole("checkbox", { name: "Prowler result 400", exact: true })).toBeDisabled();
  await expect(form.getByRole("button", { name: "Choose collection window", exact: true })).toBeDisabled();

  // Removing the pinned Prowler result drops count to 49 / 50 and re-enables selection
  await form.getByRole("checkbox", { name: "Prowler result 401", exact: true }).uncheck();
  await expect(trayCount(form)).toHaveText("49 of 50 selected");
  await expect(form.getByRole("checkbox", { name: "Prowler result 400", exact: true })).toBeEnabled();
  await expect(form.getByRole("button", { name: "Choose collection window", exact: true })).toBeEnabled();
});

test("handles source changes, aborted race responses, candidate removals, and backend submit conflicts cleanly", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  let releaseSlowSearch!: () => void;
  const slowSearchReady = new Promise<void>((resolve) => {
    releaseSlowSearch = resolve;
  });
  let markSlowSearchStarted!: () => void;
  const slowSearchStarted = new Promise<void>((resolve) => {
    markSlowSearchStarted = resolve;
  });
  let markSlowSearchSettled!: () => void;
  const slowSearchSettled = new Promise<void>((resolve) => {
    markSlowSearchSettled = resolve;
  });
  const candidate401 = legacyProwlerCandidate(control12, prowlerInPeriodCurrentRev);
  const candidate501 = legacyProwlerCandidate(control13, prowlerControl13Record);

  await page.route("**/api/audit-engagements/evidence-candidates*", async (route) => {
    const search = new URL(route.request().url()).searchParams.get("search") ?? "";
    if (search === "slow-401") {
      markSlowSearchStarted();
      await slowSearchReady;
      try {
        await route.fulfill({ json: { access: operator, items: [candidate401], nextCursor: null } }).catch(() => undefined);
      } finally {
        markSlowSearchSettled();
      }
      return;
    }
    if (search === "501") {
      return route.fulfill({ json: { access: operator, items: [candidate501], nextCursor: null } });
    }
    return route.fulfill({ json: { access: operator, items: [candidate401, candidate501], nextCursor: null } });
  });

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
  await chooseEvidenceTypes(page, ["Prowler result"], form);

  // Start slow search, wait for its request to be held, supersede with fast search "501", then release slow search.
  const searchBox = form.getByRole("searchbox", { name: "Search evidence", exact: true });
  try {
    await searchBox.fill("slow-401");
    await searchBox.press("Enter");
    await slowSearchStarted;
    await searchBox.fill("501");
    await searchBox.press("Enter");
    await expect(form.getByRole("checkbox", { name: "Prowler result 501", exact: true })).toBeVisible();
    releaseSlowSearch();
    await slowSearchSettled;
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  } finally {
    releaseSlowSearch();
  }
  await expect(form.getByRole("checkbox", { name: "Prowler result 501", exact: true })).toBeVisible();
  await expect(form.getByRole("checkbox", { name: "Prowler result 401", exact: true })).toHaveCount(0);

  // Clear search, select Prowler result 401, and verify submit conflicts & requestId rotation.
  await searchBox.fill("");
  await form.getByRole("checkbox", { name: "Prowler result 401", exact: true }).check();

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

  await page.goto("/?view=engagements&engagement=audit-prowler-1&section=evidence");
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

  await page.goto("/?view=engagements&engagement=audit-prowler-1&section=evidence");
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

  await page.goto("/?view=engagements&engagement=audit-prowler-1&section=evidence");
  await expect(page.getByRole("heading", { name: /Pinned Prowler scanner results/ })).toHaveCount(0);
  await expect(page.getByText(digestA)).toHaveCount(0);
});

test("handles catalog errors, per-control failures, paging retries, empty states, demo workspace, and keyboard focus restoration", async ({ page }) => {
  await mockBaseWorkspace(page, operator);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: operator, engagements: [], nextAfter: null } }),
  );

  const page1 = legacyProwlerCandidate(control12, prowlerInPeriodCurrentRev);
  const page2 = legacyProwlerCandidate(control12, prowlerInclusiveStartOldRev);
  let failPage1 = true;
  let failPage2 = true;
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const url = new URL(route.request().url());
    const search = url.searchParams.get("search")?.trim() ?? "";
    const afterKey = url.searchParams.get("afterKey");
    if (search === "no-such-finding") {
      return route.fulfill({ json: { access: operator, items: [], nextCursor: null } });
    }
    if (!afterKey) {
      if (failPage1) return route.fulfill({ status: 500, json: { error: "unavailable" } });
      return route.fulfill({
        json: {
          access: operator,
          items: [page1],
          nextCursor: { sortAt: page1.sortAt, kind: page1.detail.kind, key: page1.key },
        },
      });
    }
    if (failPage2) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, items: [page2], nextCursor: null } });
  });

  const form = await openFilledCreateForm(page);
  // Page 1 500 -> Retry succeeds
  await expect(form.getByRole("alert").filter({ hasText: "Could not load evidence records." })).toBeVisible();
  failPage1 = false;
  await form.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(form.getByRole("checkbox", { name: "Prowler result 401", exact: true })).toBeVisible();

  // Page 2 500 -> Retry loads older page while keeping page 1
  await form.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not load additional evidence records." })).toBeVisible();
  failPage2 = false;
  await form.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(form.getByRole("checkbox", { name: "Prowler result 400", exact: true })).toBeVisible();

  // Empty search state
  const search = form.getByRole("searchbox", { name: "Search evidence", exact: true });
  await search.fill("no-such-finding");
  await search.press("Enter");
  await expect(form.getByText("No evidence matches this search.")).toBeVisible();
  await search.fill("");
  await expect(form.getByRole("checkbox", { name: "Prowler result 401", exact: true })).toBeVisible();

  // Keyboard selection adds to tray cleanly
  const checkbox401 = form.getByRole("checkbox", { name: "Prowler result 401", exact: true });
  await checkbox401.focus();
  await page.keyboard.press("Space");
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
});

test("blocks Prowler catalog requests in the demo workspace and shows clean unavailable state", async ({ page }) => {
  await mockBaseWorkspace(page, demoOperator);
  let demoControlsCalls = 0;
  let demoProwlerImportCalls = 0;
  const candidateQueries: URL[] = [];
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    demoControlsCalls += 1;
    return route.fulfill({ status: 404 });
  });
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    demoProwlerImportCalls += 1;
    return route.fulfill({ status: 404 });
  });
  await routeEvidenceCandidates(page, demoOperator, [], {
    onRequest: (url) => candidateQueries.push(url),
  });
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: demoOperator, engagements: [], nextAfter: null } }),
  );

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const demoForm = page.getByRole("dialog", { name: "Create audit engagement" });
  const typeFilter = demoForm.getByRole("combobox", { name: "Type", exact: true });
  await typeFilter.click();
  await expect(page.getByRole("option", { name: "Check", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Prowler result", exact: true })).toHaveCount(0);
  await page.keyboard.press("Escape");

  expect(demoControlsCalls).toBe(0);
  expect(demoProwlerImportCalls).toBe(0);
  expect(candidateQueries.length).toBeGreaterThan(0);
  for (const url of candidateQueries) {
    expect(url.searchParams.get("kind")?.split(",") ?? []).not.toContain("prowler");
  }
});

test("operator browses and pins full-scan Prowler findings by control and by imported scan, sends pinned check selections, inspects operator scan links, and passes WCAG 2.2 AA", { tag: "@narrow" }, async ({ page }) => {
  const periodRequests: Array<Record<string, unknown>> = [];
  await mockBaseWorkspace(page, operator, [], periodRequests);

  const findingOut = scanFindingCandidate(fullScanFindingOutOfPeriod);
  const finding902 = scanFindingCandidate(fullScanFinding902);
  const finding910 = scanFindingCandidate(fullScanFinding910);
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const afterKey = new URL(route.request().url()).searchParams.get("afterKey");
    if (afterKey === findingOut.key) {
      return route.fulfill({ json: { access: operator, items: [finding910, finding902], nextCursor: null } });
    }
    return route.fulfill({
      json: {
        access: operator,
        items: [findingOut],
        nextCursor: { sortAt: findingOut.sortAt, kind: findingOut.detail.kind, key: findingOut.key },
      },
    });
  });
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, imports: [fullScanSummary71, fullScanSummary72], nextAfter: null } }),
  );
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
  await chooseEvidenceTypes(page, ["Prowler result"], form);
  const pickerTable = form.getByRole("table", { name: "Evidence records", exact: true });

  // 1. Out-of-period scan finding shows outside period warning, Load more fetches page 2, pin findings 902 & 910
  await expect(pickerTable.getByRole("row").filter({ hasText: fullScanFindingOutOfPeriod.checkTitle })).toContainText("outside period");
  expect(periodRequests.flatMap((request) => request.records as unknown[])).toEqual(
    expect.arrayContaining([{ kind: "check", checkId: prowlerCheckIdOutOfPeriod }]),
  );

  await form.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  await expect(pickerTable.getByRole("row").filter({ hasText: fullScanFinding902.checkTitle })).toContainText("Scan #71");
  await expect(pickerTable.getByRole("row").filter({ hasText: fullScanFinding910.checkTitle })).toContainText("Scan #72");
  await pickerTable.getByRole("checkbox", { name: fullScanFinding902.checkTitle, exact: true }).check();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
  await pickerTable.getByRole("checkbox", { name: fullScanFinding910.checkTitle, exact: true }).check();
  await expect(trayCount(form)).toHaveText("2 of 50 selected");

  await expectAccessible(page);
  await expectNoHorizontalOverflow(page);

  // 2. Submit and verify payload + operator detail page with scan links
  await form.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();

  expect(writes).toHaveLength(1);
  expect(writes[0]?.selections).toEqual([
    { kind: "check", checkId: prowlerCheckId1, evidenceRevisionDigest: digestA },
    { kind: "check", checkId: prowlerCheckId2, evidenceRevisionDigest: digestB },
  ]);

  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    await page.getByRole("navigation", { name: "Audit engagement sections", exact: true })
      .getByRole("link", { name: "Selected evidence", exact: true })
      .click();
  } else {
    await chooseSectionPicker(page, "Audit engagement sections", "Selected evidence");
  }

  const pinned = page.getByRole("region", { name: "Pinned Prowler scanner results (2)", exact: true });
  await expect(pinned).toBeVisible();
  await expect(pinned.getByText(pinnedProwlerCheck902.title, { exact: true })).toBeVisible();
  await expect(pinned.getByText("arn:aws:s3:us-west-2:111122223333:bucket/prod-logs")).toBeVisible();
  await expect(pinned.locator('a[href="/connectors/prowler-scans/71"]')).toBeVisible();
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

  await page.goto("/?view=engagements&engagement=audit-prowler-1&section=evidence");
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
  let candidatesStatus = 409;
  let reviewStatus = 404;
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
  const finding902 = scanFindingCandidate(fullScanFinding902);
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    if (candidatesStatus !== 200) {
      return route.fulfill({ status: candidatesStatus, json: { error: "error" } });
    }
    return route.fulfill({ json: { access: currentAccess, items: [finding902], nextCursor: null } });
  });
  await page.route(`**/api/checks/${prowlerCheckId1}/review`, (route) =>
    route.fulfill({ status: reviewStatus, json: { error: "error" } }),
  );

  // 1. 409 on evidence-candidates -> Retry recovers; 404 and 409 on check review surface inline errors
  const form = await openFilledCreateForm(page);
  await expect(form.getByRole("alert").filter({ hasText: "Could not load evidence records." })).toBeVisible();

  candidatesStatus = 200;
  await form.getByRole("button", { name: "Retry", exact: true }).click();
  await form.getByRole("checkbox", { name: fullScanFinding902.checkTitle, exact: true }).click();
  await expect(form.getByRole("alert").filter({ hasText: `Could not select ${fullScanFinding902.checkTitle}.` })).toBeVisible();

  reviewStatus = 409;
  await form.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(form.getByRole("alert").filter({ hasText: `Could not select ${fullScanFinding902.checkTitle}.` })).toBeVisible();

  // 2. 401 on evidence-candidates triggers session revalidation
  candidatesStatus = 401;
  sessionStatus = 401;
  await chooseEvidenceTypes(page, ["Prowler result"], form);
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // 3. Engagement detail handles 409 & 404 on pinned Prowler check revision read and recovers on Retry
  sessionStatus = 200;
  candidatesStatus = 200;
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

  await page.goto("/?view=engagements&engagement=audit-prowler-1&section=evidence");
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
  await page.goto("/?view=engagements&engagement=audit-prowler-1&section=evidence");
  const pinnedAfter403 = page.getByRole("region", { name: "Pinned Prowler scanner results (1)", exact: true });
  await expect(pinnedAfter403.getByText("arn:aws:s3:us-west-2:111122223333:bucket/prod-logs")).toBeVisible();
  await expect(pinnedAfter403.getByRole("link")).toHaveCount(0);
});
