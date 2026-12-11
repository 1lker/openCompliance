import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  FindingVerificationReceipt,
  ProwlerCatalogResponse,
  ProwlerFindingsPage,
  ProwlerFindingView,
  ProwlerScanImportDetailResponse,
  ProwlerScanImportSummary,
  ProwlerScopeAssessmentView,
} from "../src/prowler-scans/prowlerRecordTransport";
import { truncateMiddle } from "../src/ui/truncate";

const ACCOUNT_ID = "111122223333";
const REPORT_JSON = JSON.stringify([
  {
    class_uid: 2004,
    status_code: "PASS",
    cloud: { provider: "aws", region: "us-east-1", account: { uid: ACCOUNT_ID } },
    metadata: { version: "1.5.0", event_code: "s3_account_level_public_access_blocks", product: { uid: "prowler", version: "5.54.0" } },
    resources: [{ uid: `arn:aws:s3:us-east-1:${ACCOUNT_ID}:account` }],
  },
]);
const REPORT_BYTES = Buffer.from(REPORT_JSON, "utf-8");
const REPORT_SHA256 = `sha256:${createHash("sha256").update(REPORT_BYTES).digest("hex")}`;

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
  ],
};

const administrator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "alex-chen",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-haddad",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [
    { capability: "contribution", reach: "own_controls" },
  ],
};

const contributor: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "sam-patel",
  role: "operator",
  presets: ["contributor"],
  capabilities: [
    { capability: "contribution", reach: "assigned_work" },
  ],
};

const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const tester: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "lena-fischer",
  role: "tester",
};

const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-alvarez",
  role: "participant",
};

const demoOperator: WorkspaceAccess = {
  workspaceId: "demo",
  memberId: "demo-operator",
  role: "operator",
};

function makeScanSummary(overrides: Partial<ProwlerScanImportSummary> = {}): ProwlerScanImportSummary {
  return {
    id: "77",
    sourceDigest: REPORT_SHA256,
    sourceSizeBytes: REPORT_BYTES.byteLength,
    fileName: "aws-prod-2026-12-06.ocsf.json",
    scannerVersion: "5.54.0",
    ocsfSchemaVersion: "1.5.0",
    accountId: ACCOUNT_ID,
    accountSource: "aws_connector",
    observedFrom: "2026-12-06T09:00:00Z",
    observedAt: "2026-12-06T09:15:00Z",
    findingCount: 3,
    passedCount: 1,
    failedCount: 2,
    mutedCount: 1,
    insufficientEvidenceCount: 0,
    expectedChecks: [
      "s3_account_level_public_access_blocks",
      "cloudtrail_multi_region_enabled",
      "iam_root_hardware_mfa_enabled",
    ],
    expectedRegions: ["us-east-1", "eu-west-1"],
    expectedServices: ["s3", "cloudtrail", "iam"],
    importedByMemberId: "priya-shah",
    importedAt: "2026-12-06T09:20:00Z",
    isLatestByObservationTime: true,
    supersededByScanId: null,
    ...overrides,
  };
}

const sampleAssessments: ProwlerScopeAssessmentView[] = [
  {
    itemKind: "check",
    itemKey: "s3_account_level_public_access_blocks",
    catalogRuleId: "aws.s3-account-public-access-block",
    assessmentState: "assessed",
    verdict: "passed",
    effectiveVerdict: "passed",
    findingCount: 1,
    passedCount: 1,
    failedCount: 0,
    mutedCount: 0,
    exceptedCount: 0,
    insufficientEvidenceCount: 0,
  },
  {
    itemKind: "check",
    itemKey: "iam_root_hardware_mfa_enabled",
    catalogRuleId: "aws.iam-root-mfa",
    assessmentState: "not_assessed",
    verdict: null,
    effectiveVerdict: null,
    findingCount: 0,
    passedCount: 0,
    failedCount: 0,
    mutedCount: 0,
    exceptedCount: 0,
    insufficientEvidenceCount: 0,
  },
  {
    itemKind: "check_region",
    itemKey: "cloudtrail_multi_region_enabled@us-east-1",
    catalogRuleId: "aws.cloudtrail-multi-region",
    assessmentState: "assessed",
    verdict: "failed",
    effectiveVerdict: "failed",
    findingCount: 1,
    passedCount: 0,
    failedCount: 1,
    mutedCount: 1,
    exceptedCount: 0,
    insufficientEvidenceCount: 0,
  },
  {
    itemKind: "check_region",
    itemKey: "cloudtrail_multi_region_enabled@eu-west-1",
    catalogRuleId: "aws.cloudtrail-multi-region",
    assessmentState: "not_assessed",
    verdict: null,
    effectiveVerdict: null,
    findingCount: 0,
    passedCount: 0,
    failedCount: 0,
    mutedCount: 0,
    exceptedCount: 0,
    insufficientEvidenceCount: 0,
  },
  {
    itemKind: "region",
    itemKey: "us-east-1",
    catalogRuleId: null,
    assessmentState: "assessed",
    verdict: "failed",
    effectiveVerdict: "failed",
    findingCount: 2,
    passedCount: 1,
    failedCount: 1,
    mutedCount: 1,
    exceptedCount: 0,
    insufficientEvidenceCount: 0,
  },
  {
    itemKind: "service",
    itemKey: "s3",
    catalogRuleId: null,
    assessmentState: "assessed",
    verdict: "passed",
    effectiveVerdict: "passed",
    findingCount: 1,
    passedCount: 1,
    failedCount: 0,
    mutedCount: 0,
    exceptedCount: 0,
    insufficientEvidenceCount: 0,
  },
];

const findingPassed: ProwlerFindingView = {
  id: "f-1",
  scanId: "77",
  findingIndex: 0,
  findingUid: `prowler-aws-s3_account_level_public_access_blocks-${ACCOUNT_ID}-us-east-1-1`,
  prowlerCheckId: "s3_account_level_public_access_blocks",
  catalogRuleId: "aws.s3-account-public-access-block",
  catalogRuleVersion: "1",
  region: "us-east-1",
  service: "s3",
  resourceId: `arn:aws:s3:us-east-1:${ACCOUNT_ID}:account`,
  resourceType: "AwsAccount",
  checkTitle: "S3 account-level Block Public Access enabled",
  observedAt: "2026-12-06T09:05:00Z",
  rawStatusCode: "PASS",
  scannerSuppressed: false,
  suppressionNote: null,
  reportedVerdict: "pass",
  exceptionActive: false,
  effectiveVerdict: "passed",
  countsAsFailure: false,
  superseded: false,
  supersededByScanId: null,
  checkId: "prowler-s3-block-public-0001",
};

const findingMutedFailed: ProwlerFindingView = {
  id: "f-2",
  scanId: "77",
  findingIndex: 1,
  findingUid: `prowler-aws-cloudtrail_multi_region_enabled-${ACCOUNT_ID}-us-east-1-2`,
  prowlerCheckId: "cloudtrail_multi_region_enabled",
  catalogRuleId: "aws.cloudtrail-multi-region",
  catalogRuleVersion: "1",
  region: "us-east-1",
  service: "cloudtrail",
  resourceId: `arn:aws:cloudtrail:us-east-1:${ACCOUNT_ID}:trail/org-main`,
  resourceType: "AwsCloudTrailTrail",
  checkTitle: "CloudTrail multi-region logging enabled",
  observedAt: "2026-12-06T09:10:00Z",
  rawStatusCode: "MUTED",
  scannerSuppressed: true,
  suppressionNote: "Scanner mutelist suppressed this finding; requires an approved Open Compliance exception.",
  reportedVerdict: "fail",
  exceptionActive: false,
  effectiveVerdict: "failed",
  countsAsFailure: true,
  superseded: false,
  supersededByScanId: null,
  checkId: "prowler-cloudtrail-multi-0002",
};

const findingPage2: ProwlerFindingView = {
  id: "f-3",
  scanId: "77",
  findingIndex: 2,
  findingUid: `prowler-aws-iam_root_hardware_mfa_enabled-${ACCOUNT_ID}-us-east-1-3`,
  prowlerCheckId: "iam_root_hardware_mfa_enabled",
  catalogRuleId: "aws.iam-root-mfa",
  catalogRuleVersion: "1",
  region: "us-east-1",
  service: "iam",
  resourceId: `arn:aws:iam::${ACCOUNT_ID}:root`,
  resourceType: "AwsIamUser",
  checkTitle: "IAM root account hardware MFA enabled",
  observedAt: "2026-12-06T09:15:00Z",
  rawStatusCode: "FAIL",
  scannerSuppressed: false,
  suppressionNote: null,
  reportedVerdict: "fail",
  exceptionActive: true,
  effectiveVerdict: "excepted",
  countsAsFailure: false,
  superseded: true,
  supersededByScanId: "88",
  checkId: "prowler-iam-root-mfa-0003",
};

const verificationReceiptF1: FindingVerificationReceipt = {
  format: "open-compliance.prowler-finding.v1",
  finding: {
    sourceDigest: REPORT_SHA256,
    findingIndex: 0,
    findingUid: findingPassed.findingUid,
    scannerVersion: "5.54.0",
    ocsfSchemaVersion: "1.5.0",
    accountId: ACCOUNT_ID,
    prowlerCheckId: findingPassed.prowlerCheckId,
    region: findingPassed.region,
    service: findingPassed.service,
    resourceId: findingPassed.resourceId,
    observedAt: findingPassed.observedAt,
    rawStatusCode: findingPassed.rawStatusCode,
    scannerSuppressed: false,
    reportedVerdict: "pass",
    checkId: findingPassed.checkId,
  },
};

function makeCatalogResponse(access: WorkspaceAccess): ProwlerCatalogResponse {
  return {
    access,
    version: "5.54.0",
    supportedVersionRange: "5.51.0..=5.54.0",
    supportedReleases: [
      {
        version: "5.54.0",
        releaseDate: "2026-11-15",
        ocsfVersion: "1.5.0",
        releaseNotesUrl: "https://github.com/prowler-cloud/prowler/releases/tag/5.54.0",
        reportingDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/reporting.mdx",
        mutelistDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/mutelist.mdx",
        ocsfSchemaUrl: "https://schema.ocsf.io/1.5.0/classes/detection_finding",
      },
    ],
    checks: [
      {
        prowlerCheckId: "s3_account_level_public_access_blocks",
        service: "s3",
        scopeKind: "global",
        minProwlerVersion: "5.51.0",
        catalogRuleId: "aws.s3-account-public-access-block",
        catalogRuleVersion: "1",
        matchedControls: [{ controlId: "12", title: "Protect S3 buckets from public access" }],
      },
      {
        prowlerCheckId: "cloudtrail_multi_region_enabled",
        service: "cloudtrail",
        scopeKind: "regional",
        minProwlerVersion: "5.51.0",
        catalogRuleId: "aws.cloudtrail-multi-region",
        catalogRuleVersion: "1",
        matchedControls: [{ controlId: "40", title: "Centralised AWS audit logging" }],
      },
      {
        prowlerCheckId: "iam_root_hardware_mfa_enabled",
        service: "iam",
        scopeKind: "global",
        minProwlerVersion: "5.51.0",
        catalogRuleId: "aws.iam-root-mfa",
        catalogRuleVersion: "1",
        matchedControls: [{ controlId: "15", title: "Root account MFA protection" }],
      },
      {
        prowlerCheckId: "s3_bucket_object_lock",
        service: "s3",
        scopeKind: "regional",
        minProwlerVersion: "5.51.0",
        catalogRuleId: null,
        catalogRuleVersion: null,
        matchedControls: [],
      },
    ],
    services: ["s3", "cloudtrail", "iam"],
  };
}

function makeDetailResponse(
  access: WorkspaceAccess,
  overrides: Partial<ProwlerScanImportSummary> = {},
  assessments: ProwlerScopeAssessmentView[] = sampleAssessments,
): ProwlerScanImportDetailResponse {
  return {
    access,
    import: makeScanSummary(overrides),
    scopeAssessments: assessments,
    frameworkSuggestions: {
      total: 0,
      pending: 0,
      confirmed: 0,
      dismissed: 0,
    },
  };
}

async function mockBaseSession(
  page: Page,
  access: WorkspaceAccess,
  options: {
    sessionStatus?: number;
  } = {},
) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    if (options.sessionStatus && options.sessionStatus !== 200) {
      return route.fulfill({ status: options.sessionStatus, json: { error: "unauthorized" } });
    }
    return route.fulfill({ json: access });
  });
  await page.route("**/api/example/roster", (route) =>
    route.fulfill({
      json: {
        workspaceId: access.workspaceId,
        members: [
          { memberId: "priya-shah", displayName: "Priya Shah", role: "operator" },
          { memberId: "alex-chen", displayName: "Alex Chen", role: "operator" },
          { memberId: "omar-haddad", displayName: "Omar Haddad", role: "operator" },
        ],
      },
    }),
  );
  // Fallback mocks for other routes in case a non-admitted role is redirected to its start view.
  await page.route("**/api/overview*", (route) =>
    route.fulfill({
      json: {
        access,
        workspace: { id: access.workspaceId, name: "Northwind" },
        counts: { total: 0, passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 0 },
        recentChecks: [],
      },
    }),
  );
  await page.route("**/api/my-work*", (route) =>
    route.fulfill({ json: { access, items: [] } }),
  );
  await page.route("**/api/audit-engagements*", (route) =>
    route.fulfill({ json: { access, engagements: [], nextBefore: null } }),
  );
  await page.route("**/api/external-findings*", (route) =>
    route.fulfill({ json: { access, findings: [], nextBefore: null } }),
  );
  await page.route("**/api/program/policies*", (route) =>
    route.fulfill({ json: { access, policies: [], nextBefore: null } }),
  );
  await page.route("**/api/prowler-imports/*/framework-suggestions*", (route) =>
    route.fulfill({ json: { access, suggestions: [], nextAfter: null } }),
  );
}

test("renders scan record facts, expected scope (assessed and not assessed), supersession link, and filters findings from scope", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  const findingUrls: URL[] = [];
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({
      json: makeDetailResponse(complianceManager, {
        isLatestByObservationTime: false,
        supersededByScanId: "88",
      }),
    }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) => {
    const url = new URL(route.request().url());
    findingUrls.push(url);
    const items = url.searchParams.get("checkId") === "cloudtrail_multi_region_enabled"
      ? [findingMutedFailed]
      : [findingPassed, findingMutedFailed];
    const body: ProwlerFindingsPage = {
      access: complianceManager,
      findings: items,
      nextAfter: null,
    };
    return route.fulfill({ json: body });
  });

  await page.goto("/prowler-scans/77");

  // Breadcrumb links back to /prowler-scans register.
  await expect(
    page
      .getByRole("navigation", { name: "Prowler scan navigation" })
      .getByRole("link", { name: "Prowler scans", exact: true }),
  ).toHaveAttribute("href", "/connectors/prowler-scans");

  // Facts strip surfaces account, Prowler version, observed window, and counts.
  const facts = page.getByLabel("Prowler scan key facts");
  await expect(facts).toContainText(ACCOUNT_ID);
  await expect(facts).toContainText("5.54.0");
  await expect(facts).toContainText("1.5.0");
  await expect(facts).toContainText("3 findings");

  // Superseded scan links to the superseding scan.
  await expect(page.getByRole("link", { name: /Open newer scan/i })).toHaveAttribute("href", "/connectors/prowler-scans/88");

  // Expected scope renders both assessed items and not_assessed items without treating not_assessed as passing.
  const scopeSection = page.getByRole("region", { name: "Expected scope" });
  await expect(scopeSection).toContainText("s3_account_level_public_access_blocks");
  await expect(scopeSection).toContainText("iam_root_hardware_mfa_enabled");
  await expect(scopeSection).toContainText("cloudtrail_multi_region_enabled@eu-west-1");

  const notAssessedRow = scopeSection.getByRole("row", { name: /iam_root_hardware_mfa_enabled/ });
  await expect(notAssessedRow).toContainText(/Not assessed/i);
  await expect(notAssessedRow).not.toContainText(/\bPassed\b/);

  // Filter Expected scope to Not assessed only.
  await scopeSection.getByRole("radio", { name: "Not assessed", exact: true }).click();
  await expect(scopeSection.getByRole("row", { name: /iam_root_hardware_mfa_enabled/ })).toBeVisible();
  await expect(scopeSection.getByRole("row", { name: /s3_account_level_public_access_blocks/ })).toHaveCount(0);

  // Switch back to All and jump from an assessed check_region row to filtered Findings.
  await scopeSection.getByRole("radio", { name: "All", exact: true }).click();
  const assessedCheckRegionRow = scopeSection.getByRole("row", { name: /cloudtrail_multi_region_enabled@us-east-1/ });
  await assessedCheckRegionRow.getByRole("button", { name: "View findings" }).click();

  await expect.poll(() =>
    findingUrls.some(
      (url) =>
        url.searchParams.get("checkId") === "cloudtrail_multi_region_enabled"
        && url.searchParams.get("region") === "us-east-1",
    ),
  ).toBe(true);
  await expect(page).toHaveURL(/checkId=cloudtrail_multi_region_enabled/);
  await expect(page).toHaveURL(/region=us-east-1/);
});

test("sends all findings filter query parameters, renders muted failure note, and pages via after cursor", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  const findingRequests: URL[] = [];
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ json: makeDetailResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) => {
    const url = new URL(route.request().url());
    findingRequests.push(url);
    const after = url.searchParams.get("after");
    const hasFilter = ["checkId", "region", "service", "verdict", "suppressed", "controlId"]
      .some((key) => url.searchParams.has(key));
    const body: ProwlerFindingsPage = after === "f-2"
      ? { access: complianceManager, findings: [findingPage2], nextAfter: null }
      : hasFilter
        ? { access: complianceManager, findings: [findingMutedFailed], nextAfter: null }
        : { access: complianceManager, findings: [findingPassed, findingMutedFailed], nextAfter: "f-2" };
    return route.fulfill({ json: body });
  });

  await page.goto("/prowler-scans/77");

  const findingsSection = page.getByRole("region", { name: "Findings" });
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toBeVisible();
  await expect(findingsSection.getByText(findingMutedFailed.checkTitle)).toBeVisible();

  // Muted failing finding shows Failed and its scanner suppression indicator.
  const mutedRow = findingsSection.getByRole("row", { name: /CloudTrail multi-region logging enabled/ });
  await expect(mutedRow).toContainText("Failed");
  await expect(mutedRow).toContainText(/Suppressed/i);

  // Page forward via Pagination -> sends ?after=f-2, then page back to page 1.
  const pagination = findingsSection.getByRole("navigation", { name: "Findings pagination" });
  await pagination.getByRole("button", { name: /next/i }).click();
  await expect(findingsSection.getByText(findingPage2.checkTitle)).toBeVisible();
  expect(findingRequests.some((url) => url.searchParams.get("after") === "f-2")).toBe(true);
  await expect(page).toHaveURL(/after=f-2/);

  await pagination.getByRole("button", { name: /previous/i }).click();
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toBeVisible();
  await expect(page).not.toHaveURL(/after=/);

  // Apply all 6 API filters and verify every query parameter reaches GET /api/prowler-imports/77/findings.
  await findingsSection.getByRole("button", { name: /^Prowler check/ }).click();
  await page.getByRole("option", { name: "cloudtrail_multi_region_enabled", exact: true }).click();
  await expect.poll(() =>
    findingRequests.some((url) => url.searchParams.get("checkId") === "cloudtrail_multi_region_enabled"),
  ).toBe(true);

  await findingsSection.getByRole("button", { name: /^AWS region/ }).click();
  await page.getByRole("option", { name: "us-east-1", exact: true }).click();
  await expect.poll(() =>
    findingRequests.some(
      (url) =>
        url.searchParams.get("checkId") === "cloudtrail_multi_region_enabled"
        && url.searchParams.get("region") === "us-east-1",
    ),
  ).toBe(true);

  await findingsSection.getByRole("button", { name: /^AWS service/ }).click();
  await page.getByRole("option", { name: "cloudtrail", exact: true }).click();
  await expect.poll(() =>
    findingRequests.some((url) => url.searchParams.get("service") === "cloudtrail"),
  ).toBe(true);

  await findingsSection.getByRole("combobox", { name: /^Reported verdict/ }).click();
  await page.getByRole("option", { name: "Failed", exact: true }).click();
  await expect.poll(() =>
    findingRequests.some((url) => url.searchParams.get("verdict") === "fail"),
  ).toBe(true);

  await findingsSection.getByRole("combobox", { name: /^Scanner suppression/ }).click();
  await page.getByRole("option", { name: "Suppressed by scanner", exact: true }).click();
  await expect.poll(() =>
    findingRequests.some((url) => url.searchParams.get("suppressed") === "true"),
  ).toBe(true);

  await findingsSection.getByRole("button", { name: /^Control/ }).click();
  await page.getByRole("option", { name: "Centralised AWS audit logging", exact: true }).click();
  await expect.poll(() => {
    const last = findingRequests.at(-1);
    return (
      last?.searchParams.get("checkId") === "cloudtrail_multi_region_enabled"
      && last?.searchParams.get("region") === "us-east-1"
      && last?.searchParams.get("service") === "cloudtrail"
      && last?.searchParams.get("verdict") === "fail"
      && last?.searchParams.get("suppressed") === "true"
      && last?.searchParams.get("controlId") === "40"
      && !last?.searchParams.has("after")
    );
  }).toBe(true);

  // Clear filters resets every query parameter.
  await findingsSection.getByRole("button", { name: "Clear filters" }).click();
  await expect.poll(() => {
    const last = findingRequests.at(-1);
    return (
      last !== undefined
      && !last.searchParams.has("checkId")
      && !last.searchParams.has("region")
      && !last.searchParams.has("service")
      && !last.searchParams.has("verdict")
      && !last.searchParams.has("suppressed")
      && !last.searchParams.has("controlId")
    );
  }).toBe(true);
});

test("opens finding verification peek, loads receipt endpoint, downloads receipt JSON, and retries on failure", { tag: "@webkit" }, async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let verificationAttempts = 0;
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ json: makeDetailResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        findings: [findingPassed, findingMutedFailed],
        nextAfter: null,
      } satisfies ProwlerFindingsPage,
    }),
  );
  await page.route("**/api/prowler-imports/77/findings/f-1/verification", (route) => {
    verificationAttempts += 1;
    if (verificationAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: verificationReceiptF1 });
  });
  await page.route("**/api/prowler-imports/77/findings/f-2/verification", (route) =>
    route.fulfill({
      json: {
        ...verificationReceiptF1,
        finding: {
          ...verificationReceiptF1.finding,
          findingIndex: findingMutedFailed.findingIndex,
          findingUid: findingMutedFailed.findingUid,
          prowlerCheckId: findingMutedFailed.prowlerCheckId,
          service: findingMutedFailed.service,
          resourceId: findingMutedFailed.resourceId,
          observedAt: findingMutedFailed.observedAt,
          rawStatusCode: findingMutedFailed.rawStatusCode,
          scannerSuppressed: findingMutedFailed.scannerSuppressed,
          reportedVerdict: findingMutedFailed.reportedVerdict,
          checkId: findingMutedFailed.checkId,
        },
      } satisfies FindingVerificationReceipt,
    }),
  );

  await page.goto("/prowler-scans/77");

  const findingsSection = page.getByRole("region", { name: "Findings" });
  const passedRow = findingsSection.getByRole("row", { name: /S3 account-level Block Public Access enabled/ });
  await passedRow.getByRole("button", { name: "Verify" }).click();

  const drawer = page.getByRole("dialog", { name: findingPassed.checkTitle });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("alert")).toBeVisible();

  // Retry recovers and renders receipt fields + evidence link.
  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(drawer).toContainText("open-compliance.prowler-finding.v1");
  await expect(drawer).toContainText(truncateMiddle(REPORT_SHA256));
  await expect(drawer).toContainText(truncateMiddle(findingPassed.checkId));
  await expect(drawer.getByRole("link", { name: /Open recorded check/i })).toHaveAttribute(
    "href",
    `/evidence?check=${encodeURIComponent(findingPassed.checkId)}`,
  );

  // Downloading the receipt JSON yields exact attested receipt JSON.
  const downloadPromise = page.waitForEvent("download");
  await drawer.getByRole("button", { name: "Download receipt JSON" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("prowler-finding-f-1-receipt.json");
  const path = await download.path();
  expect(path).toBeTruthy();
  const downloaded = JSON.parse(await readFile(path!, "utf-8")) as FindingVerificationReceipt;
  expect(downloaded).toEqual(verificationReceiptF1);

  // Header stepping moves to the next finding and back cleanly via PeekPanel (348-8).
  await drawer.getByRole("button", { name: "Next", exact: true }).click();
  const secondDrawer = page.getByRole("dialog", { name: findingMutedFailed.checkTitle });
  await expect(secondDrawer).toBeVisible();
  await expect(secondDrawer.getByRole("heading", { level: 2, name: findingMutedFailed.checkTitle })).toBeFocused();
  await secondDrawer.getByRole("button", { name: "Previous", exact: true }).click();
  await expect(drawer).toBeVisible();
});

test("deep-linking a Prowler finding peek keeps focus on the peek title and wraps fallback check IDs at separators until the list loads", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let releaseFindings!: () => void;
  const findingsGate = new Promise<void>((resolve) => {
    releaseFindings = resolve;
  });

  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ json: makeDetailResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings", async (route) => {
    await findingsGate;
    await route.fulfill({
      json: {
        access: complianceManager,
        findings: [findingPassed, findingMutedFailed],
        nextAfter: null,
      } satisfies ProwlerFindingsPage,
    });
  });
  await page.route("**/api/prowler-imports/77/findings/f-1/verification", (route) =>
    route.fulfill({ json: verificationReceiptF1 }),
  );

  try {
    await page.goto("/prowler-scans/77?finding=f-1");

    // Before /findings resolves, the fallback check ID header wraps at separators via <wbr>
    // and focus stays on the peek <h2> instead of being stolen by the scan page <h1> (348-3, 348-5).
    const fallbackDialog = page.getByRole("dialog", { name: findingPassed.prowlerCheckId });
    await expect(fallbackDialog).toBeVisible();
    const fallbackHeading = fallbackDialog.getByRole("heading", { level: 2 });
    await expect(fallbackHeading).toBeFocused();
    await expect(page.getByRole("heading", { level: 1 })).not.toBeFocused();
    await expect(fallbackHeading.locator(".oc-break-at-separators wbr").first()).toBeAttached();
  } finally {
    releaseFindings();
  }

  // Once /findings loads, the header upgrades to the human check title with Previous/Next stepping.
  const loadedDialog = page.getByRole("dialog", { name: findingPassed.checkTitle });
  await expect(loadedDialog).toBeVisible();
  await expect(loadedDialog.getByRole("heading", { level: 2, name: findingPassed.checkTitle })).toBeFocused();
  await expect(loadedDialog.getByRole("button", { name: "Next", exact: true })).toBeEnabled();
});

test("downloads stored original report via /source with SHA-256 verification and handles 404, 409, 500, and 503", { tag: "@webkit" }, async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let sourceStep = 0;
  const sourceRequests: string[] = [];
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ json: makeDetailResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) =>
    route.fulfill({
      json: { access: complianceManager, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    }),
  );
  await page.route("**/api/prowler-imports/77/source", (route) => {
    sourceRequests.push(route.request().url());
    sourceStep += 1;
    if (sourceStep === 1) {
      return route.fulfill({ status: 409, json: { error: "conflict" } });
    }
    if (sourceStep === 2) {
      return route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Disposition": 'attachment; filename="aws-prod-2026-12-06.ocsf.json"',
          "X-Content-SHA256": REPORT_SHA256,
        },
        body: REPORT_BYTES,
      });
    }
    return route.fulfill({ status: 503, json: { error: "prowler_storage_unavailable" } });
  });

  await page.goto("/prowler-scans/77");

  const sourceSection = page.getByRole("region", { name: "Source" });
  await expect(sourceSection).toContainText(truncateMiddle(REPORT_SHA256));

  // First attempt hits 409 -> error alert with Retry.
  await sourceSection.getByRole("button", { name: "Download original report" }).click();
  await expect(sourceSection.getByRole("alert")).toBeVisible();

  // Retry succeeds -> downloads exact stored bytes and records verified download status.
  const downloadPromise = page.waitForEvent("download");
  await sourceSection.getByRole("button", { name: "Retry" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toBe("aws-prod-2026-12-06.ocsf.json");
  const downloadedPath = await download.path();
  expect(downloadedPath).toBeTruthy();
  const savedBytes = await readFile(downloadedPath!);
  expect(savedBytes.equals(REPORT_BYTES)).toBe(true);
  await expect(sourceSection).toContainText(/Matched/i);

  // Subsequent 503 prowler_storage_unavailable hides download button and renders NotSetUp state.
  await sourceSection.getByRole("button", { name: "Download original report" }).click();
  await expect(sourceSection.getByRole("button", { name: "Download original report" })).toHaveCount(0);
  await expect(sourceSection).toContainText(/Not connected/i);
  expect(sourceRequests).toHaveLength(3);
});

test("handles 404, 409, 403, and 401 responses on scan record and findings cleanly", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  // 404 on scan record.
  await page.route("**/api/prowler-imports/999", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );
  await page.goto("/prowler-scans/999");
  await expect(page.getByRole("heading", { level: 1, name: "Prowler scan" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: /not found/i })).toBeVisible();
  await expect(page.getByRole("link", { name: /Prowler scans/i }).first()).toHaveAttribute("href", "/connectors/prowler-scans");

  // 409 on scan record -> Retry recovers.
  let detailAttempts = 0;
  await page.route("**/api/prowler-imports/77", (route) => {
    detailAttempts += 1;
    if (detailAttempts === 1) {
      return route.fulfill({ status: 409, json: { error: "conflict" } });
    }
    return route.fulfill({ json: makeDetailResponse(complianceManager) });
  });
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );

  // 409 then 200 on findings endpoint.
  let findingsAttempts = 0;
  await page.route("**/api/prowler-imports/77/findings*", (route) => {
    findingsAttempts += 1;
    if (findingsAttempts === 1) {
      return route.fulfill({ status: 409, json: { error: "conflict" } });
    }
    return route.fulfill({
      json: { access: complianceManager, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    });
  });

  await page.goto("/prowler-scans/77");
  await expect(page.getByRole("alert")).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();

  const findingsSection = page.getByRole("region", { name: "Findings" });
  await expect(findingsSection.getByRole("alert")).toBeVisible();
  await findingsSection.getByRole("button", { name: "Retry" }).click();
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toBeVisible();

  // 403 on scan record triggers the shared refusal state and rechecks /api/session.
  let sessionRechecks = 0;
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) => {
    sessionRechecks += 1;
    return route.fulfill({ json: complianceManager });
  });
  await page.unroute("**/api/prowler-imports/77");
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }),
  );
  await page.goto("/prowler-scans/77");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect.poll(() => sessionRechecks).toBeGreaterThanOrEqual(2);

  // 401 on scan record discards the session scope and shows the sign-in screen.
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) => route.fulfill({ json: complianceManager }));
  await page.unroute("**/api/prowler-imports/77");
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ status: 401, json: { error: "unauthorized" } }),
  );
  await page.goto("/prowler-scans/77");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();
});

test.describe("role gating on /prowler-scans/:id", () => {
  for (const [label, access] of [
    ["Administrator", administrator],
    ["Compliance Manager", complianceManager],
    ["Control Owner", controlOwner],
  ] as const) {
    test(`admits ${label} to scan record, verification, and source download`, async ({ page }) => {
      await mockBaseSession(page, access);
      await page.route("**/api/prowler-imports/77", (route) =>
        route.fulfill({ json: makeDetailResponse(access) }),
      );
      await page.route("**/api/prowler-imports/catalog*", (route) =>
        route.fulfill({ json: makeCatalogResponse(access) }),
      );
      await page.route("**/api/prowler-imports/77/findings*", (route) =>
        route.fulfill({
          json: { access, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
        }),
      );

      await page.goto("/prowler-scans/77");

      await expect(page.getByLabel("Prowler scan key facts")).toContainText(ACCOUNT_ID);
      await expect(page.getByRole("region", { name: "Expected scope" })).toBeVisible();
      await expect(page.getByRole("region", { name: "Findings" }).getByRole("button", { name: "Verify" })).toBeVisible();
      await expect(
        page.getByRole("region", { name: "Source" }).getByRole("button", { name: "Download original report" }),
      ).toBeVisible();
    });
  }

  for (const [label, access] of [
    ["Contributor", contributor],
    ["Reviewer", reviewer],
    ["Tester", tester],
    ["Participant", participant],
    ["Demo operator", demoOperator],
  ] as const) {
    test(`refuses ${label} on /prowler-scans/:id without issuing Prowler import requests`, async ({ page }) => {
      await mockBaseSession(page, access);
      const prowlerRequests: string[] = [];
      await page.route("**/api/prowler-imports/**", (route) => {
        prowlerRequests.push(route.request().url());
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });

      await page.goto("/prowler-scans/77");

      await expect(page.getByRole("button", { name: "Download original report" })).toHaveCount(0);
      await expect(page.getByRole("region", { name: "Expected scope" })).toHaveCount(0);
      expect(prowlerRequests).toHaveLength(0);
    });
  }
});

test("withdraws previously rendered scan record, findings, and verification receipt on mid-session 404 and 403 refetches", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let detailMode: "ok" | "404" | "403" = "ok";
  let findingsMode: "ok" | "404" | "403" = "ok";
  let verificationMode: "ok" | "404" = "ok";
  let detailCount = 0;
  let findingsCount = 0;
  let verificationCount = 0;

  await page.route("**/api/prowler-imports/77", (route) => {
    detailCount += 1;
    if (detailMode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (detailMode === "403") return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    return route.fulfill({ json: makeDetailResponse(complianceManager) });
  });
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) => {
    if (route.request().url().includes("/verification")) return route.fallback();
    findingsCount += 1;
    if (findingsMode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (findingsMode === "403") return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    return route.fulfill({
      json: { access: complianceManager, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    });
  });
  await page.route("**/api/prowler-imports/77/findings/f-1/verification", (route) => {
    verificationCount += 1;
    if (verificationMode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: verificationReceiptF1 });
  });

  await page.goto("/prowler-scans/77");

  const findingsSection = page.getByRole("region", { name: "Findings" });
  await expect(page.getByLabel("Prowler scan key facts")).toContainText(ACCOUNT_ID);
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toBeVisible();

  // Open verification drawer so its receipt is cached, then refetch with 404.
  await findingsSection
    .getByRole("row", { name: /S3 account-level Block Public Access enabled/ })
    .getByRole("button", { name: "Verify" })
    .click();
  const drawer = page.getByRole("dialog", { name: findingPassed.checkTitle });
  await expect(drawer).toContainText("open-compliance.prowler-finding.v1");

  verificationMode = "404";
  const prevVerificationCount = verificationCount;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => verificationCount).toBeGreaterThan(prevVerificationCount);
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer).not.toContainText("open-compliance.prowler-finding.v1");
  await drawer.getByRole("button", { name: "Close" }).first().click();

  // Mid-session 404 on findings withdraws cached findings rows immediately.
  findingsMode = "404";
  const prevFindingsCount = findingsCount;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => findingsCount).toBeGreaterThan(prevFindingsCount);
  await expect(findingsSection.getByRole("alert")).toBeVisible();
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toHaveCount(0);

  // Mid-session 404 on scan record withdraws previously rendered scan facts and scope.
  findingsMode = "ok";
  detailMode = "404";
  const prevDetailCount = detailCount;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => detailCount).toBeGreaterThan(prevDetailCount);
  await expect(page.getByLabel("Prowler scan key facts")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Expected scope" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "Prowler scan" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: /not found/i })).toBeVisible();

  // Mid-session 403 on scan record and findings withdraws previously rendered data.
  detailMode = "ok";
  findingsMode = "ok";
  await page.goto("/prowler-scans/77");
  await expect(page.getByLabel("Prowler scan key facts")).toContainText(ACCOUNT_ID);
  await expect(page.getByRole("region", { name: "Findings" }).getByText(findingPassed.checkTitle)).toBeVisible();

  detailMode = "403";
  findingsMode = "403";
  const prev403DetailCount = detailCount;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => detailCount).toBeGreaterThan(prev403DetailCount);
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByLabel("Prowler scan key facts")).toHaveCount(0);
  await expect(page.getByText(findingPassed.checkTitle)).toHaveCount(0);
});

test("fails closed on access scope mismatch in scan record detail, findings, and catalog responses", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let detailAccess: WorkspaceAccess = { ...complianceManager, workspaceId: "other-workspace" };
  let findingsAccess: WorkspaceAccess = { ...complianceManager, role: "reviewer" };
  let catalogAccess: WorkspaceAccess = { ...complianceManager, workspaceId: "other-workspace" };
  let detailCount = 0;

  await page.route("**/api/prowler-imports/77", (route) => {
    detailCount += 1;
    return route.fulfill({ json: makeDetailResponse(detailAccess) });
  });
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(catalogAccess) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) =>
    route.fulfill({
      json: { access: findingsAccess, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    }),
  );

  // 1) Detail scope mismatch fails closed and renders no scan facts or scope.
  await page.goto("/prowler-scans/77");
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByLabel("Prowler scan key facts")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Expected scope" })).toHaveCount(0);

  // 2) Valid detail with mismatched findings role and mismatched catalog workspace fails closed on both.
  detailAccess = complianceManager;
  await page.goto("/prowler-scans/77");
  await expect(page.getByLabel("Prowler scan key facts")).toContainText(ACCOUNT_ID);
  const findingsSection = page.getByRole("region", { name: "Findings" });
  await expect(findingsSection.getByRole("alert")).toBeVisible();
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toHaveCount(0);

  await findingsSection.getByRole("button", { name: /^Control/ }).click();
  await expect(page.getByRole("option", { name: "Centralised AWS audit logging" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // 3) Mid-session scope mismatch refetch on scan detail withdraws previously loaded data.
  findingsAccess = complianceManager;
  catalogAccess = complianceManager;
  await page.goto("/prowler-scans/77");
  await expect(page.getByLabel("Prowler scan key facts")).toContainText(ACCOUNT_ID);
  await expect(page.getByRole("region", { name: "Findings" }).getByText(findingPassed.checkTitle)).toBeVisible();

  detailAccess = { ...complianceManager, memberId: "other-member" };
  const prevDetailCount = detailCount;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => detailCount).toBeGreaterThan(prevDetailCount);
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByLabel("Prowler scan key facts")).toHaveCount(0);
  await expect(page.getByText(findingPassed.checkTitle)).toHaveCount(0);
});

test("does not claim Matched when crypto.subtle is unavailable even if X-Content-SHA256 matches", async ({ page }) => {
  await page.addInitScript(() => {
    const proto = Object.getPrototypeOf(window.crypto);
    if (proto && Object.getOwnPropertyDescriptor(proto, "subtle")?.configurable) {
      Object.defineProperty(proto, "subtle", { configurable: true, get: () => undefined });
    } else {
      Object.defineProperty(window.crypto, "subtle", { configurable: true, get: () => undefined });
    }
  });
  await mockBaseSession(page, complianceManager);

  let includeHeader = true;
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ json: makeDetailResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) =>
    route.fulfill({
      json: { access: complianceManager, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    }),
  );
  await page.route("**/api/prowler-imports/77/source", (route) =>
    route.fulfill({
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Content-Disposition": 'attachment; filename="aws-prod-2026-12-06.ocsf.json"',
        ...(includeHeader ? { "X-Content-SHA256": REPORT_SHA256 } : {}),
      },
      body: REPORT_BYTES,
    }),
  );

  await page.goto("/prowler-scans/77");
  expect(await page.evaluate(() => window.crypto.subtle)).toBeUndefined();

  const sourceSection = page.getByRole("region", { name: "Source" });

  // 1) Matching X-Content-SHA256 header without crypto.subtle must never claim Matched.
  const firstDownload = page.waitForEvent("download");
  await sourceSection.getByRole("button", { name: "Download original report" }).click();
  await firstDownload;
  await expect(sourceSection).toContainText(/not verified/i);
  await expect(sourceSection).toContainText(/verify-prowler-evidence/i);
  await expect(sourceSection).not.toContainText(/\bMatched\b/i);

  // 2) Missing X-Content-SHA256 header without crypto.subtle also reports unverified.
  includeHeader = false;
  const secondDownload = page.waitForEvent("download");
  await sourceSection.getByRole("button", { name: "Download original report" }).click();
  await secondDownload;
  await expect(sourceSection).toContainText(/not verified/i);
  await expect(sourceSection).not.toContainText(/\bMatched\b/i);
});

test("rejects a source download whose bytes do not match the stored SHA-256 digest even when X-Content-SHA256 matches", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let mode: "tampered_body" | "mismatched_header" = "tampered_body";
  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ json: makeDetailResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) =>
    route.fulfill({
      json: { access: complianceManager, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    }),
  );
  await page.route("**/api/prowler-imports/77/source", (route) => {
    if (mode === "tampered_body") {
      return route.fulfill({
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Disposition": 'attachment; filename="aws-prod-2026-12-06.ocsf.json"',
          "X-Content-SHA256": REPORT_SHA256,
        },
        body: Buffer.from("[]", "utf-8"),
      });
    }
    return route.fulfill({
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Content-Disposition": 'attachment; filename="aws-prod-2026-12-06.ocsf.json"',
        "X-Content-SHA256": `sha256:${"0".repeat(64)}`,
      },
      body: REPORT_BYTES,
    });
  });

  await page.goto("/prowler-scans/77");
  const sourceSection = page.getByRole("region", { name: "Source" });

  // Tampered bytes with matching header must fail digest verification.
  await sourceSection.getByRole("button", { name: "Download original report" }).click();
  await expect(sourceSection.getByRole("alert")).toBeVisible();
  await expect(sourceSection).toContainText(/SHA-256/i);
  await expect(sourceSection).not.toContainText(/\bMatched\b/i);

  // Valid bytes with conflicting X-Content-SHA256 header also fail digest verification.
  mode = "mismatched_header";
  await sourceSection.getByRole("button", { name: "Retry" }).click();
  await expect(sourceSection.getByRole("alert")).toBeVisible();
  await expect(sourceSection).not.toContainText(/\bMatched\b/i);
});

test("shows Superseded status and link on superseded findings at 360 px", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await mockBaseSession(page, complianceManager);

  const findingSupersededWithoutLink: ProwlerFindingView = {
    ...findingPassed,
    id: "f-4",
    checkTitle: "Legacy bucket encryption check",
    superseded: true,
    supersededByScanId: null,
  };

  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({ json: makeDetailResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        findings: [findingPage2, findingSupersededWithoutLink],
        nextAfter: null,
      } satisfies ProwlerFindingsPage,
    }),
  );

  await page.goto("/prowler-scans/77");

  const findingsSection = page.getByRole("region", { name: "Findings" });
  // Confirm narrow table mode (< 640 px) is rendered rather than desktop columns.
  await expect(findingsSection.getByRole("columnheader", { name: "Observed" })).toHaveCount(0);

  const linkedRow = findingsSection.getByRole("row", { name: /IAM root account hardware MFA enabled/ });
  await expect(linkedRow.getByRole("link", { name: "Superseded" })).toHaveAttribute("href", "/connectors/prowler-scans/88");

  const plainRow = findingsSection.getByRole("row", { name: /Legacy bucket encryption check/ });
  await expect(plainRow).toContainText("Superseded");
});

test("shell-quotes scan filenames with spaces, parentheses, and quotes in the verification CLI command", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({
      json: makeDetailResponse(complianceManager, {
        fileName: "aws prod scan (dec 2026).ocsf.json",
      }),
    }),
  );
  await page.route("**/api/prowler-imports/78", (route) =>
    route.fulfill({
      json: makeDetailResponse(complianceManager, {
        id: "78",
        fileName: "ops's prod scan.ocsf.json",
      }),
    }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings", (route) =>
    route.fulfill({
      json: { access: complianceManager, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    }),
  );
  await page.route("**/api/prowler-imports/78/findings", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        findings: [{ ...findingPassed, scanId: "78" }],
        nextAfter: null,
      } satisfies ProwlerFindingsPage,
    }),
  );
  await page.route("**/api/prowler-imports/*/findings/f-1/verification", (route) =>
    route.fulfill({ json: verificationReceiptF1 }),
  );

  // 1) Spaces and parentheses are POSIX single-quoted.
  await page.goto("/prowler-scans/77");
  await page
    .getByRole("region", { name: "Findings" })
    .getByRole("row", { name: /S3 account-level Block Public Access enabled/ })
    .getByRole("button", { name: "Verify" })
    .click();
  const drawer77 = page.getByRole("dialog", { name: findingPassed.checkTitle });
  await expect(drawer77).toContainText(
    "open-compliance-api verify-prowler-evidence prowler-finding-f-1-receipt.json 'aws prod scan (dec 2026).ocsf.json'",
  );

  // 2) Embedded single quotes are escaped safely for POSIX shells.
  await page.goto("/prowler-scans/78");
  await page
    .getByRole("region", { name: "Findings" })
    .getByRole("row", { name: /S3 account-level Block Public Access enabled/ })
    .getByRole("button", { name: "Verify" })
    .click();
  const drawer78 = page.getByRole("dialog", { name: findingPassed.checkTitle });
  await expect(drawer78).toContainText(
    "open-compliance-api verify-prowler-evidence prowler-finding-f-1-receipt.json 'ops'\\''s prod scan.ocsf.json'",
  );
});

test("renders unmapped checks with null catalogRuleId and verdict-accurate copy for suppressed PASS, MANUAL, and FAIL findings", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  const unmappedAssessment: ProwlerScopeAssessmentView = {
    itemKind: "check",
    itemKey: "s3_account_level_public_access_blocks",
    catalogRuleId: null,
    assessmentState: "assessed",
    verdict: "passed",
    effectiveVerdict: "passed",
    findingCount: 1,
    passedCount: 1,
    failedCount: 0,
    mutedCount: 1,
    exceptedCount: 0,
    insufficientEvidenceCount: 0,
  };

  const findingMutedPass: ProwlerFindingView = {
    ...findingPassed,
    id: "f-muted-pass",
    findingIndex: 0,
    catalogRuleId: null,
    catalogRuleVersion: null,
    checkTitle: "S3 account-level Block Public Access muted pass",
    rawStatusCode: "PASS",
    scannerSuppressed: true,
    suppressionNote: "Muted in Prowler scan (raw status_code: PASS); the underlying Prowler check passed, and scanner muting is recorded for transparency.",
    reportedVerdict: "pass",
    exceptionActive: false,
    effectiveVerdict: "passed",
    countsAsFailure: false,
  };

  const findingMutedManual: ProwlerFindingView = {
    ...findingPassed,
    id: "f-muted-manual",
    findingIndex: 1,
    prowlerCheckId: "s3_bucket_object_lock",
    catalogRuleId: null,
    catalogRuleVersion: null,
    checkTitle: "S3 bucket Object Lock muted manual check",
    rawStatusCode: "MANUAL",
    scannerSuppressed: true,
    suppressionNote: "Muted in Prowler scan (raw status_code: MANUAL); Prowler requires manual verification, so this finding is recorded as insufficient evidence.",
    reportedVerdict: "insufficient_evidence",
    exceptionActive: false,
    effectiveVerdict: "insufficient_evidence",
    countsAsFailure: false,
  };

  const findingMutedFail: ProwlerFindingView = {
    ...findingMutedFailed,
    id: "f-muted-fail",
    findingIndex: 2,
    catalogRuleId: null,
    catalogRuleVersion: null,
    checkTitle: "CloudTrail multi-region muted fail check",
    rawStatusCode: "FAIL",
    scannerSuppressed: true,
    suppressionNote: "Muted in Prowler scan (raw status_code: FAIL); scanner suppression does not waive this failure without an approved Open Compliance exception.",
    reportedVerdict: "fail",
    exceptionActive: false,
    effectiveVerdict: "failed",
    countsAsFailure: true,
  };

  const receipts = new Map<string, FindingVerificationReceipt>([
    [
      findingMutedPass.id,
      {
        format: "open-compliance.prowler-finding.v1",
        finding: {
          ...verificationReceiptF1.finding,
          findingIndex: 0,
          prowlerCheckId: findingMutedPass.prowlerCheckId,
          rawStatusCode: "PASS",
          scannerSuppressed: true,
          reportedVerdict: "pass",
          checkId: findingMutedPass.checkId,
        },
      },
    ],
    [
      findingMutedManual.id,
      {
        format: "open-compliance.prowler-finding.v1",
        finding: {
          ...verificationReceiptF1.finding,
          findingIndex: 1,
          prowlerCheckId: findingMutedManual.prowlerCheckId,
          rawStatusCode: "MANUAL",
          scannerSuppressed: true,
          reportedVerdict: "insufficient_evidence",
          checkId: findingMutedManual.checkId,
        },
      },
    ],
    [
      findingMutedFail.id,
      {
        format: "open-compliance.prowler-finding.v1",
        finding: {
          ...verificationReceiptF1.finding,
          findingIndex: 2,
          prowlerCheckId: findingMutedFail.prowlerCheckId,
          rawStatusCode: "FAIL",
          scannerSuppressed: true,
          reportedVerdict: "fail",
          checkId: findingMutedFail.checkId,
        },
      },
    ],
  ]);

  await page.route("**/api/prowler-imports/77", (route) =>
    route.fulfill({
      json: makeDetailResponse(
        complianceManager,
        { findingCount: 3, passedCount: 1, failedCount: 1, mutedCount: 3, insufficientEvidenceCount: 1 },
        [unmappedAssessment],
      ),
    }),
  );
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(complianceManager) }),
  );
  await page.route("**/api/prowler-imports/77/findings/*/verification", (route) => {
    const match = /\/findings\/([^/]+)\/verification/.exec(route.request().url());
    if (match?.[1] && receipts.has(match[1])) {
      return route.fulfill({ json: receipts.get(match[1]) });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/prowler-imports/77/findings*", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        findings: [findingMutedPass, findingMutedManual, findingMutedFail],
        nextAfter: null,
      } satisfies ProwlerFindingsPage,
    }),
  );

  await page.goto("/prowler-scans/77");

  // Unmapped scope assessment does not print "null".
  const scopeSection = page.getByRole("region", { name: "Expected scope" });
  await expect(scopeSection).toContainText("s3_account_level_public_access_blocks");
  await expect(scopeSection).not.toContainText("null");

  const findingsSection = page.getByRole("region", { name: "Findings" });

  // 1) Muted PASS: preserves Passed verdict, never says "counts as failed".
  const passRow = findingsSection.getByRole("row", { name: /S3 account-level Block Public Access muted pass/ });
  await expect(passRow).toContainText("Passed");
  await expect(passRow).toContainText(/underlying check passed/i);
  await expect(passRow).not.toContainText(/counts as failed/i);
  await expect(passRow).not.toContainText("null");

  await passRow.getByRole("button", { name: "Verify" }).click();
  const passDrawer = page.getByRole("dialog", { name: findingMutedPass.checkTitle });
  await expect(passDrawer).toContainText(/underlying Prowler check passed/i);
  await expect(passDrawer).not.toContainText(/Imported as failed/i);
  await expect(passDrawer).not.toContainText("status_code");
  await passDrawer.getByRole("button", { name: "Close" }).first().click();

  // 2) Muted MANUAL: records Insufficient evidence, never says "counts as failed".
  const manualRow = findingsSection.getByRole("row", { name: /S3 bucket Object Lock muted manual check/ });
  await expect(manualRow).toContainText("Insufficient evidence");
  await expect(manualRow).toContainText(/manual verification required/i);
  await expect(manualRow).not.toContainText(/counts as failed/i);

  await manualRow.getByRole("button", { name: "Verify" }).click();
  const manualDrawer = page.getByRole("dialog", { name: findingMutedManual.checkTitle });
  await expect(manualDrawer).toContainText(/manual verification/i);
  await expect(manualDrawer).not.toContainText(/Imported as failed/i);
  await expect(manualDrawer).not.toContainText("status_code");
  await manualDrawer.getByRole("button", { name: "Close" }).first().click();

  // 3) Muted FAIL: counts as failed until covered by an approved check exception.
  const failRow = findingsSection.getByRole("row", { name: /CloudTrail multi-region muted fail check/ });
  await expect(failRow).toContainText("Failed");
  await expect(failRow).toContainText(/counts as failed/i);

  await failRow.getByRole("button", { name: "Verify" }).click();
  const failDrawer = page.getByRole("dialog", { name: findingMutedFail.checkTitle });
  await expect(failDrawer).toContainText(/approved Open Compliance check exception/i);
  await expect(failDrawer).not.toContainText("status_code");
  await failDrawer.getByRole("button", { name: "Close" }).first().click();
});
