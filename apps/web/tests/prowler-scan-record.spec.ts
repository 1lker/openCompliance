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

async function mockBaseSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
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
  await page.route("**/api/prowler-imports/*/framework-suggestions*", (route) =>
    route.fulfill({ json: { access, suggestions: [], nextAfter: null } }),
  );
}

test("opens finding verification peek, loads receipt endpoint, downloads receipt JSON, and retries on failure", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let verificationAttempts = 0;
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
      json: {
        access: complianceManager,
        findings: [findingPassed, findingMutedFailed],
        nextAfter: null,
      } satisfies ProwlerFindingsPage,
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
  await page.route("**/api/prowler-imports/77/findings/f-1/verification", (route) => {
    verificationAttempts += 1;
    if (verificationAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: verificationReceiptF1 });
  });
  await page.route("**/api/prowler-imports/78/findings/f-1/verification", (route) =>
    route.fulfill({ json: verificationReceiptF1 }),
  );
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

  // Retry recovers and renders receipt fields, evidence link, and POSIX single-quoted CLI filename.
  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(drawer).toContainText("open-compliance.prowler-finding.v1");
  await expect(drawer).toContainText(truncateMiddle(REPORT_SHA256));
  await expect(drawer).toContainText(truncateMiddle(findingPassed.checkId));
  await expect(drawer).toContainText(
    "open-compliance-api verify-prowler-evidence prowler-finding-f-1-receipt.json 'aws prod scan (dec 2026).ocsf.json'",
  );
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

  // Embedded single quotes in scan filenames are escaped safely for POSIX shells.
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

test("downloads stored original report via /source with SHA-256 verification and handles 404, 409, 500, and 503", async ({ page }) => {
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

test("fails closed on access scope mismatch in scan record detail, findings, and catalog responses", async ({ page }) => {
  await mockBaseSession(page, complianceManager);

  let detailAccess: WorkspaceAccess = { ...complianceManager, workspaceId: "other-workspace" };
  let findingsAccess: WorkspaceAccess = { ...complianceManager, role: "reviewer" };
  let catalogAccess: WorkspaceAccess = { ...complianceManager, workspaceId: "other-workspace" };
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
    return route.fulfill({ json: makeDetailResponse(detailAccess) });
  });
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({ json: makeCatalogResponse(catalogAccess) }),
  );
  await page.route("**/api/prowler-imports/77/findings*", (route) => {
    if (route.request().url().includes("/verification")) return route.fallback();
    findingsCount += 1;
    if (findingsMode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (findingsMode === "403") return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    return route.fulfill({
      json: { access: findingsAccess, findings: [findingPassed], nextAfter: null } satisfies ProwlerFindingsPage,
    });
  });
  await page.route("**/api/prowler-imports/77/findings/f-1/verification", (route) => {
    verificationCount += 1;
    if (verificationMode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: verificationReceiptF1 });
  });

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

  // 4) Mid-session 404 on verification receipt, findings, and scan detail withdraws cached data.
  detailAccess = complianceManager;
  await page.goto("/prowler-scans/77");
  await expect(page.getByLabel("Prowler scan key facts")).toContainText(ACCOUNT_ID);
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toBeVisible();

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

  findingsMode = "404";
  const prevFindingsCount = findingsCount;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => findingsCount).toBeGreaterThan(prevFindingsCount);
  await expect(findingsSection.getByRole("alert")).toBeVisible();
  await expect(findingsSection.getByText(findingPassed.checkTitle)).toHaveCount(0);

  findingsMode = "ok";
  detailMode = "404";
  const prev404DetailCount = detailCount;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => detailCount).toBeGreaterThan(prev404DetailCount);
  await expect(page.getByLabel("Prowler scan key facts")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Expected scope" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(/not found/i);

  // 5) Mid-session 403 on scan record and findings withdraws previously rendered data.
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
