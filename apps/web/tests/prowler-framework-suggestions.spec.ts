import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";

type ProwlerScanImportDetailResponse = components["schemas"]["ProwlerScanImportDetailResponse"];
type ProwlerFrameworkSuggestionView = components["schemas"]["ProwlerFrameworkSuggestionView"];
type ProwlerFrameworkSuggestionCounts = components["schemas"]["ProwlerFrameworkSuggestionCounts"];

const SCAN_ID = "42";

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya",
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

const administratorOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "sam",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
  ],
};

const controlOwner: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [
    { capability: "contribution", reach: "own_controls" },
  ],
};

const externalReviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "auditor",
  role: "reviewer",
};

function makeControl(overrides: Partial<Control> & { id: string; title: string }): Control {
  return {
    objective: "Keep AWS infrastructure configured safely.",
    scope: "Production AWS account 111122223333",
    ownerMemberId: "priya",
    ownerActive: true,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-01-15",
    createdByMemberId: "priya",
    createdAt: "2026-11-01T10:00:00Z",
    revision: 3,
    revisedAt: "2026-12-01T10:00:00Z",
    revisedByMemberId: "priya",
    evidenceCadence: null,
    automatedRule: null,
    externalCode: null,
    reviewDueOn: null,
    reviewIntervalMonths: null,
    reviewState: null,
    freshness: null,
    ...overrides,
  };
}

function makeSuggestion(
  overrides: Partial<ProwlerFrameworkSuggestionView> & { id: string },
): ProwlerFrameworkSuggestionView {
  return {
    scanId: SCAN_ID,
    prowlerCheckIds: ["s3_account_level_public_access_blocks"],
    framework: "soc2",
    sourceFrameworkKey: "SOC2",
    sourceRequirementCode: "cc_6_1",
    suggestedPackFramework: "aicpa-soc2-security",
    suggestedPackEdition: "2017",
    suggestedRequirementIdentifier: "CC6.1",
    status: "pending",
    confirmedControlId: null,
    confirmedControlRevision: null,
    confirmedRequirementId: null,
    decidedByMemberId: null,
    decidedAt: null,
    ...overrides,
  };
}

function countsFor(items: readonly ProwlerFrameworkSuggestionView[]): ProwlerFrameworkSuggestionCounts {
  return {
    total: items.length,
    pending: items.filter((item) => item.status === "pending").length,
    confirmed: items.filter((item) => item.status === "confirmed").length,
    dismissed: items.filter((item) => item.status === "dismissed").length,
  };
}

function makeScanDetail(
  access: WorkspaceAccess,
  counts: ProwlerFrameworkSuggestionCounts,
): ProwlerScanImportDetailResponse {
  return {
    access,
    import: {
      id: SCAN_ID,
      sourceDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      sourceSizeBytes: 65536,
      fileName: "aws-prod-2026-12-07.ocsf.json",
      scannerVersion: "5.54.0",
      ocsfSchemaVersion: "1.5.0",
      accountId: "111122223333",
      accountSource: "prowler_settings",
      observedFrom: "2026-12-07T08:00:00Z",
      observedAt: "2026-12-07T08:15:00Z",
      findingCount: 3,
      passedCount: 2,
      failedCount: 1,
      mutedCount: 0,
      insufficientEvidenceCount: 0,
      expectedChecks: ["s3_account_level_public_access_blocks"],
      expectedRegions: ["us-east-1"],
      expectedServices: ["s3"],
      importedByMemberId: access.memberId,
      importedAt: "2026-12-07T09:00:00Z",
      isLatestByObservationTime: true,
      supersededByScanId: null,
    },
    scopeAssessments: [
      {
        itemKind: "check",
        itemKey: "s3_account_level_public_access_blocks",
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
    ],
    frameworkSuggestions: counts,
  };
}

async function routeBaseScanPage(
  page: Page,
  access: WorkspaceAccess,
  getCounts: () => ProwlerFrameworkSuggestionCounts,
) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(`**/api/prowler-imports/${SCAN_ID}`, (route) =>
    route.fulfill({ json: makeScanDetail(access, getCounts()) }));
  await page.route("**/api/prowler-imports/catalog*", (route) =>
    route.fulfill({
      json: {
        access,
        version: "5.54.0",
        supportedVersionRange: "5.51.0..=5.54.0",
        supportedReleases: [],
        checks: [],
        services: [],
      },
    }));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/findings*`, (route) =>
    route.fulfill({ json: { access, findings: [], nextAfter: null } }));
}

function suggestionsRegion(page: Page) {
  return page.getByRole("region", { name: "Framework suggestions" });
}

test("confirms a pending suggestion to a selected control with the exact decision payload and updates row state", async ({ page }) => {
  let suggestions: ProwlerFrameworkSuggestionView[] = [
    makeSuggestion({
      id: "101",
      framework: "soc2",
      suggestedPackFramework: "aicpa-soc2-security",
      suggestedPackEdition: "2017",
      suggestedRequirementIdentifier: "CC6.1",
      prowlerCheckIds: ["s3_account_level_public_access_blocks"],
      status: "pending",
    }),
    makeSuggestion({
      id: "102",
      framework: "gdpr",
      sourceFrameworkKey: "GDPR",
      sourceRequirementCode: "Article 32",
      suggestedPackFramework: "eu-gdpr",
      suggestedPackEdition: "2016-679",
      suggestedRequirementIdentifier: "ART-32",
      status: "pending",
    }),
  ];
  const control = makeControl({ id: "11", title: "S3 Public Access Controls", revision: 3 });
  const confirmBodies: Record<string, unknown>[] = [];
  const dismissBodies: Record<string, unknown>[] = [];
  let detailRequests = 0;

  await routeBaseScanPage(page, complianceManager, () => countsFor(suggestions));
  await page.route(`**/api/prowler-imports/${SCAN_ID}`, (route) => {
    detailRequests += 1;
    return route.fulfill({ json: makeScanDetail(complianceManager, countsFor(suggestions)) });
  });
  await page.route("**/api/controls*", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        controls: [control],
        nextBefore: null,
        hasMore: false,
        owners: [],
      },
    }));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: complianceManager, suggestions, nextAfter: null } });
    }
    return route.fallback();
  });
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions/101/decision`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    confirmBodies.push(body);
    const updated: ProwlerFrameworkSuggestionView = {
      ...suggestions[0]!,
      status: "confirmed",
      confirmedControlId: String(body.controlId),
      confirmedControlRevision: Number(body.expectedRevision),
      confirmedRequirementId: "501",
      decidedByMemberId: complianceManager.memberId,
      decidedAt: "2026-12-07T11:00:00Z",
    };
    suggestions = [updated, suggestions[1]!];
    return route.fulfill({ json: { access: complianceManager, suggestion: updated } });
  });
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions/102/decision`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    dismissBodies.push(body);
    const updated: ProwlerFrameworkSuggestionView = {
      ...suggestions[1]!,
      status: "dismissed",
      decidedByMemberId: complianceManager.memberId,
      decidedAt: "2026-12-07T11:10:00Z",
    };
    suggestions = [suggestions[0]!, updated];
    return route.fulfill({ json: { access: complianceManager, suggestion: updated } });
  });

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  const region = suggestionsRegion(page);
  const initialDetailRequests = detailRequests;

  await region.getByRole("button", { name: /Confirm SOC 2 CC6\.1/ }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();

  await dialog.getByRole("button", { name: /^Control/ }).click();
  await page.getByRole("option", { name: /S3 Public Access Controls/ }).click();
  await dialog.getByRole("button", { name: "Confirm mapping" }).click();

  await expect(dialog).toHaveCount(0);
  expect(confirmBodies).toHaveLength(1);
  expect(confirmBodies[0]).toEqual({
    workspaceId: "northwind",
    memberId: "priya",
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    decision: "confirm",
    controlId: "11",
    expectedRevision: 3,
    packOrigin: "shipped",
    packFramework: "aicpa-soc2-security",
    packEdition: "2017",
    requirementIdentifier: "CC6.1",
  });

  const confirmedRow = region.getByRole("row").filter({ hasText: "CC6.1" });
  await expect(confirmedRow.getByRole("link", { name: "S3 Public Access Controls" })).toHaveAttribute("href", "/controls/11?revision=3");
  await expect(confirmedRow.getByRole("button", { name: /Confirm/ })).toHaveCount(0);
  await expect(confirmedRow.getByRole("button", { name: /More actions/ })).toHaveCount(0);
  await expect.poll(() => detailRequests).toBeGreaterThan(initialDetailRequests);

  // Dismisses a pending suggestion with no control or target fields in the payload.
  await region.getByRole("button", { name: /More actions for GDPR ART-32/ }).click();
  await page.getByRole("menuitem", { name: "Dismiss", exact: true }).click();

  const alertDialog = page.getByRole("alertdialog");
  await expect(alertDialog).toBeVisible();
  await alertDialog.getByRole("button", { name: "Dismiss suggestion" }).click();

  await expect(alertDialog).toHaveCount(0);
  expect(dismissBodies).toHaveLength(1);
  expect(Object.keys(dismissBodies[0]!).sort()).toEqual(["decision", "memberId", "requestId", "workspaceId"]);
  expect(dismissBodies[0]).toEqual({
    workspaceId: "northwind",
    memberId: "priya",
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    decision: "dismiss",
  });

  const dismissedRow = region.getByRole("row").filter({ hasText: "ART-32" });
  await expect(dismissedRow).toContainText("Dismissed");
  await expect(dismissedRow.getByRole("button", { name: /Confirm/ })).toHaveCount(0);
  await expect(dismissedRow.getByRole("button", { name: /More actions/ })).toHaveCount(0);
});

test("gates confirm and dismiss controls strictly to program_management:workspace across roles", async ({ page }) => {
  const suggestions = [
    makeSuggestion({ id: "101", framework: "soc2", suggestedRequirementIdentifier: "CC6.1", status: "pending" }),
    makeSuggestion({
      id: "102",
      framework: "iso27001",
      sourceFrameworkKey: "ISO27001-2022",
      sourceRequirementCode: "A.8.24",
      suggestedPackFramework: "iso-iec-27001",
      suggestedPackEdition: "2022",
      suggestedRequirementIdentifier: "A.8.24",
      status: "confirmed",
      confirmedControlId: "12",
      confirmedControlRevision: 1,
      confirmedRequirementId: "501",
      decidedByMemberId: "priya",
      decidedAt: "2026-12-07T10:00:00Z",
    }),
  ];

  // 1) Pure Administrator: reads suggestions, NO Confirm/Dismiss buttons, NO controls fetch, confirmed control as plain text
  let controlsRequestedByAdmin = false;
  await routeBaseScanPage(page, administratorOnly, () => countsFor(suggestions));
  await page.route("**/api/controls*", (route) => {
    controlsRequestedByAdmin = true;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) =>
    route.fulfill({ json: { access: administratorOnly, suggestions, nextAfter: null } }));

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  const adminRegion = suggestionsRegion(page);
  await expect(adminRegion.getByRole("row").filter({ hasText: "CC6.1" })).toBeVisible();
  await expect(adminRegion.getByRole("button", { name: /Confirm/ })).toHaveCount(0);
  await expect(adminRegion.getByRole("button", { name: /More actions/ })).toHaveCount(0);
  await expect(adminRegion.getByRole("columnheader", { name: "Actions" })).toHaveCount(0);
  await expect(adminRegion.getByRole("link", { name: "Control 12" })).toHaveCount(0);
  await expect(adminRegion.getByRole("row").filter({ hasText: "A.8.24" })).toContainText("Control 12");
  expect(controlsRequestedByAdmin).toBe(false);

  // 2) Control Owner: reads suggestions, NO Confirm/Dismiss buttons, confirmed control IS clickable link
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeBaseScanPage(page, controlOwner, () => countsFor(suggestions));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) =>
    route.fulfill({ json: { access: controlOwner, suggestions, nextAfter: null } }));

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  const ownerRegion = suggestionsRegion(page);
  await expect(ownerRegion.getByRole("row").filter({ hasText: "CC6.1" })).toBeVisible();
  await expect(ownerRegion.getByRole("button", { name: /Confirm/ })).toHaveCount(0);
  await expect(ownerRegion.getByRole("button", { name: /More actions/ })).toHaveCount(0);
  await expect(ownerRegion.getByRole("columnheader", { name: "Actions" })).toHaveCount(0);
  await expect(ownerRegion.getByRole("link", { name: "Control 12" })).toHaveAttribute("href", "/controls/12?revision=1");

  // 3) External Reviewer: refused access to scan record and never fetches suggestions
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let reviewerRequestedSuggestions = false;
  await routeBaseScanPage(page, externalReviewer, () => countsFor(suggestions));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) => {
    reviewerRequestedSuggestions = true;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  await expect(suggestionsRegion(page)).toHaveCount(0);
  expect(reviewerRequestedSuggestions).toBe(false);

  // 4) Scope mismatch (unavailable) renders an alert Banner inside Framework suggestions rather than an EmptyState.
  const pending = suggestions[0]!;
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeBaseScanPage(page, complianceManager, () => countsFor([pending]));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) =>
    route.fulfill({
      json: {
        access: { ...complianceManager, workspaceId: "other-workspace" },
        suggestions: [pending],
        nextAfter: null,
      },
    }));

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  const region = suggestionsRegion(page);
  await expect(region.getByRole("alert")).toBeVisible();
  await expect(region.getByRole("button", { name: "Recheck access" })).toBeVisible();
  await expect(region.getByRole("table")).toHaveCount(0);

  // 5) Mid-session 404 refetch withdraws previously rendered suggestions and shows an alert Banner.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let mode: "ok" | "404" = "ok";
  let reads = 0;
  await routeBaseScanPage(page, complianceManager, () => countsFor([pending]));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) => {
    reads += 1;
    if (mode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: { access: complianceManager, suggestions: [pending], nextAfter: null } });
  });

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  await expect(region.getByRole("row").filter({ hasText: "CC6.1" })).toBeVisible();

  mode = "404";
  const prevReads = reads;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => reads).toBeGreaterThan(prevReads);
  await expect(region.getByRole("alert")).toBeVisible();
  await expect(region.getByRole("row").filter({ hasText: "CC6.1" })).toHaveCount(0);

  // 6) 403 renders an alert Banner and never shows stale suggestions or an unavailable EmptyState.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeBaseScanPage(page, complianceManager, () => countsFor([pending]));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "CC6.1" })).toHaveCount(0);

  // 7) 401 routes through sign-in expiry without rendering suggestions.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeBaseScanPage(page, complianceManager, () => countsFor([pending]));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) =>
    route.fulfill({ status: 401, json: { error: "sign_in_required" } }));

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "CC6.1" })).toHaveCount(0);
});
