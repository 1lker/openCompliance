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

test("filters suggestions by framework and status, pages with cursor parameters, and preserves suggestionsAfter on reload", async ({ page }) => {
  const page1Items = [
    makeSuggestion({ id: "101", framework: "soc2", suggestedRequirementIdentifier: "CC6.1" }),
    makeSuggestion({ id: "102", framework: "soc2", suggestedRequirementIdentifier: "CC6.6" }),
  ];
  const page2Items = [
    makeSuggestion({
      id: "103",
      framework: "iso27001",
      sourceFrameworkKey: "ISO27001-2022",
      sourceRequirementCode: "A.8.24",
      suggestedPackFramework: "iso-iec-27001",
      suggestedPackEdition: "2022",
      suggestedRequirementIdentifier: "A.8.24",
    }),
  ];
  const requestedUrls: URL[] = [];

  await routeBaseScanPage(page, complianceManager, () => countsFor([...page1Items, ...page2Items]));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) => {
    const url = new URL(route.request().url());
    requestedUrls.push(url);
    const framework = url.searchParams.get("framework");
    const status = url.searchParams.get("status");
    const after = url.searchParams.get("after");

    if (framework || status) {
      const filtered = [...page1Items, ...page2Items].filter((item) =>
        (!framework || item.framework === framework) && (!status || item.status === status));
      return route.fulfill({
        json: { access: complianceManager, suggestions: filtered, nextAfter: null },
      });
    }
    if (after === "102") {
      return route.fulfill({
        json: { access: complianceManager, suggestions: page2Items, nextAfter: null },
      });
    }
    return route.fulfill({
      json: { access: complianceManager, suggestions: page1Items, nextAfter: "102" },
    });
  });

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  const region = suggestionsRegion(page);
  await expect(region.getByRole("row").filter({ hasText: "CC6.1" })).toBeVisible();
  await expect(region.getByRole("row").filter({ hasText: "CC6.6" })).toBeVisible();
  await expect(page).not.toHaveURL(/suggestionsAfter=/);

  // Cursor paging forward writes suggestionsAfter=102 to the URL and survives page reload.
  const pager = region.getByRole("navigation", { name: "Framework suggestion pages" });
  await pager.getByRole("button", { name: "Go to next page" }).click();
  await expect(page).toHaveURL(/suggestionsAfter=102/);
  await expect(region.getByRole("row").filter({ hasText: "A.8.24" })).toBeVisible();
  await expect(region.getByRole("row").filter({ hasText: "CC6.1" })).toHaveCount(0);
  expect(requestedUrls.some((url) => url.searchParams.get("after") === "102")).toBe(true);

  requestedUrls.length = 0;
  await page.reload();
  await expect(page).toHaveURL(/suggestionsAfter=102/);
  await expect(region.getByRole("row").filter({ hasText: "A.8.24" })).toBeVisible();
  await expect(region.getByRole("row").filter({ hasText: "CC6.1" })).toHaveCount(0);
  expect(requestedUrls.some((url) => url.searchParams.get("after") === "102")).toBe(true);

  // Navigating back to page 1 clears suggestionsAfter from the URL.
  await region
    .getByRole("navigation", { name: "Framework suggestion pages" })
    .getByRole("button", { name: "Go to previous page" })
    .click();
  await expect(page).not.toHaveURL(/suggestionsAfter=/);
  await expect(region.getByRole("row").filter({ hasText: "CC6.1" })).toBeVisible();

  // Advancing to page 2 and applying a filter clears suggestionsAfter and sends framework param.
  await region
    .getByRole("navigation", { name: "Framework suggestion pages" })
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(page).toHaveURL(/suggestionsAfter=102/);
  await region.getByRole("combobox", { name: /^Framework/ }).click();
  await page.getByRole("option", { name: "ISO 27001", exact: true }).click();
  await expect(region.getByRole("row").filter({ hasText: "A.8.24" })).toBeVisible();
  await expect(page).toHaveURL(/framework=iso27001/);
  await expect(page).not.toHaveURL(/suggestionsAfter=/);
  expect(requestedUrls.some((url) => url.searchParams.get("framework") === "iso27001")).toBe(true);

  // Filter by status -> sends framework=iso27001&status=dismissed (0 matches), then Clear filters resets.
  await region.getByRole("combobox", { name: /^Suggestion status/ }).click();
  await page.getByRole("option", { name: "Dismissed", exact: true }).click();
  await expect(page).toHaveURL(/suggestionStatus=dismissed/);
  expect(requestedUrls.some((url) =>
    url.searchParams.get("framework") === "iso27001" && url.searchParams.get("status") === "dismissed")).toBe(true);
  await expect(region.getByRole("button", { name: "Clear filters" })).toBeVisible();

  await region.getByRole("button", { name: "Clear filters" }).click();
  await expect(region.getByRole("row").filter({ hasText: "CC6.1" })).toBeVisible();
  await expect(page).not.toHaveURL(/framework=|suggestionStatus=/);
});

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

test("handles 409 conflicts (inactive pack, stale control revision with reload, and already decided)", async ({ page }) => {
  let suggestions: ProwlerFrameworkSuggestionView[] = [
    makeSuggestion({ id: "101", framework: "soc2", suggestedRequirementIdentifier: "CC6.1", status: "pending" }),
    makeSuggestion({
      id: "102",
      framework: "iso27001",
      sourceFrameworkKey: "ISO27001-2022",
      sourceRequirementCode: "A.8.24",
      suggestedPackFramework: "iso-iec-27001",
      suggestedPackEdition: "2022",
      suggestedRequirementIdentifier: "A.8.24",
      status: "pending",
    }),
  ];
  let controlRevision = 3;
  let confirmAttempts = 0;
  const submittedRevisions: number[] = [];

  await routeBaseScanPage(page, complianceManager, () => countsFor(suggestions));
  await page.route("**/api/controls*", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        controls: [makeControl({ id: "11", title: "Encryption Control", revision: controlRevision })],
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
    submittedRevisions.push(Number(body.expectedRevision));
    confirmAttempts += 1;
    if (confirmAttempts === 1) {
      return route.fulfill({ status: 409, json: { error: "framework_pack_not_active" } });
    }
    if (confirmAttempts === 2) {
      controlRevision = 4;
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    const updated: ProwlerFrameworkSuggestionView = {
      ...suggestions[0]!,
      status: "confirmed",
      confirmedControlId: "11",
      confirmedControlRevision: Number(body.expectedRevision),
      confirmedRequirementId: "501",
      decidedByMemberId: complianceManager.memberId,
      decidedAt: "2026-12-07T11:20:00Z",
    };
    suggestions = [updated, suggestions[1]!];
    return route.fulfill({ json: { access: complianceManager, suggestion: updated } });
  });
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions/102/decision`, (route) => {
    suggestions = [
      suggestions[0]!,
      {
        ...suggestions[1]!,
        status: "dismissed",
        decidedByMemberId: "other-manager",
        decidedAt: "2026-12-07T11:15:00Z",
      },
    ];
    return route.fulfill({ status: 409, json: { error: "suggestion_already_decided" } });
  });

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  const region = suggestionsRegion(page);

  // 1) 409 framework_pack_not_active -> shows alert, keeps dialog open
  await region.getByRole("button", { name: /Confirm SOC 2 CC6\.1/ }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: /^Control/ }).click();
  await page.getByRole("option", { name: /Encryption Control/ }).click();
  await dialog.getByRole("button", { name: "Confirm mapping" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();

  // 2) 409 revision_changed -> offers Reload controls, fetches rev 4, retry sends expectedRevision: 4 and succeeds
  await dialog.getByRole("button", { name: "Confirm mapping" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  const reloadControls = dialog.getByRole("button", { name: "Reload controls" });
  await expect(reloadControls).toBeVisible();
  await reloadControls.click();
  await expect(dialog).toContainText("revision 4");
  await dialog.getByRole("button", { name: "Confirm mapping" }).click();
  await expect(dialog).toHaveCount(0);
  expect(submittedRevisions).toEqual([3, 3, 4]);

  // 3) 409 suggestion_already_decided on dismiss -> surfaces conflict and refreshes row state
  await region.getByRole("button", { name: /More actions for ISO 27001 A\.8\.24/ }).click();
  await page.getByRole("menuitem", { name: "Dismiss", exact: true }).click();
  const alertDialog = page.getByRole("alertdialog");
  await alertDialog.getByRole("button", { name: "Dismiss suggestion" }).click();
  await expect(alertDialog).toBeVisible();
  await alertDialog.getByRole("button", { name: "Cancel" }).click();
  const isoRow = region.getByRole("row").filter({ hasText: "A.8.24" });
  await expect(isoRow).toContainText("Dismissed");
  await expect(isoRow.getByRole("button", { name: /Confirm/ })).toHaveCount(0);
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

  // 7) 404 on POST /decision keeps dialog open; 403 role_not_allowed closes dialog.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  let decisionStatus = 404;
  let decisionCode = "not_found";
  await routeBaseScanPage(page, complianceManager, () => countsFor([pending]));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: complianceManager, suggestions: [pending], nextAfter: null } });
    }
    return route.fallback();
  });
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions/101/decision`, (route) =>
    route.fulfill({ status: decisionStatus, json: { error: decisionCode } }));

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  await region.getByRole("button", { name: /More actions for SOC 2 CC6\.1/ }).click();
  await page.getByRole("menuitem", { name: "Dismiss", exact: true }).click();
  const decisionDialog = page.getByRole("alertdialog");
  await decisionDialog.getByRole("button", { name: "Dismiss suggestion" }).click();
  await expect(decisionDialog).toBeVisible();

  decisionStatus = 403;
  decisionCode = "role_not_allowed";
  await decisionDialog.getByRole("button", { name: "Dismiss suggestion" }).click();
  await expect(decisionDialog).toHaveCount(0);

  // 8) 401 routes through sign-in expiry without rendering suggestions.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeBaseScanPage(page, complianceManager, () => countsFor([pending]));
  await page.route(`**/api/prowler-imports/${SCAN_ID}/framework-suggestions*`, (route) =>
    route.fulfill({ status: 401, json: { error: "sign_in_required" } }));

  await page.goto(`/prowler-scans/${SCAN_ID}`);
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();
  await expect(page.getByRole("row").filter({ hasText: "CC6.1" })).toHaveCount(0);
});
