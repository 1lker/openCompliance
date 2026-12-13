import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  ProwlerCatalogReply,
  ProwlerImportSettings,
  ProwlerScanImportSummary,
  ProwlerSettingsReply,
} from "../src/prowler-scans/prowlerRegisterTransport";

const OPERATOR: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
  ],
};

const ADMINISTRATOR: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "alex-chen",
  role: "operator",
  presets: ["administrator"],
  capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
};

const CONTROL_OWNER: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "omar-patel",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const CONTRIBUTOR: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "nina-kim",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};

const REVIEWER: WorkspaceAccess = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" };
const TESTER: WorkspaceAccess = { workspaceId: "northwind", memberId: "lena-fischer", role: "tester" };
const PARTICIPANT: WorkspaceAccess = { workspaceId: "northwind", memberId: "sam-rivera", role: "participant" };
const DEMO_OPERATOR: WorkspaceAccess = { workspaceId: "demo", memberId: "demo-op", role: "operator" };

const SUPPORTED_RELEASES = [
  {
    version: "5.51.0",
    releaseDate: "2026-11-19",
    ocsfVersion: "1.5.0",
    releaseNotesUrl: "https://github.com/prowler-cloud/prowler/releases/tag/5.51.0",
    reportingDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.51.0/docs/user-guide/cli/tutorials/reporting.mdx",
    mutelistDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.51.0/docs/user-guide/cli/tutorials/mutelist.mdx",
    ocsfSchemaUrl: "https://schema.ocsf.io/1.5.0/classes/detection_finding",
  },
  {
    version: "5.54.0",
    releaseDate: "2026-12-04",
    ocsfVersion: "1.5.0",
    releaseNotesUrl: "https://github.com/prowler-cloud/prowler/releases/tag/5.54.0",
    reportingDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/reporting.mdx",
    mutelistDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/mutelist.mdx",
    ocsfSchemaUrl: "https://schema.ocsf.io/1.5.0/classes/detection_finding",
  },
];

function makeSettings(
  access: WorkspaceAccess,
  overrides: Partial<ProwlerImportSettings> = {},
): ProwlerSettingsReply {
  return {
    access: access as ProwlerSettingsReply["access"],
    settings: {
      expectedAccountId: "111122223333",
      accountSource: "prowler_settings",
      configuredAwsConnectorAccountId: null,
      declaredAccountId: "111122223333",
      accountLocked: false,
      expectedChecks: ["s3_account_level_public_access_blocks"],
      expectedRegions: ["us-east-1"],
      expectedServices: ["s3"],
      updatedByMemberId: "priya-shah",
      updatedAt: "2026-12-06T09:00:00Z",
      ...overrides,
    },
    supportedVersionRange: "5.51.0..=5.54.0",
    supportedReleases: SUPPORTED_RELEASES,
  };
}

function makeCatalog(access: WorkspaceAccess): ProwlerCatalogReply {
  return {
    access: access as ProwlerCatalogReply["access"],
    version: "5.54.0",
    supportedVersionRange: "5.51.0..=5.54.0",
    supportedReleases: SUPPORTED_RELEASES,
    checks: [
      {
        prowlerCheckId: "s3_account_level_public_access_blocks",
        service: "s3",
        scopeKind: "global",
        minProwlerVersion: "5.51.0",
        catalogRuleId: null,
        catalogRuleVersion: null,
        matchedControls: [],
      },
      {
        prowlerCheckId: "cloudtrail_multi_region_enabled",
        service: "cloudtrail",
        scopeKind: "regional",
        minProwlerVersion: "5.51.0",
        catalogRuleId: null,
        catalogRuleVersion: null,
        matchedControls: [],
      },
      {
        prowlerCheckId: "iam_root_hardware_mfa_enabled",
        service: "iam",
        scopeKind: "global",
        minProwlerVersion: "5.51.0",
        catalogRuleId: "aws-iam-root-mfa",
        catalogRuleVersion: "1",
        matchedControls: [{ controlId: "12", title: "Root account MFA protection" }],
      },
    ],
    services: ["awslambda", "cloudtrail", "iam", "s3"],
  };
}

function makeScan(overrides: Partial<ProwlerScanImportSummary> = {}): ProwlerScanImportSummary {
  return {
    id: "42",
    sourceDigest: `sha256:${"ab".repeat(32)}`,
    sourceSizeBytes: 24_576,
    fileName: "prod-2026-12-07.ocsf.json",
    scannerVersion: "5.54.0",
    ocsfSchemaVersion: "1.5.0",
    accountId: "111122223333",
    accountSource: "prowler_settings",
    observedFrom: "2026-12-07T08:00:00Z",
    observedAt: "2026-12-07T09:30:00Z",
    findingCount: 18,
    passedCount: 14,
    failedCount: 3,
    mutedCount: 1,
    insufficientEvidenceCount: 1,
    expectedChecks: ["s3_account_level_public_access_blocks"],
    expectedRegions: ["us-east-1"],
    expectedServices: ["s3"],
    importedByMemberId: "example-operator",
    importedAt: "2026-12-07T09:45:00Z",
    isLatestByObservationTime: true,
    supersededByScanId: null,
    ...overrides,
  };
}

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access
      ? route.fulfill({ json: access })
      : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
}

test("lists imported scans newest-first, wires Monitoring & evidence nav after Tests, and pages by cursor", async ({ page }) => {
  await mockSession(page, () => OPERATOR);

  const scanNewest = makeScan({
    id: "42",
    fileName: "prod-newest.ocsf.json",
    observedAt: "2026-12-07T11:00:00Z",
    isLatestByObservationTime: true,
  });
  const scanPrevious = makeScan({
    id: "41",
    fileName: "prod-earlier.ocsf.json",
    observedAt: "2026-12-06T11:00:00Z",
    isLatestByObservationTime: false,
    supersededByScanId: "42",
  });
  const scanPageTwo = makeScan({
    id: "40",
    fileName: "prod-page-two.ocsf.json",
    observedAt: "2026-12-05T11:00:00Z",
    isLatestByObservationTime: false,
    supersededByScanId: "42",
  });

  const listCursors: Array<string | null> = [];
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) =>
    route.fulfill({ json: makeSettings(OPERATOR) }),
  );
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    listCursors.push(after);
    if (after === "cursor-2") {
      return route.fulfill({ json: { access: OPERATOR, imports: [scanPageTwo], nextAfter: null } });
    }
    return route.fulfill({
      json: { access: OPERATOR, imports: [scanNewest, scanPrevious], nextAfter: "cursor-2" },
    });
  });

  await page.goto("/prowler-scans");

  await expect(page.getByRole("heading", { level: 1, name: "Prowler scans" })).toBeVisible();
  // Nav placement: Connectors sits right after Tests in Evidence, and Prowler scans sits in Connectors tabs.
  const nav = page.getByRole("navigation", { name: "Workspace navigation" });
  const navLinks = await nav.getByRole("link").evaluateAll((links) =>
    links.map((link) => ({ text: link.textContent?.trim() ?? "", href: link.getAttribute("href") ?? "" })),
  );
  const testsIndex = navLinks.findIndex((item) => item.href === "/tests");
  const connectorsIndex = navLinks.findIndex((item) => item.href === "/connectors/coverage");
  expect(testsIndex).toBeGreaterThanOrEqual(0);
  expect(connectorsIndex).toBe(testsIndex + 1);
  await expect(page.getByRole("main").getByRole("link", { name: "Prowler scans", exact: true })).toHaveAttribute("aria-current", "page");

  // Newest-first row order and links to /connectors/prowler-scans/:id; never prints raw member IDs.
  const table = page.getByRole("table", { name: "Prowler scans" });
  const rowLinks = table.getByRole("link");
  await expect(rowLinks.nth(0)).toHaveText("prod-newest.ocsf.json");
  await expect(rowLinks.nth(0)).toHaveAttribute("href", "/connectors/prowler-scans/42");
  await expect(rowLinks.nth(1)).toHaveText("prod-earlier.ocsf.json");
  await expect(rowLinks.nth(1)).toHaveAttribute("href", "/connectors/prowler-scans/41");
  await expect(page.locator("body")).not.toContainText("example-operator");

  // Cursor paging forward to page 2 and back to page 1.
  const pager = page.getByRole("navigation", { name: "Prowler scan pages" });
  const nextLink = pager.getByRole("link", { name: /next/i });
  await expect(nextLink).toHaveAttribute("href", "/connectors/prowler-scans?after=cursor-2&page=2");
  await nextLink.click();

  await expect(page).toHaveURL("/connectors/prowler-scans?after=cursor-2&page=2");
  await expect(table.getByRole("link", { name: "prod-page-two.ocsf.json" })).toHaveAttribute(
    "href",
    "/connectors/prowler-scans/40?from=%3Fafter%3Dcursor-2%26page%3D2",
  );
  expect(listCursors).toContain("cursor-2");

  const prevLink = pager.getByRole("link", { name: /prev/i });
  await expect(prevLink).toHaveAttribute("href", "/connectors/prowler-scans");
  await prevLink.click();

  await expect(page).toHaveURL("/connectors/prowler-scans");
  await expect(table.getByRole("link", { name: "prod-newest.ocsf.json" })).toBeVisible();
});

test("uploads raw JSON-OCSF report bytes to POST /api/prowler-imports and handles new and deduplicated replies", async ({ page }) => {
  await mockSession(page, () => OPERATOR);

  const importedScans: ProwlerScanImportSummary[] = [];
  let settingsState = makeSettings(OPERATOR, { accountLocked: false });
  const uploads: Array<{ url: string; contentType: string | null; body: string }> = [];

  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) =>
    route.fulfill({ json: settingsState }),
  );
  await page.route(/\/api\/prowler-imports(?:\?|$)/, async (route: Route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: OPERATOR, imports: importedScans, nextAfter: null } });
    }
    const body = route.request().postData() ?? "";
    uploads.push({
      url: route.request().url(),
      contentType: route.request().headers()["content-type"] ?? null,
      body,
    });
    const isDuplicate = uploads.length > 1;
    const scan = makeScan({ id: "99", fileName: "aws-full-report.ocsf.json" });
    if (!isDuplicate) {
      importedScans.splice(0, importedScans.length, scan);
      settingsState = makeSettings(OPERATOR, { accountLocked: true });
    }
    return route.fulfill({
      status: isDuplicate ? 200 : 201,
      json: {
        access: OPERATOR,
        deduplicated: isDuplicate,
        import: scan,
        scopeAssessments: [],
        frameworkSuggestions: { total: 0, pending: 0, confirmed: 0, dismissed: 0 },
      },
    });
  });

  await page.goto("/prowler-scans");
  await expect(page.getByRole("heading", { level: 1, name: "Prowler scans" })).toBeVisible();

  const reportPayload = JSON.stringify([{ class_uid: 2004, type_uid: 200401 }]);

  // First upload: 201 Created.
  await page.getByRole("button", { name: "Import scan" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Import Prowler scan" });
  await expect(drawer).toBeVisible();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "aws-full-report.ocsf.json",
    mimeType: "application/json",
    buffer: Buffer.from(reportPayload, "utf8"),
  });
  await drawer.getByRole("button", { name: "Import scan" }).click();

  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("link", { name: "aws-full-report.ocsf.json" })).toHaveAttribute(
    "href",
    "/connectors/prowler-scans/99",
  );
  expect(uploads).toHaveLength(1);
  expect(new URL(uploads[0]!.url).searchParams.get("fileName")).toBe("aws-full-report.ocsf.json");
  expect(uploads[0]!.contentType).toContain("application/json");
  expect(uploads[0]!.body).toBe(reportPayload);

  // Second identical upload: 200 OK (deduplicated: true).
  await page.getByRole("button", { name: "Import scan" }).first().click();
  await expect(drawer).toBeVisible();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "aws-full-report.ocsf.json",
    mimeType: "application/json",
    buffer: Buffer.from(reportPayload, "utf8"),
  });
  await drawer.getByRole("button", { name: "Import scan" }).click();

  await expect(drawer).toHaveCount(0);
  expect(uploads).toHaveLength(2);
});

test("displays a distinct plain refusal message for every API upload rejection", async ({ page }) => {
  await mockSession(page, () => OPERATOR);

  const refusals: Array<{
    name: string;
    status: number;
    body: Record<string, unknown>;
    mustInclude?: string[];
  }> = [
    {
      name: "report too large",
      status: 413,
      body: { error: "prowler_report_too_large", maxBytes: 8_388_608 },
      mustInclude: ["8 MiB"],
    },
    { name: "truncated report", status: 400, body: { error: "prowler_report_truncated" } },
    { name: "malformed report", status: 400, body: { error: "prowler_report_malformed" } },
    { name: "empty report", status: 400, body: { error: "prowler_report_empty" } },
    {
      name: "schema mismatch",
      status: 400,
      body: { error: "prowler_schema_mismatch", detail: "class_uid: must be integer 2004" },
      mustInclude: ["class_uid: must be integer 2004"],
    },
    { name: "unsupported media type", status: 415, body: { error: "unsupported_media_type" } },
    {
      name: "unsupported version",
      status: 422,
      body: {
        error: "unsupported_prowler_version",
        reportVersion: "4.6.0",
        supportedRange: "5.51.0..=5.54.0",
        supportedVersions: ["5.51.0", "5.52.0", "5.53.0", "5.54.0"],
      },
      mustInclude: ["4.6.0", "5.51.0"],
    },
    {
      name: "unsupported provider",
      status: 422,
      body: { error: "unsupported_prowler_provider", reportProvider: "kubernetes" },
      mustInclude: ["kubernetes"],
    },
    {
      name: "wrong AWS account",
      status: 422,
      body: {
        error: "prowler_account_mismatch",
        reportAccountId: "999988887777",
        expectedAccountId: "111122223333",
      },
      mustInclude: ["999988887777", "111122223333"],
    },
    { name: "observation in future", status: 422, body: { error: "prowler_observation_in_future" } },
    { name: "account not configured", status: 409, body: { error: "prowler_account_not_configured" } },
    { name: "storage unavailable", status: 503, body: { error: "prowler_storage_unavailable" } },
  ];

  let nextRefusalIndex = 0;

  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) =>
    route.fulfill({ json: makeSettings(OPERATOR) }),
  );
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: OPERATOR, imports: [], nextAfter: null } });
    }
    const refusal = refusals[nextRefusalIndex]!;
    return route.fulfill({ status: refusal.status, json: refusal.body });
  });

  await page.goto("/prowler-scans");
  await page.getByRole("button", { name: "Import scan" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Import Prowler scan" });
  await expect(drawer).toBeVisible();

  const seenMessages: string[] = [];
  for (let index = 0; index < refusals.length; index += 1) {
    nextRefusalIndex = index;
    const refusal = refusals[index]!;
    await drawer.locator('input[type="file"]').setInputFiles({
      name: `bad-${index}.json`,
      mimeType: "application/json",
      buffer: Buffer.from("[]", "utf8"),
    });
    await drawer.getByRole("button", { name: "Import scan" }).click();
    const alert = drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])');
    await expect(alert, refusal.name).toBeVisible();
    const message = (await alert.innerText()).trim();
    expect(message.length, refusal.name).toBeGreaterThan(0);
    for (const detail of refusal.mustInclude ?? []) {
      expect(message, `${refusal.name} should mention ${detail}`).toContain(detail);
    }
    seenMessages.push(message);
  }

  expect(new Set(seenMessages).size).toBe(refusals.length);
});

test("reads and updates Prowler import settings and respects account lock and 409 conflicts", async ({ page }) => {
  await mockSession(page, () => OPERATOR);

  let currentSettings = makeSettings(OPERATOR, {
    expectedAccountId: null,
    accountSource: "unconfigured",
    declaredAccountId: null,
    accountLocked: false,
    expectedChecks: [],
    expectedRegions: [],
    expectedServices: [],
    updatedAt: null,
    updatedByMemberId: null,
  });
  const sentPayloads: Array<Record<string, unknown>> = [];
  let nextPutStatus = 200;
  let nextPutError: Record<string, unknown> | null = null;

  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: OPERATOR, imports: [], nextAfter: null } }),
  );
  await page.route(/\/api\/prowler-imports\/catalog(?:\?|$)/, (route) =>
    route.fulfill({ json: makeCatalog(OPERATOR) }),
  );
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: currentSettings });
    }
    const body = route.request().postDataJSON() as Record<string, unknown>;
    sentPayloads.push(body);
    if (nextPutStatus !== 200 && nextPutError) {
      return route.fulfill({ status: nextPutStatus, json: nextPutError });
    }
    const nextAccount = "awsAccountId" in body
      ? (body.awsAccountId as string | null)
      : currentSettings.settings.expectedAccountId;
    currentSettings = makeSettings(OPERATOR, {
      expectedAccountId: nextAccount,
      accountSource: nextAccount ? "prowler_settings" : "unconfigured",
      declaredAccountId: nextAccount,
      accountLocked: currentSettings.settings.accountLocked,
      expectedChecks: (body.expectedChecks as string[] | undefined) ?? [],
      expectedRegions: (body.expectedRegions as string[] | undefined) ?? [],
      expectedServices: (body.expectedServices as string[] | undefined) ?? [],
    });
    return route.fulfill({ json: currentSettings });
  });

  await page.goto("/prowler-scans");

  // Import scan is disabled and points to a visible reason via aria-describedby until an AWS account is set.
  const importButton = page.getByRole("button", { name: "Import scan", exact: true });
  // While the settings load it is disabled too, without that reason.
  let describedIds: string[] = [];
  await expect.poll(async () => {
    describedIds = ((await importButton.getAttribute("aria-describedby")) ?? "").split(/\s+/).filter(Boolean);
    const reasons = await Promise.all(describedIds.map((id) =>
      page.locator(`[id=${JSON.stringify(id)}]`).filter({ hasText: /\S/, visible: true }).count()));
    return reasons.some((count) => count > 0);
  }).toBe(true);
  await expect(importButton).toBeDisabled();
  await expect(page.getByRole("region", { name: "How to export a report from Prowler" })).toBeVisible();
  await expect(page.getByRole("main").getByText("Not set", { exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: "Set AWS account", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Import settings" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Save settings" })).toBeDisabled();

  // Selecting an optional scope without setting the required AWS account ID blocks submission inline.
  await drawer.getByRole("button", { name: /^Expected regions/ }).click();
  await page.getByRole("option", { name: "eu-west-1", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(drawer.getByRole("button", { name: "Save settings" })).toBeEnabled();
  await drawer.getByRole("button", { name: "Save settings" }).click();
  await expect(drawer.getByLabel("AWS account ID")).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.locator('[data-type="error"]').filter({ hasText: "Enter a 12-digit AWS account ID." })).toBeVisible();
  expect(sentPayloads).toHaveLength(0);

  await drawer.getByLabel("AWS account ID").fill("222233334444");

  await drawer.getByRole("button", { name: /^Expected checks/ }).click();
  const unmappedOption = page.getByRole("option", { name: /S3 account-level public access blocks/ });
  await expect(unmappedOption).toContainText("s3_account_level_public_access_blocks");
  await expect(unmappedOption).not.toContainText("null");
  await expect(page.getByRole("option", { name: /IAM root hardware MFA enabled/ })).toContainText("1 control");
  await unmappedOption.click();
  await page.keyboard.press("Escape");

  await drawer.getByRole("button", { name: /^Expected services/ }).click();
  await expect(page.getByRole("option", { name: "Lambda", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "CloudTrail", exact: true })).toBeVisible();
  await page.getByRole("option", { name: "S3", exact: true }).click();
  await page.keyboard.press("Escape");

  await drawer.getByRole("button", { name: "Save settings" }).click();
  await expect(drawer).toHaveCount(0);

  expect(sentPayloads[0]).toEqual({
    awsAccountId: "222233334444",
    expectedChecks: ["s3_account_level_public_access_blocks"],
    expectedRegions: ["eu-west-1"],
    expectedServices: ["s3"],
  });
  // With an account set the page has its two views; the saved scope reads on Import settings.
  await page.getByRole("navigation", { name: "Prowler views" }).getByRole("link", { name: "Import settings" }).click();
  await expect(page).toHaveURL(/tab=settings/);
  await expect(page.getByText("222233334444").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Import settings" }).getByText("eu-west-1")).toBeVisible();

  // Saving an AWS account enables Import scan and clears the disabled reason.
  await expect(importButton).toBeEnabled();
  await expect.poll(async () => {
    const afterIds = ((await importButton.getAttribute("aria-describedby")) ?? "").split(/\s+/).filter(Boolean);
    return afterIds.filter((id) => describedIds.includes(id)).length;
  }).toBe(0);
  await importButton.click();
  const importDrawer = page.getByRole("dialog", { name: "Import Prowler scan" });
  await expect(importDrawer).toBeVisible();
  await importDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(importDrawer).toHaveCount(0);

  // Simulate concurrent scan import locking the account -> 409 prowler_account_locked shown and settings refreshed.
  nextPutStatus = 409;
  nextPutError = { error: "prowler_account_locked" };
  await page.getByRole("button", { name: "Edit settings" }).first().click();
  await expect(drawer).toBeVisible();
  await drawer.getByLabel("AWS account ID").fill("333344445555");
  // When refetch occurs after 409, return locked settings.
  currentSettings = makeSettings(OPERATOR, {
    expectedAccountId: "222233334444",
    declaredAccountId: "222233334444",
    accountLocked: true,
    expectedChecks: ["s3_account_level_public_access_blocks"],
    expectedRegions: ["eu-west-1"],
    expectedServices: ["s3"],
  });
  await drawer.getByRole("button", { name: "Save settings" }).click();
  await expect(drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])')).toBeVisible();
  await expect(drawer.getByLabel("AWS account ID")).toBeDisabled();

  // Subsequent save while locked omits awsAccountId.
  nextPutStatus = 200;
  nextPutError = null;
  await drawer.getByRole("button", { name: /^Expected services/ }).click();
  await page.getByRole("option", { name: "IAM", exact: true }).click();
  await page.keyboard.press("Escape");
  await drawer.getByRole("button", { name: "Save settings" }).click();
  await expect(drawer).toHaveCount(0);

  expect(sentPayloads[2]).toEqual({
    expectedChecks: ["s3_account_level_public_access_blocks"],
    expectedRegions: ["eu-west-1"],
    expectedServices: ["iam", "s3"],
  });
  expect("awsAccountId" in sentPayloads[2]!).toBe(false);
});

test("handles 401, 403 and 404 responses on the register", async ({ page }) => {
  // 404 on register recovers on Retry.
  let session: WorkspaceAccess | undefined = OPERATOR;
  let listStatus = 404;
  await mockSession(page, () => session);
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) =>
    route.fulfill({ status: listStatus === 200 ? 200 : listStatus, json: listStatus === 200 ? makeSettings(OPERATOR) : { error: "not_found" } }),
  );
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    if (listStatus !== 200) {
      return route.fulfill({ status: listStatus, json: { error: listStatus === 404 ? "not_found" : listStatus === 403 ? "role_not_allowed" : "sign_in_required" } });
    }
    return route.fulfill({ json: { access: OPERATOR, imports: [makeScan()], nextAfter: null } });
  });

  await page.goto("/prowler-scans");
  await expect(page.getByRole("alert")).toBeVisible();
  listStatus = 200;
  await page.getByRole("button", { name: "Retry" }).first().click();
  await expect(page.getByRole("link", { name: "prod-2026-12-07.ocsf.json" })).toBeVisible();

  // 403 on read revokes access cleanly without keeping stale data.
  listStatus = 403;
  await page.goto("/prowler-scans?after=trigger-403&page=2");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("link", { name: "prod-2026-12-07.ocsf.json" })).toHaveCount(0);

  // 401 expires session and shows sign-in screen.
  session = undefined;
  listStatus = 401;
  await page.goto("/prowler-scans");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();
});

test("offers write actions only to roles the API admits and restricts external or demo roles", async ({ page }) => {
  // Administrator (workspace_administration:workspace) is offered Import scan and Edit settings.
  let activeAccess: WorkspaceAccess = ADMINISTRATOR;
  const prowlerRequests: string[] = [];

  await mockSession(page, () => activeAccess);
  await page.route(/\/api\/overview(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: activeAccess,
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        repositoryCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
      },
    }),
  );
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => {
    prowlerRequests.push(`GET settings:${activeAccess.memberId}`);
    return route.fulfill({ json: makeSettings(activeAccess) });
  });
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    prowlerRequests.push(`GET imports:${activeAccess.memberId}`);
    return route.fulfill({ json: { access: activeAccess, imports: [makeScan()], nextAfter: null } });
  });

  await page.goto("/prowler-scans?tab=settings");
  await expect(page.getByRole("button", { name: "Import scan" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit settings" })).toBeVisible();

  // Control Owner (contribution:own_controls only): read-only view, no Import or Edit settings actions.
  activeAccess = CONTROL_OWNER;
  await page.goto("/prowler-scans");
  await expect(page.getByRole("link", { name: "prod-2026-12-07.ocsf.json" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Import scan" })).toHaveCount(0);
  await page.goto("/prowler-scans?tab=settings");
  await expect(page.getByRole("region", { name: "Import settings" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit settings" })).toHaveCount(0);

  // Control Owner on an unconfigured workspace sees no setup actions or CLI export instructions.
  await page.unroute(/\/api\/prowler-imports(?:\?|$)/);
  await page.unroute(/\/api\/prowler-imports\/settings(?:\?|$)/);
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => {
    prowlerRequests.push(`GET settings:${activeAccess.memberId}`);
    return route.fulfill({
      json: makeSettings(activeAccess, {
        expectedAccountId: null,
        accountSource: "unconfigured",
        declaredAccountId: null,
        accountLocked: false,
        expectedChecks: [],
        expectedRegions: [],
        expectedServices: [],
      }),
    });
  });
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    prowlerRequests.push(`GET imports:${activeAccess.memberId}`);
    return route.fulfill({ json: { access: activeAccess, imports: [], nextAfter: null } });
  });
  await page.goto("/prowler-scans");
  await expect(page.getByRole("region", { name: "Imported scans" }).getByRole("heading", { level: 3 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Set up Prowler imports" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "How to export a report from Prowler" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Set AWS account" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open AWS connector" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import scan" })).toHaveCount(0);

  // Roles not admitted by READ_PROWLER_IMPORTS (and demo workspace) are blocked without reading /api/prowler-imports.
  const deniedRoles: WorkspaceAccess[] = [CONTRIBUTOR, REVIEWER, TESTER, PARTICIPANT, DEMO_OPERATOR];
  for (const denied of deniedRoles) {
    activeAccess = denied;
    const beforeCount = prowlerRequests.length;
    await page.goto("/prowler-scans");
    await expect(page.getByRole("link", { name: "prod-2026-12-07.ocsf.json" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Import scan" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Edit settings" })).toHaveCount(0);
    expect(prowlerRequests.length, `${denied.role} (${denied.memberId}) should not call /api/prowler-imports`).toBe(beforeCount);
  }
});

test("combines simultaneous scan and settings load failures into one page banner with one Retry", async ({ page }) => {
  await mockSession(page, () => OPERATOR);

  let failScans = true;
  let failSettings = true;
  let scanRequests = 0;
  let settingsRequests = 0;

  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => {
    settingsRequests += 1;
    if (failSettings) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: makeSettings(OPERATOR) });
  });
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    scanRequests += 1;
    if (failScans) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: { access: OPERATOR, imports: [makeScan()], nextAfter: null } });
  });

  await page.goto("/prowler-scans");

  const main = page.getByRole("main");
  const alerts = main.getByRole("alert");
  await expect(alerts).toHaveCount(1);
  await expect(alerts.first()).toContainText(/Prowler scans/i);
  await expect(alerts.first()).toContainText(/import settings/i);

  const retryButtons = main.getByRole("button", { name: "Retry" });
  await expect(retryButtons).toHaveCount(1);

  const scansBeforeRetry = scanRequests;
  const settingsBeforeRetry = settingsRequests;
  failScans = false;
  failSettings = false;

  await retryButtons.first().click();

  await expect(alerts).toHaveCount(0);
  await expect(page.getByRole("link", { name: "prod-2026-12-07.ocsf.json" })).toBeVisible();
  await page.getByRole("navigation", { name: "Prowler views" }).getByRole("link", { name: "Import settings" }).click();
  await expect(page.getByRole("region", { name: "Import settings" }).getByText("111122223333")).toBeVisible();
  expect(scanRequests).toBeGreaterThan(scansBeforeRetry);
  expect(settingsRequests).toBeGreaterThan(settingsBeforeRetry);
});

test("surfaces settings refresh failures on the page banner while keeping loaded settings and recovers on Retry", async ({ page }) => {
  await mockSession(page, () => OPERATOR);

  let failSettings = false;
  let settingsRequests = 0;
  let expectedRegions = ["us-east-1"];

  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => {
    settingsRequests += 1;
    if (failSettings) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: makeSettings(OPERATOR, { expectedRegions }) });
  });
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: OPERATOR, imports: [makeScan()], nextAfter: null } }),
  );

  await page.goto("/prowler-scans?tab=settings");
  const main = page.getByRole("main");
  const settingsRegion = page.getByRole("region", { name: "Import settings" });
  await expect(settingsRegion.getByText("111122223333")).toBeVisible();
  await expect(main.getByRole("alert")).toHaveCount(0);

  // Trigger a background refresh where only settings fails with 500.
  const requestsBeforeRefresh = settingsRequests;
  failSettings = true;
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });

  await expect.poll(() => settingsRequests).toBeGreaterThan(requestsBeforeRefresh);
  const alerts = main.getByRole("alert");
  await expect(alerts).toHaveCount(1);
  await expect(alerts.first()).toContainText(/import settings/i);
  // Last loaded settings stay visible during the refresh failure.
  await expect(settingsRegion.getByText("111122223333")).toBeVisible();

  // Retry refetches settings and clears the banner.
  const retryButtons = main.getByRole("button", { name: "Retry" });
  await expect(retryButtons).toHaveCount(1);
  failSettings = false;
  expectedRegions = ["eu-west-1"];
  await retryButtons.first().click();

  await expect(alerts).toHaveCount(0);
  await expect(settingsRegion.getByText("eu-west-1")).toBeVisible();
});

test("rejects malformed scopeAssessments entries returned by POST /api/prowler-imports", async ({ page }) => {
  await mockSession(page, () => OPERATOR);

  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) =>
    route.fulfill({ json: makeSettings(OPERATOR) }),
  );
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: OPERATOR, imports: [], nextAfter: null } });
    }
    return route.fulfill({
      status: 201,
      json: {
        access: OPERATOR,
        deduplicated: false,
        import: makeScan({ id: "105", fileName: "bad-scope.ocsf.json" }),
        scopeAssessments: [
          {
            itemKind: "check",
            itemKey: "iam_root_hardware_mfa_enabled",
            catalogRuleId: "aws.iam-root-mfa",
            assessmentState: "not_assessed",
            verdict: "passed",
            effectiveVerdict: "passed",
            findingCount: 0,
            passedCount: 0,
            failedCount: 0,
            mutedCount: 0,
            exceptedCount: 0,
            insufficientEvidenceCount: 0,
          },
        ],
        frameworkSuggestions: { total: 0, pending: 0, confirmed: 0, dismissed: 0 },
      },
    });
  });

  await page.goto("/prowler-scans");
  await page.getByRole("button", { name: "Import scan" }).first().click();
  const drawer = page.getByRole("dialog", { name: "Import Prowler scan" });
  await expect(drawer).toBeVisible();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "bad-scope.ocsf.json",
    mimeType: "application/json",
    buffer: Buffer.from("[]", "utf8"),
  });
  await drawer.getByRole("button", { name: "Import scan" }).click();

  await expect(drawer).toBeVisible();
  await expect(drawer.locator('[role="alert"]:not([data-astryx-modal-live-region])')).toBeVisible();
});
