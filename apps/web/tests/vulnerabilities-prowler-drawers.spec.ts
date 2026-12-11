import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  ProwlerCatalogReply,
  ProwlerImportSettings,
  ProwlerSettingsReply,
} from "../src/prowler-scans/prowlerRegisterTransport";
import type { Vulnerability, VulnerabilityDetail, VulnerabilityPolicy, VulnerabilitySummary } from "../src/vulnerabilities/types";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

const WORKSPACE_ID = "northwind";

const OPERATOR: WorkspaceAccess = {
  workspaceId: WORKSPACE_ID,
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const PRIYA = person("priya-shah", "Priya Shah", true);

const FEDRAMP_URL = "https://www.fedramp.gov/legacy/playbook/csp/authorization/poam/";
const REAL_DEFAULT_CITATION =
  `FedRAMP Plan of Action and Milestones (Critical 30d, High 30d, Moderate/Medium 90d, Low 180d; ${FEDRAMP_URL}); FIRST CVSS v3.1 Specification`;

const EMPTY_SUMMARY: VulnerabilitySummary = {
  total: 0,
  open: 0,
  inProgress: 0,
  openPastDue: 0,
  fixedOnTime: 0,
  fixedLate: 0,
  accepted: 0,
  falsePositive: 0,
};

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

function makePolicy(overrides: Partial<VulnerabilityPolicy> = {}): VulnerabilityPolicy {
  return {
    criticalDays: 30,
    highDays: 30,
    mediumDays: 90,
    lowDays: 180,
    defaultSeverityScale: "cvss_v3",
    closeMissingOnCompleteScan: false,
    isDefault: true,
    defaultSourceCitation: REAL_DEFAULT_CITATION,
    updatedAt: null,
    updatedByMemberId: null,
    updatedBy: null,
    ...overrides,
  };
}

function makeVulnerability(overrides: Partial<Vulnerability> = {}): Vulnerability {
  return {
    id: "101",
    source: "manual",
    title: "Outdated TLS cipher suite on ingress gateway",
    description: null,
    affectedScopeId: null,
    affectedScope: null,
    severity: "high",
    severityScale: "cvss_v3",
    cvssScore: 7.5,
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    foundAt: "2026-12-01",
    dueDate: "2026-12-31",
    policyDaysAtRecording: 30,
    ownerMemberId: PRIYA.id,
    owner: PRIYA,
    ownerActive: true,
    status: "open",
    timeliness: "within_deadline",
    closedTimeliness: null,
    everClosedLate: false,
    closedAt: null,
    closedByMemberId: null,
    closedBy: null,
    closureEvidenceNote: null,
    closureEvidenceReference: null,
    closureEvidenceDocumentId: null,
    closureEvidenceDocumentTitle: null,
    closureScanBatchId: null,
    references: [],
    scannerName: null,
    externalKey: null,
    importBatchId: null,
    acceptance: null,
    acceptanceExpired: false,
    falsePositiveProposal: null,
    createdAt: "2026-12-01T09:00:00Z",
    createdByMemberId: PRIYA.id,
    createdBy: PRIYA,
    updatedAt: "2026-12-01T09:00:00Z",
    updatedByMemberId: PRIYA.id,
    updatedBy: PRIYA,
    ...overrides,
  };
}

function makeVulnerabilityDetail(vulnerability: Vulnerability): VulnerabilityDetail {
  return {
    access: OPERATOR,
    vulnerability,
    acceptances: [],
    falsePositiveProposals: [],
    history: [
      {
        id: "h-1",
        kind: "created",
        summary: "Recorded vulnerability.",
        actorMemberId: PRIYA.id,
        actor: PRIYA,
        recordedAt: vulnerability.createdAt,
      },
    ],
    historyNextBefore: null,
    reviewerSelections: [],
  };
}

function makeProwlerSettings(overrides: Partial<ProwlerImportSettings> = {}): ProwlerSettingsReply {
  return {
    access: OPERATOR as ProwlerSettingsReply["access"],
    settings: {
      expectedAccountId: null,
      accountSource: "unconfigured",
      configuredAwsConnectorAccountId: null,
      declaredAccountId: null,
      accountLocked: false,
      expectedChecks: [],
      expectedRegions: [],
      expectedServices: [],
      updatedByMemberId: null,
      updatedAt: null,
      ...overrides,
    },
    supportedVersionRange: "5.51.0..=5.54.0",
    supportedReleases: SUPPORTED_RELEASES,
  };
}

function makeProwlerCatalog(): ProwlerCatalogReply {
  return {
    access: OPERATOR as ProwlerCatalogReply["access"],
    version: "5.54.0",
    supportedVersionRange: "5.51.0..=5.54.0",
    supportedReleases: SUPPORTED_RELEASES,
    checks: [
      {
        prowlerCheckId: "s3_account_level_public_access_blocks",
        service: "s3",
        scopeKind: "global",
        minProwlerVersion: "5.51.0",
        catalogRuleId: "aws.s3-account-public-access-block",
        catalogRuleVersion: "1",
        matchedControls: [],
      },
    ],
    services: ["s3"],
  };
}

async function mockOperatorSession(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: OPERATOR }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(OPERATOR, [[PRIYA.id, PRIYA.displayName]]) }),
  );
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: OPERATOR, entries: [], nextBefore: null } }),
  );
}

test("Deadline policy turns the FedRAMP citation address into a named external link", async ({ page }) => {
  await mockOperatorSession(page);
  await page.route(/\/api\/vulnerabilities\/policy(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: OPERATOR, policy: makePolicy() } }),
  );
  await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: OPERATOR, vulnerabilities: [], nextBefore: null, summary: EMPTY_SUMMARY },
    }),
  );

  await page.goto("/vulnerabilities");
  await page.getByRole("button", { name: "Deadline policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Deadline policy" });
  await expect(drawer).toBeVisible();

  const sourceLink = drawer.locator(`a[href="${FEDRAMP_URL}"]`);
  await expect(sourceLink).toHaveCount(1);
  await expect(sourceLink).toBeVisible();
  const linkLabel = (await sourceLink.innerText()).trim();
  expect(linkLabel.length).toBeGreaterThan(0);
  expect(linkLabel).not.toContain("https://");
  await expect(drawer).not.toContainText("https://www.fedramp.gov/");
});

test(
  "CSV import offers a downloadable template built from the importer's real columns",
  { tag: "@webkit" },
  async ({ page }) => {
    await mockOperatorSession(page);
    await page.route(/\/api\/vulnerabilities(?:\?|$)/, (route) =>
      route.fulfill({
        json: { access: OPERATOR, vulnerabilities: [], nextBefore: null, summary: EMPTY_SUMMARY },
      }),
    );

    await page.goto("/vulnerabilities");
    await page.getByRole("button", { name: "Import CSV", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Import vulnerabilities" });
    await expect(drawer).toBeVisible();

    const downloadTrigger = drawer.getByRole("button", { name: /template/i });
    await expect(downloadTrigger).toBeVisible();

    const downloadPromise = page.waitForEvent("download");
    await downloadTrigger.click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/\.csv$/i);

    const filePath = await download.path();
    expect(filePath).toBeTruthy();
    const content = (await readFile(filePath!, "utf8")).trim();
    const lines = content.split(/\r?\n/);
    expect(lines.length).toBeGreaterThanOrEqual(2);

    // Every header normalizes (lowercase + spaces/hyphens -> underscores) to a column accepted by vulnerabilities/import.rs.
    const headers = lines[0]!.split(",").map((cell) =>
      cell.trim().toLowerCase().replace(/[-\s]+/g, "_"),
    );
    expect(headers).toContain("title");
    expect(headers).toContain("severity");
    expect(headers.some((h) => h === "found_at" || h === "found_date" || h === "found_on")).toBe(true);
    for (const optionalCol of [
      "external_key",
      "description",
      "severity_scale",
      "cvss_score",
      "cvss_vector",
      "affected_scope",
      "owner",
      "references",
    ]) {
      expect(headers, `template should include ${optionalCol}`).toContain(optionalCol);
    }

    // Example row includes a valid ISO found date so it previews cleanly if uploaded directly.
    expect(lines[1]).toMatch(/\d{4}-\d{2}-\d{2}/);
  },
);

test("Vulnerability record page offers an action in the empty References section that opens the edit drawer", async ({ page }) => {
  await mockOperatorSession(page);
  const finding = makeVulnerability({ references: [] });
  await page.route(/\/api\/vulnerabilities\/101(?:\?|$)/, (route) =>
    route.fulfill({ json: makeVulnerabilityDetail(finding) }),
  );

  await page.goto("/vulnerabilities/101");
  await expect(page.getByRole("heading", { level: 1, name: finding.title })).toBeVisible();

  const referencesRegion = page.getByRole("region", { name: "References" });
  const addRefButton = referencesRegion.getByRole("button").first();
  await expect(addRefButton).toBeVisible();
  await addRefButton.click();

  const editDrawer = page.getByRole("dialog", { name: "Edit vulnerability" });
  await expect(editDrawer).toBeVisible();
});

test("Prowler scans shows settings once with one Edit settings button and disables Import scan with a reason until an AWS account is set", async ({ page }) => {
  await mockOperatorSession(page);

  let currentSettings = makeProwlerSettings();
  await page.route(/\/api\/prowler-imports\/catalog(?:\?|$)/, (route) =>
    route.fulfill({ json: makeProwlerCatalog() }),
  );
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      const nextAccount = typeof body.awsAccountId === "string" ? body.awsAccountId : null;
      currentSettings = makeProwlerSettings({
        expectedAccountId: nextAccount,
        accountSource: nextAccount ? "prowler_settings" : "unconfigured",
        declaredAccountId: nextAccount,
      });
    }
    return route.fulfill({ json: currentSettings });
  });
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: OPERATOR, imports: [], nextAfter: null } }),
  );

  await page.goto("/prowler-scans");
  await expect(page.getByRole("heading", { level: 1, name: "Prowler scans" })).toBeVisible();

  // Settings facts show once (no duplicate top configuration strip) and there is one Edit settings button.
  await expect(page.getByRole("list", { name: "Prowler import settings" })).toHaveCount(1);
  await expect(page.getByLabel("Prowler import configuration")).toHaveCount(0);
  const editSettingsButtons = page.getByRole("button", { name: "Edit settings", exact: true });
  await expect(editSettingsButtons).toHaveCount(1);

  // Import scan is disabled and points to a visible reason via aria-describedby until an AWS account is set.
  const importButton = page.getByRole("button", { name: "Import scan", exact: true });
  await expect(importButton).toBeDisabled();
  const describedBy = (await importButton.getAttribute("aria-describedby")) ?? "";
  const describedIds = describedBy.split(/\s+/).filter(Boolean);
  expect(describedIds.length).toBeGreaterThan(0);
  const visibleReasonCount = await page.evaluate((ids) =>
    ids.filter((id) => {
      const el = document.getElementById(id);
      if (!el) return false;
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0 && el.textContent?.trim().length;
    }).length,
  describedIds);
  expect(visibleReasonCount).toBeGreaterThan(0);

  // Setting a 12-digit AWS account enables Import scan and clears the disabled reason.
  await editSettingsButtons.first().click();
  const settingsDrawer = page.getByRole("dialog", { name: "Import settings" });
  await expect(settingsDrawer).toBeVisible();
  await settingsDrawer.getByLabel("AWS account ID").fill("222233334444");
  await settingsDrawer.getByRole("button", { name: "Save settings", exact: true }).click();
  await expect(settingsDrawer).toHaveCount(0);

  await expect(importButton).toBeEnabled();
  await expect.poll(async () => {
    const afterIds = ((await importButton.getAttribute("aria-describedby")) ?? "").split(/\s+/).filter(Boolean);
    return afterIds.filter((id) => describedIds.includes(id)).length;
  }).toBe(0);
  await importButton.click();
  await expect(page.getByRole("dialog", { name: "Import Prowler scan" })).toBeVisible();
});

test("Prowler Import scan drawer collapses CLI steps by default and copies commands when expanded", async ({ page }) => {
  await page.addInitScript(() => {
    const copied: string[] = [];
    (window as unknown as { __copiedCommands?: string[] }).__copiedCommands = copied;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          copied.push(text);
        },
      },
    });
  });

  await mockOperatorSession(page);
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) =>
    route.fulfill({
      json: makeProwlerSettings({
        expectedAccountId: "111122223333",
        accountSource: "prowler_settings",
        declaredAccountId: "111122223333",
        expectedChecks: ["s3_account_level_public_access_blocks"],
        expectedRegions: ["us-east-1"],
        expectedServices: ["s3"],
      }),
    }),
  );
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: OPERATOR, imports: [], nextAfter: null } }),
  );

  await page.goto("/prowler-scans");
  await page.getByRole("button", { name: "Import scan", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import Prowler scan" });
  await expect(drawer).toBeVisible();

  // Command-line steps start collapsed; copy buttons are hidden until expanded.
  const toggle = drawer.locator("button[aria-expanded]").first();
  await expect(toggle).toBeVisible();
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await expect(drawer.getByRole("button", { name: /^Copy / })).toHaveCount(0);

  // Expanding reveals copyable commands and copying writes the Prowler CLI command to the clipboard.
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  const copyButtons = drawer.getByRole("button", { name: /^Copy / });
  await expect(copyButtons.first()).toBeVisible();
  expect(await copyButtons.count()).toBeGreaterThanOrEqual(2);

  await copyButtons.first().click();
  await expect
    .poll(() =>
      page.evaluate(() => (window as unknown as { __copiedCommands?: string[] }).__copiedCommands ?? []),
    )
    .toEqual([expect.stringContaining("prowler aws -M json-ocsf")]);
});
