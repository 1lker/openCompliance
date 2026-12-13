import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { connector, routeInventory } from "./support/connectorInventory";
import { routeContinuity } from "./support/engagementAssurance";
import { connections, mockOperatorWorkspace, operator } from "./support/headerViews";
import { person } from "./support/people";
import { chooseSectionPicker } from "./support/sectionPicker";

type ProwlerScanImportDetailResponse = components["schemas"]["ProwlerScanImportDetailResponse"];

const complianceManager: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "sam-manager",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const testerAccess: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "lena-fischer",
  role: "tester",
};

const reviewerAccess: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "daniel-okafor",
  role: "reviewer",
};

const priya = person(operator.memberId, "Priya Shah");
const digestA = `sha256:${"a".repeat(64)}`;

const sampleCheck: Check = {
  id: "check-1",
  title: "Production change approval",
  description: "Verify independent approval before merge.",
  repository: "northwind/payments-api",
  checkedAt: "2026-10-12T10:15:00Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  observations: [],
};

const activeEngagement = {
  id: "eng-1",
  workspaceId: operator.workspaceId,
  title: "FY2026 SOC 2 Type II",
  ...releasedTeam,
  assuranceType: "soc2_type2" as const,
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress" as const,
  accessStartsOn: "2026-11-01",
  accessEndsOn: "2027-03-31",
  auditorFirm: "Halden & Partners LLP",
  frameworkPack: { origin: "shipped" as const, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" },
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-11-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
  activeReviewers: 1,
  removedReviewers: 0,
  reviewItems: 1,
  itemsToReview: 1,
  invitedByDisplayName: "Priya Shah",
};

async function expectNoHorizontalOverflow(page: Page) {
  const dims = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(dims.scrollWidth).toBeLessThanOrEqual(dims.clientWidth);
}

const peopleJoinsVerified: components["schemas"]["PeopleJoinsStatus"] = {
  access: operator,
  health: "verified",
  hrRosterSources: {
    providers: ["bamboohr", "deel"],
    sourceLabel: "BambooHR and Deel",
    asOf: "2026-12-04T06:00:00Z",
    complete: true,
    peopleCount: 12,
    conflictCount: 0,
  },
  latestScreeningImport: null,
  latestTrainingImport: null,
  apiTrainingSnapshots: [],
  latestRun: {
    id: "3",
    requestedByMemberId: operator.memberId,
    startedAt: "2026-12-04T06:14:00Z",
    finishedAt: "2026-12-04T06:15:00Z",
    complete: true,
    backgroundCheckId: "chk-bg-1",
    trainingOnHireCheckId: "chk-hire-1",
    trainingAnnualCheckId: "chk-annual-1",
    outcomes: { backgroundCheck: "passed", trainingOnHire: "passed", trainingAnnual: "passed" },
  },
  setupNote: "No direct pre-employment screening connector exists until a vendor confirms a read-only credential.",
};

test(
  "Connectors renders inner sidebar with All connectors + connected connectors on desktop and section picker below 1024 px",
  { tag: ["@tablet", "@narrow"] },
  async ({ page }) => {
    await mockOperatorWorkspace(page);
    await routeInventory(page, operator, () => [connector("github"), connector("aws")]);
    await page.route(connections.aws.path, (route) => route.fulfill({ json: connections.aws.connected }));
    await page.route("**/api/people-joins", (route) => route.fulfill({ json: peopleJoinsVerified }));

    await page.goto("/connectors");
    await expect(page.getByRole("heading", { level: 1, name: "Connectors", exact: true })).toBeVisible();

    const width = page.viewportSize()?.width ?? 1440;
    const innerNav = page.getByRole("navigation", { name: "Connectors navigation", exact: true });
    await expect(page.getByRole("navigation", { name: "Connectors sections", exact: true })).toHaveCount(0);

    if (width >= 1024) {
      await expect(innerNav).toBeVisible();
      await expect(innerNav.getByRole("link", { name: "All connectors", exact: true })).toHaveAttribute("aria-current", "page");
      await expect(innerNav.getByRole("link", { name: "Connector coverage", exact: true })).toBeVisible();
      await expect(innerNav.getByRole("link", { name: "Prowler scans", exact: true })).toBeVisible();
      await expect(innerNav.getByRole("link", { name: "AWS", exact: true })).toBeVisible();
      await expect(innerNav.getByText("People joins")).toHaveCount(0);
      await innerNav.getByRole("link", { name: "GitHub", exact: true }).click();
    } else {
      await expect(innerNav).toHaveCount(0);
      await chooseSectionPicker(page, "Connectors navigation", "GitHub");
    }

    await expect(page).toHaveURL(/\/github$/);
    if (width >= 1024) {
      await expect(innerNav.getByRole("link", { name: "GitHub", exact: true })).toHaveAttribute("aria-current", "page");
    }
    await expect(page.getByRole("navigation", { name: "Connectors sections", exact: true })).toHaveCount(0);

    const breadcrumb = page.getByRole("navigation", { name: "Page location", exact: true });
    await expect(breadcrumb).toContainText("Evidence");
    await expect(breadcrumb).toContainText("Connectors");
    await expect(breadcrumb.getByText("GitHub", { exact: true })).toHaveCount(1);

    // Return to All connectors, then switch to Connector coverage via inner sidebar or section picker.
    if (width >= 1024) {
      await innerNav.getByRole("link", { name: "All connectors", exact: true }).click();
    } else {
      await chooseSectionPicker(page, "Connectors navigation", "All connectors");
    }
    await expect(page).toHaveURL(/\/connectors$/);

    if (width >= 1024) {
      await innerNav.getByRole("link", { name: "Connector coverage", exact: true }).click();
    } else {
      await chooseSectionPicker(page, "Connectors navigation", "Connector coverage");
    }
    await expect(page).toHaveURL(/\/connectors\/coverage$/);
    await expect(page.getByRole("heading", { level: 1, name: "Connector coverage", exact: true })).toBeVisible();
    if (width >= 1024) {
      await expect(innerNav.getByRole("link", { name: "Connector coverage", exact: true })).toHaveAttribute("aria-current", "page");
      await expect(innerNav.getByRole("link", { name: "All connectors", exact: true })).not.toHaveAttribute("aria-current", "page");
    }

    await expectNoHorizontalOverflow(page);
  },
);

test("a Prowler scan record shows no Connectors section links, and single-section role cold loads show no area links", async ({ page }) => {
  await mockOperatorWorkspace(page);
  const scanDetail: ProwlerScanImportDetailResponse = {
    access: operator,
    import: {
      id: "77",
      sourceDigest: `sha256:${"a".repeat(64)}`,
      sourceSizeBytes: 1024,
      fileName: "aws-prod-2026-12-06.ocsf.json",
      scannerVersion: "5.54.0",
      ocsfSchemaVersion: "1.5.0",
      accountId: "111122223333",
      accountSource: "aws_connector",
      observedFrom: "2026-12-06T09:00:00Z",
      observedAt: "2026-12-06T09:15:00Z",
      findingCount: 0,
      passedCount: 0,
      failedCount: 0,
      mutedCount: 0,
      insufficientEvidenceCount: 0,
      expectedChecks: [],
      expectedRegions: [],
      expectedServices: [],
      importedByMemberId: operator.memberId,
      importedAt: "2026-12-06T09:20:00Z",
      isLatestByObservationTime: true,
      supersededByScanId: null,
    },
    scopeAssessments: [],
    frameworkSuggestions: { total: 0, pending: 0, confirmed: 0, dismissed: 0 },
  };
  await page.route("**/api/prowler-imports/77", (route) => route.fulfill({ json: scanDetail }));
  await page.route("**/api/prowler-imports/77/findings*", (route) =>
    route.fulfill({ json: { access: operator, findings: [], nextAfter: null, total: 0 } }),
  );
  await page.route("**/api/prowler-imports/77/framework-suggestions*", (route) =>
    route.fulfill({ json: { access: operator, suggestions: [], nextAfter: null } }),
  );

  await page.goto("/connectors/prowler-scans/77");
  const main = page.getByRole("main");
  await expect(page.getByRole("heading", { level: 1, name: /aws-prod-2026-12-06/ })).toBeVisible();
  await expect(main.getByRole("link", { name: "Connector coverage", exact: true })).toHaveCount(0);

  // Cold-loading /audits as Tester lands directly on /audits/findings with area tabs omitted.
  await page.route("**/api/session", (route) => route.fulfill({ json: testerAccess }));
  await page.route("**/api/external-findings*", (route) =>
    route.fulfill({ json: { access: testerAccess, findings: [], nextAfter: null } }),
  );
  await page.goto("/audits");
  await expect(page).toHaveURL(/\/audits\/findings$/);
  await expect(page.getByRole("heading", { level: 1, name: "External findings", exact: true })).toBeVisible();
  await expect(main.getByRole("link", { name: "Audit engagements", exact: true })).toHaveCount(0);
  await expect(main.getByRole("link", { name: "Internal audits", exact: true })).toHaveCount(0);

  // Cold-loading /privacy as Reviewer lands directly on /privacy/requests with area tabs omitted.
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewerAccess }));
  await page.route("**/api/data-subject-requests*", (route) =>
    route.fulfill({
      json: {
        access: reviewerAccess,
        canReadRequesterDetails: false,
        canManage: false,
        settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
        counts: { total: 0, open: 0, onTrack: 0, dueSoon: 0, overdue: 0, closedOnTime: 0, closedLate: 0, eligibleForRetention: 0 },
        requests: [],
        total: 0,
        nextBefore: null,
      },
    }),
  );
  await page.goto("/privacy");
  await expect(page).toHaveURL(/\/privacy\/requests$/);
  await expect(page.getByRole("heading", { level: 1, name: "Data subject requests", exact: true })).toBeVisible();
  await expect(main.getByRole("link", { name: "Processing activities", exact: true })).toHaveCount(0);
});

test("compliance manager on /connectors/coverage sees only allowed overview links with zero inventory 403s", async ({ page }) => {
  await mockOperatorWorkspace(page);
  let inventoryRequests = 0;

  await page.route("**/api/session", (route) => route.fulfill({ json: complianceManager }));
  await page.route("**/api/connectors/inventory", (route) => {
    inventoryRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route("**/api/connector-coverage", (route) =>
    route.fulfill({
      json: {
        access: complianceManager,
        asOf: "2026-12-03T09:00:00Z",
        packs: [],
        connectors: [],
      },
    }),
  );

  await page.goto("/connectors/coverage");
  await expect(page.getByRole("heading", { level: 1, name: "Connector coverage", exact: true })).toBeVisible();
  const innerNav = page.getByRole("navigation", { name: "Connectors navigation", exact: true });
  await expect(innerNav).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "Connector coverage", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(innerNav.getByRole("link", { name: "Prowler scans", exact: true })).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "All connectors", exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Connectors", exact: true }),
  ).toHaveAttribute("aria-current", "page");
  expect(inventoryRequests).toBe(0);
});

test("cold-loading an unconfigured GitHub connector lists only the connected connectors, not GitHub, in the inner sidebar", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.route(connections.github.path, (route) =>
    route.fulfill({ json: connections.github.notSetUp }),
  );
  const reads = await routeInventory(page, operator, () => [connector("aws"), connector("snyk")]);

  await page.goto("/github");
  await expect(page.getByRole("heading", { level: 1, name: "GitHub", exact: true })).toBeVisible();

  const innerNav = page.getByRole("navigation", { name: "Connectors navigation", exact: true });
  await expect(innerNav).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "All connectors", exact: true })).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "AWS", exact: true })).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "Snyk", exact: true })).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "GitHub", exact: true })).toHaveCount(0);
  await expect(innerNav.locator('[aria-current="page"]')).toHaveCount(0);
  expect(reads()).toBe(1);

  await innerNav.getByRole("link", { name: "Snyk", exact: true }).click();
  await expect(page).toHaveURL(/\/snyk$/);
  await expect(page.getByRole("heading", { level: 1, name: "Snyk", exact: true })).toBeVisible();
  await expect(innerNav.getByRole("link", { name: "Snyk", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(
    page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Connectors", exact: true }),
  ).toHaveAttribute("aria-current", "page");
});

test("below 1024 px an unconfigured connector's page offers the connected connectors in the section picker", async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 1024 });
  await mockOperatorWorkspace(page);
  await page.route(connections.github.path, (route) =>
    route.fulfill({ json: connections.github.notSetUp }),
  );
  await routeInventory(page, operator, () => [connector("aws"), connector("snyk")]);

  await page.goto("/github");
  await chooseSectionPicker(page, "Connectors navigation", "AWS");
  await expect(page).toHaveURL(/\/aws$/);
});

test("Connectors omits desktop sidebar and compact picker when only one Connectors view is allowed (itemCount <= 1)", async ({ page }) => {
  await mockOperatorWorkspace(page);
  const controlOwner: WorkspaceAccess = {
    workspaceId: operator.workspaceId,
    memberId: "devon-owner",
    role: "operator",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  await page.route("**/api/session", (route) => route.fulfill({ json: controlOwner }));
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: controlOwner, imports: [], nextAfter: null } }),
  );
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: controlOwner,
        expectedAccountId: null,
        expectedRegions: [],
        expectedServices: [],
        expectedChecks: [],
      },
    }),
  );

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/connectors/prowler-scans");
  await expect(page.getByRole("heading", { level: 1, name: "Prowler scans", exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Connectors navigation", exact: true })).toHaveCount(0);

  await page.setViewportSize({ width: 768, height: 1024 });
  await expect(page.getByRole("navigation", { name: "Connectors navigation", exact: true })).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Connectors navigation/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Connectors navigation/ })).toHaveCount(0);
});

test(
  "Audit engagement renders Overview summary links, inner sidebar on desktop, and below-header section picker below 1024 px with ?section= history",
  { tag: "@narrow" },
  async ({ page }) => {
    await mockOperatorWorkspace(page);
    await routeContinuity(page, operator);

    await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, engagements: [activeEngagement], nextAfter: null } }),
    );
    await page.route("**/api/audit-engagements/eng-1", (route) =>
      route.fulfill({
        json: {
          access: operator,
          engagement: activeEngagement,
          reviewers: [
            {
              memberId: "daniel-okafor",
              displayName: "Daniel Okafor",
              lead: true,
              signedIn: true,
              invitedAt: "2026-11-01T09:00:00Z",
              invitedByMemberId: operator.memberId,
              invitedByDisplayName: "Priya Shah",
              removedAt: null,
              removedByDisplayName: null,
            },
          ],
          selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
          reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
        },
      }),
    );
    await page.route("**/api/audit-engagements/eng-1/checks/check-1/revisions/*", (route) =>
      route.fulfill({
        json: {
          access: operator,
          evidenceRevisionDigest: digestA,
          captureDigest: null,
          evidence: sampleCheck,
          exception: null,
          coveredBy: null,
        },
      }),
    );
    await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
      route.fulfill({ json: { access: operator, events: [], nextAfter: null } }),
    );

    await page.goto("/audits/engagements?engagement=eng-1");
    await expect(page.getByRole("heading", { level: 1, name: activeEngagement.title, exact: true })).toBeVisible();

    const width = page.viewportSize()?.width ?? 1440;
    const innerNav = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });

    // Overview renders a short status and blockers summary without repeating the inner sidebar sections.
    const overviewRegion = page.getByRole("region", { name: "Overview", exact: true });
    await expect(overviewRegion).toBeVisible();
    await expect(overviewRegion).toContainText("1 active reviewer");
    await expect(overviewRegion).toContainText("1 check");
    await expect(overviewRegion.getByRole("link", { name: "1 item waiting for review", exact: true })).toBeVisible();
    await expect(overviewRegion.getByRole("link", { name: "Details", exact: true })).toHaveCount(0);
    await expect(page.getByRole("region", { name: "Selected evidence", exact: true })).toHaveCount(0);

    if (width >= 1024) {
      await expect(innerNav).toBeVisible();
      await expect(innerNav.getByRole("link", { name: "Overview", exact: true })).toHaveAttribute("aria-current", "page");

      await innerNav.getByRole("link", { name: /^Selected evidence/ }).click();
      await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("evidence");
      await expect(innerNav.getByRole("link", { name: /^Selected evidence/ })).toHaveAttribute("aria-current", "page");

      // Opening a pinned evidence check preserves ?section=evidence in the URL.
      await page.getByRole("link", { name: sampleCheck.title, exact: true }).click();
      await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("evidence");

      await innerNav.getByRole("link", { name: "Details", exact: true }).click();
      await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("details");

      await page.goBack();
      await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("evidence");

      await page.goForward();
      await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("details");
    } else {
      await expect(innerNav).toHaveCount(0);
      await chooseSectionPicker(page, "Audit engagement sections", "Audit team");
      await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("team");
    }

    await expectNoHorizontalOverflow(page);
  },
);

test("resizing across 640 px keeps an open Settings drawer and draft input intact without remounting", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.setViewportSize({ width: 1100, height: 800 });

  await page.goto("/settings/members");
  await expect(page.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  const settingsNav = page.getByRole("navigation", { name: "Settings sections", exact: true });
  await expect(settingsNav).toBeVisible();

  await page.getByRole("button", { name: "Add member", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add member", exact: true });
  await expect(drawer).toBeVisible();

  const displayName = drawer.getByRole("textbox", { name: /Display name/ });
  await displayName.fill("Ada Lovelace");
  await expect(displayName).toHaveValue("Ada Lovelace");

  // Cross below 640 px: Settings becomes a sheet showing the section, but the hosted screen and drawer stay mounted.
  await page.setViewportSize({ width: 600, height: 800 });
  await expect(settingsNav).toHaveCount(0);
  await expect(drawer).toBeVisible();
  await expect(displayName).toHaveValue("Ada Lovelace");

  // Cross back above 640 px: the section list returns with the same open drawer and draft text intact.
  await page.setViewportSize({ width: 1100, height: 800 });
  await expect(settingsNav).toBeVisible();
  await expect(drawer).toBeVisible();
  await expect(displayName).toHaveValue("Ada Lovelace");
});

test("selecting and re-selecting a GitHub window sample from ?section=governance switches to evidence and focuses #selected-evidence-heading", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await routeContinuity(page, operator);

  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, engagements: [activeEngagement], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/eng-1", (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement: activeEngagement,
        reviewers: [],
        selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
        githubWindowSample: {
          window: {
            collectionRunId: "18",
            installationId: "42",
            repositoryId: "99",
            windowFrom: "2026-10-12T00:00:00Z",
            windowUntil: "2026-10-13T00:00:00Z",
            recordedAt: "2026-10-14T12:00:00Z",
            populationCount: 1,
            sourceCoverage: "complete",
          },
          samples: [{ checkId: sampleCheck.id, evidenceRevisionDigest: digestA }],
        },
        reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
      },
    }),
  );
  await page.route("**/api/audit-engagements/eng-1/checks/check-1/revisions/*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        evidenceRevisionDigest: digestA,
        captureDigest: null,
        evidence: sampleCheck,
        exception: null,
        coveredBy: null,
      },
    }),
  );
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) =>
    route.fulfill({ json: { access: operator, events: [], nextAfter: null } }),
  );

  await page.goto("/audits/engagements?engagement=eng-1&section=governance");
  const inspectButton = page.getByRole("button", { name: `Inspect sample ${sampleCheck.title}`, exact: true });
  await expect(inspectButton).toBeVisible();

  // First click from ?section=governance switches to section=evidence and focuses #selected-evidence-heading.
  await inspectButton.click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("evidence");
  await expect(page.locator("#selected-evidence-heading")).toBeFocused();

  // Returning to ?section=governance and re-clicking the SAME already-pinned sample also switches and restores focus!
  const innerNav = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });
  await innerNav.getByRole("link", { name: "Policies & scope", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("governance");
  await expect(inspectButton).toBeVisible();

  await inspectButton.click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("evidence");
  await expect(page.locator("#selected-evidence-heading")).toBeFocused();
});
