import { expect, test, type Page } from "@playwright/test";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { person } from "./support/people";
import { mockReadiness } from "./support/readiness";
import { escapeRegExp } from "./support/regExp";

type PackSummary = components["schemas"]["PackSummary"];
type StatementHeader = components["schemas"]["StatementHeader"];
type StatementEntry = components["schemas"]["StatementEntry"];
type GapView = components["schemas"]["GapView"];
type GapRequirement = GapView["requirements"][number];

const ISO_PACK_KEY = "shipped/iso-iec-27001/2022";
const SOC2_PACK_KEY = "shipped/aicpa-soc2-security/2017";

function makePack(
  framework: string,
  edition: string,
  name: string,
  active: boolean,
  requirementCount = 33,
): PackSummary {
  return {
    origin: "shipped",
    framework,
    edition,
    name,
    sourceNote: "Identifiers only.",
    licenceNote: "Paraphrased titles.",
    requirementCount,
    mappedRequirementCount: 0,
    active,
    activation: active
      ? { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-03T09:00:00Z" }
      : null,
    recorded: null,
  };
}

function makeGapView(
  pack: PackSummary,
  requirement: Partial<Pick<GapRequirement, "identifier" | "title" | "description">> = {},
): GapView {
  return {
    access: operator,
    pack,
    counts: { noControl: 1, mapped: 0 },
    requirements: [
      {
        identifier: requirement.identifier ?? "CC6.1",
        title: requirement.title ?? "Logical access security software and infrastructure",
        parent: null,
        description: requirement.description ?? "Access to systems is restricted to authorized users.",
        state: "no_control",
        controls: [],
        notAdopted: [],
        policies: [],
      },
    ],
    unmappedCitations: [],
  };
}

const sampleControl: Control = {
  id: "93",
  title: "Production change review",
  objective: "Every production release is independently reviewed.",
  scope: "Production services",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-12-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 1,
  revisedAt: "2026-12-01T09:00:00Z",
  revisedByMemberId: operator.memberId,
};

const existingStatement: StatementHeader = {
  id: "48",
  title: "FY2026 SOC 2 Applicability",
  entryCount: 1,
  createdAt: "2026-12-02T10:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
};

const existingEntries: StatementEntry[] = [
  {
    controlId: sampleControl.id,
    controlRevision: 1,
    controlTitle: sampleControl.title,
    controlScope: sampleControl.scope,
    applicability: "applicable",
    controlApplicabilityRationale: null,
    rationale: "Applies to all production releases.",
    implementationStatus: "implemented",
  },
];

async function mockIsoReadiness(page: Page, active: () => boolean) {
  await page.route("**/api/iso-27001/readiness*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        packActivated: active(),
        readiness: active()
          ? {
            asOf: "2026-12-03T09:00:00Z",
            judgedOn: "2026-12-03",
            figure: { met: 0, applicable: 100, percent: 0, dueSoon: 0, notMet: 100, notApplicable: 0 },
            evidenceNotDefinedCount: 0,
            clausesSummary: { total: 7, met: 0, dueSoon: 0, notMet: 7, notApplicable: 0 },
            annexASummary: { total: 93, met: 0, dueSoon: 0, notMet: 93, notApplicable: 0 },
          }
          : null,
        soaSummary: {
          latestApproved: null,
          activeDraft: null,
          approvedCount: 0,
          canSeedFromAdopted: false,
          adoptedIsoControlCount: 0,
        },
        riskSummary: {
          methodDocumented: false,
          methodUpdatedAt: null,
          totalRisks: 0,
          untreatedCount: 0,
          acceptedWithoutApprovalCount: 0,
          overdueTreatmentItemCount: 0,
          latestSnapshot: null,
          snapshotCount: 0,
        },
        clauses: [],
        traceability: [],
        gaps: [],
        reviewerDispositions: [],
      },
    }),
  );
  await page.route("**/api/iso-27001/soa-versions*", (route) =>
    route.fulfill({ json: { access: operator, versions: [], nextBefore: null } }),
  );
  await page.route("**/api/iso-27001/registers*", route =>
    route.fulfill({ json: { access: operator, records: [], hasMore: false } }));
  await page.route("**/api/iso-27001/objectives*", (route) =>
    route.fulfill({ json: { access: operator, objectives: [], nextBefore: null } }),
  );
  await page.route("**/api/program/risks/method*", (route) =>
    route.fulfill({ json: { access: operator, method: null } }),
  );
  await page.route("**/api/program/risks/snapshots*", (route) =>
    route.fulfill({ json: { access: operator, snapshots: [], nextBefore: null } }),
  );
}

test("old /iso-27001 lands on inactive ISO page without ISMS sidebar, and activating reveals the 7-section ISO workspace", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  let isoActive = false;
  const isoPack = () => makePack("iso-iec-27001", "2022", "ISO/IEC 27001", isoActive, 100);
  const soc2Pack = makePack("aicpa-soc2-security", "2017", "SOC 2 Security", true, 33);

  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack, isoPack()] } }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/activation", (route) => {
    isoActive = true;
    return route.fulfill({ json: { access: operator, pack: isoPack() } });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements*", (route) =>
    route.fulfill({ json: makeGapView(isoPack()) }),
  );
  await mockIsoReadiness(page, () => isoActive);

  // Visiting legacy /iso-27001 while ISO is inactive redirects to the ISO framework page with ZERO ISMS sidebar.
  await page.goto("/iso-27001");
  await expect.poll(() => new URL(page.url()).pathname).toBe("/frameworks");
  expect(new URL(page.url()).searchParams.get("pack")).toBe(ISO_PACK_KEY);
  await expect(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001", exact: true })).toBeVisible();
  await expect(page.getByText("Not active", { exact: true })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Requirements preview", exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "ISO/IEC 27001 sections", exact: true })).toHaveCount(0);

  // Activate ISO/IEC 27001 directly from its inactive page -> inner sidebar with all 7 sections unlocks immediately.
  await page.getByRole("button", { name: "Activate ISO/IEC 27001", exact: true }).click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: /^Activate/ }).click();

  const isoNav = page.getByRole("navigation", { name: "ISO/IEC 27001 sections", exact: true });
  await expect(isoNav).toBeVisible();
  for (const section of ["Overview", "Statement of Applicability", "Risk assessment", "Clauses 4–10", "Traceability", "Gaps", "Requirements"]) {
    await expect(isoNav.getByRole("link", { name: new RegExp(`^${escapeRegExp(section)}`) })).toBeVisible();
  }

  // Both redundant ISO self-links are removed on Overview and Requirements.
  await expect(page.getByRole("link", { name: "Open ISO 27001 pack", exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open ISO 27001 ISMS workspace", exact: true })).toHaveCount(0);

  // Navigate between ISO sections and verify Back/Forward.
  await isoNav.getByRole("link", { name: "Statement of Applicability", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("soa");
  await expect(isoNav.getByRole("link", { name: "Statement of Applicability", exact: true })).toHaveAttribute("aria-current", "page");

  await isoNav.getByRole("link", { name: "Requirements", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("requirements");
  await expect(page.getByRole("link", { name: "Open ISO 27001 ISMS workspace", exact: true })).toHaveCount(0);

  await page.goBack();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("soa");
  await page.goForward();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("requirements");
});

test("active non-ISO framework hosts Requirements and Applicability in place with zero cross-page ISO links", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  const soc2Pack = makePack("aicpa-soc2-security", "2017", "SOC 2 Security", true, 33);
  const isoPack = makePack("iso-iec-27001", "2022", "ISO/IEC 27001", true, 100);

  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack, isoPack] } }),
  );
  await page.route("**/api/framework-packs/shipped/aicpa-soc2-security/2017/requirements*", (route) =>
    route.fulfill({ json: makeGapView(soc2Pack) }),
  );
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [existingStatement], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, statement: existingStatement, entries: existingEntries, nextBefore: null },
    }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [sampleControl], nextBefore: null } }),
  );

  await page.goto(`/frameworks?pack=${encodeURIComponent(SOC2_PACK_KEY)}`);
  const main = page.getByRole("main");
  await expect(main.getByRole("link", { name: "Requirements", exact: true })).toHaveAttribute("aria-current", "page");

  // Switch to Applicability statements tab in place on the SOC 2 framework page.
  await main.getByRole("link", { name: "Applicability statements", exact: true }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("tab")).toBe("applicability");
  expect(new URL(page.url()).searchParams.get("pack")).toBe(SOC2_PACK_KEY);
  await expect(page.getByRole("button", { name: "New statement", exact: true })).toBeVisible();

  // Zero cross-page redirect link to ISO 27001 or standalone /applicability-statements.
  await expect(page.locator('a[href^="/iso-27001"]')).toHaveCount(0);
  await expect(page.getByRole("link", { name: /Open ISO 27001/i })).toHaveCount(0);

  // Creating a statement opens in place on the framework route.
  await page.getByRole("button", { name: "New statement", exact: true }).click();
  const createDrawer = page.getByRole("dialog", { name: "New statement", exact: true });
  await expect(createDrawer).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/frameworks");
  await page.keyboard.press("Escape");
  await expect(createDrawer).toHaveCount(0);

  // Open existing statement via peek -> Open full record stays inside SOC 2 Applicability!
  await page.getByRole("link", { name: existingStatement.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: existingStatement.title });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();

  await expect(page.getByRole("heading", { level: 1, name: existingStatement.title, exact: true })).toBeVisible();
  const detailUrl = new URL(page.url());
  expect(detailUrl.pathname).toBe("/frameworks");
  expect(detailUrl.searchParams.get("pack")).toBe(SOC2_PACK_KEY);
  expect(detailUrl.searchParams.get("tab")).toBe("applicability");
  expect(detailUrl.searchParams.get("statement")).toBe("48");

  // Legacy /applicability-statements?statement=48 redirects to the Frameworks Applicability statements tab.
  await page.goto("/applicability-statements?statement=48");
  await expect.poll(() => new URL(page.url()).pathname).toBe("/frameworks");
  const redirectedStatement = new URL(page.url());
  expect(redirectedStatement.searchParams.get("pack")).toBeNull();
  expect(redirectedStatement.searchParams.get("tab")).toBe("applicability");
  expect(redirectedStatement.searchParams.get("statement")).toBe("48");
  await expect(page.getByRole("heading", { level: 1, name: existingStatement.title, exact: true })).toBeVisible();
});

test("legacy /applicability-statements stays reachable on Frameworks Applicability tab when only ISO 27001 is active", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  const isoPack = makePack("iso-iec-27001", "2022", "ISO/IEC 27001", true, 100);
  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: [isoPack] } }),
  );
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [existingStatement], nextBefore: null } }),
  );
  await mockIsoReadiness(page, () => true);

  await page.goto("/applicability-statements");
  await expect.poll(() => new URL(page.url()).pathname).toBe("/frameworks");
  const landed = new URL(page.url());
  expect(landed.searchParams.get("pack")).toBeNull();
  expect(landed.searchParams.get("tab")).toBe("applicability");
  await expect(page.getByRole("link", { name: existingStatement.title, exact: true })).toBeVisible();
});

test("failed requirements load keeps framework heading, breadcrumbs, tabs, and compact ISO section picker usable", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  const soc2Pack = makePack("aicpa-soc2-security", "2017", "SOC 2 Security", true, 33);
  const isoPack = makePack("iso-iec-27001", "2022", "ISO/IEC 27001", true, 100);

  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack, isoPack] } }),
  );
  await page.route("**/api/framework-packs/shipped/aicpa-soc2-security/2017/requirements*", (route) =>
    route.fulfill({ status: 500, json: { error: "internal_error" } }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements*", (route) =>
    route.fulfill({ status: 500, json: { error: "internal_error" } }),
  );
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [existingStatement], nextBefore: null } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [sampleControl], nextBefore: null } }),
  );
  await mockIsoReadiness(page, () => true);

  // SOC 2 /requirements 500: heading, breadcrumbs, and Applicability tab stay visible and usable.
  await page.goto(`/frameworks?pack=${encodeURIComponent(SOC2_PACK_KEY)}`);
  await expect(page.getByRole("alert")).toContainText("Could not load requirements");
  await expect(page.getByRole("heading", { level: 1, name: "SOC 2 · Security", exact: true })).toBeVisible();
  const breadcrumb = page.getByRole("navigation", { name: "Page location", exact: true });
  await expect(breadcrumb).toBeVisible();
  await expect(breadcrumb).toContainText("Program");
  await expect(breadcrumb).toContainText("Frameworks");

  const main = page.getByRole("main");
  const applicabilityTab = main.getByRole("link", { name: "Applicability statements", exact: true });
  await expect(applicabilityTab).toBeVisible();
  await applicabilityTab.click();
  await expect.poll(() => new URL(page.url()).searchParams.get("tab")).toBe("applicability");
  await expect(page.getByRole("button", { name: "New statement", exact: true })).toBeVisible();

  // Active ISO below 1024 px with /requirements 500: the section tabs stay visible and switch back to Overview.
  await page.setViewportSize({ width: 768, height: 1024 });
  await page.goto(`/frameworks?pack=${encodeURIComponent(ISO_PACK_KEY)}&section=requirements`);
  await expect(page.getByRole("alert")).toContainText("Could not load requirements");
  await expect(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001", exact: true })).toBeVisible();
  const isoSections = page.getByRole("navigation", { name: "ISO/IEC 27001 sections", exact: true });
  await expect(isoSections.getByRole("link", { name: /^Requirements/ })).toHaveAttribute("aria-current", "page");

  await isoSections.getByRole("link", { name: /^Overview/ }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("section")).toBe("overview");
  await expect(page.getByRole("heading", { level: 1, name: "ISO/IEC 27001", exact: true })).toBeVisible();
  await expect(page.getByLabel("ISO 27001 ISMS summary")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open ISO 27001 pack", exact: true })).toHaveCount(0);
});

test("clicking Requirements in active ISO requirement navigation breadcrumb stays on section=requirements", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  const isoPack = makePack("iso-iec-27001", "2022", "ISO/IEC 27001", true, 100);
  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({ json: { access: operator, packs: [isoPack] } }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements*", (route) =>
    route.fulfill({
      json: makeGapView(isoPack, {
        identifier: "A.5.1",
        title: "Policies for information security",
        description: "Information security policies are defined and approved.",
      }),
    }),
  );
  await mockIsoReadiness(page, () => true);

  await page.goto(`/frameworks?pack=${encodeURIComponent(ISO_PACK_KEY)}&section=requirements`);
  const isoNav = page.getByRole("navigation", { name: "ISO/IEC 27001 sections", exact: true });
  await expect(isoNav.getByRole("link", { name: "Requirements", exact: true })).toHaveAttribute("aria-current", "page");

  await page.getByRole("treeitem", { name: /A\.5\.1/ }).click();
  await expect.poll(() => new URL(page.url()).searchParams.get("requirement")).toBe("A.5.1");
  expect(new URL(page.url()).searchParams.get("section")).toBe("requirements");
  await expect(page.getByRole("heading", { level: 2, name: /A\.5\.1 Policies for information security/ })).toBeVisible();

  const requirementNav = page.getByRole("navigation", { name: "Framework navigation", exact: true });
  const reqCrumb = requirementNav.getByRole("link", { name: "Requirements", exact: true });
  await expect(reqCrumb).toHaveAttribute("href", /section=requirements/);
  await reqCrumb.click();

  await expect.poll(() => new URL(page.url()).searchParams.get("requirement")).toBeNull();
  const afterUrl = new URL(page.url());
  expect(afterUrl.pathname).toBe("/frameworks");
  expect(afterUrl.searchParams.get("pack")).toBe(ISO_PACK_KEY);
  expect(afterUrl.searchParams.get("section")).toBe("requirements");
  await expect(isoNav.getByRole("link", { name: "Requirements", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("treeitem", { name: /A\.5\.1/ })).toBeVisible();
});

test("inactive framework page keeps framework details with a refresh notice and load time when packs refetch fails, and recovers on Retry", async ({ page }) => {
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);

  const inactiveIso = makePack("iso-iec-27001", "2022", "ISO/IEC 27001", false, 100);
  let failPacks = false;
  await page.route("**/api/framework-packs", (route) =>
    failPacks
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({ json: { access: operator, packs: [inactiveIso] } }),
  );

  await page.goto(`/frameworks?pack=${encodeURIComponent(ISO_PACK_KEY)}`);
  const main = page.getByRole("main");
  await expect(main.getByRole("button", { name: "Activate ISO/IEC 27001", exact: true })).toBeVisible();

  failPacks = true;
  await Promise.all([
    page.waitForResponse((res) => res.url().endsWith("/api/framework-packs") && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("visibilitychange"))),
  ]);

  const refreshNotice = main.getByRole("status").filter({ has: page.locator("time") });
  await expect(refreshNotice).toBeVisible();
  await expect(refreshNotice.locator("time")).toHaveCount(1);
  const refreshRetry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(refreshRetry).toBeVisible();
  await expect(main.getByRole("button", { name: "Activate ISO/IEC 27001", exact: true })).toBeVisible();

  failPacks = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().endsWith("/api/framework-packs") && res.status() === 200),
    refreshRetry.click(),
  ]);
  await expect(refreshNotice).toHaveCount(0);
  await expect(main.getByRole("button", { name: "Activate ISO/IEC 27001", exact: true })).toBeVisible();
});
