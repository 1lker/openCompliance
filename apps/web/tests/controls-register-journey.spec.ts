import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { controlHealth } from "./support/controlHealth";
import { person } from "./support/people";

type FrameworkRef = { id: string; name: string };
type ControlFixture = Record<string, unknown> & { id: string; title: string };

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");
const soc2: FrameworkRef = { id: "101", name: "SOC 2" };
const iso27001: FrameworkRef = { id: "202", name: "ISO/IEC 27001:2022" };

const overdueControl: ControlFixture = {
  id: "16",
  title: "Access review for privileged accounts",
  objective: "Review privileged workspace and cloud access every quarter.",
  scope: "Production identity providers",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-11-15",
  reviewDueOn: "2026-11-15",
  reviewState: "overdue",
  freshness: { state: "stale", date: "2026-08-01" },
  health: controlHealth("stale", { evidenceDate: "2026-08-01" }),
  latestCheck: null,
  frameworks: [soc2, iso27001],
  sectionCounts: {
    evidenceItems: 3,
    openEvidenceRequests: 1,
    frameworkRequirements: 4,
    policies: 1,
    scopeEntries: 2,
    reviews: 2,
    activityEvents: 6,
  },
  evidenceCadence: "periodic_manual",
  evidenceInterval: "quarterly",
  createdByMemberId: priya.id,
  createdAt: "2026-01-10T09:00:00Z",
  revision: 2,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

function makeFillerControl(index: number, frameworks: FrameworkRef[]): ControlFixture {
  return {
    id: String(100 + index),
    title: `Scheduled control ${index}`,
    objective: "Keep operational evidence current.",
    scope: "Production systems",
    ownerMemberId: priya.id,
    ownerActive: true,
    owner: priya,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-06-01",
    reviewDueOn: "2027-06-01",
    reviewState: "upcoming",
    freshness: { state: "current", date: "2026-12-01" },
    health: controlHealth("current", { evidenceDate: "2026-12-01" }),
    latestCheck: null,
    frameworks,
    sectionCounts: {
      evidenceItems: 1,
      openEvidenceRequests: 0,
      frameworkRequirements: frameworks.length,
      policies: 0,
      scopeEntries: 0,
      reviews: 0,
      activityEvents: 1,
    },
    evidenceCadence: "event_driven",
    createdByMemberId: priya.id,
    createdAt: "2026-02-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-02-01T09:00:00Z",
  };
}

async function mockControlRecordEndpoints(page: Page, control: ControlFixture) {
  await page.route(`**/api/controls/${control.id}/revisions*`, (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/evidence-items*`, (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route(`**/api/controls/${control.id}/evidence-items/library-changes*`, (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route(`**/api/controls/${control.id}/evidence-links*`, (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/evidence-requests*`, (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/manual-evidence*`, (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/document-pins*`, (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/prowler-evidence*`, (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route(`**/api/controls/${control.id}/prowler-findings*`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: control.id,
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
      },
    }));
}

test("filters the controls register by framework, shows the total, and opens an overdue control from page 1", async ({ page }) => {
  const requests: URLSearchParams[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const allRegister = [
    overdueControl,
    ...Array.from({ length: 81 }, (_, idx) => makeFillerControl(idx + 1, idx % 2 === 0 ? [soc2] : [iso27001])),
  ];
  const isoRegister = [overdueControl, ...Array.from({ length: 37 }, (_, idx) => makeFillerControl(idx + 1, [iso27001]))];
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    const framework = params.get("framework");
    const register = framework === iso27001.id ? isoRegister : allRegister;
    const pageNumber = Number(params.get("page") ?? "1");
    return route.fulfill({
      json: {
        access: operator,
        controls: register.slice((pageNumber - 1) * 30, pageNumber * 30),
        nextBefore: null,
        hasMore: pageNumber * 30 < register.length,
        totalCount: register.length,
        owners: [priya],
        frameworks: [iso27001, soc2],
      },
    });
  });
  await mockControlRecordEndpoints(page, overdueControl);

  await page.goto("/controls");
  // The register is grouped by health over all its pages; the stale control is in the first group.
  const table = page.getByRole("table", { name: "Needs attention", exact: true });
  await expect(table).toBeVisible();

  // Default order sends next_review_asc and reports the server total.
  expect(requests.at(-1)?.get("sort")).toBe("next_review_asc");
  await expect(page.getByText("82 controls", { exact: true })).toBeVisible();

  // Filter by ISO/IEC 27001:2022, verify reload persistence, and see the overdue control first on page 1.
  const frameworkFilter = page.getByRole("combobox", { name: "Framework", exact: true });
  await expect(frameworkFilter).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Owner", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Review", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Filters/ }), "the remaining filters fold behind Filters beside the scope tabs").toBeVisible();
  await frameworkFilter.click();
  await page.getByRole("option", { name: iso27001.name, exact: true }).click();

  await expect(page).toHaveURL(/[?&]framework=202(?:&|$)/);
  await expect(page.getByText("38 controls", { exact: true })).toBeVisible();
  expect(requests.at(-1)?.get("framework")).toBe(iso27001.id);

  await page.reload();
  await expect(page).toHaveURL(/[?&]framework=202(?:&|$)/);
  await expect(page.getByText("38 controls", { exact: true })).toBeVisible();
  expect(requests.at(-1)?.get("framework")).toBe(iso27001.id);

  const firstBodyRow = table.getByRole("row").nth(1);
  await expect(firstBodyRow.getByRole("link", { name: overdueControl.title })).toBeVisible();
  await expect(firstBodyRow).toContainText("Review overdue");
  await expect(firstBodyRow).toContainText("Stale");
  await expect(firstBodyRow).not.toContainText(iso27001.name);

  // Open the overdue control from page 1 into its peek, verify facts + header menu + single footer link, then navigate.
  await firstBodyRow.getByRole("link", { name: overdueControl.title }).click();
  const peek = page.getByRole("dialog", { name: overdueControl.title });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText(`${soc2.name}, ${iso27001.name}`);
  await expect(peek).toContainText("Stale");
  await expect(peek.locator('time[datetime="2026-08-01"]')).toBeVisible();
  await expect(peek.getByRole("heading", { name: "Record sections" })).toBeVisible();
  await peek.getByRole("button", { name: `Actions for ${overdueControl.title}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Edit control", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Request evidence", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL("/controls/16?from=framework%3D202");
  await expect(page.getByRole("heading", { level: 1, name: overdueControl.title })).toBeVisible();
});
