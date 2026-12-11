import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Library = components["schemas"]["StarterLibrary"];
type Pack = components["schemas"]["PackSummary"];

const controlsPath = /\/api\/controls(?:\?|$)/;

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const controlOwnerOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const priya = person("priya-shah", "Priya Shah");

const existingControl: Control = {
  id: "12",
  title: "Incident response logging",
  objective: "Security incidents are logged and tracked through closure.",
  scope: "Production services",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-09",
  reviewDueOn: "2027-03-09",
  reviewState: "upcoming",
  freshness: { state: "never_provided", date: null },
  evidenceCadence: "event_driven",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const importedControl: Control = {
  ...existingControl,
  id: "99",
  title: "Backups and restore tests",
  objective: "Production data is backed up and restores are tested.",
  scope: "Production databases",
  evidenceCadence: "periodic_manual",
};

const soc2Pack: Pack = {
  origin: "shipped",
  framework: "aicpa-soc2-security",
  edition: "2017",
  name: "SOC 2 Security",
  sourceNote: "Identifiers only.",
  licenceNote: "Titles are paraphrased.",
  requirementCount: 33,
  mappedRequirementCount: 20,
  active: true,
  activation: { active: true, recordedByMemberId: priya.id, recordedAt: "2026-12-03T10:00:00Z" },
  recorded: { recordedByMemberId: priya.id, recordedAt: "2026-12-03T10:00:00Z" },
};

const starterLibrary: Library = {
  access: complianceManager,
  version: 1,
  name: "Open Compliance starter controls",
  note: "Written by the Open Compliance project.",
  packs: [
    { framework: soc2Pack.framework, edition: soc2Pack.edition, name: soc2Pack.name, active: true },
  ],
  entries: [
    {
      id: "backups",
      title: "Backups and restore tests",
      objective: "Production data is backed up and restores are tested.",
      scope: "Production databases",
      evidenceType: "recurring_manual_evidence",
      reviewInterval: "quarterly",
      mappings: [{ framework: soc2Pack.framework, edition: soc2Pack.edition, requirements: ["CC7.5"] }],
      status: "available",
      controlId: null,
      evidence: { evidenceCadence: "periodic_manual", evidenceInterval: "quarterly" },
    },
  ],
  mappingUpdates: [],
};

const jsonControlList = JSON.stringify({
  formatVersion: 1,
  controls: [
    {
      title: importedControl.title,
      objective: importedControl.objective,
      scope: importedControl.scope,
      reviewInterval: "quarterly",
      requirements: ["CC7.5"],
    },
  ],
});

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(access, [[priya.id, priya.displayName]]) }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: starterLibrary }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, packs: [soc2Pack], nextBefore: null } }));
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

test("imports a JSON control list from a populated Controls register and hides starter/import menu without program management", async ({ page }) => {
  const controls = [existingControl];
  const postedImports: Record<string, unknown>[] = [];

  await mockSession(page, complianceManager);
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    return route.fulfill({ json: { access: complianceManager, controls, nextBefore: null, hasMore: false, owners: [priya] } });
  });
  await page.route("**/api/starter-controls/imports", (route) => {
    postedImports.push(route.request().postDataJSON() as Record<string, unknown>);
    controls.push(importedControl);
    return route.fulfill({
      status: 201,
      json: {
        access: complianceManager,
        adoption: {
          id: "9",
          libraryVersion: 1,
          ownerMemberId: priya.id,
          recordedByMemberId: priya.id,
          recordedAt: "2026-12-03T10:00:00Z",
          created: [{ entryId: "imported-1", controlId: importedControl.id, title: importedControl.title }],
          notAdopted: [],
        },
      },
    });
  });

  await page.goto("/controls");
  await expect(page.getByRole("link", { name: existingControl.title })).toBeVisible();

  const header = pageHeader(page);
  const menuButton = header.getByRole("button", { name: /control register actions/i });

  // Open Import a list directly from the populated Controls register and import a JSON list.
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Import a list", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("radio", { name: "Import a list" })).toBeChecked();

  await drawer.getByRole("radio", { name: "JSON", exact: true }).click();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "controls.json",
    mimeType: "application/json",
    buffer: Buffer.from(jsonControlList),
  });
  await drawer.getByRole("button", { name: "Import controls", exact: true }).click();

  await expect(drawer).toBeHidden();
  await expect.poll(() => postedImports.length).toBe(1);
  expect(postedImports[0]).toMatchObject({ format: "json", content: jsonControlList, ownerMemberId: priya.id });
  await expect(page.getByRole("link", { name: importedControl.title })).toBeVisible();

  // Starter set remains reachable from the populated Controls header menu too.
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Add starter controls", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("radio", { name: "Starter set" })).toBeChecked();
  await expect(drawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();

  // Security boundary: an operator without program management cannot see or reach the starter/import menu.
  await page.unrouteAll();
  await mockSession(page, controlOwnerOnly);
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    return route.fulfill({ json: { access: controlOwnerOnly, controls, nextBefore: null, hasMore: false, owners: [priya] } });
  });
  await page.goto("/controls");
  await expect(page.getByRole("link", { name: existingControl.title })).toBeVisible();
  await expect(header.getByRole("button", { name: /control register actions/i })).toHaveCount(0);
});
