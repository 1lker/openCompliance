import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Pack = components["schemas"]["PackSummary"];
type Library = components["schemas"]["StarterLibrary"];
type Entry = components["schemas"]["OfferedEntry"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";

// A screen's module: its source file on the dev server, its own chunk in a production build.
const frameworksScreenModule = /\/(?:src\/routes\/screens\/FrameworksScreen\.tsx|assets\/FrameworksScreen-[\w-]+\.js)(?:\?|$)/;
const controlsScreenModule = /\/(?:src\/routes\/screens\/ControlsScreen\.tsx|assets\/ControlsScreen-[\w-]+\.js)(?:\?|$)/;

const soc2: Pack = {
  origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 33, mappedRequirementCount: 20, active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
  recorded: { recordedByMemberId: operator.memberId, recordedAt },
};
const gdpr: Pack = {
  ...soc2, framework: "eu-gdpr", edition: "2016-679", name: "GDPR",
  requirementCount: 43, mappedRequirementCount: 0, active: false, activation: null, recorded: null,
};

const starterEntry: Entry = {
  id: "access-review",
  title: "Periodic access review",
  objective: "System owners review who has access on a schedule and remove what is no longer needed.",
  scope: "Every system in program scope.",
  evidenceType: "recurring_manual_evidence",
  reviewInterval: "quarterly",
  evidence: { evidenceCadence: "periodic_manual", evidenceInterval: "quarterly" },
  mappings: [{ framework: soc2.framework, edition: soc2.edition, requirements: ["CC6.2"] }],
  status: "available",
  controlId: null,
};

const starterLibrary: Library = {
  access: operator,
  version: 1,
  name: "Open Compliance starter controls",
  note: "Written by the Open Compliance project.",
  packs: [
    { framework: soc2.framework, edition: soc2.edition, name: soc2.name, active: true },
    { framework: gdpr.framework, edition: gdpr.edition, name: gdpr.name, active: false },
  ],
  entries: [starterEntry],
  mappingUpdates: [],
};

const existingControl: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: operator.memberId,
  revisedAt: "2026-12-02T12:00:00Z",
};

function createGate() {
  let hitResolve!: () => void;
  let releaseResolve!: () => void;
  const hit = new Promise<void>((resolve) => { hitResolve = resolve; });
  const released = new Promise<void>((resolve) => { releaseResolve = resolve; });
  return {
    hit,
    release: () => releaseResolve(),
    wait: async () => {
      hitResolve();
      await released;
    },
  };
}

const pageHeader = (page: Page) => page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });

async function mockCommonRoutes(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: starterLibrary }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(operator, [["priya-shah", "Priya Shah"]]),
  }));
}

async function discardOpenDrawer(page: Page, drawerName: string) {
  const drawer = page.getByRole("dialog", { name: drawerName, exact: true });
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?", exact: true });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toBeHidden();
}

test("Import custom pack clicked while Frameworks pack list is loading keeps input and stays open after packs arrive", async ({ page }) => {
  await mockCommonRoutes(page);
  const packsGate = createGate();
  await page.route(/\/api\/framework-packs(?:\?|$)/, async (route) => {
    await packsGate.wait();
    return route.fulfill({ json: { access: operator, packs: [soc2, gdpr], nextBefore: null } });
  });

  await page.goto("/frameworks", { waitUntil: "domcontentloaded" });
  await packsGate.hit;
  const header = pageHeader(page);
  const importButton = header.getByRole("button", { name: "Import custom pack", exact: true });
  await expect(importButton).toBeVisible();
  await importButton.click();

  const drawer = page.getByRole("dialog", { name: "Import custom pack", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByLabel("Framework identifier").fill("internal-ops");

  packsGate.release();
  await expect(page.locator("table")).toHaveCount(1);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByLabel("Framework identifier")).toHaveValue("internal-ops");

  await discardOpenDrawer(page, "Import custom pack");
  await expect(page.getByRole("link", { name: "SOC 2 Security" })).toBeVisible();
  await expect(header.getByRole("button", { name: "Import custom pack", exact: true })).toBeFocused();
});

test("Import custom pack clicked while Frameworks screen code is loading opens and stays open after packs arrive", async ({ page }) => {
  await mockCommonRoutes(page);
  const screenGate = createGate();
  const packsGate = createGate();
  await page.route(frameworksScreenModule, async (route) => {
    await screenGate.wait();
    await route.continue();
  });
  await page.route(/\/api\/framework-packs(?:\?|$)/, async (route) => {
    await packsGate.wait();
    return route.fulfill({ json: { access: operator, packs: [soc2, gdpr], nextBefore: null } });
  });

  await page.goto("/frameworks", { waitUntil: "domcontentloaded" });
  await screenGate.hit;
  const header = pageHeader(page);
  const importButton = header.getByRole("button", { name: "Import custom pack", exact: true });
  await expect(importButton).toBeVisible();
  await importButton.click();

  screenGate.release();
  await packsGate.hit;
  const drawer = page.getByRole("dialog", { name: "Import custom pack", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByLabel("Framework identifier").fill("custom-iso");

  packsGate.release();
  await expect(page.locator("table")).toHaveCount(1);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByLabel("Framework identifier")).toHaveValue("custom-iso");

  await discardOpenDrawer(page, "Import custom pack");
  await expect(header.getByRole("button", { name: "Import custom pack", exact: true })).toBeFocused();
});

test("Add starter controls clicked while Frameworks screen code is loading opens and stays open after packs arrive", async ({ page }) => {
  await mockCommonRoutes(page);
  const screenGate = createGate();
  const packsGate = createGate();
  await page.route(frameworksScreenModule, async (route) => {
    await screenGate.wait();
    await route.continue();
  });
  await page.route(/\/api\/framework-packs(?:\?|$)/, async (route) => {
    await packsGate.wait();
    return route.fulfill({ json: { access: operator, packs: [soc2, gdpr], nextBefore: null } });
  });

  await page.goto("/frameworks", { waitUntil: "domcontentloaded" });
  await screenGate.hit;
  const header = pageHeader(page);
  const starterButton = header.getByRole("button", { name: "Add starter controls", exact: true });
  await expect(starterButton).toBeVisible();
  await starterButton.click();

  screenGate.release();
  await packsGate.hit;
  const drawer = page.getByRole("dialog", { name: "Add starter controls", exact: true });
  await expect(drawer).toBeVisible();
  const gdprBox = drawer.getByRole("checkbox", { name: "GDPR", exact: true });
  await expect(gdprBox).toBeVisible();
  await gdprBox.check();

  packsGate.release();
  await expect(page.locator("table")).toHaveCount(1);
  await expect(drawer).toBeVisible();
  await expect(gdprBox).toBeChecked();

  await discardOpenDrawer(page, "Add starter controls");
  await expect(header.getByRole("button", { name: "Add starter controls", exact: true })).toBeFocused();
});

test("New control clicked while Controls is loading opens, keeps input, and stays open after controls arrive", async ({ page }) => {
  await mockCommonRoutes(page);
  const screenGate = createGate();
  const controlsGate = createGate();
  await page.route(controlsScreenModule, async (route) => {
    await screenGate.wait();
    await route.continue();
  });
  await page.route(/\/api\/controls(?:\?|$)/, async (route) => {
    await controlsGate.wait();
    return route.fulfill({ json: { access: operator, controls: [existingControl], nextBefore: null, hasMore: false } });
  });

  await page.goto("/controls", { waitUntil: "domcontentloaded" });
  await screenGate.hit;
  const header = pageHeader(page);
  const newControlButton = header.getByRole("button", { name: "New control", exact: true });
  await expect(newControlButton).toBeVisible();
  await newControlButton.click();

  screenGate.release();
  await controlsGate.hit;
  const drawer = page.getByRole("dialog", { name: "New control definition", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByLabel("Title").fill("Quarterly access review");

  controlsGate.release();
  await expect(page.locator("table")).toHaveCount(1);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByLabel("Title")).toHaveValue("Quarterly access review");

  await discardOpenDrawer(page, "New control definition");
  await expect(page.getByRole("link", { name: existingControl.title })).toBeVisible();
  await expect(header.getByRole("button", { name: "New control", exact: true })).toBeFocused();
});

test("closed drawers on Frameworks, Controls and Policies add no busy or status region to the page", async ({ page }) => {
  await mockCommonRoutes(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [soc2, gdpr], nextBefore: null },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [], nextBefore: null, hasMore: false },
  }));

  await page.goto("/frameworks");
  await expect(page.getByRole("table")).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.locator('[role="status"]').filter({ hasText: /\S/ })).toHaveText(["2 frameworks"]);
  await expect(page.locator("dialog")).toHaveCount(0);

  await pageHeader(page).getByRole("button", { name: "Add starter controls", exact: true }).click();
  const starterDrawer = page.getByRole("dialog", { name: "Add starter controls", exact: true });
  await expect(starterDrawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
  await starterDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(starterDrawer).toBeHidden();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.locator('[role="status"]').filter({ hasText: /\S/ })).toHaveText(["2 frameworks"]);
  await expect(page.locator("dialog")).toHaveCount(0);

  await pageHeader(page).getByRole("button", { name: "Import custom pack", exact: true }).click();
  const importDrawer = page.getByRole("dialog", { name: "Import custom pack", exact: true });
  await expect(importDrawer).toBeVisible();
  await importDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(importDrawer).toBeHidden();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.locator('[role="status"]').filter({ hasText: /\S/ })).toHaveText(["2 frameworks"]);
  await expect(page.locator("dialog")).toHaveCount(0);

  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "No controls yet", exact: true })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.locator('[role="status"]').filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.locator("dialog")).toHaveCount(0);

  await page.getByRole("main").getByRole("button", { name: "Add starter controls", exact: true }).click();
  await expect(starterDrawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
  await starterDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(starterDrawer).toBeHidden();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.locator('[role="status"]').filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.locator("dialog")).toHaveCount(0);

  await pageHeader(page).getByRole("button", { name: "New control", exact: true }).click();
  const controlDrawer = page.getByRole("dialog", { name: "New control definition", exact: true });
  await expect(controlDrawer).toBeVisible();
  await controlDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(controlDrawer).toBeHidden();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.locator('[role="status"]').filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.locator("dialog")).toHaveCount(0);

  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, policies: [], nextBefore: null },
  }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, required: [], nextAfter: null },
  }));
  await page.route("**/api/program/policies/templates", (route) => route.fulfill({
    json: { access: operator, licenceNote: "Licence.", sourceNote: "Sources.", templates: [] },
  }));

  await page.goto("/policies");
  await expect(page.getByRole("heading", { name: "No policies yet", exact: true })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
  await expect(page.locator('[role="status"]').filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(page.locator("dialog")).toHaveCount(0);
});
