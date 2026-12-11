import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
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
const omar = person("omar-haddad", "Omar Haddad");

const baseControl: Control = {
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

const unsetCadenceControl: Control = {
  ...baseControl,
  id: "16",
  title: "Periodic access review",
  objective: "Review privileged workspace membership on a schedule.",
  ownerMemberId: omar.id,
  owner: omar,
  nextReviewOn: "2026-11-20",
  reviewDueOn: "2026-11-20",
  reviewState: "overdue",
  freshness: { state: "stale", date: "2026-06-30" },
  evidenceCadence: null,
};

const automatedControl: Control = {
  ...baseControl,
  id: "21",
  title: "Independent approval of production changes",
  objective: "Every production release is reviewed before merge.",
  nextReviewOn: "2027-06-01",
  reviewDueOn: null,
  reviewState: null,
  freshness: { state: "current", date: "2026-12-01" },
  evidenceCadence: "continuous_automated",
};

const allControls = [baseControl, unsetCadenceControl, automatedControl];
const owners = [omar, priya];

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

async function mockSession(page: Page, access: WorkspaceAccess = complianceManager) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(access, [[priya.id, priya.displayName], [omar.id, omar.displayName]]) }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: starterLibrary }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, packs: [soc2Pack], nextBefore: null } }));
}

async function mockRegister(page: Page, source: Control[] = allControls, access: WorkspaceAccess = complianceManager) {
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const params = new URL(route.request().url()).searchParams;
    const owner = params.get("owner");
    const review = params.get("review");
    const applicability = params.get("applicability");
    const evidence = params.get("evidenceCadence");
    const q = params.get("q")?.trim().toLowerCase() ?? "";
    const filtered = source.filter((control) => {
      if (q && !`${control.title} ${control.objective} ${control.scope}`.toLowerCase().includes(q)) return false;
      if (owner && control.ownerMemberId !== owner) return false;
      if (review && control.reviewState !== review) return false;
      if (applicability && control.applicability !== applicability) return false;
      if (evidence && (control.evidenceCadence ?? "not_set") !== evidence) return false;
      return true;
    });
    return route.fulfill({ json: { access, controls: filtered, nextBefore: null, hasMore: false, owners } });
  });
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

test("keeps Add starter controls and Import a list in the Controls header menu whether populated or empty, and hides them without program management", async ({ page }) => {
  await mockSession(page, complianceManager);
  await mockRegister(page, allControls, complianceManager);

  await page.goto("/controls");
  await expect(page.getByRole("link", { name: baseControl.title })).toBeVisible();

  const header = pageHeader(page);
  const menuButton = header.getByRole("button", { name: /control register actions/i });
  await expect(menuButton).toBeVisible();

  // Open Starter set from the Controls header menu while populated.
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Add starter controls", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("radio", { name: "Starter set" })).toBeChecked();
  await expect(drawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();

  // Open Import a list directly from the Controls header menu while populated.
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Import a list", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("radio", { name: "Import a list" })).toBeChecked();
  await expect(drawer.getByRole("radiogroup", { name: "File format" })).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();

  // Empty register keeps both the empty state's own button and the header menu.
  await page.unroute(controlsPath);
  await mockRegister(page, [], complianceManager);
  await page.reload();
  await expect(page.getByRole("main").getByRole("button", { name: "Add starter controls", exact: true })).toBeVisible();
  await expect(menuButton).toBeVisible();

  // Operator without program management sees neither the header menu nor the empty-state starter action.
  await page.unrouteAll();
  await mockSession(page, controlOwnerOnly);
  await mockRegister(page, allControls, controlOwnerOnly);
  await page.goto("/controls");
  await expect(page.getByRole("link", { name: baseControl.title })).toBeVisible();
  await expect(header.getByRole("button", { name: /control register actions/i })).toHaveCount(0);
});

test("labels event-driven and unset evidence types clearly in register rows without bare Record or bare Not set", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);

  await page.goto("/controls");
  const table = page.getByRole("table", { name: "Control definitions" });
  const row = (title: string) => table.getByRole("row").filter({ has: page.getByRole("link", { name: title }) });

  const eventRow = row(baseControl.title);
  await expect(eventRow).toBeVisible();
  await expect(eventRow.getByText("Record", { exact: true })).toHaveCount(0);

  const unsetRow = row(unsetCadenceControl.title);
  await expect(unsetRow).toBeVisible();
  await expect(unsetRow.getByText("Not set", { exact: true })).toHaveCount(0);
  await expect(unsetRow).toContainText(/evidence type/i);
  await expect(unsetRow).toContainText("Not set");

  // In narrow rows (< 640 px), evidence state and next review render as two distinct labelled facts.
  const narrow = (page.viewportSize()?.width ?? 1440) < 640;
  if (narrow) {
    for (const [control, reviewMarker] of [
      [baseControl, "2027-03-09"],
      [unsetCadenceControl, "2026-11-20"],
    ] as const) {
      const currentRow = row(control.title);
      const evidenceLabel = currentRow.getByText(/^Evidence:?$/i);
      const reviewLabel = currentRow.getByText(/^Next review:?$/i);
      await expect(evidenceLabel).toBeVisible();
      await expect(reviewLabel).toBeVisible();
      await expect(currentRow.locator(`time[datetime="${reviewMarker}"]`)).toBeVisible();
    }
    const noDateRow = row(automatedControl.title);
    await expect(noDateRow.getByText(/^Evidence:?$/i)).toBeVisible();
    await expect(noDateRow.getByText(/^Next review:?$/i)).toBeVisible();
    await expect(noDateRow).toContainText("No review date");
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  }

  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
});

test("collapses secondary Controls filters at 360 px while keeping rows above the fold and leaves them expanded on desktop", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);

  await page.goto("/controls");
  const search = page.getByRole("searchbox", { name: "Search controls" });
  const ownerFilter = page.getByRole("combobox", { name: "Owner" });
  const filtersToggle = page.getByRole("button", { name: /^Filters(?:\s*\(\d+\))?$/ });
  await expect(search).toBeVisible();

  const narrow = (page.viewportSize()?.width ?? 1440) < 640;
  if (narrow) {
    await expect(filtersToggle).toBeVisible();
    await expect(filtersToggle).toHaveAttribute("aria-expanded", "false");
    await expect(ownerFilter).toBeHidden();
    await expect(page.getByRole("link", { name: baseControl.title })).toBeInViewport();
    await expect(page.getByRole("link", { name: unsetCadenceControl.title })).toBeInViewport();

    await filtersToggle.click();
    await expect(filtersToggle).toHaveAttribute("aria-expanded", "true");
    await expect(ownerFilter).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Review" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Applicability" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Evidence type" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Sort" })).toBeVisible();

    await ownerFilter.click();
    await page.getByRole("option", { name: omar.displayName, exact: true }).click();
    await expect(page).toHaveURL(/[?&]owner=omar-haddad(?:&|$)/);
    await expect(page.getByRole("link", { name: unsetCadenceControl.title })).toBeVisible();
    await expect(page.getByRole("link", { name: baseControl.title })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Filters (1)" })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  } else {
    await expect(filtersToggle).toHaveCount(0);
    await expect(ownerFilter).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Review" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Applicability" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Evidence type" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Sort" })).toBeVisible();
  }
});

test("starter controls drawer updates its subtitle for Import a list and documents the real JSON import schema with a parseable example", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  const postedImports: Record<string, unknown>[] = [];
  await page.route("**/api/starter-controls/imports", (route) => {
    postedImports.push(route.request().postDataJSON() as Record<string, unknown>);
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
          created: [{ entryId: "imported-1", controlId: "99", title: "Backups and restore tests" }],
          notAdopted: [],
        },
      },
    });
  });

  await page.goto("/controls?starter=frameworks");
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer).toBeVisible();

  const headerBlock = drawer.getByRole("heading", { level: 2, name: "Add starter controls" }).locator("..");
  const starterHeaderText = (await headerBlock.innerText()).trim();
  expect(starterHeaderText.split("\n").filter((line) => line.trim().length > 0).length).toBeGreaterThanOrEqual(2);

  await drawer.getByRole("radio", { name: "Import a list" }).click();
  const importHeaderText = (await headerBlock.innerText()).trim();
  expect(importHeaderText).not.toBe(starterHeaderText);

  await drawer.getByRole("radio", { name: "JSON", exact: true }).click();
  const codeBlock = drawer.locator("code").filter({ hasText: "formatVersion" }).first();
  await expect(codeBlock).toBeVisible();
  const exampleText = (await codeBlock.innerText()).trim();
  const parsed = JSON.parse(exampleText) as {
    formatVersion: unknown;
    controls: Array<Record<string, unknown>>;
  };
  expect(parsed.formatVersion).toBe(1);
  expect(Array.isArray(parsed.controls)).toBe(true);
  expect(parsed.controls.length).toBeGreaterThan(0);
  const sample = parsed.controls[0]!;
  expect(typeof sample.title).toBe("string");
  expect(typeof sample.objective).toBe("string");
  expect(typeof sample.scope).toBe("string");
  expect(["monthly", "quarterly", "half_yearly", "yearly"]).toContain(sample.reviewInterval);
  expect(Array.isArray(sample.requirements)).toBe(true);

  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  await drawer.locator('input[type="file"]').setInputFiles({
    name: "controls.json",
    mimeType: "application/json",
    buffer: Buffer.from(exampleText),
  });
  await drawer.getByRole("button", { name: "Import controls", exact: true }).click();
  await expect.poll(() => postedImports.length).toBe(1);
  expect(postedImports[0]).toMatchObject({ format: "json", content: exampleText });
});
