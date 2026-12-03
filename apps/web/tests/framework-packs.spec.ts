import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];

const operator = { workspaceId: "frameworks-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const iso: Pack = {
  origin: "shipped", framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 105, active: false,
  activation: null, recorded: null,
};
const custom: Pack = {
  ...iso, origin: "custom", framework: "internal-ops", edition: "2026", name: "Internal operations", requirementCount: 30,
  active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-03T10:00:00Z" },
  recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-12-03T10:00:00Z" },
};
const control: Control = {
  id: "12", title: "Review production access", objective: "Review access quarterly.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-02-01", createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId,
  revision: 1, revisedAt: "2026-12-01T09:00:00Z", revisedByMemberId: operator.memberId,
};

function requirement(identifier: string, title: string, parent: string | null, state: Requirement["state"]): Requirement {
  return { identifier, title, parent, description: null, state, controls: [] };
}

function gaps(mapped: boolean): Gaps {
  const accessRule = requirement("A.5.15", "Access control rules", "A.5", mapped ? "mapped" : "no_control");
  if (mapped) {
    accessRule.controls = [{
      controlId: control.id, title: control.title, ownerMemberId: operator.memberId, applicability: "applicable",
      controlRevision: 1, mappedByMemberId: operator.memberId, mappedAt: "2026-12-03T10:00:00Z",
    }];
  }
  return {
    access: operator,
    pack: { ...iso, active: true },
    counts: { noControl: mapped ? 1 : 2, mapped: mapped ? 1 : 0 },
    requirements: [
      requirement("A", "Annex A reference controls", null, "section"),
      requirement("A.5", "Organizational controls", "A", "section"),
      requirement("A.5.1", "Security policies", "A.5", "no_control"),
      accessRule,
    ],
    unmappedCitations: mapped ? [] : [{
      controlId: control.id, controlTitle: control.title, edition: "2022", referenceCode: "A.5.15", requirementIdentifier: "A.5.15",
    }],
  };
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("activates a shipped pack, lists requirements with no control and maps a control", async ({ page }) => {
  await mockSession(page);
  let active = false;
  let mapped = false;
  const writes: unknown[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [{ ...iso, active }, custom], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/activation", (route) => {
    writes.push(route.request().postDataJSON());
    active = true;
    return route.fulfill({ json: { access: operator, pack: { ...iso, active: true } } });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: gaps(mapped) }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/mappings", (route) => {
    writes.push(route.request().postDataJSON());
    mapped = true;
    return route.fulfill({ status: 201, json: { access: operator, mapping: {
      id: "5", requirementIdentifier: "A.5.15", controlId: control.id, controlRevision: 1,
      mappedByMemberId: operator.memberId, mappedAt: "2026-12-03T10:00:00Z",
    } } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));

  await page.goto("/?view=frameworks");
  await expect(page.getByRole("button", { name: "Import custom pack" })).toBeVisible();
  await expect(page.getByText("Custom", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  await expect(page).toHaveURL(/pack=shipped%2Fiso-iec-27001%2F2022/);
  expect(writes[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId, active: true });

  await expect(page.getByRole("heading", { name: "ISO/IEC 27001", level: 2 })).toBeVisible();
  await expect(page.getByText("No control").first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Unmapped citations" })).toBeVisible();
  expect(await page.locator("body").innerText()).not.toContain("%");

  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  const detail = page.getByRole("heading", { name: /A\.5\.15 Access control rules/ });
  if ((page.viewportSize()?.width ?? 0) < 1024) await expect(detail).toBeFocused();
  else await expect(detail).toBeVisible();
  await page.getByRole("button", { name: "Map control", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Map control" });
  await drawer.getByRole("button", { name: /^Control/ }).click();
  await page.getByRole("option", { name: new RegExp(control.title) }).click();
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(page.getByRole("status").filter({ hasText: "mapped to A.5.15" })).toBeVisible();
  expect(writes[1]).toMatchObject({ requirementIdentifier: "A.5.15", controlId: control.id });
  await expect(page.getByRole("link", { name: control.title })).toBeVisible();

  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(results.violations).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("gap-view.png"), fullPage: true });
});

test("filters to requirements with no control", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: gaps(true) }));
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022");
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toBeVisible();
  await page.getByRole("radio", { name: "No control" }).click();
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.1 / })).toBeVisible();
});

test("reports malformed rows by line and imports nothing", async ({ page }) => {
  await mockSession(page);
  const imports: string[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/imports/preview", (route) => route.fulfill({ json: {
    access: operator, problems: [{ code: "malformed_row", line: 3, identifier: null }],
    framework: null, edition: null, name: null, requirements: [], unchanged: false,
  } }));
  await page.route("**/api/framework-packs/imports", (route) => {
    imports.push(route.request().url());
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });
  await page.goto("/?view=frameworks");
  await page.getByRole("button", { name: "Import custom pack" }).click();
  const drawer = page.getByRole("dialog", { name: "Import custom pack" });
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "ops.csv", mimeType: "text/csv", buffer: Buffer.from("identifier,title,parent\nR1,Root,\nR2,\"broken,R1\n"),
  });
  await drawer.getByRole("textbox", { name: /^Framework identifier/ }).fill("internal-ops");
  await drawer.getByRole("textbox", { name: /^Framework name/ }).fill("Internal operations");
  await drawer.getByRole("textbox", { name: /^Edition/ }).fill("2026");
  await drawer.getByRole("textbox", { name: /^Source note/ }).fill("Written by the operator");
  await drawer.getByRole("textbox", { name: /^Licence note/ }).fill("Internal use");
  await drawer.getByRole("button", { name: "Check file" }).click();
  await expect(drawer.getByText("Line 3")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Import and activate" })).toHaveCount(0);
  expect(imports).toEqual([]);
  await page.screenshot({ path: test.info().outputPath("import-problems.png"), fullPage: true });
});

test("shows the unavailable state when the workspace refuses framework packs", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("heading", { name: "Frameworks unavailable" })).toBeVisible();
});
