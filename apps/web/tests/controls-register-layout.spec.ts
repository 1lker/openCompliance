import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const first: Control = {
  id: "12",
  title: "Approve production releases before every customer-facing deployment",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: "former-owner",
  ownerActive: false,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  createdByMemberId: "alpha-operator",
  createdAt: "2026-12-02T12:00:00Z",
  revision: 2,
  revisedByMemberId: "alpha-operator",
  revisedAt: "2026-12-03T12:00:00Z",
};
const second: Control = { ...first, id: "10", title: "Review privileged access", applicability: "excluded", applicabilityRationale: "Hosted elsewhere.", ownerActive: true, ownerMemberId: "alpha-operator", revision: 1 };
const firstRevision: Control = { ...first, revision: 1, objective: "Review production releases.", scope: "Production repositories", revisedAt: "2026-12-02T12:00:00Z" };

async function mockWorkspace(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [first, second], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [first, firstRevision], nextBefore: null } }));
  await page.route("**/api/controls/77/revisions*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/controls/12/evidence-links*", (route) => route.fulfill({ json: { access: operator, links: [{
    id: "5", controlRevision: 2, checkId: "40", checkTitle: "Branch protection", result: "failed",
    checkedAt: "2026-12-03T10:00:00Z", evidenceRevisionDigest: `sha256:${"a".repeat(64)}`, linkedAt: "2026-12-03T11:00:00Z", linkedByMemberId: "alpha-operator",
  }], nextBefore: null } }));
  await page.route("**/api/controls/12/framework-references*", (route) => route.fulfill({ json: { access: operator, references: [{
    id: "3", controlRevision: 2, framework: "soc2", edition: "2017", referenceCode: "CC8.1", mappedAt: "2026-12-03T11:00:00Z", mappedByMemberId: "alpha-operator",
  }], nextBefore: null } }));
}

const wide = (page: Page) => (page.viewportSize()?.width ?? 1440) >= 1024;

test("opens a control beside the register on wide screens and from the URL on reload", async ({ page }) => {
  test.skip(!wide(page), "Split layout applies from 1024 px");
  await mockWorkspace(page);
  await page.goto("/?view=controls");
  await expect(page.getByRole("button", { name: "New control" })).toBeVisible();
  await page.getByRole("link", { name: first.title, exact: true }).click();
  const detail = page.getByRole("region", { name: first.title, exact: true });
  await expect(detail).toBeVisible();
  await expect(page.getByRole("table", { name: "Control definitions" })).toBeVisible();
  const table = await page.getByRole("table", { name: "Control definitions" }).boundingBox();
  const panel = await detail.boundingBox();
  expect(panel!.x).toBeGreaterThan(table!.x + table!.width - 1);
  const summary = detail.getByLabel("Control summary");
  await expect(summary.getByText("Failed")).toBeVisible();
  await expect(summary.getByText("CC8.1")).toBeVisible();
  await expect(summary.getByText(/inactive/)).toBeVisible();
  await expect(summary.locator(`time[datetime="${first.nextReviewOn}"]`)).toBeVisible();
  await expect(page).toHaveURL(/control=12/);

  await detail.getByRole("tab", { name: "Mappings", exact: true }).click();
  await expect(page).toHaveURL(/tab=mappings/);
  await page.reload();
  await expect(page.getByRole("heading", { name: first.title, exact: true })).toBeVisible();
  await expect(page.getByRole("tab", { name: "Mappings", exact: true })).toHaveAttribute("aria-selected", "true");
  await expect(page.getByRole("link", { name: first.title, exact: true })).toHaveAttribute("aria-current", "true");
});

test("replaces the register with the detail on narrow screens and Back returns focus to the row", async ({ page }) => {
  test.skip(wide(page), "Narrow layout applies below 1024 px");
  await mockWorkspace(page);
  await page.goto("/?view=controls");
  const row = page.getByRole("link", { name: first.title, exact: true });
  const box = await row.boundingBox();
  expect(box!.width).toBeGreaterThan(120);
  await row.focus();
  await row.press("Enter");
  await expect(page.getByRole("heading", { name: first.title, exact: true })).toBeFocused();
  await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
  await page.getByRole("button", { name: "Back to controls" }).click();
  await expect(page.getByRole("link", { name: first.title, exact: true })).toBeFocused();
  await expect(page).not.toHaveURL(/control=/);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("filters the register by keyboard search and applicability", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/?view=controls");
  const search = page.getByRole("searchbox", { name: "Search controls" });
  await search.focus();
  await page.keyboard.type("privileged");
  await expect(page.getByRole("link", { name: second.title, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: first.title, exact: true })).toHaveCount(0);
  await page.keyboard.press("Control+A");
  await page.keyboard.press("Backspace");
  await page.keyboard.press("Tab");
  const filter = page.getByRole("combobox", { name: "Applicability" });
  await expect(filter).toBeFocused();
  await filter.press("e");
  await expect(page.getByRole("link", { name: first.title, exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: second.title, exact: true })).toBeVisible();
  await search.fill("no such control");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByRole("link", { name: first.title, exact: true })).toBeVisible();
});

test("shows the denied state for a control the workspace cannot read", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/?view=controls&control=77");
  await expect(page.getByRole("alert").filter({ hasText: "Control unavailable." })).toBeVisible();
});

test("opens the form in a drawer, shows the rationale only when excluded, and returns focus on cancel", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/?view=controls");
  const opener = page.getByRole("button", { name: "New control" });
  const tableBefore = await page.getByRole("table", { name: "Control definitions" }).boundingBox();
  await opener.click();
  const drawer = page.getByRole("dialog", { name: "New control definition" });
  await expect(drawer).toBeVisible();
  const tableAfter = await page.getByRole("table", { name: "Control definitions" }).boundingBox();
  expect(tableAfter!.y).toBe(tableBefore!.y);
  await expect(drawer.getByLabel("Applicability rationale")).toHaveCount(0);
  await drawer.getByRole("radio", { name: "Excluded" }).check();
  await expect(drawer.getByLabel("Applicability rationale")).toBeVisible();
  await drawer.getByRole("radio", { name: "Applicable" }).check();
  await expect(drawer.getByLabel("Applicability rationale")).toHaveCount(0);
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(opener).toBeFocused();
});

test("names the fields that changed between revisions", async ({ page }) => {
  await mockWorkspace(page);
  await page.goto("/?view=controls&control=12&tab=history");
  const latest = page.getByRole("article", { name: "Revision 2" });
  const changes = latest.getByLabel("Changes in revision 2");
  await expect(changes.getByText(firstRevision.objective, { exact: true })).toBeVisible();
  await expect(changes.getByText(first.objective, { exact: true })).toBeVisible();
  await expect(changes.getByText(first.scope, { exact: true })).toHaveCount(0);
});
