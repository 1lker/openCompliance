import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

type Asset = components["schemas"]["Asset"];
type AssetList = components["schemas"]["AssetList"];
type AssetDetail = components["schemas"]["AssetDetail"];

const operator = { workspaceId: "northwind", memberId: "priya", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "auditor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya", "Priya Shah");

const repository: Asset = {
  id: "11",
  kind: "repository",
  provider: "github",
  providerId: "700000001",
  name: "northwind/payments-api",
  state: "active",
  owner: priya,
  scopeEntry: { id: "5", name: "Payments platform" },
  classification: ["production"],
  details: { archived: false } as unknown as Asset["details"],
  description: null,
  reviewDueOn: null,
  reviewOverdue: false,
  firstSeenAt: "2026-11-01T09:00:00Z",
  lastSeenAt: "2026-12-15T06:00:00Z",
  changedAt: "2026-12-15T06:00:00Z",
};

const laptop: Asset = {
  ...repository,
  id: "12",
  kind: "device",
  provider: "kandji",
  providerId: "EXAMPLE0001",
  name: "Priya's MacBook",
  state: "not_seen",
  owner: null,
  scopeEntry: null,
  classification: [],
  details: { platform: "macos" } as unknown as Asset["details"],
};

const counts = {
  total: 2, repositories: 1, accounts: 0, devices: 1, systems: 0, notSeen: 1, unowned: 0, unscoped: 0, reviewDue: 0,
};

function listOf(access: WorkspaceAccess, assets: Asset[]): AssetList {
  return { access, assets, matching: assets.length, nextOffset: null, counts, syncs: [] };
}

function detailOf(access: WorkspaceAccess, asset: Asset): AssetDetail {
  return {
    access,
    asset,
    history: [{
      id: "1", at: asset.firstSeenAt, event: "appeared", before: null, after: null, member: null,
    }],
  };
}

async function routeWorkspace(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({ json: memberPage(access, [["priya", "Priya Shah"]]) }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({
    json: {
      access,
      entries: [{
        id: "5", kind: "system", name: "Payments platform", description: "Card processing", status: "active",
        createdAt: "2026-10-01T09:00:00Z", createdByMemberId: "priya", createdBy: priya,
        inScopeFrom: "2026-10-01", retiredOn: null,
      }],
      nextBefore: null,
    },
  }));
}

test("an operator narrows the inventory by kind and opens an asset from its row", async ({ page }) => {
  await routeWorkspace(page, operator);
  const listReads: string[] = [];
  await page.route(/\/api\/assets(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    listReads.push(url.search);
    const kind = url.searchParams.get("kind");
    const assets = [repository, laptop].filter((asset) => !kind || asset.kind === kind);
    return route.fulfill({ json: listOf(operator, assets) });
  });
  await page.route(/\/api\/assets\/12$/, (route) => route.fulfill({ json: detailOf(operator, laptop) }));

  await page.goto("/connectors/assets");
  const rows = page.getByRole("table", { name: "Assets" });
  await expect(rows.getByRole("link", { name: "northwind/payments-api" })).toBeVisible();
  await expect(rows.getByRole("link", { name: "Priya's MacBook" })).toBeVisible();

  await page.getByRole("combobox", { name: "Kind" }).click();
  await page.getByRole("option", { name: /Devices/ }).click();
  await expect(rows.getByRole("link", { name: "northwind/payments-api" })).toHaveCount(0);
  await expect(page).toHaveURL(/kind=device/);
  expect(listReads.at(-1)).toContain("kind=device");

  await rows.getByRole("link", { name: "Priya's MacBook" }).click();
  await expect(page).toHaveURL(/\/connectors\/assets\/12\?from=kind%3Ddevice$/);
  await expect(page.getByRole("heading", { level: 1, name: "Priya's MacBook" })).toBeVisible();
  await page.getByRole("link", { name: "Assets", exact: true }).last().click();
  await expect(page).toHaveURL(/\/connectors\/assets\?kind=device$/);
});

test("the list marks an overdue review and an active asset with no owner", async ({ page }) => {
  await routeWorkspace(page, operator);
  const overdue: Asset = {
    ...repository,
    id: "20",
    kind: "system",
    provider: null,
    providerId: null,
    name: "Office badge readers",
    details: {} as Asset["details"],
    classification: [],
    scopeEntry: null,
    reviewDueOn: "2026-12-01",
    reviewOverdue: true,
  };
  const upcoming: Asset = { ...overdue, id: "21", name: "Visitor log", reviewDueOn: "2027-06-30", reviewOverdue: false };
  const unowned: Asset = { ...repository, id: "13", name: "northwind/billing-api", owner: null };
  await page.route(/\/api\/assets(?:\?|$)/, (route) => route.fulfill({ json: listOf(operator, [overdue, upcoming, unowned]) }));

  await page.goto("/connectors/assets");
  const rows = page.getByRole("table", { name: "Assets" }).getByRole("row");
  await expect(rows.filter({ hasText: "Office badge readers" }).getByText("Overdue")).toBeVisible();
  await expect(rows.filter({ hasText: "northwind/billing-api" }).getByText("No owner")).toBeVisible();
  const notDue = rows.filter({ hasText: "Visitor log" });
  await expect(notDue).toContainText("Review");
  await expect(notDue.getByText("Overdue")).toHaveCount(0);
});

test("changing one decision sends the asset's other decisions as they stand, and a retired asset offers no changes", async ({ page }) => {
  await routeWorkspace(page, operator);
  let current = repository;
  const writes: { method: string; url: string; body: unknown }[] = [];
  await page.route(/\/api\/assets\/11(\/retire)?$/, (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      writes.push({ method: "PUT", url: request.url(), body: request.postDataJSON() });
      current = { ...current, classification: (request.postDataJSON() as { classification: string[] }).classification };
    } else if (request.method() === "POST") {
      writes.push({ method: "POST", url: request.url(), body: null });
      current = { ...current, state: "retired" };
    }
    return route.fulfill({ json: detailOf(operator, current) });
  });

  await page.goto("/connectors/assets/11");
  await expect(page.getByRole("heading", { level: 1, name: "northwind/payments-api" })).toBeVisible();

  await page.getByRole("button", { name: "More actions for northwind/payments-api" }).click();
  await page.getByRole("menuitem", { name: "Change classification" }).click();
  const dialog = page.getByRole("dialog", { name: "Change classification" });
  await dialog.getByRole("button", { name: /^Classification/ }).first().click();
  await page.getByRole("option", { name: "customer data" }).click();
  await page.keyboard.press("Escape");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(notifications(page).getByText("Classification changed")).toBeVisible();
  expect(writes.at(-1)?.body).toEqual({
    ownerMemberId: "priya",
    scopeEntryId: "5",
    classification: ["customer data", "production"],
  });

  await page.getByRole("button", { name: "More actions for northwind/payments-api" }).click();
  await page.getByRole("menuitem", { name: "Retire" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Retire northwind/payments-api?" });
  await confirm.getByRole("button", { name: "Retire" }).click();
  await expect(confirm).toHaveCount(0);
  expect(writes.at(-1)).toMatchObject({ method: "POST" });
  expect(writes.at(-1)?.url).toMatch(/\/api\/assets\/11\/retire$/);
  await expect(page.getByRole("button", { name: "More actions for northwind/payments-api" })).toHaveCount(0);
});

test("an operator adds a system no connector lists and lands on its record", async ({ page }) => {
  await routeWorkspace(page, operator);
  let recorded: unknown;
  const system: Asset = {
    ...repository,
    id: "20",
    kind: "system",
    provider: null,
    providerId: null,
    name: "Office badge readers",
    details: {} as Asset["details"],
    classification: [],
    scopeEntry: null,
    reviewDueOn: "2027-06-30",
  };
  await page.route(/\/api\/assets(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      recorded = route.request().postDataJSON();
      return route.fulfill({ json: detailOf(operator, system) });
    }
    return route.fulfill({ json: listOf(operator, []) });
  });
  await page.route(/\/api\/assets\/20$/, (route) => route.fulfill({ json: detailOf(operator, system) }));

  await page.goto("/connectors/assets");
  await page.getByRole("button", { name: "Add system", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add system" });
  await drawer.getByRole("textbox", { name: "Name" }).fill("Office badge readers");
  await drawer.getByRole("button", { name: "Add system" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(page).toHaveURL(/\/connectors\/assets\/20$/);
  await expect(page.getByRole("heading", { level: 1, name: "Office badge readers" })).toBeVisible();
  expect(recorded).toMatchObject({
    name: "Office badge readers",
    description: null,
    ownerMemberId: "priya",
    scopeEntryId: null,
    classification: [],
  });
  expect((recorded as { requestId: string }).requestId).toBeTruthy();
  expect((recorded as { reviewDueOn: string }).reviewDueOn).toMatch(/^\d{4}-\d{2}-\d{2}$/);
});

test("an asset the workspace does not hold reads as not found", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/connectors/assets/99");
  await expect(page.getByRole("heading", { name: "Asset not found" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to assets" })).toHaveAttribute("href", "/connectors/assets");
});

test("a reviewer cannot open the inventory", async ({ page }) => {
  await routeWorkspace(page, reviewer);
  let reads = 0;
  await page.route(/\/api\/assets(?:\?|$)/, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/connectors/assets");
  await expect(page.getByRole("table", { name: "Assets" })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("a repository's scope follows its GitHub decision: no scope change here, the reason when out of scope, a way to decide when undecided", async ({ page }) => {
  await routeWorkspace(page, operator);
  const excluded: Asset = {
    ...repository, id: "21", name: "northwind/old-site", scopeEntry: null,
    connectorScope: { decision: "out_of_scope", reason: "Archived marketing site" },
  };
  const undecided: Asset = { ...repository, id: "22", name: "northwind/sandbox", scopeEntry: null, connectorScope: null };
  let excludedReads = 0;
  await page.route(/\/api\/assets\/21$/, (route) => {
    if (route.request().method() === "PUT") {
      return route.fulfill({ status: 409, json: { error: "connector_scope_set_by_repository_selection" } });
    }
    excludedReads += 1;
    return route.fulfill({ json: detailOf(operator, excluded) });
  });
  await page.route(/\/api\/assets\/22$/, (route) => route.fulfill({ json: detailOf(operator, undecided) }));

  await page.goto("/connectors/assets/21");
  await expect(page.getByRole("heading", { level: 1, name: "northwind/old-site" })).toBeVisible();
  await expect(page.getByText("Archived marketing site")).toBeVisible();
  await page.getByRole("button", { name: "More actions for northwind/old-site" }).click();
  await expect(page.getByRole("menuitem", { name: "Change classification" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Change scope entry" })).toHaveCount(0);

  // A save refused because the GitHub decision moved reads the record again.
  await page.getByRole("menuitem", { name: "Change classification" }).click();
  const dialog = page.getByRole("dialog", { name: "Change classification" });
  await dialog.getByRole("button", { name: /^Classification/ }).first().click();
  await page.getByRole("option", { name: "customer data" }).click();
  await page.keyboard.press("Escape");
  const readsBefore = excludedReads;
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect.poll(() => excludedReads).toBeGreaterThan(readsBefore);
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");

  await page.goto("/connectors/assets/22");
  await expect(page.getByRole("heading", { level: 1, name: "northwind/sandbox" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Decide on GitHub" })).toHaveAttribute("href", "/github");
});

test("a compliance manager who cannot open the GitHub screen sees an undecided repository without a link there", async ({ page }) => {
  const manager = {
    ...operator,
    capabilities: [{ capability: "program_management", reach: "workspace" }],
  } satisfies WorkspaceAccess;
  await routeWorkspace(page, manager);
  const undecided: Asset = { ...repository, id: "22", name: "northwind/sandbox", scopeEntry: null, connectorScope: null };
  await page.route(/\/api\/assets\/22$/, (route) => route.fulfill({ json: detailOf(manager, undecided) }));

  await page.goto("/connectors/assets/22");
  await expect(page.getByRole("heading", { level: 1, name: "northwind/sandbox" })).toBeVisible();
  await expect(page.getByText("Not decided")).toBeVisible();
  await expect(page.getByRole("link", { name: "Decide on GitHub" })).toHaveCount(0);
});
