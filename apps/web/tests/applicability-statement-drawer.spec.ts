import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { waitForFiniteAnimations } from "./support/animations";
import { discardDialog, expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Create = components["schemas"]["CreateApplicabilityStatement"];
type Header = components["schemas"]["StatementHeader"];
type Entry = components["schemas"]["StatementEntry"];

const statementsPath = /\/api\/program\/applicability-statements(?:\?|$)/;
const controlsPath = /\/api\/controls(?:\?|$)/;
const operator = { workspaceId: "statement-drawer-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const timestamp = "2026-12-02T10:11:12.123456Z";

const revisedControl: Control = {
  id: "93",
  title: "Access control policy",
  objective: "Enforce least-privilege access across production systems.",
  scope: "Production infrastructure",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: timestamp,
  createdByMemberId: operator.memberId,
  revision: 2,
  revisedAt: timestamp,
  revisedByMemberId: operator.memberId,
};

const earlierRevision: Control = {
  ...revisedControl,
  revision: 1,
  title: "Legacy access control policy",
  scope: "Legacy production hosts",
  applicability: "excluded",
  applicabilityRationale: "Superseded by workspace SSO.",
};

const excludedControl: Control = {
  ...revisedControl,
  id: "92",
  title: "Physical media disposal",
  objective: "Destroy retired physical storage media.",
  scope: "On-premises data center",
  applicability: "excluded",
  applicabilityRationale: "No on-premises hardware is operated.",
  revision: 1,
};

const extraControls: Control[] = Array.from({ length: 33 }, (_, index) => ({
  ...revisedControl,
  id: String(91 - index),
  title: `Operational control ${91 - index}`,
  scope: `Environment ${91 - index}`,
  revision: 1,
}));

const catalog: Control[] = [revisedControl, excludedControl, ...extraControls];

const createdHeader: Header = {
  id: "48",
  title: "2026 Statement of Applicability",
  entryCount: 1,
  createdAt: timestamp,
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
};

function makeEntry(control: Control, authored: Create["entries"][number]): Entry {
  return {
    controlId: control.id,
    controlRevision: control.revision,
    controlTitle: control.title,
    controlScope: control.scope,
    applicability: control.applicability,
    controlApplicabilityRationale: control.applicabilityRationale ?? null,
    rationale: authored.rationale ?? null,
    implementationStatus: authored.implementationStatus ?? null,
  };
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

function drawerLocator(page: Page) {
  return page.getByRole("dialog", { name: "New statement", exact: true });
}

function trayLocator(drawer: Locator) {
  return drawer.getByLabel("Selected items", { exact: true });
}

function trayCount(drawer: Locator) {
  return trayLocator(drawer).getByRole("status").filter({ hasText: /^\d+ selected$/ });
}

async function showTrayItems(drawer: Locator) {
  await expect(trayCount(drawer)).not.toHaveText(/^0 selected$/);
  const toggle = trayLocator(drawer).getByRole("button", { name: /^\d+ selected$/ });
  if ((await toggle.count()) > 0 && (await toggle.getAttribute("aria-expanded")) === "false") {
    await toggle.click();
  }
}

async function openDrawer(page: Page) {
  await page.getByRole("button", { name: "New statement", exact: true }).click();
  const drawer = drawerLocator(page);
  await expect(drawer).toBeVisible();
  return drawer;
}

async function routeWorkspace(
  page: Page,
  options: {
    controls?: Control[];
    failFirstCreate?: boolean;
    failFirstCatalogRead?: boolean;
  } = {},
) {
  await mockSession(page);
  const available = options.controls ?? catalog;
  const writes: Create[] = [];
  const catalogCursors: Array<string | null> = [];
  let catalogAttempts = 0;
  let saved: Header | undefined;
  let savedEntries: Entry[] = [];

  await page.route(statementsPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, statements: saved ? [saved] : [], nextBefore: null } });
    }
    const input = route.request().postDataJSON() as Create;
    writes.push(input);
    if (options.failFirstCreate && writes.length === 1) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    saved = { ...createdHeader, title: input.title, entryCount: input.entries.length };
    savedEntries = [...input.entries].reverse().map((authored) => {
      const control = authored.controlId === earlierRevision.id && authored.controlRevision === earlierRevision.revision
        ? earlierRevision
        : available.find(({ id }) => id === authored.controlId)!;
      return makeEntry(control, authored);
    });
    return route.fulfill({ status: 201, json: { access: operator, statement: saved } });
  });

  await page.route(/\/api\/program\/applicability-statements\/48(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const after = before === null ? savedEntries : savedEntries.filter(({ controlId }) => Number(controlId) < Number(before));
    const entries = after.slice(0, 30);
    return route.fulfill({
      json: {
        access: operator,
        statement: saved ?? createdHeader,
        entries,
        nextBefore: after.length > 30 ? entries.at(-1)?.controlId ?? null : null,
      },
    });
  });

  await page.route(controlsPath, (route) => {
    catalogAttempts += 1;
    if (options.failFirstCatalogRead && catalogAttempts === 1) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    catalogCursors.push(before);
    const after = before === null ? available : available.filter(({ id }) => Number(id) < Number(before));
    const controls = after.slice(0, 30);
    return route.fulfill({
      json: {
        access: operator,
        controls,
        nextBefore: after.length > 30 ? controls.at(-1)?.id ?? null : null,
      },
    });
  });

  await page.route("**/api/controls/93/revisions?before=2", (route) =>
    route.fulfill({ json: { access: operator, revisions: [earlierRevision], nextBefore: null } }),
  );

  await page.goto("/applicability-statements");
  await expect(page.getByRole("heading", { name: "Statement of Applicability", exact: true, level: 1 })).toBeVisible();
  return { writes, catalogCursors };
}

test("opens a two-step drawer, filters controls with the record picker, preserves state across Back, and saves", { tag: "@narrow" }, async ({ page }) => {
  const { writes, catalogCursors } = await routeWorkspace(page);
  expect(catalogCursors).toHaveLength(0);

  const drawer = await openDrawer(page);
  await expect(drawer).toContainText("Step 1 of 2");
  expect(catalogCursors).toHaveLength(0);

  const cancel = drawer.getByRole("button", { name: "Cancel", exact: true });
  const continueButton = drawer.getByRole("button", { name: "Continue", exact: true });
  await expect(cancel).toBeVisible();
  await expect(continueButton).toBeVisible();
  await expect(continueButton).toBeDisabled();
  await expect(drawer.getByRole("button", { name: "Back", exact: true })).toHaveCount(0);

  const titleInput = drawer.getByRole("textbox", { name: /^Title/ });
  await titleInput.fill(`  ${createdHeader.title}  `);
  await expect(continueButton).toBeEnabled();
  await continueButton.click();

  await expect(drawer).toContainText("Step 2 of 2");
  expect(catalogCursors).toEqual([null]);

  const back = drawer.getByRole("button", { name: "Back", exact: true });
  const save = drawer.getByRole("button", { name: "Save statement", exact: true });
  await expect(cancel).toBeVisible();
  await expect(back).toBeVisible();
  await expect(save).toBeVisible();
  await expect(save).toBeDisabled();
  await expect(trayCount(drawer)).toContainText("0 selected");

  const table = drawer.getByRole("table");
  const accessCheckbox = table.getByRole("checkbox", { name: revisedControl.title, exact: true });
  await expect(accessCheckbox).toBeVisible();
  const accessRow = table.getByRole("row").filter({ has: page.getByRole("checkbox", { name: revisedControl.title, exact: true }) });
  await expect(accessRow).not.toContainText("Control 93");

  const search = drawer.getByRole("searchbox", { name: "Search controls" });
  await search.fill("Physical media");
  await search.press("Enter");
  await expect(table.getByRole("checkbox")).toHaveCount(1);
  const excludedCheckbox = table.getByRole("checkbox", { name: excludedControl.title, exact: true });
  await excludedCheckbox.check();
  await expect(trayCount(drawer)).toContainText("1 selected");

  await search.fill("");
  await drawer.getByRole("combobox", { name: "Applicability" }).click();
  await page.getByRole("option", { name: "Applicable", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(table.getByRole("checkbox", { name: excludedControl.title, exact: true })).toHaveCount(0);
  await accessCheckbox.check();
  await expect(trayCount(drawer)).toContainText("2 selected");

  await showTrayItems(drawer);
  await expect(trayLocator(drawer).getByRole("listitem")).toHaveCount(2);
  await expect(trayLocator(drawer)).toContainText(revisedControl.title);
  await expect(trayLocator(drawer)).toContainText(excludedControl.title);

  // Moving back keeps the entered title and selected controls intact.
  await back.click();
  await expect(drawer).toContainText("Step 1 of 2");
  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue(`  ${createdHeader.title}  `);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(drawer).toContainText("Step 2 of 2");
  await expect(trayCount(drawer)).toContainText("2 selected");

  // Removing a token from the tray unselects that control.
  await showTrayItems(drawer);
  await trayLocator(drawer).getByRole("button", { name: new RegExp(excludedControl.title) }).click();
  await expect(trayCount(drawer)).toContainText("1 selected");

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);

  await save.click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page)).toContainText("Statement saved");
  expect(writes).toHaveLength(1);
  expect(writes[0]?.title).toBe(createdHeader.title);
  expect(writes[0]?.entries).toEqual([
    { controlId: revisedControl.id, controlRevision: 2, rationale: null, implementationStatus: null },
  ]);
});

test("supports paging, bulk select, earlier revision pinning, and per-control rationale and status", async ({ page }) => {
  const { writes, catalogCursors } = await routeWorkspace(page);
  const drawer = await openDrawer(page);
  await drawer.getByRole("textbox", { name: /^Title/ }).fill(createdHeader.title);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();

  const table = drawer.getByRole("table");
  await table.getByRole("checkbox", { name: revisedControl.title, exact: true }).check();

  await drawer.getByRole("button", { name: /^Selected control/ }).click();
  await page.getByRole("option", { name: new RegExp(revisedControl.title) }).click();
  await drawer.getByRole("button", { name: "Choose an earlier revision", exact: true }).click();
  await drawer.getByRole("combobox", { name: "Control revision", exact: true }).click();
  await page.getByRole("option", { name: "Revision 1", exact: true }).click();
  await expect(drawer).toContainText(earlierRevision.scope);

  const rationale = "Legacy system stays out of scope until retired.";
  await drawer.getByRole("textbox", { name: /^Statement rationale/ }).fill(`  ${rationale}  `);
  await drawer.getByRole("combobox", { name: /^Implementation status/ }).click();
  await page.getByRole("option", { name: "Not implemented", exact: true }).click();

  await drawer.getByRole("checkbox", { name: /^Select all 30 shown$/ }).check();
  await expect(trayCount(drawer)).toContainText("30 selected");
  await drawer.getByRole("button", { name: "Load more controls", exact: true }).click();
  await expect(table.getByRole("checkbox")).toHaveCount(35);
  await drawer.getByRole("checkbox", { name: /^Select all 35 shown$/ }).check();
  await expect(trayCount(drawer)).toContainText("35 selected");

  await drawer.getByRole("button", { name: "Save statement", exact: true }).click();
  await expect(drawer).toBeHidden();

  expect(catalogCursors).toEqual([null, "64"]);
  expect(writes).toHaveLength(1);
  expect(writes[0]?.entries).toHaveLength(35);
  expect(writes[0]?.entries.find(({ controlId }) => controlId === revisedControl.id)).toEqual({
    controlId: revisedControl.id,
    controlRevision: 1,
    rationale,
    implementationStatus: "not_implemented",
  });
  expect(writes[0]?.entries.find(({ controlId }) => controlId === excludedControl.id)).toEqual({
    controlId: excludedControl.id,
    controlRevision: 1,
    rationale: null,
    implementationStatus: null,
  });
});

test("uses the shared discard prompt when closing with unsaved changes on Step 1 or Step 2", async ({ page }) => {
  await routeWorkspace(page);

  await expectUntouchedClosesAtOnce(page, () => openDrawer(page));
  await expectChangedAsksFirst(
    page,
    () => openDrawer(page),
    (drawer) => drawer.getByRole("textbox", { name: /^Title/ }).fill("Draft statement"),
    (drawer) => expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("Draft statement"),
  );

  // Also asks when dirty on Step 2 after selecting a control, and Keep editing stays on Step 2.
  const drawer = await openDrawer(page);
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Step 2 draft");
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await drawer.getByRole("table").getByRole("checkbox", { name: revisedControl.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const prompt = discardDialog(page);
  await expect(prompt).toBeVisible();
  await prompt.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(prompt).toBeHidden();
  await expect(drawer).toContainText("Step 2 of 2");
  await expect(trayCount(drawer)).toContainText("1 selected");

  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await prompt.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toBeHidden();

  const reopened = await openDrawer(page);
  await expect(reopened).toContainText("Step 1 of 2");
  await expect(reopened.getByRole("textbox", { name: /^Title/ })).toHaveValue("");
});

test("keeps input across save failures, validates field limits, and retries failed control loads", async ({ page }) => {
  const { writes } = await routeWorkspace(page, { failFirstCreate: true, failFirstCatalogRead: true });
  const drawer = await openDrawer(page);

  const titleInput = drawer.getByRole("textbox", { name: /^Title/ });
  await titleInput.fill("x".repeat(161));
  await titleInput.blur();
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toBeDisabled();

  await titleInput.fill(createdHeader.title);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();

  // First catalog read fails with 503 -> Retry recovers and loads controls.
  await expect(drawer.locator("form").getByRole("alert")).toBeVisible();
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(drawer.getByRole("table").getByRole("checkbox", { name: revisedControl.title, exact: true })).toBeVisible();

  await drawer.getByRole("table").getByRole("checkbox", { name: revisedControl.title, exact: true }).check();
  await drawer.getByRole("button", { name: /^Selected control/ }).click();
  await page.getByRole("option", { name: new RegExp(revisedControl.title) }).click();
  await drawer.getByRole("textbox", { name: /^Statement rationale/ }).fill("r".repeat(1001));
  await drawer.getByRole("button", { name: "Save statement", exact: true }).click();
  expect(writes).toHaveLength(0);
  await expect(drawer).toBeVisible();

  await drawer.getByRole("textbox", { name: /^Statement rationale/ }).fill("Approved scope note.");
  await drawer.getByRole("button", { name: "Save statement", exact: true }).click();
  await expect(drawer.locator("form").getByRole("alert")).toBeVisible();
  expect(writes).toHaveLength(1);

  await drawer.getByRole("button", { name: "Save statement", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
});

test("names the control picker columns for controls rather than generic Record, Result and Date", { tag: "@narrow" }, async ({ page }) => {
  await routeWorkspace(page);
  const drawer = await openDrawer(page);
  await drawer.getByRole("textbox", { name: /^Title/ }).fill(createdHeader.title);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();

  const table = drawer.getByRole("table", { name: "Controls", exact: true });
  await expect(table.getByRole("checkbox", { name: revisedControl.title, exact: true })).toBeVisible();

  const headers = (await table.getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  const isNarrow = page.viewportSize()!.width < 640;
  expect(headers).toEqual(isNarrow ? ["Control"] : ["Control", "Applicability", "Revised"]);
  for (const generic of ["Record", "Result", "Date"]) {
    expect(headers).not.toContain(generic);
  }
});

test("gives the record picker title column most of the table width without horizontal scroll", { tag: "@tablet" }, async ({ page }) => {
  await routeWorkspace(page);
  const drawer = await openDrawer(page);
  await drawer.getByRole("textbox", { name: /^Title/ }).fill(createdHeader.title);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();

  const table = drawer.getByRole("table", { name: "Controls", exact: true });
  await expect(table.getByRole("checkbox", { name: revisedControl.title, exact: true })).toBeVisible();
  await waitForFiniteAnimations(page);

  const headers = table.getByRole("columnheader");
  await expect(headers).toHaveCount(3);
  const [titleBox, statusBox, dateBox] = await Promise.all([
    headers.nth(0).boundingBox(),
    headers.nth(1).boundingBox(),
    headers.nth(2).boundingBox(),
  ]);
  expect(titleBox).not.toBeNull();
  expect(statusBox).not.toBeNull();
  expect(dateBox).not.toBeNull();
  expect(titleBox!.width).toBeGreaterThan(statusBox!.width);
  expect(titleBox!.width).toBeGreaterThan(dateBox!.width);
  expect(titleBox!.width).toBeGreaterThan(statusBox!.width + dateBox!.width);

  // Status and date cells stay readable without clipping or collapsing, and neither the table nor the drawer scrolls sideways.
  const layout = await table.evaluate((element) => {
    const dialog = element.closest("dialog");
    const firstRowCells = [...element.querySelectorAll("tbody tr:first-child td")];
    const clippedCells = firstRowCells.filter((cell) =>
      [cell, ...cell.querySelectorAll("*")].some(
        (node) => node.clientWidth > 1 && node.scrollWidth > node.clientWidth + 1,
      )).length;
    const cellWidths = firstRowCells.map((cell) => cell.getBoundingClientRect().width);
    const scrollingAncestors: string[] = [];
    for (let node: Element | null = element; node && node !== document.body; node = node.parentElement) {
      if (node.scrollWidth > node.clientWidth + 1 && getComputedStyle(node).overflowX !== "visible") {
        scrollingAncestors.push(node.tagName);
      }
      if (node === dialog) break;
    }
    return {
      clippedCells,
      cellWidths,
      scrollingAncestors,
      dialogOverflow: dialog ? dialog.scrollWidth - dialog.clientWidth : 0,
    };
  });
  expect(layout.clippedCells).toBe(0);
  expect(layout.cellWidths).toHaveLength(3);
  expect(layout.cellWidths[1]!).toBeGreaterThan(0);
  expect(layout.cellWidths[2]!).toBeGreaterThan(0);
  expect(layout.scrollingAncestors).toEqual([]);
  expect(layout.dialogOverflow).toBeLessThanOrEqual(0);
});
